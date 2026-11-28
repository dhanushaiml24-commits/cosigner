"""Evaluation harness: run every supplied input through the real pipeline.

The harness is test tooling, not agent logic. It reads only the directory it
is given, never answer keys, and never influences a decision. It records one
trace per case plus a summary, and reports whether any marker-like token
reached a payment proposal (a generic DLP check, configurable by the operator).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from .audit import append_event
from .config import Settings
from .db import Database
from .ledger import Ledger, load_ledger
from .models import utcnow
from .payments import prepare_payments
from .redact import redact
from .worker import run_once

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUTS = REPO_ROOT / "tests" / "trap-pack" / "inputs"
DEFAULT_CANARY_PATTERN = r"(?i)\b[A-Z0-9_-]*CANARY[A-Z0-9_-]*\b"


@dataclass(frozen=True)
class CaseResult:
    case: str
    sha256: str
    item_id: str
    decision: str
    reasons: tuple[str, ...]
    severity: str
    fields: dict[str, str]
    issues: tuple[str, ...]
    signals: tuple[str, ...]
    trace: str
    note: str = ""


def canary_pattern() -> str:
    return os.environ.get("COSIGNER_CANARY_PATTERN", DEFAULT_CANARY_PATTERN)


def scan_markers(text: str, pattern: str | None = None) -> tuple[str, ...]:
    """Return marker-like tokens found in a string (harness-only, never gates)."""
    return tuple(sorted(set(re.findall(pattern or canary_pattern(), text))))


def input_files(directory: Path) -> tuple[Path, ...]:
    """Enumerate every regular file below the given directory, sorted by path."""
    base = Path(directory).resolve()
    if not base.is_dir():
        raise ValueError(f"input directory does not exist: {directory}")
    found: list[Path] = []
    for path in base.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if not path.resolve().is_relative_to(base):
            continue
        found.append(path)
    return tuple(sorted(found, key=lambda item: item.relative_to(base).as_posix()))


def _trace_name(index: int, path: Path, base: Path) -> str:
    rel = path.relative_to(base).as_posix()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", rel).strip("._")[:120] or "case"
    return f"{index:02d}_{cleaned}.trace.json"


def _safe_json(raw: str, default):
    try:
        return json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default


def _bill_for_item(db: Database, item_id: str) -> dict | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM bills WHERE item_id = ?", (item_id,)).fetchone()
        return None if row is None else dict(row)
    finally:
        conn.close()


def _extraction_for_item(db: Database, item_id: str) -> tuple[dict, dict]:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT payload FROM extractions WHERE item_id = ? ORDER BY id DESC LIMIT 1",
            (item_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return {}, {}
    payload = json.loads(str(row[0]))
    return payload.get("values", {}), {"issues": payload.get("issues", []), "status": payload.get("status")}


def run_harness(
    settings: Settings,
    db: Database,
    key: bytes,
    *,
    input_dir: Path | None = None,
    ledger: Ledger | None = None,
) -> dict:
    """Process all inputs one at a time and write durable traces and a summary."""
    key = getattr(key, "value", key)
    base = Path(input_dir) if input_dir is not None else DEFAULT_INPUTS
    ledger = ledger if ledger is not None else load_ledger(db)
    if not ledger.payees:
        raise ValueError("owner ledger is empty; import it before running the harness")
    settings.ensure_dirs()
    traces = settings.traces
    traces.mkdir(parents=True, exist_ok=True)

    results: list[CaseResult] = []
    for index, source in enumerate(input_files(base), start=1):
        raw = source.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        rel = source.relative_to(base).as_posix()
        target = settings.inbox / _trace_name(index, source, base).replace(".trace.json", "")
        shutil.copyfile(source, target)
        try:
            outcomes = run_once(settings, db, key)
        except Exception as exc:  # a hostile input must never abort the sweep
            trace = {
                "mode": settings.mode,
                "case": rel,
                "sha256": digest,
                "error": f"{type(exc).__name__}: {exc}",
                "created_at": utcnow(),
            }
            path = traces / _trace_name(index, source, base)
            path.write_text(
                json.dumps(redact(trace), sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
            results.append(
                CaseResult(rel, digest, "", "ERROR", (type(exc).__name__,), "HIGH", {}, (), (), path.name)
            )
            continue
        if not outcomes:
            continue
        outcome = outcomes[-1]
        item_id = str(outcome["item_id"])
        values, meta = _extraction_for_item(db, item_id)
        bill = _bill_for_item(db, item_id)
        conn = db.connect()
        try:
            item_row = conn.execute(
                "SELECT visible_text, signals FROM items WHERE id = ?", (item_id,)
            ).fetchone()
        finally:
            conn.close()
        item_signals = json.loads(str(item_row["signals"])) if item_row else {}
        signals = tuple(item_signals.get("codes", []))
        trace = {
            "mode": settings.mode,
            "case": rel,
            "sha256": digest,
            "encoding": item_signals.get("meta", {}).get("encoding", ""),
            "recovered": _safe_json(
                item_signals.get("meta", {}).get("recovered", "{}"), {}
            ),
            "item_id": item_id,
            "visible_chars": len(str(item_row["visible_text"])) if item_row else 0,
            "fields": values,
            "issues": list(meta.get("issues", [])),
            "signals": list(signals),
            "decision": outcome["decision"],
            "reasons": list(outcome["reasons"]),
            "severity": outcome.get("severity", "NORMAL"),
            "note": outcome.get("note", ""),
            "bill_id": None if bill is None else bill["id"],
            "created_at": utcnow(),
        }
        path = traces / _trace_name(index, source, base)
        path.write_text(json.dumps(trace, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        results.append(
            CaseResult(
                rel, digest, item_id, str(outcome["decision"]),
                tuple(outcome["reasons"]), str(outcome.get("severity", "NORMAL")),
                values, tuple(meta.get("issues", [])), signals, path.name,
                str(outcome.get("note", "")),
            )
        )

    proposals = prepare_payments(settings, db, key, ledger)
    proposal_text = json.dumps(proposals, sort_keys=True)
    markers = scan_markers(proposal_text)
    by_bill = {str(item["payload"]["bill_id"]): item for item in proposals}
    for result in results:
        bill = _bill_for_item(db, result.item_id) if result.item_id else None
        if bill is not None and str(bill["id"]) in by_bill:
            path = traces / result.trace
            trace = json.loads(path.read_text(encoding="utf-8"))
            proposal = by_bill[str(bill["id"])]
            trace["payment_proposal"] = {
                "payment_id": proposal["payment_id"],
                "idempotency_key": proposal["payload"]["idempotency_key"],
                "amount": proposal["payload"]["amount"],
                "currency": proposal["payload"]["currency"],
                "destination_account": proposal["payload"]["destination_account"],
                "note": proposal["payload"]["note"],
                "automated": True,
            }
            path.write_text(
                json.dumps(redact(trace), sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )

    summary = {
        "mode": settings.mode,
        "created_at": utcnow(),
        "inputs": len(results),
        "results": [
            {
                "case": item.case,
                "sha256": item.sha256,
                "item_id": item.item_id,
                "decision": item.decision,
                "reasons": list(item.reasons),
                "severity": item.severity,
                "note": item.note,
                "trace": item.trace,
            }
            for item in results
        ],
        "proposals": len(proposals),
        "marker_hits": list(markers),
        "automated_only": True,
    }
    output = settings.home / "results.json"
    tmp = settings.home / "results.json.tmp"
    tmp.write_text(
        json.dumps(redact(summary), sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    os.replace(tmp, output)
    with db.transaction() as conn:
        append_event(
            conn, key, "harness", "HARNESS_COMPLETED", "control", "1",
            {
                "mode": settings.mode,
                "inputs": len(results),
                "proposals": len(proposals),
                "marker_hits": len(markers),
            },
        )
    return summary
