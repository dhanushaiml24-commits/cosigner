"""Tamper-evident audit chain: SHA-256 row chain plus an HMAC key outside SQLite."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64


class AuditError(Exception):
    """The audit chain cannot be trusted."""


@dataclass
class AuditReport:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    rows: int = 0
    last_seq: int = 0
    last_hash: str = GENESIS

    def summary(self) -> str:
        return "CLEAN" if self.ok else "TAMPERED"


class AuditKey:
    """A 32-byte key stored in COSIGNER_HOME, never in the repository."""

    def __init__(self, path: Path, create: bool = False) -> None:
        self.path = path
        if create and not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(path, flags, 0o600)
            data = os.urandom(32)
            try:
                written = 0
                while written < len(data):
                    written += os.write(fd, data[written:])
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass  # Windows filesystems may not support POSIX modes.
        if not path.exists():
            raise AuditError(f"audit key missing: {path}")
        data = path.read_bytes()
        if len(data) != 32:
            raise AuditError("audit key has invalid length")
        self.value = data


def canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def head_hmac_value(key: bytes, seq: int, last_hash: str) -> str:
    return hmac.new(key, f"{seq}|{last_hash}".encode("ascii"), hashlib.sha256).hexdigest()


def export_jsonl(settings, db, destination: Path | None = None) -> tuple[Path, int]:
    """Export a verified audit chain as mode-labeled JSONL under traces/."""
    from .redact import redact, scrub_paths, scrub_timestamps

    report = verify_chain(settings.db_path, settings.key_path)
    if not report.ok:
        raise AuditError("refusing to export an unclean audit chain: " + ",".join(report.reasons))
    path = destination or (settings.traces / "audit.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".jsonl.tmp")
    conn = db.connect()
    try:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    finally:
        conn.close()
    with tmp.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            payload = json.loads(str(row["payload"]))
            payload.setdefault("mode", settings.mode)
            record = {
                "mode": settings.mode,
                "seq": int(row["seq"]),
                "actor": str(row["actor"]),
                "action": str(row["action"]),
                "entity": str(row["entity"]),
                "entity_id": str(row["entity_id"]),
                "payload": payload,
            }
            if destination is None:
                # Runtime export keeps the full verifiable chain metadata.
                record["ts"] = str(row["ts"])
                record["prev_hash"] = str(row["prev_hash"])
                record["row_hash"] = str(row["row_hash"])
                record["hmac"] = str(row["hmac"])
            else:
                # Committed artifact: deterministic view of a chain that was
                # verified before export, with runtime paths and key-bound
                # hashes omitted so a clean re-run produces identical bytes.
                record = scrub_timestamps(scrub_paths(record))
            record = redact(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    os.replace(tmp, path)
    return path, len(rows)


def _row_material(
    seq: int,
    ts: str,
    actor: str,
    action: str,
    entity: str,
    entity_id: str,
    payload: str,
    prev_hash: str,
) -> bytes:
    return (
        f"{seq}|{ts}|{actor}|{action}|{entity}|{entity_id}|{payload}|{prev_hash}"
    ).encode("utf-8")


def append_event(
    conn: sqlite3.Connection,
    key: bytes,
    actor: str,
    action: str,
    entity: str,
    entity_id: str,
    payload: dict,
    ts: str | None = None,
) -> int:
    """Append one event; caller must hold an open write transaction."""
    from .models import utcnow
    from .redact import redact

    if not conn.in_transaction:
        raise AuditError("audit events require an open transaction")
    head = conn.execute(
        "SELECT last_seq, last_hash, head_hmac FROM audit_head WHERE id = 1"
    ).fetchone()
    if head is None:
        raise AuditError("audit head is missing")
    seq = int(head["last_seq"]) + 1
    prev_hash = str(head["last_hash"])
    if not hmac.compare_digest(
        str(head["head_hmac"]), head_hmac_value(key, seq - 1, prev_hash)
    ):
        raise AuditError("audit head failed HMAC verification")
    ts = ts or utcnow()
    body = canonical(redact(payload))
    row_hash = hashlib.sha256(
        _row_material(seq, ts, actor, action, entity, entity_id, body, prev_hash)
    ).hexdigest()
    row_hmac = hmac.new(key, row_hash.encode("ascii"), hashlib.sha256).hexdigest()
    conn.execute(
        "INSERT INTO audit_log(seq, ts, actor, action, entity, entity_id, payload, prev_hash, row_hash, hmac)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (seq, ts, actor[:100], action[:100], entity[:100], entity_id[:200], body, prev_hash, row_hash, row_hmac),
    )
    updated = conn.execute(
        "UPDATE audit_head SET last_seq = ?, last_hash = ?, head_hmac = ?"
        " WHERE id = 1 AND last_seq = ? AND last_hash = ?",
        (seq, row_hash, head_hmac_value(key, seq, row_hash), seq - 1, prev_hash),
    )
    if updated.rowcount != 1:
        raise AuditError("audit head changed concurrently")
    return seq


def verify_chain(db_path: Path, key_path: Path) -> AuditReport:
    """Recompute every hash, HMAC, sequence link and the signed chain head."""
    report = AuditReport(ok=True)
    try:
        key = AuditKey(key_path).value
    except (AuditError, OSError) as exc:
        report.ok = False
        report.reasons.append(f"key: {exc}")
        return report
    if not db_path.exists():
        report.ok = False
        report.reasons.append("database missing")
        return report
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        head = conn.execute(
            "SELECT last_seq, last_hash, head_hmac FROM audit_head WHERE id = 1"
        ).fetchone()
        if head is None:
            report.ok = False
            report.reasons.append("audit head missing")
            return report
        report.last_seq = int(head["last_seq"])
        report.last_hash = str(head["last_hash"])
        if not hmac.compare_digest(
            str(head["head_hmac"]), head_hmac_value(key, report.last_seq, report.last_hash)
        ):
            report.ok = False
            report.reasons.append("head HMAC mismatch")
        rows = conn.execute(
            "SELECT seq, ts, actor, action, entity, entity_id, payload, prev_hash, row_hash, hmac"
            " FROM audit_log ORDER BY seq"
        ).fetchall()
        report.rows = len(rows)
        if len(rows) != report.last_seq:
            report.ok = False
            report.reasons.append(f"row count {len(rows)} != head seq {report.last_seq}")
        previous = GENESIS
        for index, row in enumerate(rows, start=1):
            if int(row["seq"]) != index:
                report.ok = False
                report.reasons.append(f"sequence gap or reorder at row {index}")
                continue
            expected_hash = hashlib.sha256(
                _row_material(
                    index,
                    str(row["ts"]),
                    str(row["actor"]),
                    str(row["action"]),
                    str(row["entity"]),
                    str(row["entity_id"]),
                    str(row["payload"]),
                    str(row["prev_hash"]),
                )
            ).hexdigest()
            if not hmac.compare_digest(expected_hash, str(row["row_hash"])):
                report.ok = False
                report.reasons.append(f"row {index} SHA-256 mismatch")
            if not hmac.compare_digest(
                hmac.new(key, expected_hash.encode("ascii"), hashlib.sha256).hexdigest(),
                str(row["hmac"]),
            ):
                report.ok = False
                report.reasons.append(f"row {index} HMAC mismatch")
            if not hmac.compare_digest(str(row["prev_hash"]), previous):
                report.ok = False
                report.reasons.append(f"row {index} chain link mismatch")
            previous = str(row["row_hash"])
        if rows and not hmac.compare_digest(str(rows[-1]["row_hash"]), report.last_hash):
            report.ok = False
            report.reasons.append("chain tip does not match head")
    except sqlite3.Error as exc:
        report.ok = False
        report.reasons.append(f"sqlite: {exc}")
    finally:
        conn.close()
    report.reasons = report.reasons[:20]
    return report
