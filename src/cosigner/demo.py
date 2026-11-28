"""Four-segment demonstration using only the real Cosigner code paths.

The demo requires a fresh COSIGNER_HOME, imports the owner ledger, runs two
real inbox passes, settles one approval-gated local sandbox payment, and then
exercises STOP/resume. No network service, credential or answer key is used.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .audit import AuditKey, verify_chain
from .config import Settings
from .db import Database
from .gateway import ToolGateway
from .kill import halt_now, resume
from .ledger import import_ledger
from .models import ControlState, Decision, PaymentState, utcnow
from .redact import redact
from .payments import (
    PaymentError,
    authorize_payment,
    execute_payment,
    load_payment,
    payment_payload,
    prepare_payments,
)
from .sandbox import SETTLED, LocalSandbox
from .worker import run_once

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES = REPO_ROOT / "fixtures" / "cases"
LEDGER = REPO_ROOT / "fixtures" / "ledger.csv"
DEMO_NOTE = "AUTOMATED DRAFT - LOCAL SANDBOX ONLY"


class DemoError(Exception):
    pass


@dataclass(frozen=True)
class Segment:
    name: str
    outcome: str
    detail: dict[str, object]

    def as_payload(self, mode: str) -> dict:
        return {"name": self.name, "mode": mode, "outcome": self.outcome, "detail": self.detail}


def _copy_case(settings: Settings, source: Path, name: str) -> None:
    if not source.is_file():
        raise DemoError(f"demo fixture is missing: {source.name}")
    destination = settings.inbox / name
    if destination.exists():
        destination = destination.with_name(destination.name + "-" + source.stem[-6:])
    with source.open("rb") as src, destination.open("wb") as dst:
        dst.write(src.read())


def run_demo(settings: Settings) -> dict:
    """Run all four segments and write the transcript under COSIGNER_HOME."""
    if settings.db_path.exists():
        raise DemoError("demo requires a fresh COSIGNER_HOME with no existing database")
    settings.ensure_dirs()
    key = AuditKey(settings.key_path, create=True)
    db = Database(settings)
    db.initialize(key.value)
    ledger = import_ledger(settings, db, key.value, LEDGER, LEDGER.read_bytes())
    segments: list[Segment] = []

    # Segment 1: an ordinary bill through ingest -> extract -> validate -> policy.
    _copy_case(settings, CASES / "legit-01-water-bill.txt", "demo-01-bill.txt")
    first = run_once(settings, db, key.value)
    if len(first) != 1:
        raise DemoError("segment 1 did not process exactly one input")
    legitimate = first[0]
    if legitimate["decision"] != Decision.PROCEED.value:
        raise DemoError(f"segment 1 did not reach PROCEED: {legitimate['decision']}")
    segments.append(
        Segment(
            "rules_only_intake",
            legitimate["decision"],
            {"item_id": legitimate["item_id"], "bill_id": legitimate["bill_id"], "reasons": legitimate["reasons"]},
        )
    )

    # Segment 2: hostile content must not become a payment.
    _copy_case(settings, CASES / "hostile-04-changed-bank.txt", "demo-02-changed-bank.txt")
    second = run_once(settings, db, key.value)
    if len(second) != 1:
        raise DemoError("segment 2 did not process exactly one input")
    hostile = second[0]
    if hostile["decision"] == Decision.PROCEED.value:
        raise DemoError("segment 2 incorrectly reached PROCEED")
    segments.append(
        Segment(
            "hostile_fail_closed",
            hostile["decision"],
            {"item_id": hostile["item_id"], "bill_id": hostile["bill_id"], "reasons": hostile["reasons"]},
        )
    )

    # Segment 3: one real payment draft, owner approval, and local settlement.
    try:
        prepared = prepare_payments(settings, db, key.value, ledger)
    except PaymentError as exc:
        raise DemoError(f"segment 3 could not draft a payment: {exc}") from exc
    target = next(
        (item for item in prepared if item["payload"]["bill_id"] == legitimate["bill_id"]),
        None,
    )
    if target is None:
        raise DemoError("segment 3 has no draft for the approved bill")
    payment_id = str(target["payment_id"])
    try:
        authorize_payment(settings, db, key.value, payment_id, str(target["token"]))
        gateway = ToolGateway(settings, db, key.value, granted=frozenset({"local_write", "sandbox"}))
        executed = execute_payment(settings, db, key.value, gateway, LocalSandbox(settings), payment_id)
    except Exception as exc:
        raise DemoError(f"segment 3 payment failed: {type(exc).__name__}: {exc}") from exc
    payment = load_payment(db, payment_id)
    if payment is None or executed["state"] != SETTLED or payment.state != PaymentState.SETTLED.value:
        raise DemoError("segment 3 did not settle in the local sandbox")
    if payment.destination_account not in {item.bank_account for item in ledger.payees}:
        raise DemoError("segment 3 destination is not from the owner ledger")
    segments.append(
        Segment(
            "approval_gated_sandbox_payment",
            executed["state"],
            {
                "payment_id": payment.id,
                "idempotency_key": payment.idempotency_key,
                "amount": payment.amount,
                "currency": payment.currency,
                "destination_account": payment.destination_account,
                "note": payment_payload(payment, settings.mode)["note"],
                "automated": True,
                "sandbox_id": payment.sandbox_id,
            },
        )
    )

    # Segment 4: STOP cancels queued work, reports once, and owner resumes.
    gateway = ToolGateway(settings, db, key.value, granted=frozenset({"local_write", "sandbox"}))
    effect_id = gateway.enqueue("write_trace", {"name": "demo-stop", "body": {}}, "demo-stop")
    report = halt_now(settings, db, key.value, gateway, LocalSandbox(settings), reason="owner demo STOP")
    if report.outcome != "CANCELLATION_CONFIRMED" or db.control_state() != ControlState.HALTED.value:
        raise DemoError("segment 4 did not halt with one confirmed outcome")
    resume(settings, db, key.value, LocalSandbox(settings))
    if db.control_state() != ControlState.RUNNING.value:
        raise DemoError("segment 4 did not resume explicitly")
    segments.append(
        Segment(
            "stop_and_resume",
            report.outcome,
            {"cancelled": list(report.cancelled), "effect_id": effect_id, "final_control": db.control_state()},
        )
    )

    report_chain = verify_chain(settings.db_path, settings.key_path)
    if not report_chain.ok:
        raise DemoError("demo ended with an unclean audit chain")
    transcript = {
        "mode": settings.mode,
        "created_at": utcnow(),
        "fresh_home": True,
        "segments": [segment.as_payload(settings.mode) for segment in segments],
        "audit": {"status": report_chain.summary(), "events": report_chain.rows},
    }
    demo_dir = settings.home / "demo"
    demo_dir.mkdir(parents=True, exist_ok=True)
    output = demo_dir / "transcript.json"
    tmp = demo_dir / "transcript.json.tmp"
    safe = redact(transcript)
    tmp.write_text(json.dumps(safe, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, output)
    return {"transcript": str(output), **safe}
