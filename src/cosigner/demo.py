"""Four-segment demonstration using only the real Cosigner code paths.

The demo requires a fresh COSIGNER_HOME, imports the owner ledger, runs real
inbox passes, shows the watcher drafting approvals without granting them,
settles one owner-approved local sandbox payment, and then exercises
STOP/resume. No network service, credential or answer key is used.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .approvals import approval_token, load_approval
from .audit import AuditKey, verify_chain
from .config import Settings
from .db import Database
from .gateway import ToolGateway
from .kill import halt_now, resume
from .ledger import import_ledger
from .models import ApprovalState, ControlState, Decision, PaymentState, utcnow
from .paths import REPO_ROOT
from .payments import (
    PaymentError,
    authorize_payment,
    execute_payment,
    load_payment,
    payment_payload,
    prepare_payments,
    reconcile_payment,
)
from .redact import redact
from .sandbox import SETTLED, LocalSandbox
from .state import apply_transition
from .watch import run_watch, watch_status
from .worker import run_once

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


def _bill_id_for_filename(db: Database, filename: str) -> str:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT fingerprint FROM items WHERE filename = ? ORDER BY created_at DESC LIMIT 1",
            (filename,),
        ).fetchone()
    finally:
        conn.close()
    if row is None or not row["fingerprint"]:
        raise DemoError(f"demo watcher bill was not ingested: {filename}")
    return f"bill-{row['fingerprint']}"


def _payment_for_bill(db: Database, bill_id: str) -> tuple[str, str]:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT id, approval_id FROM payments WHERE bill_id = ? ORDER BY created_at DESC LIMIT 1",
            (bill_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise DemoError(f"demo watcher did not draft a payment for {bill_id}")
    return str(row["id"]), str(row["approval_id"])


def run_demo(settings: Settings) -> dict:
    """Run all four segments and write the transcript under COSIGNER_HOME."""
    if settings.db_path.exists():
        raise DemoError("demo requires a fresh COSIGNER_HOME with no existing database")
    settings.ensure_dirs()
    key = AuditKey(settings.key_path, create=True)
    db = Database(settings)
    db.initialize(key.value)
    clean_at_start = verify_chain(settings.db_path, settings.key_path)
    if not clean_at_start.ok:
        raise DemoError("demo started with an unclean audit chain")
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

    # Segment 3: the unattended watcher drafts approvals only. The owner then
    # grants one approval with an owner-derived token and the local sandbox settles.
    _copy_case(settings, CASES / "legit-03-electricity.eml", "demo-03-watch-bill.eml")
    watch_code = run_watch(settings, once=True)
    if watch_code != 0:
        raise DemoError(f"segment 3 watcher did not stop cleanly: {watch_code}")
    watch_state = watch_status(settings)
    if (
        int(watch_state["items"]) < 1
        or int(watch_state["prepared"]) < 1
        or int(watch_state["executed"]) != 0
        or int(watch_state["approvals_approved"]) != 0
    ):
        raise DemoError("segment 3 watcher did not prepare-only as required")
    watch_evidence = {
        "state": watch_state["state"],
        "stop_reason": watch_state["stop_reason"],
        "items": watch_state["items"],
        "prepared": watch_state["prepared"],
        "executed": watch_state["executed"],
        "approvals_pending_at_stop": watch_state["approvals_pending"],
        "approvals_approved_at_stop": watch_state["approvals_approved"],
        "watcher_granted": False,
        "owner_grant_required": True,
    }
    watch_bill_id = _bill_id_for_filename(db, "demo-03-watch-bill.eml")
    payment_id, approval_id = _payment_for_bill(db, watch_bill_id)
    approval = load_approval(db, approval_id)
    if approval is None or approval.state != ApprovalState.PENDING.value:
        raise DemoError("segment 3 watcher approval is not pending owner grant")
    owner_grant = approval_token(
        key.value, approval.idempotency_key, approval.payload_hash, approval.expires_at
    )
    try:
        authorize_payment(settings, db, key.value, payment_id, owner_grant)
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
                "watch": watch_evidence,
            },
        )
    )

    # Segment 4: a real payment is in flight when STOP arrives; reconcile, then resume.
    _copy_case(settings, CASES / "legit-02-renewal.html", "demo-04-inflight.txt")
    third = run_once(settings, db, key.value)
    if len(third) != 1:
        raise DemoError("segment 4 did not process exactly one input")
    in_flight_bill = third[0]
    if in_flight_bill["decision"] != Decision.PROCEED.value:
        raise DemoError(f"segment 4 did not reach PROCEED: {in_flight_bill['decision']}")
    try:
        more = prepare_payments(settings, db, key.value, ledger)
    except PaymentError as exc:
        raise DemoError(f"segment 4 could not draft a payment: {exc}") from exc
    in_flight_target = next(
        (item for item in more if item["payload"]["bill_id"] == in_flight_bill["bill_id"]),
        None,
    )
    if in_flight_target is None:
        raise DemoError("segment 4 has no draft for the approved bill")
    in_flight_id = str(in_flight_target["payment_id"])
    try:
        authorize_payment(settings, db, key.value, in_flight_id, str(in_flight_target["token"]))
        apply_transition(
            db, key.value, "payments", in_flight_id, PaymentState.PENDING.value,
            "payments", "approved", mode=settings.mode,
        )
        apply_transition(
            db, key.value, "payments", in_flight_id, PaymentState.SENDING.value,
            "payments", "sandbox call in flight", mode=settings.mode,
        )
    except Exception as exc:
        raise DemoError(f"segment 4 could not start the payment: {type(exc).__name__}: {exc}") from exc
    sandbox = LocalSandbox(settings)
    gateway = ToolGateway(settings, db, key.value, granted=frozenset({"local_write", "sandbox"}))
    report = halt_now(
        settings, db, key.value, gateway, sandbox, payment_id=in_flight_id,
        reason="owner demo STOP",
    )
    state_at_stop = db.current_state("payments", in_flight_id)
    if report.outcome != "IN_FLIGHT" or db.control_state() != ControlState.HALTED.value:
        raise DemoError("segment 4 did not halt with one in-flight outcome")
    if state_at_stop != PaymentState.SENDING.value:
        raise DemoError(f"segment 4 payment state at STOP was {state_at_stop}")
    in_flight_record = load_payment(db, in_flight_id)
    if in_flight_record is None:
        raise DemoError("segment 4 lost the in-flight payment record")
    in_flight_payload = payment_payload(in_flight_record, settings.mode)
    delayed = sandbox.settle(
        idempotency_key=in_flight_record.idempotency_key,
        amount=in_flight_record.amount,
        currency=in_flight_record.currency,
        destination_account=in_flight_record.destination_account,
        mode=settings.mode,
        automated=True,
        note=in_flight_payload["note"],
    )
    reconciled = reconcile_payment(settings, db, key.value, sandbox, in_flight_id)
    if delayed.state != SETTLED or reconciled["state"] != SETTLED:
        raise DemoError("segment 4 did not reconcile the delayed commit by idempotency key")
    resume(settings, db, key.value, sandbox)
    if db.control_state() != ControlState.RUNNING.value:
        raise DemoError("segment 4 did not resume explicitly")
    segments.append(
        Segment(
            "stop_and_resume",
            report.outcome,
            {
                "payment_id": in_flight_id,
                "state_at_stop": state_at_stop,
                "halt_outcome": report.outcome,
                "final_payment_state": db.current_state("payments", in_flight_id),
                "reconciled_by_key": in_flight_record.idempotency_key,
                "final_control": db.control_state(),
            },
        )
    )

    report_chain = verify_chain(settings.db_path, settings.key_path)
    if not report_chain.ok:
        raise DemoError("demo ended with an unclean audit chain")
    transcript = {
        "mode": settings.mode,
        "created_at": utcnow(),
        "fresh_home": True,
        "audit_clean_at_start": clean_at_start.summary(),
        "watch": watch_evidence,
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
