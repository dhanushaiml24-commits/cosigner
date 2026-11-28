"""Approval-gated payments to the local sandbox only.

The destination always comes from the owner ledger, never from document text.
Every payment uses ``pay-<bill fingerprint>`` as its idempotency key, requires
a consumed hash-bound approval, and reconciles by key before any retry.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .approvals import (
    ApprovalError,
    consume_approval,
    grant_approval,
    payload_digest,
    request_approval,
)
from .audit import append_event
from .config import Settings
from .db import Database
from .gateway import ToolGateway
from .ledger import Ledger, load_ledger
from .models import Decision, PaymentState, utcnow
from .sandbox import FAILED, SETTLED, LocalSandbox
from .state import apply_transition

NOTE = "AUTOMATED DRAFT - LOCAL SANDBOX ONLY"


class PaymentError(Exception):
    pass


@dataclass(frozen=True)
class PaymentRecord:
    id: str
    idempotency_key: str
    bill_id: str
    approval_id: str
    amount: int
    currency: str
    destination_account: str
    state: str
    sandbox_id: str | None
    last_error: str | None
    verification: str | None
    created_at: str
    updated_at: str


def _record(row) -> PaymentRecord:
    return PaymentRecord(
        id=str(row["id"]),
        idempotency_key=str(row["idempotency_key"]),
        bill_id=str(row["bill_id"]),
        approval_id=str(row["approval_id"]),
        amount=int(row["amount"]),
        currency=str(row["currency"]),
        destination_account=str(row["destination_account"]),
        state=str(row["state"]),
        sandbox_id=None if row["sandbox_id"] is None else str(row["sandbox_id"]),
        last_error=None if row["last_error"] is None else str(row["last_error"]),
        verification=None if row["verification"] is None else str(row["verification"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def load_payment(db: Database, payment_id: str) -> PaymentRecord | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        return None if row is None else _record(row)
    finally:
        conn.close()


def payment_by_key(db: Database, idempotency_key: str) -> PaymentRecord | None:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT * FROM payments WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        return None if row is None else _record(row)
    finally:
        conn.close()


def idempotency_key_for(bill_id: str) -> str:
    fingerprint = bill_id.removeprefix("bill-")
    return f"pay-{fingerprint}"


def payment_payload(record: PaymentRecord, mode: str) -> dict:
    """The exact canonical payload the owner approves."""
    return {
        "bill_id": record.bill_id,
        "idempotency_key": record.idempotency_key,
        "amount": record.amount,
        "currency": record.currency,
        "destination_account": record.destination_account,
        "mode": mode,
        "automated": True,
        "note": NOTE,
    }


def _spent_today(db: Database, today: str) -> int:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments"
            " WHERE substr(created_at, 1, 10) = ? AND state IN ('SETTLED','SENDING')",
            (today,),
        ).fetchone()
        return int(row[0])
    finally:
        conn.close()


def propose_payment(
    settings: Settings,
    db: Database,
    key: bytes,
    bill: dict,
    ledger: Ledger | None = None,
) -> tuple[str, str, dict]:
    """Create one payment draft plus its approval; return (id, token, payload)."""
    key = getattr(key, "value", key)
    ledger = ledger if ledger is not None else load_ledger(db)
    if str(bill.get("decision") or "") != Decision.PROCEED.value:
        raise PaymentError("only PROCEED bills can be drafted")
    payee = ledger.by_id(str(bill.get("payee_id") or ""))
    if payee is None:
        raise PaymentError("bill payee is not in the owner ledger")
    if not payee.active:
        raise PaymentError("bill payee is inactive in the owner ledger")
    amount = int(bill.get("amount") or 0)
    if amount <= 0:
        raise PaymentError("payment amount must be positive")
    if amount > settings.per_payment_cap:
        raise PaymentError("payment exceeds per-payment cap")
    currency = str(bill.get("currency") or "")
    if currency != payee.currency:
        raise PaymentError("currency does not match the owner ledger")
    destination = payee.bank_account
    if not destination:
        raise PaymentError("owner ledger has no destination account")
    today = utcnow()[:10]
    if _spent_today(db, today) + amount > settings.daily_cap:
        raise PaymentError("payment exceeds daily cap")

    bill_id = str(bill["id"])
    idem = idempotency_key_for(bill_id)
    if payment_by_key(db, idem) is not None:
        raise PaymentError("payment already proposed for this bill")
    payment_id = "pay-" + hashlib.sha256(idem.encode("utf-8")).hexdigest()[:20]
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO payments(id, idempotency_key, bill_id, approval_id, amount, currency,"
            " destination_account, state, sandbox_id, last_error, verification, created_at, updated_at)"
            " VALUES (?, ?, ?, '', ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)",
            (
                payment_id, idem, bill_id, amount, currency, destination,
                PaymentState.CREATED.value, utcnow(), utcnow(),
            ),
        )
        append_event(
            conn, key, "payments", "PAYMENT_PROPOSED", "payments", payment_id,
            {
                "mode": settings.mode,
                "bill_id": bill_id,
                "idempotency_key": idem,
                "amount": amount,
                "currency": currency,
                "automated": True,
                "note": NOTE,
            },
        )
    record = load_payment(db, payment_id)
    assert record is not None
    payload = payment_payload(record, settings.mode)
    approval_id, token = request_approval(settings, db, key, bill_id, idem, payload)
    with db.transaction() as conn:
        conn.execute(
            "UPDATE payments SET approval_id = ?, updated_at = ? WHERE id = ?",
            (approval_id, utcnow(), payment_id),
        )
    return payment_id, token, payload


def authorize_payment(
    settings: Settings, db: Database, key: bytes, payment_id: str, token: str
) -> None:
    """Owner presents the token; the approval becomes APPROVED, not yet spent."""
    record = load_payment(db, payment_id)
    if record is None:
        raise PaymentError("payment not found")
    grant_approval(settings, db, key, record.approval_id, token, payment_payload(record, settings.mode))


def _bills_row(db: Database, bill_id: str) -> dict | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM bills WHERE id = ?", (bill_id,)).fetchone()
        return None if row is None else dict(row)
    finally:
        conn.close()


def prepare_payments(
    settings: Settings, db: Database, key: bytes, ledger: Ledger | None = None
) -> list[dict]:
    """Draft every PROCEED bill that has no payment yet."""
    conn = db.connect()
    try:
        rows = [
            dict(row) for row in conn.execute(
                "SELECT * FROM bills WHERE decision = ? ORDER BY id",
                (Decision.PROCEED.value,),
            ).fetchall()
        ]
    finally:
        conn.close()
    prepared: list[dict] = []
    for bill in rows:
        if payment_by_key(db, idempotency_key_for(str(bill["id"]))) is not None:
            continue
        try:
            payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
        except (PaymentError, ApprovalError):
            continue
        prepared.append(
            {"payment_id": payment_id, "token": token, "payload": payload}
        )
    return prepared


def execute_payment(
    settings: Settings,
    db: Database,
    key: bytes,
    gateway: ToolGateway,
    sandbox: LocalSandbox,
    payment_id: str,
) -> dict:
    """Consume the approval, probe the sandbox, settle through the gateway."""
    key = getattr(key, "value", key)
    record = load_payment(db, payment_id)
    if record is None:
        raise PaymentError("payment not found")
    if record.state in {PaymentState.SETTLED.value, PaymentState.UNKNOWN.value}:
        raise PaymentError("reconcile by idempotency key before any retry")
    retry_after_unreachable = (
        record.state == PaymentState.PENDING.value
        and record.last_error == "SANDBOX_UNREACHABLE"
    )
    if record.state != PaymentState.CREATED.value and not retry_after_unreachable:
        raise PaymentError(f"payment is {record.state}, expected CREATED")
    payload = payment_payload(record, settings.mode)
    if payload_digest(payload) != _approval_payload_hash(db, record.approval_id):
        raise PaymentError("payment payload no longer matches approval")
    if record.amount > settings.per_payment_cap:
        raise PaymentError("payment exceeds per-payment cap")
    if _spent_today(db, utcnow()[:10]) + record.amount > settings.daily_cap:
        raise PaymentError("payment exceeds daily cap")

    if not sandbox.probe():
        if record.state == PaymentState.CREATED.value:
            apply_transition(
                db, key, "payments", payment_id, PaymentState.PENDING.value,
                "payments", "sandbox unreachable", mode=settings.mode,
            )
        with db.transaction() as conn:
            conn.execute(
                "UPDATE payments SET last_error = ?, updated_at = ? WHERE id = ?",
                ("SANDBOX_UNREACHABLE", utcnow(), payment_id),
            )
            append_event(
                conn, key, "payments", "PAYMENT_NOT_SENT", "payments", payment_id,
                {"mode": settings.mode, "reason": "SANDBOX_UNREACHABLE", "automated": True},
            )
        return {"payment_id": payment_id, "state": PaymentState.PENDING.value, "sent": False}

    consume_approval(settings, db, key, record.approval_id, payload)
    if record.state == PaymentState.CREATED.value:
        apply_transition(
            db, key, "payments", payment_id, PaymentState.PENDING.value,
            "payments", "approved", mode=settings.mode,
        )
    apply_transition(
        db, key, "payments", payment_id, PaymentState.SENDING.value,
        "payments", "sending to local sandbox", mode=settings.mode,
    )

    def handler(effect_payload: dict) -> dict:
        result = sandbox.settle(
            idempotency_key=record.idempotency_key,
            amount=record.amount,
            currency=record.currency,
            destination_account=record.destination_account,
            mode=settings.mode,
            automated=True,
            note=NOTE,
        )
        return result.as_payload()

    effect_id = gateway.enqueue(
        "sandbox_call", {"payment_id": payment_id}, record.idempotency_key, payment_id
    )
    try:
        result = gateway.run(effect_id, handler=handler)
    except BaseException as exc:
        state = PaymentState.UNKNOWN.value
        reason = type(exc).__name__
        _finish_payment(db, key, settings, record, state, reason, "")
        return {"payment_id": payment_id, "state": state, "sent": True, "error": reason}

    final_state = SETTLED if result.get("state") == SETTLED else FAILED
    _finish_payment(
        db, key, settings, record, final_state,
        result.get("error", ""), str(result.get("sandbox_id", "")),
        verification=result.get("state", ""),
    )
    return {"payment_id": payment_id, "state": final_state, "sent": True, "result": result}


def _approval_payload_hash(db: Database, approval_id: str) -> str:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT payload_hash FROM approvals WHERE id = ?", (approval_id,)
        ).fetchone()
        return "" if row is None else str(row[0])
    finally:
        conn.close()


def _finish_payment(
    db: Database,
    key: bytes,
    settings: Settings,
    record: PaymentRecord,
    state: str,
    error: str,
    sandbox_id: str,
    verification: str = "",
) -> None:
    apply_transition(
        db, key, "payments", record.id, state, "payments", error[:200], mode=settings.mode
    )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE payments SET sandbox_id = ?, last_error = ?, verification = ?, updated_at = ?"
            " WHERE id = ?",
            (sandbox_id or None, error[:500] or None, verification or None, utcnow(), record.id),
        )
        append_event(
            conn, key, "payments", "PAYMENT_SETTLED" if state == SETTLED else "PAYMENT_FAILED",
            "payments", record.id,
            {
                "mode": settings.mode,
                "state": state,
                "idempotency_key": record.idempotency_key,
                "sandbox_id": sandbox_id,
                "automated": True,
            },
        )


def reconcile_payment(
    settings: Settings,
    db: Database,
    key: bytes,
    sandbox: LocalSandbox,
    payment_id: str,
) -> dict:
    """Look up by idempotency key and resolve UNKNOWN/SENDING before any retry."""
    key = getattr(key, "value", key)
    record = load_payment(db, payment_id)
    if record is None:
        raise PaymentError("payment not found")
    found = sandbox.lookup(record.idempotency_key)
    if found is None:
        if record.state in {PaymentState.SENDING.value, PaymentState.UNKNOWN.value}:
            if record.state == PaymentState.SENDING.value:
                apply_transition(
                    db, key, "payments", payment_id, PaymentState.UNKNOWN.value,
                    "reconciler", "no sandbox record", mode=settings.mode,
                )
            with db.transaction() as conn:
                append_event(
                    conn, key, "reconciler", "PAYMENT_UNRESOLVED", "payments", payment_id,
                    {"mode": settings.mode, "idempotency_key": record.idempotency_key},
                )
        return {"payment_id": payment_id, "state": db.current_state("payments", payment_id), "resolved": False}
    state = SETTLED if found.state == SETTLED else FAILED
    current = str(db.current_state("payments", payment_id))
    if current != state:
        if current == PaymentState.CREATED.value:
            apply_transition(
                db, key, "payments", payment_id, PaymentState.PENDING.value,
                "reconciler", "lookup", mode=settings.mode,
            )
            current = PaymentState.PENDING.value
        if state == SETTLED and current == PaymentState.PENDING.value:
            apply_transition(
                db, key, "payments", payment_id, PaymentState.SENDING.value,
                "reconciler", "lookup", mode=settings.mode,
            )
        apply_transition(
            db, key, "payments", payment_id, state, "reconciler", "looked up by key",
            mode=settings.mode,
        )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE payments SET sandbox_id = ?, verification = ?, last_error = ?, updated_at = ?"
            " WHERE id = ?",
            (found.sandbox_id, found.state, found.error or None, utcnow(), payment_id),
        )
        append_event(
            conn, key, "reconciler", "PAYMENT_RECONCILED", "payments", payment_id,
            {
                "mode": settings.mode,
                "state": state,
                "idempotency_key": record.idempotency_key,
                "automated": True,
            },
        )
    return {"payment_id": payment_id, "state": state, "resolved": True}
