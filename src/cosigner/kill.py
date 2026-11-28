"""Persistent kill switch and the one-of-five halt outcome.

STOP never deletes evidence: it writes HALT_REQUESTED to the control row,
cancels what can be cancelled, and reports exactly one outcome. Nothing
restarts automatically; resume is an owner action that must reconcile first.
"""

from __future__ import annotations

from dataclasses import dataclass

from .audit import append_event, verify_chain
from .config import Settings
from .db import Database
from .gateway import ToolGateway
from .models import ControlState, EffectState, HaltOutcome, PaymentState, utcnow
from .payments import PaymentError, load_payment, reconcile_payment
from .sandbox import FAILED, SETTLED, LocalSandbox
from .state import apply_transition

VALID_OUTCOMES = frozenset(item.value for item in HaltOutcome)


class HaltError(Exception):
    pass


class HaltRequested(Exception):
    """Raised at a checkpoint when the control row is not RUNNING."""


@dataclass(frozen=True)
class HaltEvidence:
    settled_before_stop: bool = False
    sandbox_state: str | None = None
    payment_state: str | None = None
    effect_state: str | None = None
    cancelled: tuple[str, ...] = ()


@dataclass(frozen=True)
class HaltReport:
    outcome: str
    detail: str = ""
    payment_id: str | None = None
    cancelled: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.outcome not in VALID_OUTCOMES:
            raise HaltError(f"invalid halt outcome {self.outcome}")


def decide_outcome(evidence: HaltEvidence) -> str:
    """Exactly one terminal report, ordered from most to least certain."""
    if evidence.settled_before_stop or evidence.sandbox_state in {SETTLED, FAILED}:
        return HaltOutcome.SETTLED_BEFORE_STOP.value
    if evidence.payment_state == PaymentState.UNKNOWN.value:
        return HaltOutcome.OUTCOME_UNKNOWN.value
    if evidence.effect_state == EffectState.SENDING.value or evidence.payment_state == PaymentState.SENDING.value:
        return HaltOutcome.IN_FLIGHT.value
    if evidence.cancelled:
        return HaltOutcome.CANCELLATION_CONFIRMED.value
    return HaltOutcome.HALTED_BEFORE_EXECUTION.value


def request_stop(settings: Settings, db: Database, key: bytes, reason: str = "owner STOP") -> str:
    """Persist HALT_REQUESTED; idempotent if a stop is already pending or done."""
    key = getattr(key, "value", key)
    state = db.control_state()
    if state == ControlState.RUNNING.value:
        apply_transition(
            db, key, "control", 1, ControlState.HALT_REQUESTED.value,
            "owner" if reason.startswith("owner") else "supervisor",
            reason[:200], mode=settings.mode,
        )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE control SET halt_reason = ?, halt_outcome = NULL, updated_at = ?"
            " WHERE id = 1 AND halt_reason IS NULL",
            (reason[:500], utcnow()),
        )
        append_event(
            conn, key, "control", "STOP_REQUESTED", "control", "1",
            {"mode": settings.mode, "reason": reason[:200], "state": db.control_state()},
        )
    return db.control_state()


def record_outcome(settings: Settings, db: Database, key: bytes, report: HaltReport) -> None:
    with db.transaction() as conn:
        conn.execute(
            "UPDATE control SET halt_outcome = ?, updated_at = ? WHERE id = 1",
            (report.outcome, utcnow()),
        )
        append_event(
            conn, getattr(key, "value", key), "control", "HALT_OUTCOME", "control", "1",
            {
                "mode": settings.mode,
                "outcome": report.outcome,
                "detail": report.detail[:200],
                "cancelled": list(report.cancelled),
            },
        )


def confirm_halt(settings: Settings, db: Database, key: bytes) -> str:
    if db.control_state() == ControlState.HALT_REQUESTED.value:
        apply_transition(
            db, getattr(key, "value", key), "control", 1, ControlState.HALTED.value,
            "supervisor", "all in-flight work accounted for", mode=settings.mode,
        )
    return db.control_state()


def halt_now(
    settings: Settings,
    db: Database,
    key: bytes,
    gateway: ToolGateway | None = None,
    sandbox: LocalSandbox | None = None,
    payment_id: str | None = None,
    effect_id: str | None = None,
    reason: str = "owner STOP",
) -> HaltReport:
    """STOP, cancel queued effects, reconcile evidence, then confirm HALTED."""
    key = getattr(key, "value", key)
    payment = load_payment(db, payment_id) if payment_id else None
    settled_before = payment is not None and payment.state == PaymentState.SETTLED.value
    request_stop(settings, db, key, reason)

    cancelled: tuple[str, ...] = ()
    if gateway is not None and db.control_state() == ControlState.HALT_REQUESTED.value:
        cancelled = gateway.cancel_pending("STOP")

    sandbox_state = None
    if sandbox is not None and payment is not None:
        found = sandbox.lookup(payment.idempotency_key)
        sandbox_state = found.state if found is not None else None
    effect_state = None
    if effect_id:
        effect_state = db.current_state("effects", effect_id)
    evidence = HaltEvidence(
        settled_before_stop=settled_before,
        sandbox_state=sandbox_state,
        payment_state=None if payment is None else payment.state,
        effect_state=effect_state,
        cancelled=cancelled,
    )
    outcome = decide_outcome(evidence)
    report = HaltReport(
        outcome=outcome,
        detail=";".join(filter(None, [payment_id, effect_id, reason])),
        payment_id=payment_id,
        cancelled=cancelled,
    )
    record_outcome(settings, db, key, report)
    confirm_halt(settings, db, key)
    return report


def unresolved_work(db: Database) -> tuple[str, ...]:
    """Payments that still need reconciliation before the switch can resume."""
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT id FROM payments WHERE state IN (?, ?, ?) ORDER BY id",
            (PaymentState.PENDING.value, PaymentState.SENDING.value, PaymentState.UNKNOWN.value),
        ).fetchall()
    finally:
        conn.close()
    return tuple(str(row[0]) for row in rows)


def reconcile_all(
    settings: Settings, db: Database, key: bytes, sandbox: LocalSandbox
) -> tuple[str, ...]:
    """Reconcile every non-terminal payment by its idempotency key."""
    remaining: list[str] = []
    for payment_id in unresolved_work(db):
        try:
            outcome = reconcile_payment(settings, db, key, sandbox, payment_id)
        except PaymentError:
            remaining.append(payment_id)
            continue
        if outcome["state"] not in {SETTLED, FAILED}:
            remaining.append(payment_id)
    return tuple(remaining)


def resume(
    settings: Settings,
    db: Database,
    key: bytes,
    sandbox: LocalSandbox | None = None,
) -> None:
    """Owner-only resume from HALTED; refuses while work is unresolved."""
    key = getattr(key, "value", key)
    if db.control_state() != ControlState.HALTED.value:
        raise HaltError("resume requires HALTED control state")
    if sandbox is not None:
        remaining = reconcile_all(settings, db, key, sandbox)
    else:
        remaining = unresolved_work(db)
    if remaining:
        raise HaltError("reconcile outstanding payments before resume: " + ",".join(remaining))
    apply_transition(
        db, key, "control", 1, ControlState.RUNNING.value,
        "owner", "owner resumed after reconciliation", mode=settings.mode,
    )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE control SET halt_reason = NULL, halt_outcome = NULL, updated_at = ? WHERE id = 1",
            (utcnow(),),
        )
        append_event(
            conn, key, "control", "RESUMED", "control", "1",
            {"mode": settings.mode, "actor": "owner"},
        )


class Supervisor:
    """Checks the control row and audit before every step, with automatic stops."""

    def __init__(self, settings: Settings, db: Database, key: bytes) -> None:
        self.settings = settings
        self.db = db
        self.key = getattr(key, "value", key)
        self.failures = 0
        self.steps = 0

    def heartbeat(self) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE control SET heartbeat_at = ?, updated_at = ? WHERE id = 1",
                (utcnow(), utcnow()),
            )

    def check(self) -> str:
        """Refresh heartbeat, verify the audit chain, auto-stop if it is dirty."""
        self.heartbeat()
        report = verify_chain(self.settings.db_path, self.settings.key_path)
        if not report.ok:
            request_stop(self.settings, self.db, self.key, "AUDIT_NOT_CLEAN")
            return self.db.control_state()
        return self.db.control_state()

    def note_failure(self, reason: str) -> str:
        self.failures += 1
        if self.failures >= self.settings.max_consecutive_failures:
            return request_stop(self.settings, self.db, self.key, f"REPEATED_FAILURES:{reason[:100]}")
        return self.db.control_state()

    def note_success(self) -> None:
        self.failures = 0

    def before_step(self) -> None:
        state = self.check()
        self.steps += 1
        if state != ControlState.RUNNING.value:
            raise HaltRequested(state)
