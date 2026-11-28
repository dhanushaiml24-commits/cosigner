"""Kill-switch state machine.

RUNNING -> HALT_REQUESTED -> HALTED.  A stop is persisted immediately.  If an
effect is in flight the control row stays HALT_REQUESTED and reports
IN_FLIGHT until reconciliation reaches a final outcome.  Nothing auto-restarts
after HALTED; resuming will be an explicit owner action that reconciles first.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .audit import AuditLog
from .db import Database
from .models import (
    ControlRow,
    ControlStatus,
    ExtractionMode,
    HaltOutcome,
    HaltReport,
    to_iso,
    utcnow,
)


def _control_from_row(row: Any) -> ControlRow:
    return ControlRow(
        status=row["status"],
        halt_outcome=row["halt_outcome"],
        halt_reason=row["halt_reason"],
        heartbeat_at=row["heartbeat_at"],
        generation=row["generation"],
        updated_at=row["updated_at"],
    )


def read_control(db: Database) -> ControlRow:
    with db.read() as conn:
        row = conn.execute("SELECT * FROM control WHERE id = 1").fetchone()
    if row is None:
        raise RuntimeError("control row missing; run `python -m cosigner init`")
    return _control_from_row(row)


class ControlService:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        *,
        mode: ExtractionMode,
        run_id: str = "cli",
    ):
        self.db = db
        self.audit = audit
        self.mode = mode
        self.run_id = run_id

    def get(self) -> ControlRow:
        return read_control(self.db)

    def heartbeat(self) -> ControlRow:
        now = to_iso(utcnow())
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE control SET heartbeat_at = ?, updated_at = ? WHERE id = 1",
                (now, now),
            )
        return self.get()

    def request_stop(self, reason: str) -> HaltReport:
        now = utcnow()
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM control WHERE id = 1").fetchone()
            if row is None:
                raise RuntimeError("control row missing; run `python -m cosigner init`")

            if row["status"] == ControlStatus.HALTED.value:
                current = _control_from_row(row)
                counts = self._counts(conn)
                return HaltReport(
                    status=current.status,
                    outcome=current.halt_outcome,
                    detail=f"already halted: {current.halt_reason or 'owner stop'}",
                    **counts,
                )

            if row["status"] == ControlStatus.RUNNING.value:
                conn.execute(
                    "UPDATE control SET status = ?, halt_reason = ?,"
                    " generation = generation + 1, updated_at = ? WHERE id = 1",
                    (ControlStatus.HALT_REQUESTED.value, reason, to_iso(now)),
                )
                self.audit.append(
                    conn,
                    run_id=self.run_id,
                    event_type="control.halt_requested",
                    mode=self.mode,
                    payload={"reason": reason},
                    ts=now,
                )
            else:
                self.audit.append(
                    conn,
                    run_id=self.run_id,
                    event_type="control.halt_reobserved",
                    mode=self.mode,
                    payload={"reason": reason},
                    ts=now,
                )

            counts = self._counts(conn)

        outcome: HaltOutcome
        final_status: ControlStatus
        if counts["unknown_effects"] or counts["unknown_payments"]:
            outcome = HaltOutcome.OUTCOME_UNKNOWN
            final_status = ControlStatus.HALTED
            detail = "stop requested while an effect has an unknown outcome"
        elif counts["in_flight_effects"] or counts["in_flight_payments"]:
            outcome = HaltOutcome.IN_FLIGHT
            final_status = ControlStatus.HALT_REQUESTED
            detail = "stop requested while an effect is in flight"
        elif counts["cancelled_payments"]:
            outcome = HaltOutcome.CANCELLATION_CONFIRMED
            final_status = ControlStatus.HALTED
            detail = "stop confirmed after in-flight payments were cancelled"
        elif counts["settled_payments"]:
            outcome = HaltOutcome.SETTLED_BEFORE_STOP
            final_status = ControlStatus.HALTED
            detail = "payment settled before the stop was applied"
        else:
            outcome = HaltOutcome.HALTED_BEFORE_EXECUTION
            final_status = ControlStatus.HALTED
            detail = "stopped before any effect was executed"

        with self.db.tx() as conn:
            conn.execute(
                "UPDATE control SET status = ?, halt_outcome = ?, updated_at = ?"
                " WHERE id = 1",
                (final_status.value, outcome.value, to_iso(utcnow())),
            )
            self.audit.append(
                conn,
                run_id=self.run_id,
                event_type=(
                    "control.halt_in_flight"
                    if final_status is ControlStatus.HALT_REQUESTED
                    else "control.halted"
                ),
                mode=self.mode,
                payload={
                    "outcome": outcome.value,
                    "detail": detail,
                    **counts,
                },
            )

        return HaltReport(
            status=final_status,
            outcome=outcome,
            detail=detail,
            **counts,
        )

    @staticmethod
    def _counts(conn: Any) -> dict[str, int]:
        row = conn.execute(
            "SELECT"
            " (SELECT COUNT(*) FROM effects WHERE state = 'IN_FLIGHT') AS in_flight_effects,"
            " (SELECT COUNT(*) FROM effects WHERE state = 'UNKNOWN') AS unknown_effects,"
            " (SELECT COUNT(*) FROM payment_intents WHERE state = 'SUBMITTED') AS in_flight_payments,"
            " (SELECT COUNT(*) FROM payment_intents WHERE state = 'UNKNOWN') AS unknown_payments,"
            " (SELECT COUNT(*) FROM payment_intents WHERE state = 'SETTLED') AS settled_payments,"
            " (SELECT COUNT(*) FROM payment_intents WHERE state = 'CANCELLED') AS cancelled_payments"
        ).fetchone()
        return {
            "in_flight_effects": int(row["in_flight_effects"]),
            "unknown_effects": int(row["unknown_effects"]),
            "in_flight_payments": int(row["in_flight_payments"]),
            "unknown_payments": int(row["unknown_payments"]),
            "settled_payments": int(row["settled_payments"]),
            "cancelled_payments": int(row["cancelled_payments"]),
        }


def heartbeat_age_seconds(control: ControlRow, now: datetime | None = None) -> float | None:
    if control.heartbeat_at is None:
        return None
    current = now or utcnow()
    return max(0.0, (current - control.heartbeat_at).total_seconds())
