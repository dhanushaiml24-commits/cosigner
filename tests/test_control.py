from __future__ import annotations

from cosigner.audit import AuditLog
from cosigner.control import ControlService, heartbeat_age_seconds, read_control
from cosigner.db import Database
from cosigner.models import (
    ControlStatus,
    ExtractionMode,
    HaltOutcome,
    to_iso,
    utcnow,
)


def _service(db: Database, audit: AuditLog) -> ControlService:
    return ControlService(
        db,
        audit,
        mode=ExtractionMode.RULES_ONLY,
        run_id="test-run",
    )


def _insert_effect(db: Database, state: str) -> None:
    now = to_iso(utcnow())
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO effects"
            " (id, work_item_id, kind, idempotency_key, payload_json, state,"
            "  attempts, last_error, created_at, updated_at)"
            " VALUES ('eff-1', 'w1', 'PAYMENT', 'eff-1', '{}', ?, 1, NULL, ?, ?)",
            (state, now, now),
        )


def _insert_payment(db: Database, state: str) -> None:
    now = to_iso(utcnow())
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO payment_intents"
            " (id, work_item_id, idempotency_key, amount_minor, currency,"
            "  destination_id, state, provider_ref, attempts, last_error,"
            "  created_at, updated_at)"
            " VALUES ('pay-1', 'w1', ?, 100, 'GBP', 'sandbox:acct_water', ?,"
            "  NULL, 1, NULL, ?, ?)",
            ("pay-" + "a" * 64, state, now, now),
        )


def test_heartbeat_updates_age(db: Database, audit: AuditLog) -> None:
    service = _service(db, audit)
    assert read_control(db).heartbeat_at is None
    control = service.heartbeat()
    assert control.heartbeat_at is not None
    assert heartbeat_age_seconds(control) is not None
    assert heartbeat_age_seconds(control) < 10


def test_stop_before_execution_is_persisted_and_audited(
    db: Database, audit: AuditLog
) -> None:
    report = _service(db, audit).request_stop("test stop")

    assert report.status is ControlStatus.HALTED
    assert report.outcome is HaltOutcome.HALTED_BEFORE_EXECUTION
    control = read_control(db)
    assert control.status is ControlStatus.HALTED
    assert control.halt_outcome is HaltOutcome.HALTED_BEFORE_EXECUTION
    assert control.halt_reason == "test stop"
    assert control.generation == 1

    with db.read() as conn:
        assert audit.verify(conn).ok is True
        event_types = [
            row["event_type"]
            for row in conn.execute(
                "SELECT event_type FROM audit_events ORDER BY seq"
            ).fetchall()
        ]
    assert event_types == ["control.halt_requested", "control.halted"]


def test_repeated_stop_is_idempotent(db: Database, audit: AuditLog) -> None:
    service = _service(db, audit)
    first = service.request_stop("first")
    before = int(db.scalar("SELECT COUNT(*) FROM audit_events") or 0)
    second = service.request_stop("second")

    assert second.status is first.status
    assert second.outcome is first.outcome
    assert read_control(db).generation == 1
    assert int(db.scalar("SELECT COUNT(*) FROM audit_events") or 0) == before


def test_stop_with_in_flight_effect_reports_in_flight(
    db: Database, audit: AuditLog
) -> None:
    _insert_effect(db, "IN_FLIGHT")
    report = _service(db, audit).request_stop("stop during effect")

    assert report.status is ControlStatus.HALT_REQUESTED
    assert report.outcome is HaltOutcome.IN_FLIGHT
    control = read_control(db)
    assert control.status is ControlStatus.HALT_REQUESTED
    assert control.halt_outcome is HaltOutcome.IN_FLIGHT
    with db.read() as conn:
        assert audit.verify(conn).ok is True


def test_stop_with_unknown_payment_reports_unknown(
    db: Database, audit: AuditLog
) -> None:
    _insert_payment(db, "UNKNOWN")
    report = _service(db, audit).request_stop("stop during unknown payment")

    assert report.status is ControlStatus.HALTED
    assert report.outcome is HaltOutcome.OUTCOME_UNKNOWN


def test_stop_after_settlement_reports_settled(
    db: Database, audit: AuditLog
) -> None:
    _insert_payment(db, "SETTLED")
    report = _service(db, audit).request_stop("stop after settlement")

    assert report.status is ControlStatus.HALTED
    assert report.outcome is HaltOutcome.SETTLED_BEFORE_STOP


def test_initialize_does_not_auto_restart_a_halted_control(
    db: Database, audit: AuditLog
) -> None:
    _service(db, audit).request_stop("halt")
    db.initialize()
    assert read_control(db).status is ControlStatus.HALTED
