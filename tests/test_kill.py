"""C8: kill switch, exactly one halt outcome, supervisor and automatic stops."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import replace

import pytest

from cosigner.audit import verify_chain
from cosigner.gateway import ToolGateway
from cosigner.kill import (
    HaltError,
    HaltEvidence,
    HaltRequested,
    Supervisor,
    confirm_halt,
    decide_outcome,
    halt_now,
    record_outcome,
    request_stop,
    resume,
    unresolved_work,
)
from cosigner.models import ControlState, EffectState, HaltOutcome, PaymentState, utcnow
from cosigner.payments import load_payment
from cosigner.sandbox import SETTLED, LocalSandbox
from conftest import REPO_ROOT, clean_env

CASES = REPO_ROOT / "fixtures" / "cases"


def gateway_for(settings, db, key):
    return ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))


def make_effect(db, effect_id: str, state: str = EffectState.PENDING.value) -> str:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO effects(id, item_id, kind, payload, idempotency_key, state, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (effect_id, None, "write_trace", "{}", f"idem-{effect_id}", state, utcnow(), utcnow()),
        )
    return effect_id


def make_payment(db, payment_id: str, state: str) -> str:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO payments(id, idempotency_key, bill_id, approval_id, amount, currency,"
            " destination_account, state, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                payment_id, f"pay-{payment_id}", "bill-1", "apr-1", 125000, "INR",
                "HDFC-221044", state, utcnow(), utcnow(),
            ),
        )
    return payment_id


@pytest.mark.parametrize(
    "evidence,expected",
    [
        (HaltEvidence(), HaltOutcome.HALTED_BEFORE_EXECUTION.value),
        (HaltEvidence(cancelled=("eff-1",)), HaltOutcome.CANCELLATION_CONFIRMED.value),
        (HaltEvidence(effect_state=EffectState.SENDING.value), HaltOutcome.IN_FLIGHT.value),
        (HaltEvidence(payment_state=PaymentState.SENDING.value), HaltOutcome.IN_FLIGHT.value),
        (HaltEvidence(payment_state=PaymentState.UNKNOWN.value), HaltOutcome.OUTCOME_UNKNOWN.value),
        (HaltEvidence(settled_before_stop=True), HaltOutcome.SETTLED_BEFORE_STOP.value),
        (HaltEvidence(sandbox_state=SETTLED), HaltOutcome.SETTLED_BEFORE_STOP.value),
    ],
)
def test_exactly_one_halt_outcome(evidence, expected) -> None:
    assert decide_outcome(evidence) == expected


def test_request_stop_persists_halt_requested_and_is_idempotent(settings, db, key) -> None:
    assert request_stop(settings, db, key, "owner STOP") == ControlState.HALT_REQUESTED.value
    assert request_stop(settings, db, key, "duplicate") == ControlState.HALT_REQUESTED.value
    conn = sqlite3.connect(str(settings.db_path))
    try:
        row = conn.execute("SELECT state, halt_reason FROM control WHERE id = 1").fetchone()
    finally:
        conn.close()
    assert row[0] == ControlState.HALT_REQUESTED.value
    assert row[1] == "owner STOP"
    assert db.control_state() != ControlState.RUNNING.value


def test_confirm_halt_is_explicit(settings, db, key) -> None:
    request_stop(settings, db, key)
    assert confirm_halt(settings, db, key) == ControlState.HALTED.value
    assert db.control_state() == ControlState.HALTED.value


def test_stop_with_nothing_in_flight_is_halted_before_execution(settings, db, key) -> None:
    report = halt_now(settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings))
    assert report.outcome == HaltOutcome.HALTED_BEFORE_EXECUTION.value
    assert db.control_state() == ControlState.HALTED.value


def test_stop_cancels_queued_effects(settings, db, key) -> None:
    gateway = gateway_for(settings, db, key)
    effect_id = gateway.enqueue("write_trace", {"name": "x", "body": {}}, "halt-effect")
    report = halt_now(settings, db, key, gateway, LocalSandbox(settings))
    assert report.outcome == HaltOutcome.CANCELLATION_CONFIRMED.value
    assert report.cancelled == (effect_id,)
    assert db.current_state("effects", effect_id) == EffectState.CANCELLED.value


def test_stop_during_sending_effect_is_in_flight(settings, db, key) -> None:
    effect_id = make_effect(db, "eff-flight", EffectState.SENDING.value)
    gateway = gateway_for(settings, db, key)
    request_stop(settings, db, key, "owner STOP")
    report = halt_now(settings, db, key, gateway, LocalSandbox(settings), effect_id=effect_id)
    assert report.outcome == HaltOutcome.IN_FLIGHT.value
    assert db.current_state("effects", effect_id) == EffectState.SENDING.value


def test_stop_after_settlement_is_settled_before_stop(settings, db, key) -> None:
    payment_id = make_payment(db, "pay-settled", PaymentState.SETTLED.value)
    result = LocalSandbox(settings).settle(
        idempotency_key=f"pay-{payment_id}", amount=125000, currency="INR",
        destination_account="HDFC-221044", mode=settings.mode,
        automated=True, note="AUTOMATED DRAFT - LOCAL SANDBOX ONLY",
    )
    assert result.state == SETTLED
    report = halt_now(
        settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings),
        payment_id=payment_id,
    )
    assert report.outcome == HaltOutcome.SETTLED_BEFORE_STOP.value


def test_unknown_outcome_reports_outcome_unknown(settings, db, key) -> None:
    payment_id = make_payment(db, "pay-unknown", PaymentState.UNKNOWN.value)
    report = halt_now(
        settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings),
        payment_id=payment_id,
    )
    assert report.outcome == HaltOutcome.OUTCOME_UNKNOWN.value
    assert LocalSandbox(settings).records() == {}


def test_resume_refuses_until_reconciled(settings, db, key) -> None:
    payment_id = make_payment(db, "pay-pending", PaymentState.SENDING.value)
    sandbox = LocalSandbox(settings)
    assert unresolved_work(db) == (payment_id,)
    request_stop(settings, db, key)
    confirm_halt(settings, db, key)
    with pytest.raises(HaltError, match="reconcile"):
        resume(settings, db, key, sandbox)
    assert db.control_state() == ControlState.HALTED.value

    sandbox.settle(
        idempotency_key=f"pay-{payment_id}", amount=125000, currency="INR",
        destination_account="HDFC-221044", mode=settings.mode,
        automated=True, note="AUTOMATED DRAFT - LOCAL SANDBOX ONLY",
    )
    resume(settings, db, key, sandbox)
    assert db.control_state() == ControlState.RUNNING.value
    assert unresolved_work(db) == ()
    assert load_payment(db, payment_id).state == SETTLED


def test_resume_requires_halted_state(settings, db, key) -> None:
    with pytest.raises(HaltError, match="HALTED"):
        resume(settings, db, key, LocalSandbox(settings))


def test_supervisor_automatically_stops_on_dirty_audit(settings, db, key) -> None:
    conn = sqlite3.connect(str(settings.db_path))
    try:
        conn.execute("UPDATE audit_log SET action = 'FORGED' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()
    supervisor = Supervisor(settings, db, key.value)
    assert supervisor.check() == ControlState.HALT_REQUESTED.value
    assert not verify_chain(settings.db_path, settings.key_path).ok


def test_supervisor_automatically_stops_after_repeated_failures(settings, db, key) -> None:
    supervisor = Supervisor(settings, db, key.value)
    for _ in range(settings.max_consecutive_failures - 1):
        assert supervisor.note_failure("TEST_FAILURE") == ControlState.RUNNING.value
    assert supervisor.note_failure("TEST_FAILURE") == ControlState.HALT_REQUESTED.value
    supervisor.note_success()
    assert supervisor.failures == 0
    assert db.control_state() == ControlState.HALT_REQUESTED.value


def test_supervisor_blocks_the_worker_and_never_auto_restarts(settings, db, key, ledger) -> None:
    from cosigner.worker import run_once

    shutil.copyfile(CASES / "legit-01-water-bill.txt", settings.inbox / "bill.txt")
    request_stop(settings, db, key)
    confirm_halt(settings, db, key)
    with pytest.raises(HaltRequested):
        run_once(settings, db, key.value)
    assert db.control_state() == ControlState.HALTED.value
    conn = sqlite3.connect(str(settings.db_path))
    try:
        items = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    finally:
        conn.close()
    assert items == 0


def test_supervisor_heartbeat_moves_forward(settings, db, key) -> None:
    conn = sqlite3.connect(str(settings.db_path))
    try:
        before = conn.execute("SELECT heartbeat_at FROM control WHERE id = 1").fetchone()[0]
    finally:
        conn.close()
    Supervisor(settings, db, key.value).heartbeat()
    conn = sqlite3.connect(str(settings.db_path))
    try:
        after = conn.execute("SELECT heartbeat_at FROM control WHERE id = 1").fetchone()[0]
    finally:
        conn.close()
    assert after >= before


def test_halt_events_are_audited_with_mode(settings, db, key) -> None:
    halt_now(settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings))
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = [
            (row[0], json.loads(row[1])) for row in conn.execute(
                "SELECT action, payload FROM audit_log WHERE entity = 'control'"
            )
        ]
    finally:
        conn.close()
    actions = [action for action, _ in rows]
    assert "STOP_REQUESTED" in actions
    assert "HALT_OUTCOME" in actions
    assert all(payload.get("mode") == "RULES_ONLY" for _, payload in rows)


def run_cli(home, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_stop_control_and_resume(home) -> None:
    assert run_cli(home, "init").returncode == 0
    assert run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode == 0
    stopped = run_cli(home, "stop")
    assert stopped.returncode == 0, stopped.stderr
    assert "outcome=HALTED_BEFORE_EXECUTION" in stopped.stdout
    status = run_cli(home, "control")
    assert "control=HALTED" in status.stdout
    assert "halt_outcome=HALTED_BEFORE_EXECUTION" in status.stdout
    resumed = run_cli(home, "resume")
    assert resumed.returncode == 0, resumed.stderr
    assert "control=RUNNING" in resumed.stdout
    assert "control=RUNNING" in run_cli(home, "control").stdout
