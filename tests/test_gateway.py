"""C6: ToolGateway outbox, permissions, budgets and no network in a transaction."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from cosigner.gateway import (
    ControlHalted,
    EffectError,
    NetworkInTransaction,
    ToolBudgetExceeded,
    ToolDenied,
    ToolGateway,
)
from cosigner.models import ControlState, EffectState
from cosigner.state import apply_transition


def trace(gateway: ToolGateway, name: str, key: str) -> str:
    return gateway.enqueue("write_trace", {"name": name, "body": {"ok": True}}, key)


def test_safe_trace_effect_writes_only_inside_home(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = trace(gateway, "run-1", "trace-1")
    assert gateway.pending() == (effect_id,)
    result = gateway.run(effect_id)
    target = Path(result["path"])
    assert target.is_relative_to(settings.home)
    assert target.parent == settings.traces.resolve()
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert db.current_state("effects", effect_id) == EffectState.DONE.value
    assert gateway.pending() == ()
    assert gateway.steps == 1
    assert gateway.cost_units == 1


def test_trace_name_traversal_is_denied_and_recorded_as_failure(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = gateway.enqueue(
        "write_trace", {"name": "../evil", "body": {}}, "trace-evil"
    )
    with pytest.raises(ToolDenied):
        gateway.run(effect_id)
    assert db.current_state("effects", effect_id) == EffectState.FAILED.value
    assert not (settings.home / "evil.json").exists()
    assert not (settings.home.parent / "evil.json").exists()


def test_enqueue_is_idempotent_and_keeps_first_payload(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    first = trace(gateway, "first", "same-key")
    second = gateway.enqueue(
        "write_trace", {"name": "second", "body": {"ok": False}}, "same-key"
    )
    assert first == second
    assert gateway.pending() == (first,)
    gateway.run(first)
    assert (settings.traces / "first.json").is_file()
    assert not (settings.traces / "second.json").exists()


def test_empty_idempotency_key_is_denied(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    with pytest.raises(ToolDenied):
        gateway.enqueue("write_trace", {}, "")


def test_unknown_tool_is_denied(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    with pytest.raises(ToolDenied):
        gateway.enqueue("wire_transfer", {}, "wire")


def test_halted_control_blocks_execution_but_keeps_effect_pending(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = trace(gateway, "held", "halt-key")
    apply_transition(
        db, key, "control", 1,
        ControlState.HALT_REQUESTED.value, "owner", "stop", mode="RULES_ONLY",
    )
    with pytest.raises(ControlHalted):
        gateway.run(effect_id)
    assert db.current_state("effects", effect_id) == EffectState.PENDING.value
    assert not (settings.traces / "held.json").exists()


def test_step_budget_is_enforced(settings, db, key) -> None:
    tight = replace(settings, max_steps=1)
    gateway = ToolGateway(tight, db, key)
    first = trace(gateway, "one", "step-1")
    gateway.run(first)
    second = trace(gateway, "two", "step-2")
    with pytest.raises(ToolBudgetExceeded):
        gateway.run(second)
    assert db.current_state("effects", second) == EffectState.PENDING.value


def test_cost_budget_is_enforced(settings, db, key) -> None:
    tight = replace(settings, max_cost_units=1)
    gateway = ToolGateway(tight, db, key)
    first = trace(gateway, "one", "cost-1")
    gateway.run(first)
    second = trace(gateway, "two", "cost-2")
    with pytest.raises(ToolBudgetExceeded):
        gateway.run(second)
    assert db.current_state("effects", second) == EffectState.PENDING.value


def test_sandbox_permission_is_not_granted_by_default(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = gateway.enqueue("sandbox_call", {"amount": 100}, "perm-1")
    with pytest.raises(ToolDenied):
        gateway.run(effect_id)
    assert db.current_state("effects", effect_id) == EffectState.PENDING.value


def test_network_tool_is_blocked_while_a_transaction_is_open(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    effect_id = gateway.enqueue("sandbox_call", {"amount": 100}, "net-1")
    calls: list[dict] = []

    def handler(payload: dict) -> dict:
        calls.append(payload)
        return {"sandbox_id": "sbx-1"}

    with db.transaction():
        with pytest.raises(NetworkInTransaction):
            gateway.run(effect_id, handler=handler)
    assert calls == []
    assert db.current_state("effects", effect_id) == EffectState.PENDING.value
    assert gateway.steps == 0


def test_network_tool_runs_outside_transaction_and_is_audited(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    effect_id = gateway.enqueue("sandbox_call", {"amount": 100}, "net-2")
    result = gateway.run(effect_id, handler=lambda payload: {"sandbox_id": "sbx-2"})
    assert result == {"sandbox_id": "sbx-2"}
    assert db.current_state("effects", effect_id) == EffectState.DONE.value
    assert not db.in_transaction()


def test_raising_handler_marks_the_effect_failed(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    effect_id = gateway.enqueue("sandbox_call", {}, "fail-1")

    def boom(payload: dict) -> dict:
        raise RuntimeError("sandbox unavailable")

    with pytest.raises(RuntimeError):
        gateway.run(effect_id, handler=boom)
    assert db.current_state("effects", effect_id) == EffectState.FAILED.value
    conn = sqlite3.connect(str(settings.db_path))
    try:
        row = conn.execute("SELECT result FROM effects WHERE id = ?", (effect_id,)).fetchone()
    finally:
        conn.close()
    assert "sandbox unavailable" in json.loads(row[0])["error"]


def test_running_an_unclaimed_or_finished_effect_is_an_error(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    with pytest.raises(EffectError):
        gateway.run("eff-missing")
    effect_id = trace(gateway, "done", "done-1")
    gateway.run(effect_id)
    with pytest.raises(EffectError):
        gateway.run(effect_id)


def test_cancel_pending_cancels_only_queued_effects(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    first = trace(gateway, "one", "cancel-1")
    second = trace(gateway, "two", "cancel-2")
    gateway.run(first)
    assert gateway.pending() == (second,)
    assert gateway.cancel_pending("shutdown") == (second,)
    assert gateway.pending() == ()
    assert db.current_state("effects", first) == EffectState.DONE.value
    assert db.current_state("effects", second) == EffectState.CANCELLED.value


def test_every_gateway_audit_event_carries_the_mode(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = trace(gateway, "mode", "mode-1")
    gateway.run(effect_id)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = conn.execute(
            "SELECT action, payload FROM audit_log WHERE actor = 'gateway'"
        ).fetchall()
    finally:
        conn.close()
    payloads = [json.loads(row[1]) for row in rows]
    assert payloads
    assert all(payload.get("mode") == "RULES_ONLY" for payload in payloads)
    assert {row[0] for row in rows} >= {"EFFECT_QUEUED", "TRANSITION", "EFFECT_DONE"}
