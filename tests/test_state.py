"""C6: explicit state machines with audited compare-and-set transitions."""

from __future__ import annotations

import json
import sqlite3

import pytest

from cosigner.db import StateConflict, cas_transition
from cosigner.models import ControlState, EffectState, ItemState, utcnow
from cosigner.state import InvalidTransition, apply_transition


def make_item(db, item_id: str = "it-state", state: str = ItemState.NEW.value) -> str:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO items(id, source_path, filename, kind, sha256, size, raw, visible_text,"
            " signals, state, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (item_id, "x", "x.txt", "TEXT", "a" * 64, 1, b"x", "", "{}", state, utcnow()),
        )
    return item_id


def make_effect(
    db, effect_id: str = "eff-state", state: str = EffectState.PENDING.value
) -> str:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO effects(id, item_id, kind, payload, idempotency_key, state,"
            " created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (effect_id, None, "write_trace", "{}", f"idem-{effect_id}", state, utcnow(), utcnow()),
        )
    return effect_id


def test_item_transition_is_allowed_and_audited(db, key) -> None:
    item_id = make_item(db)
    apply_transition(
        db, key.value, "items", item_id,
        ItemState.INGESTED.value, "test", "ingested", mode="RULES_ONLY",
    )
    assert db.current_state("items", item_id) == ItemState.INGESTED.value
    conn = sqlite3.connect(str(db.settings.db_path))
    conn.row_factory = sqlite3.Row
    try:
        transition = conn.execute(
            "SELECT from_state, to_state, actor, reason FROM transitions WHERE entity = 'items'"
        ).fetchone()
        audit = [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM audit_log WHERE action = 'TRANSITION'")
        ]
    finally:
        conn.close()
    assert transition["from_state"] == ItemState.NEW.value
    assert transition["to_state"] == ItemState.INGESTED.value
    assert transition["actor"] == "test"
    assert audit[-1]["from"] == ItemState.NEW.value
    assert audit[-1]["to"] == ItemState.INGESTED.value
    assert audit[-1]["mode"] == "RULES_ONLY"


def test_invalid_transition_is_rejected_without_state_change(db, key) -> None:
    item_id = make_item(db)
    with pytest.raises(InvalidTransition):
        apply_transition(db, key, "items", item_id, ItemState.DONE.value, "test")
    assert db.current_state("items", item_id) == ItemState.NEW.value


def test_unknown_table_is_rejected(db, key) -> None:
    with pytest.raises(InvalidTransition):
        apply_transition(db, key, "not_a_table", "1", "X", "test")


def test_stale_expected_state_conflicts(db, key) -> None:
    item_id = make_item(db)
    apply_transition(
        db, key.value, "items", item_id,
        ItemState.INGESTED.value, "test", "first",
    )
    with db.transaction() as conn:
        with pytest.raises(StateConflict):
            cas_transition(
                conn, key.value, "items", item_id,
                ItemState.NEW.value, ItemState.VALIDATED.value, "test",
            )
    assert db.current_state("items", item_id) == ItemState.INGESTED.value


def test_effect_state_machine(db, key) -> None:
    effect_id = make_effect(db)
    apply_transition(db, key, "effects", effect_id, EffectState.SENDING.value, "gateway")
    assert db.current_state("effects", effect_id) == EffectState.SENDING.value
    apply_transition(db, key, "effects", effect_id, EffectState.DONE.value, "gateway")
    assert db.current_state("effects", effect_id) == EffectState.DONE.value
    with pytest.raises(InvalidTransition):
        apply_transition(db, key, "effects", effect_id, EffectState.PENDING.value, "gateway")


def test_pending_effect_can_be_cancelled_and_sending_becomes_unknown(db, key) -> None:
    pending = make_effect(db, "eff-pending")
    sending = make_effect(db, "eff-sending", EffectState.SENDING.value)
    apply_transition(db, key, "effects", pending, EffectState.CANCELLED.value, "gateway")
    apply_transition(db, key, "effects", sending, EffectState.UNKNOWN.value, "gateway")
    assert db.current_state("effects", pending) == EffectState.CANCELLED.value
    assert db.current_state("effects", sending) == EffectState.UNKNOWN.value
    apply_transition(db, key, "effects", sending, EffectState.FAILED.value, "gateway")
    assert db.current_state("effects", sending) == EffectState.FAILED.value


def test_control_state_machine(db, key) -> None:
    assert db.control_state() == ControlState.RUNNING.value
    apply_transition(
        db, key, "control", 1,
        ControlState.HALT_REQUESTED.value, "owner", "stop",
    )
    assert db.control_state() == ControlState.HALT_REQUESTED.value
    apply_transition(db, key, "control", 1, ControlState.HALTED.value, "system")
    assert db.control_state() == ControlState.HALTED.value
    apply_transition(db, key, "control", 1, ControlState.RUNNING.value, "owner", "resume")
    assert db.control_state() == ControlState.RUNNING.value


def test_transitions_keep_the_audit_chain_clean(db, key, settings) -> None:
    from cosigner.audit import verify_chain

    item_id = make_item(db)
    for new_state in (ItemState.INGESTED.value, ItemState.EXTRACTED.value):
        apply_transition(db, key, "items", item_id, new_state, "test", mode="RULES_ONLY")
    report = verify_chain(settings.db_path, settings.key_path)
    assert report.ok, report.reasons
