"""Explicit state machine; every transition is a compare-and-set plus audit."""

from __future__ import annotations

from .db import Database, cas_transition
from .models import ControlState, EffectState, ItemState

ALLOWED: dict[str, dict[str, set[str]]] = {
    "items": {
        ItemState.NEW.value: {ItemState.INGESTED.value},
        ItemState.INGESTED.value: {ItemState.EXTRACTED.value, ItemState.ERROR.value},
        ItemState.EXTRACTED.value: {ItemState.VALIDATED.value, ItemState.HELD.value},
        ItemState.VALIDATED.value: {ItemState.PROPOSED.value, ItemState.HELD.value, ItemState.DONE.value},
        ItemState.HELD.value: {ItemState.DONE.value, ItemState.ERROR.value},
        ItemState.PROPOSED.value: {ItemState.DONE.value, ItemState.ERROR.value},
    },
    "effects": {
        EffectState.PENDING.value: {EffectState.SENDING.value, EffectState.CANCELLED.value},
        EffectState.SENDING.value: {EffectState.DONE.value, EffectState.FAILED.value, EffectState.UNKNOWN.value},
        EffectState.UNKNOWN.value: {EffectState.DONE.value, EffectState.FAILED.value},
    },
    "approvals": {
        "PENDING": {"APPROVED", "EXPIRED", "REJECTED", "INVALIDATED"},
        "APPROVED": {"CONSUMED", "EXPIRED", "REJECTED", "INVALIDATED"},
    },
    "payments": {
        "CREATED": {"PENDING", "CANCELLED"},
        "PENDING": {"SENDING", "CANCELLED"},
        "SENDING": {"SETTLED", "FAILED", "UNKNOWN", "CANCELLED"},
        "UNKNOWN": {"SETTLED", "FAILED", "CANCELLED"},
    },
    "control": {
        ControlState.RUNNING.value: {ControlState.HALT_REQUESTED.value},
        ControlState.HALT_REQUESTED.value: {ControlState.HALTED.value, ControlState.RUNNING.value},
        ControlState.HALTED.value: {ControlState.RUNNING.value},
    },
}


class InvalidTransition(Exception):
    pass


def apply_transition(
    db: Database,
    key: bytes,
    table: str,
    entity_id,
    new_state: str,
    actor: str,
    reason: str = "",
    mode: str = "",
) -> int:
    """Check the allowed graph then CAS-update; audit row is in the same txn."""
    if table not in ALLOWED:
        raise InvalidTransition(f"unknown table {table}")
    current = db.current_state(table, entity_id)
    if current is None or new_state not in ALLOWED[table].get(current, set()):
        raise InvalidTransition(f"{table}:{entity_id} cannot go {current} -> {new_state}")
    with db.transaction() as conn:
        return cas_transition(
            conn, getattr(key, "value", key), table, entity_id,
            str(current), new_state, actor, reason, mode,
        )
