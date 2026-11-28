"""C7: hash-bound, one-time, expiring owner approvals."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace

import pytest

from cosigner.approvals import (
    ApprovalError,
    approval_id_for,
    approval_token,
    consume_approval,
    expire_stale,
    grant_approval,
    is_expired,
    load_approval,
    payload_digest,
    reject_approval,
    request_approval,
    token_digest,
)
from cosigner.models import ApprovalState

IDEM = "pay-deadbeef"
PAYLOAD = {
    "bill_id": "bill-deadbeef",
    "idempotency_key": IDEM,
    "amount": 125000,
    "currency": "INR",
    "destination_account": "HDFC-221044",
    "mode": "RULES_ONLY",
    "automated": True,
    "note": "AUTOMATED DRAFT - LOCAL SANDBOX ONLY",
}


def test_request_approval_is_deterministic_and_binds_payload(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    assert approval_id == approval_id_for(IDEM)
    approval = load_approval(db, approval_id)
    assert approval is not None
    assert approval.state == ApprovalState.PENDING.value
    assert approval.payload_hash == payload_digest(PAYLOAD)
    assert approval.approval_hash == token_digest(token)
    assert approval_token(key.value, IDEM, approval.payload_hash, approval.expires_at) == token
    again_id, again_token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    assert (again_id, again_token) == (approval_id, token)


def test_token_is_not_stored_in_the_database(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        dump = "\n".join(str(row) for row in conn.execute("SELECT * FROM approvals"))
    finally:
        conn.close()
    assert token not in dump
    assert token_digest(token) in dump


def test_grant_requires_exact_token(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    with pytest.raises(ApprovalError, match="BAD_APPROVAL_TOKEN"):
        grant_approval(settings, db, key, approval_id, "0" * 64, PAYLOAD)
    assert load_approval(db, approval_id).state == ApprovalState.PENDING.value
    granted = grant_approval(settings, db, key, approval_id, token, PAYLOAD)
    assert granted.state == ApprovalState.APPROVED.value


def test_changed_payload_invalidates_the_approval(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    altered = {**PAYLOAD, "destination_account": "ATTACKER-999"}
    with pytest.raises(ApprovalError, match="PAYLOAD_CHANGED"):
        grant_approval(settings, db, key, approval_id, token, altered)
    grant_approval(settings, db, key, approval_id, token, PAYLOAD)
    with pytest.raises(ApprovalError, match="PAYLOAD_CHANGED"):
        consume_approval(settings, db, key, approval_id, altered)


def test_approval_is_one_time(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    grant_approval(settings, db, key, approval_id, token, PAYLOAD)
    consumed = consume_approval(settings, db, key, approval_id, PAYLOAD)
    assert consumed.state == ApprovalState.CONSUMED.value
    assert consumed.consumed_at is not None
    with pytest.raises(ApprovalError, match="already consumed"):
        consume_approval(settings, db, key, approval_id, PAYLOAD)
    with pytest.raises(ApprovalError):
        grant_approval(settings, db, key, approval_id, token, PAYLOAD)


def test_expired_approval_cannot_be_granted_or_consumed(settings, db, key) -> None:
    short = replace(settings, approval_ttl_seconds=0)
    approval_id, token = request_approval(short, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    assert is_expired(load_approval(db, approval_id))
    with pytest.raises(ApprovalError, match="APPROVAL_EXPIRED"):
        grant_approval(short, db, key, approval_id, token, PAYLOAD)


def test_reject_and_expire_sweep(settings, db, key) -> None:
    first_id, _ = request_approval(settings, db, key, "bill-1", "pay-1", {**PAYLOAD, "idempotency_key": "pay-1"})
    reject_approval(settings, db, key, first_id)
    assert load_approval(db, first_id).state == ApprovalState.REJECTED.value
    short = replace(settings, approval_ttl_seconds=0)
    second_id, _ = request_approval(short, db, key, "bill-2", "pay-2", {**PAYLOAD, "idempotency_key": "pay-2"})
    assert expire_stale(settings, db, key) == (second_id,)
    assert load_approval(db, second_id).state == ApprovalState.EXPIRED.value


def test_approval_events_are_audited_with_mode(settings, db, key) -> None:
    approval_id, token = request_approval(settings, db, key, "bill-deadbeef", IDEM, PAYLOAD)
    grant_approval(settings, db, key, approval_id, token, PAYLOAD)
    consume_approval(settings, db, key, approval_id, PAYLOAD)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = [
            (row[0], json.loads(row[1]))
            for row in conn.execute(
                "SELECT action, payload FROM audit_log WHERE entity = 'approvals'"
            )
        ]
    finally:
        conn.close()
    actions = [action for action, _ in rows]
    assert "APPROVAL_REQUESTED" in actions
    assert "APPROVAL_GRANTED" in actions
    assert "APPROVAL_CONSUMED" in actions
    assert all(payload.get("mode") == "RULES_ONLY" for _, payload in rows)
    named = [(action, payload) for action, payload in rows if action.startswith("APPROVAL_")]
    assert len(named) == 3
    assert all(payload.get("automated") is True for _, payload in named)
