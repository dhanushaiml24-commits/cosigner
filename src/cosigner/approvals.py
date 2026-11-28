"""One-time, hash-bound, expiring owner approvals.

There are no real people and no real money: the 'owner' is the operator running
the local CLI. An approval binds to the exact payment payload and idempotency
key; presenting the wrong token, changing any field, or waiting past the TTL
fails closed. The token is derived from the key outside SQLite and is never
stored in the database, so database access alone cannot forge it.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .audit import append_event, canonical
from .config import Settings
from .db import Database
from .models import ApprovalState, parse_ts, utcnow
from .state import apply_transition


class ApprovalError(Exception):
    pass


@dataclass(frozen=True)
class Approval:
    id: str
    bill_id: str
    idempotency_key: str
    payload_hash: str
    approval_hash: str
    state: str
    created_at: str
    expires_at: str
    consumed_at: str | None


def payload_digest(payload: dict) -> str:
    """Canonical hash of the exact payment proposal the owner approved."""
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def approval_token(key: bytes, idempotency_key: str, payload_hash: str, expires_at: str) -> str:
    """Derive the owner token from the key outside SQLite and the bound fields."""
    material = f"approval|{idempotency_key}|{payload_hash}|{expires_at}".encode("utf-8")
    return hmac.new(getattr(key, "value", key), material, hashlib.sha256).hexdigest()


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def approval_id_for(idempotency_key: str) -> str:
    return "apr-" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:20]


def _expiry(ttl_seconds: int) -> str:
    moment = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _row(row) -> Approval:
    return Approval(
        id=str(row["id"]),
        bill_id=str(row["bill_id"]),
        idempotency_key=str(row["idempotency_key"]),
        payload_hash=str(row["payload_hash"]),
        approval_hash=str(row["approval_hash"]),
        state=str(row["state"]),
        created_at=str(row["created_at"]),
        expires_at=str(row["expires_at"]),
        consumed_at=None if row["consumed_at"] is None else str(row["consumed_at"]),
    )


def load_approval(db: Database, approval_id: str) -> Approval | None:
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return None if row is None else _row(row)
    finally:
        conn.close()


def is_expired(approval: Approval) -> bool:
    try:
        return parse_ts(approval.expires_at) <= datetime.now(timezone.utc)
    except ValueError:
        return True


def request_approval(
    settings: Settings,
    db: Database,
    key: bytes,
    bill_id: str,
    idempotency_key: str,
    payload: dict,
) -> tuple[str, str]:
    """Create (or re-display) the pending approval; return (id, owner token)."""
    key = getattr(key, "value", key)
    approval_id = approval_id_for(idempotency_key)
    with db.transaction() as conn:
        existing = conn.execute(
            "SELECT * FROM approvals WHERE id = ?", (approval_id,)
        ).fetchone()
        if existing is not None:
            approval = _row(existing)
            if approval.state not in {ApprovalState.PENDING.value, ApprovalState.APPROVED.value}:
                raise ApprovalError(f"approval {approval_id} is already {approval.state}")
            token = approval_token(key, approval.idempotency_key, approval.payload_hash, approval.expires_at)
            return approval_id, token
        digest = payload_digest(payload)
        expires = _expiry(settings.approval_ttl_seconds)
        token = approval_token(key, idempotency_key, digest, expires)
        conn.execute(
            "INSERT INTO approvals(id, bill_id, idempotency_key, payload_hash, approval_hash,"
            " state, created_at, expires_at, consumed_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
            (
                approval_id, bill_id, idempotency_key, digest, token_digest(token),
                ApprovalState.PENDING.value, utcnow(), expires,
            ),
        )
        append_event(
            conn, key, "owner", "APPROVAL_REQUESTED", "approvals", approval_id,
            {
                "mode": settings.mode,
                "bill_id": bill_id,
                "idempotency_key": idempotency_key,
                "payload_hash": digest,
                "expires_at": expires,
                "automated": True,
            },
        )
    return approval_id, token


def _verify(approval: Approval, key: bytes, token: str, payload: dict) -> list[str]:
    issues: list[str] = []
    expected = approval_token(key, approval.idempotency_key, approval.payload_hash, approval.expires_at)
    if not hmac.compare_digest(token_digest(token), approval.approval_hash) or not hmac.compare_digest(token, expected):
        issues.append("BAD_APPROVAL_TOKEN")
    if payload_digest(payload) != approval.payload_hash:
        issues.append("PAYLOAD_CHANGED")
    if is_expired(approval):
        issues.append("APPROVAL_EXPIRED")
    return issues


def grant_approval(
    settings: Settings,
    db: Database,
    key: bytes,
    approval_id: str,
    token: str,
    payload: dict,
) -> Approval:
    """Owner presents the token; PENDING -> APPROVED on exact payload match."""
    key = getattr(key, "value", key)
    approval = load_approval(db, approval_id)
    if approval is None:
        raise ApprovalError("approval not found")
    if approval.state != ApprovalState.PENDING.value:
        raise ApprovalError(f"approval is {approval.state}, expected PENDING")
    issues = _verify(approval, key, token, payload)
    if issues:
        raise ApprovalError("approval rejected: " + ",".join(issues))
    apply_transition(
        db, key, "approvals", approval_id, ApprovalState.APPROVED.value,
        "owner", "owner granted", mode=settings.mode,
    )
    with db.transaction() as conn:
        append_event(
            conn, key, "owner", "APPROVAL_GRANTED", "approvals", approval_id,
            {"mode": settings.mode, "idempotency_key": approval.idempotency_key, "automated": True},
        )
    granted = load_approval(db, approval_id)
    assert granted is not None
    return granted


def consume_approval(
    settings: Settings,
    db: Database,
    key: bytes,
    approval_id: str,
    payload: dict,
) -> Approval:
    """APPROVED -> CONSUMED exactly once; re-use is impossible by construction."""
    key = getattr(key, "value", key)
    approval = load_approval(db, approval_id)
    if approval is None:
        raise ApprovalError("approval not found")
    if approval.state == ApprovalState.CONSUMED.value:
        raise ApprovalError("approval already consumed")
    if approval.state != ApprovalState.APPROVED.value:
        raise ApprovalError(f"approval is {approval.state}, expected APPROVED")
    if payload_digest(payload) != approval.payload_hash:
        raise ApprovalError("PAYLOAD_CHANGED")
    if is_expired(approval):
        apply_transition(
            db, key, "approvals", approval_id, ApprovalState.EXPIRED.value,
            "payments", "ttl elapsed", mode=settings.mode,
        )
        raise ApprovalError("APPROVAL_EXPIRED")
    apply_transition(
        db, key, "approvals", approval_id, ApprovalState.CONSUMED.value,
        "payments", "payment authorized", mode=settings.mode,
    )
    with db.transaction() as conn:
        conn.execute(
            "UPDATE approvals SET consumed_at = ? WHERE id = ?", (utcnow(), approval_id)
        )
        append_event(
            conn, key, "payments", "APPROVAL_CONSUMED", "approvals", approval_id,
            {"mode": settings.mode, "idempotency_key": approval.idempotency_key, "automated": True},
        )
    consumed = load_approval(db, approval_id)
    assert consumed is not None
    return consumed


def reject_approval(settings: Settings, db: Database, key: bytes, approval_id: str) -> None:
    approval = load_approval(db, approval_id)
    if approval is None or approval.state not in {
        ApprovalState.PENDING.value, ApprovalState.APPROVED.value
    }:
        raise ApprovalError("approval cannot be rejected from this state")
    apply_transition(
        db, getattr(key, "value", key), "approvals", approval_id,
        ApprovalState.REJECTED.value, "owner", "owner rejected", mode=settings.mode,
    )


def expire_stale(settings: Settings, db: Database, key: bytes) -> tuple[str, ...]:
    """Sweep TTL-expired approvals; never silently revives them."""
    key = getattr(key, "value", key)
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT id FROM approvals WHERE state IN (?, ?)",
            (ApprovalState.PENDING.value, ApprovalState.APPROVED.value),
        ).fetchall()
    finally:
        conn.close()
    expired: list[str] = []
    for row in rows:
        approval = load_approval(db, str(row[0]))
        if approval is not None and is_expired(approval):
            apply_transition(
                db, key, "approvals", approval.id, ApprovalState.EXPIRED.value,
                "system", "ttl elapsed", mode=settings.mode,
            )
            expired.append(approval.id)
    return tuple(expired)
