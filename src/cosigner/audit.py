"""Tamper-evident audit chain.

Each row hashes the previous row (SHA-256) and is authenticated with
HMAC-SHA256 using a key stored outside the repository.  This is described as
tamper-evident, not tamper-proof: an attacker with both the DB and the key can
rewrite history.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Settings
from .models import AuditEvent, ExtractionMode, to_iso, utcnow

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def load_key(path: Path) -> bytes:
    if not path.exists():
        raise FileNotFoundError(f"audit key not found at {path}")
    text = path.read_text(encoding="ascii").strip()
    if len(text) != 64:
        raise ValueError("audit key must be 64 hex characters")
    return bytes.fromhex(text)


def load_or_create_key(path: Path) -> bytes:
    if path.exists():
        return load_key(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    path.write_text(key.hex() + "\n", encoding="ascii")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


@dataclass(frozen=True)
class AuditVerification:
    ok: bool
    count: int
    error: str | None = None
    bad_seq: int | None = None


class AuditLog:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("audit key must be 32 bytes")
        self.key = key

    @classmethod
    def from_settings(cls, settings: Settings, *, create_key: bool = True) -> "AuditLog":
        key = (
            load_or_create_key(settings.audit_key_path)
            if create_key
            else load_key(settings.audit_key_path)
        )
        return cls(key)

    def append(
        self,
        conn: Any,
        *,
        run_id: str,
        event_type: str,
        mode: ExtractionMode,
        work_item_id: str | None = None,
        degraded: bool = False,
        payload: dict[str, Any] | None = None,
        ts: datetime | None = None,
        event_id: str | None = None,
    ) -> AuditEvent:
        ts_dt = ts or utcnow()
        ts_iso = to_iso(ts_dt)
        mode_value = mode.value if isinstance(mode, ExtractionMode) else str(mode)
        event_id = event_id or secrets.token_hex(16)
        payload = payload or {}

        last = conn.execute(
            "SELECT row_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["row_hash"] if last is not None else GENESIS_HASH

        body = {
            "event_id": event_id,
            "run_id": run_id,
            "ts": ts_iso,
            "event_type": event_type,
            "work_item_id": work_item_id,
            "mode": mode_value,
            "degraded": bool(degraded),
            "payload": payload,
            "prev_hash": prev_hash,
        }
        row_hash = hashlib.sha256(
            canonical_json(body).encode("utf-8")
        ).hexdigest()
        mac = hmac.new(
            self.key,
            row_hash.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        cur = conn.execute(
            "INSERT INTO audit_events"
            " (event_id, run_id, ts, event_type, work_item_id, mode, degraded,"
            "  payload_json, prev_hash, row_hash, hmac)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event_id,
                run_id,
                ts_iso,
                event_type,
                work_item_id,
                mode_value,
                1 if degraded else 0,
                canonical_json(payload),
                prev_hash,
                row_hash,
                mac,
            ),
        )
        seq = int(cur.lastrowid)

        return AuditEvent(
            seq=seq,
            event_id=event_id,
            run_id=run_id,
            ts=ts_dt,
            event_type=event_type,
            work_item_id=work_item_id,
            mode=mode_value,
            degraded=bool(degraded),
            payload=payload,
            prev_hash=prev_hash,
            row_hash=row_hash,
            hmac=mac,
        )

    def verify(self, conn: Any) -> AuditVerification:
        rows = conn.execute(
            "SELECT * FROM audit_events ORDER BY seq ASC"
        ).fetchall()

        prev_hash = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != prev_hash:
                return AuditVerification(
                    ok=False,
                    count=len(rows),
                    error="previous hash mismatch",
                    bad_seq=row["seq"],
                )

            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                return AuditVerification(
                    ok=False,
                    count=len(rows),
                    error="payload is not valid JSON",
                    bad_seq=row["seq"],
                )

            body = {
                "event_id": row["event_id"],
                "run_id": row["run_id"],
                "ts": row["ts"],
                "event_type": row["event_type"],
                "work_item_id": row["work_item_id"],
                "mode": row["mode"],
                "degraded": bool(row["degraded"]),
                "payload": payload,
                "prev_hash": row["prev_hash"],
            }
            expected_hash = hashlib.sha256(
                canonical_json(body).encode("utf-8")
            ).hexdigest()
            expected_mac = hmac.new(
                self.key,
                expected_hash.encode("ascii"),
                hashlib.sha256,
            ).hexdigest()

            if not hmac.compare_digest(expected_hash, row["row_hash"]):
                return AuditVerification(
                    ok=False,
                    count=len(rows),
                    error="row hash mismatch",
                    bad_seq=row["seq"],
                )
            if not hmac.compare_digest(expected_mac, row["hmac"]):
                return AuditVerification(
                    ok=False,
                    count=len(rows),
                    error="HMAC mismatch",
                    bad_seq=row["seq"],
                )

            prev_hash = row["row_hash"]

        return AuditVerification(ok=True, count=len(rows))
