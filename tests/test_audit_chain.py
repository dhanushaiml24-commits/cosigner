from __future__ import annotations

from pathlib import Path

import pytest

from cosigner.audit import GENESIS_HASH, AuditLog
from cosigner.config import Settings
from cosigner.db import Database
from cosigner.models import ExtractionMode


def _append_three(db: Database, audit: AuditLog) -> None:
    for index in range(3):
        with db.tx() as conn:
            audit.append(
                conn,
                run_id="run-1",
                event_type=f"test.event.{index}",
                mode=ExtractionMode.RULES_ONLY,
                payload={"index": index},
            )


def test_audit_chain_verifies_and_links_hashes(db: Database, audit: AuditLog) -> None:
    _append_three(db, audit)

    with db.read() as conn:
        rows = conn.execute(
            "SELECT seq, prev_hash, row_hash FROM audit_events ORDER BY seq"
        ).fetchall()
        result = audit.verify(conn)

    assert result.ok is True
    assert result.count == 3
    assert rows[0]["prev_hash"] == GENESIS_HASH
    assert rows[1]["prev_hash"] == rows[0]["row_hash"]
    assert rows[2]["prev_hash"] == rows[1]["row_hash"]


def test_tampered_payload_breaks_verification(db: Database, audit: AuditLog) -> None:
    _append_three(db, audit)
    with db.tx() as conn:
        conn.execute(
            "UPDATE audit_events SET payload_json = ? WHERE seq = 2",
            ('{"index":999}',),
        )

    with db.read() as conn:
        result = audit.verify(conn)

    assert result.ok is False
    assert result.bad_seq == 2
    assert result.error == "row hash mismatch"


def test_tampered_hmac_breaks_verification(db: Database, audit: AuditLog) -> None:
    _append_three(db, audit)
    with db.tx() as conn:
        conn.execute(
            "UPDATE audit_events SET hmac = ? WHERE seq = 3",
            ("0" * 64,),
        )

    with db.read() as conn:
        result = audit.verify(conn)

    assert result.ok is False
    assert result.bad_seq == 3
    assert result.error == "HMAC mismatch"


def test_tampered_previous_hash_breaks_verification(
    db: Database, audit: AuditLog
) -> None:
    _append_three(db, audit)
    with db.tx() as conn:
        conn.execute(
            "UPDATE audit_events SET prev_hash = ? WHERE seq = 2",
            ("f" * 64,),
        )

    with db.read() as conn:
        result = audit.verify(conn)

    assert result.ok is False
    assert result.bad_seq == 2
    assert result.error == "previous hash mismatch"


def test_state_change_and_audit_share_one_transaction(
    db: Database, audit: AuditLog
) -> None:
    with db.tx() as conn:
        conn.execute(
            "UPDATE control SET heartbeat_at = ? WHERE id = 1",
            ("2026-11-28T00:00:00+00:00",),
        )
        audit.append(
            conn,
            run_id="run-1",
            event_type="control.heartbeat",
            mode=ExtractionMode.RULES_ONLY,
        )

    assert (
        db.scalar("SELECT heartbeat_at FROM control WHERE id = 1")
        == "2026-11-28T00:00:00+00:00"
    )
    with db.read() as conn:
        assert audit.verify(conn).ok is True


def test_failed_transaction_rolls_back_state_and_audit(
    db: Database, audit: AuditLog
) -> None:
    before = int(db.scalar("SELECT COUNT(*) FROM audit_events") or 0)
    with pytest.raises(RuntimeError, match="abort"):
        with db.tx() as conn:
            conn.execute(
                "UPDATE control SET heartbeat_at = ? WHERE id = 1",
                ("2026-11-28T00:00:00+00:00",),
            )
            audit.append(
                conn,
                run_id="run-1",
                event_type="control.heartbeat",
                mode=ExtractionMode.RULES_ONLY,
            )
            raise RuntimeError("abort")

    after = int(db.scalar("SELECT COUNT(*) FROM audit_events") or 0)
    assert after == before
    assert db.scalar("SELECT heartbeat_at FROM control WHERE id = 1") is None


def test_missing_audit_key_is_not_silently_created(tmp_path: Path) -> None:
    settings = Settings.from_env(home_override=tmp_path / "no-key")
    with pytest.raises(FileNotFoundError):
        AuditLog.from_settings(settings, create_key=False)
