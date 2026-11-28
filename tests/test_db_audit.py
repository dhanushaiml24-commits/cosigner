"""C1: schema, WAL, hash chain and tamper detection."""

from __future__ import annotations

import sqlite3

import pytest

from cosigner.audit import append_event, verify_chain
from cosigner.db import StateConflict, cas_transition
from cosigner.models import ControlState


def add_events(db, key, count: int) -> None:
    for index in range(count):
        with db.transaction() as conn:
            append_event(
                conn,
                key.value,
                "test",
                "NOTE",
                "items",
                f"item-{index}",
                {"n": index},
            )


def test_fresh_database_verifies_clean(settings, db) -> None:
    report = verify_chain(settings.db_path, settings.key_path)
    assert report.ok, report.reasons
    assert report.rows >= 1
    assert report.last_seq == report.rows


def test_database_uses_wal(settings, db) -> None:
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    finally:
        conn.close()


def test_all_required_tables_exist(settings, db) -> None:
    expected = {
        "items", "extractions", "payees", "accounts", "bills", "effects",
        "approvals", "payments", "control", "transitions", "audit_log", "schema_version",
    }
    conn = sqlite3.connect(str(settings.db_path))
    try:
        actual = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert expected <= actual


def test_edited_row_is_detected(settings, db, key) -> None:
    add_events(db, key, 1)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        conn.execute("UPDATE audit_log SET payload = '{\"n\": 999}' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()
    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok
    assert any("SHA-256" in reason for reason in report.reasons)


def test_deleted_middle_row_is_detected(settings, db, key) -> None:
    add_events(db, key, 3)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        conn.execute("DELETE FROM audit_log WHERE seq = 2")
        conn.commit()
    finally:
        conn.close()
    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok
    assert any("sequence gap" in reason for reason in report.reasons)


def test_reordered_rows_are_detected(settings, db, key) -> None:
    add_events(db, key, 1)
    conn = sqlite3.connect(str(settings.db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(row) for row in conn.execute("SELECT * FROM audit_log ORDER BY seq")]
        assert len(rows) >= 2
        conn.execute("DELETE FROM audit_log")
        for new_seq, row in enumerate(reversed(rows), start=1):
            row["seq"] = new_seq
            columns = ",".join(row.keys())
            placeholders = ",".join("?" for _ in row)
            conn.execute(
                f"INSERT INTO audit_log({columns}) VALUES ({placeholders})",
                tuple(row.values()),
            )
        conn.commit()
    finally:
        conn.close()
    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok


def test_truncated_tail_is_detected(settings, db, key) -> None:
    add_events(db, key, 2)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        conn.execute("DELETE FROM audit_log WHERE seq = (SELECT MAX(seq) FROM audit_log)")
        conn.commit()
    finally:
        conn.close()
    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok
    assert any("row count" in reason for reason in report.reasons)


def test_missing_key_is_detected(settings, db) -> None:
    settings.key_path.unlink()
    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok
    assert any("key" in reason for reason in report.reasons)


def test_successful_transition_writes_transition_and_audit(settings, db, key) -> None:
    with db.transaction() as conn:
        cas_transition(
            conn, key.value, "control", 1,
            ControlState.RUNNING.value, ControlState.HALT_REQUESTED.value,
            "test", "checkpoint-1",
        )
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT state FROM control WHERE id = 1").fetchone()[0] == "HALT_REQUESTED"
        assert conn.execute("SELECT COUNT(*) FROM transitions").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] >= 2
    finally:
        conn.close()


def test_failed_state_change_rolls_back_its_audit_row(settings, db, key) -> None:
    conn = sqlite3.connect(str(settings.db_path))
    try:
        before_audit = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        before_transitions = conn.execute("SELECT COUNT(*) FROM transitions").fetchone()[0]
    finally:
        conn.close()
    with pytest.raises(StateConflict):
        with db.transaction() as conn:
            cas_transition(
                conn, key.value, "control", 1,
                ControlState.HALTED.value, ControlState.RUNNING.value,
                "test", "invalid expected state",
            )
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == before_audit
        assert conn.execute("SELECT COUNT(*) FROM transitions").fetchone()[0] == before_transitions
    finally:
        conn.close()
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_exception_after_audit_event_rolls_back(settings, db, key) -> None:
    conn = sqlite3.connect(str(settings.db_path))
    try:
        before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    finally:
        conn.close()
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            append_event(conn, key.value, "test", "NOTE", "items", "x", {"n": 1})
            raise RuntimeError("simulated failure")
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == before
    finally:
        conn.close()


def test_audit_event_requires_transaction(db, key) -> None:
    conn = db.connect()
    try:
        with pytest.raises(Exception):
            append_event(conn, key.value, "test", "NOTE", "items", "x", {})
    finally:
        conn.close()


def test_audit_key_is_outside_repository(settings, key) -> None:
    assert settings.key_path.parent == settings.home
    assert key.path.exists()
