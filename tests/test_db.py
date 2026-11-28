from __future__ import annotations

import pytest

from cosigner.db import Database


def test_initialize_creates_schema_wal_and_running_control(db: Database) -> None:
    with db.read() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]

    assert {
        "meta",
        "control",
        "work_items",
        "ledger_entries",
        "approvals",
        "payment_intents",
        "effects",
        "audit_events",
        "llm_usage",
        "runs",
    }.issubset(tables)
    assert journal_mode.lower() == "wal"
    assert db.scalar("SELECT status FROM control WHERE id = 1") == "RUNNING"


def test_transaction_rolls_back_on_error(db: Database) -> None:
    with pytest.raises(RuntimeError, match="boom"):
        with db.tx() as conn:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES ('rollback_probe', '1')"
            )
            raise RuntimeError("boom")

    count = db.scalar(
        "SELECT COUNT(*) FROM meta WHERE key = 'rollback_probe'"
    )
    assert count == 0


def test_initialize_is_idempotent_and_never_restarts_a_halted_control(
    db: Database,
) -> None:
    with db.tx() as conn:
        conn.execute(
            "UPDATE control SET status = 'HALTED',"
            " halt_outcome = 'HALTED_BEFORE_EXECUTION' WHERE id = 1"
        )

    db.initialize()

    assert db.scalar("SELECT status FROM control WHERE id = 1") == "HALTED"
    assert (
        db.scalar("SELECT halt_outcome FROM control WHERE id = 1")
        == "HALTED_BEFORE_EXECUTION"
    )
