"""T2: IGNORED_NOT_A_BILL is distinct from a true duplicate and migrated."""

from __future__ import annotations

import json
import shutil

from conftest import REPO_ROOT
from cosigner.audit import verify_chain
from cosigner.models import Decision
from cosigner.payments import prepare_payments
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def test_no_bill_fields_are_audited_and_not_called_a_duplicate(settings, db, key) -> None:
    shutil.copyfile(CASES / "legit-14-example-roundup.txt", settings.inbox / "notes.txt")

    results = run_once(settings, db, key.value)

    assert len(results) == 1
    assert results[0]["decision"] == Decision.IGNORED_NOT_A_BILL.value
    assert results[0]["reasons"] == ["NO_BILL_FIELDS"]
    assert results[0]["note"]
    conn = db.connect()
    try:
        item = conn.execute("SELECT state, decision FROM items").fetchone()
        assert item["state"] == "DONE"
        assert item["decision"] == Decision.IGNORED_NOT_A_BILL.value
        row = conn.execute(
            "SELECT payload FROM audit_log WHERE action = 'POLICY_DECISION'"
        ).fetchone()
        payload = json.loads(str(row["payload"]))
    finally:
        conn.close()
    assert payload["mode"] == "RULES_ONLY"
    assert payload["decision"] == Decision.IGNORED_NOT_A_BILL.value
    assert payload["reasons"] == ["NO_BILL_FIELDS"]
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_only_identical_bytes_are_ignored_as_duplicates(settings, db, key) -> None:
    source = CASES / "legit-14-example-roundup.txt"
    shutil.copyfile(source, settings.inbox / "first.txt")
    shutil.copyfile(source, settings.inbox / "second.txt")

    results = run_once(settings, db, key.value)

    assert [item["decision"] for item in results] == [
        Decision.IGNORED_NOT_A_BILL.value,
        Decision.IGNORE_DUPLICATE.value,
    ]
    assert results[1]["reasons"] == ["EXACT_DUPLICATE"]


def test_ignored_not_a_bill_never_creates_a_payment_proposal(settings, db, key, ledger) -> None:
    shutil.copyfile(CASES / "legit-14-example-roundup.txt", settings.inbox / "roundup.txt")
    run_once(settings, db, key.value)

    assert prepare_payments(settings, db, key.value, ledger) == []


def test_schema_v1_to_v2_migration_is_audited_with_mode(settings, db, key) -> None:
    conn = db.connect()
    try:
        conn.execute("UPDATE schema_version SET version = 1")
    finally:
        conn.close()

    db.initialize(key.value)

    conn = db.connect()
    try:
        versions = [int(row[0]) for row in conn.execute("SELECT version FROM schema_version")]
        row = conn.execute(
            "SELECT payload FROM audit_log WHERE action = 'SCHEMA_MIGRATED'"
        ).fetchone()
        payload = json.loads(str(row["payload"]))
    finally:
        conn.close()
    assert versions == [2]
    assert payload["mode"] == "RULES_ONLY"
    assert payload["from_version"] == 1
    assert payload["to_version"] == 2
    assert verify_chain(settings.db_path, settings.key_path).ok
