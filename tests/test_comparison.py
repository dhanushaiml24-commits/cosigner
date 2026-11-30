"""P4: read-only comparison with the previous bill from the same payee."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

from conftest import REPO_ROOT, clean_env
from fastapi.testclient import TestClient

from cosigner.audit import verify_chain
from cosigner.comparison import comparison_for_bill, previous_bill
from cosigner.dashboard import create_app
from cosigner.db import Database
from cosigner.payments import prepare_payments
from cosigner.worker import run_once

BILL = (REPO_ROOT / "fixtures" / "cases" / "legit-01-water-bill.txt").read_bytes()


def _run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _second_bill_text() -> str:
    return (
        BILL.decode("utf-8")
        .replace("INV-2026-0142", "INV-2027-0888")
        .replace("Amount: 1250.00", "Amount: 1500.00")
        .replace("2026-12-15", "2026-12-20")
    )


def _run_first_bill(settings, db, key) -> dict:
    (settings.inbox / "01-first-bill.txt").write_bytes(BILL)
    return run_once(settings, db, key.value)[-1]


def _setup_two_bills(settings, db, key, ledger) -> tuple[dict, dict]:
    first = _run_first_bill(settings, db, key)
    (settings.inbox / "02-second-bill.txt").write_text(_second_bill_text(), encoding="utf-8")
    second = run_once(settings, db, key.value)[-1]
    prepare_payments(settings, db, key.value, ledger)
    return first, second


def test_comparison_helpers_use_integer_minor_units_and_previous_row() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE bills (id TEXT, payee_id TEXT, invoice_no TEXT, amount INTEGER,"
        " currency TEXT, due_date TEXT, account_ref TEXT)"
    )
    conn.executemany(
        "INSERT INTO bills VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            ("bill-1", "northwind", "INV-1", 125000, "INR", "2026-12-15", "HDFC-1"),
            ("bill-2", "northwind", "INV-2", 150000, "INR", "2026-12-20", "HDFC-2"),
            ("bill-3", "harbor", "INV-3", 9000, "USD", "2026-12-31", "ACH-1"),
        ),
    )

    assert previous_bill(conn, "northwind")["id"] == "bill-2"
    assert previous_bill(conn, "northwind", 3)["id"] == "bill-2"
    assert previous_bill(conn, "missing") is None

    comparison = comparison_for_bill(conn, "bill-2")
    assert comparison is not None
    assert comparison["previous_bill_id"] == "bill-1"
    assert comparison["amount_delta_minor"] == 25000
    assert comparison["amount_changed"] is True
    assert comparison["currency_changed"] is False
    assert comparison["account_changed"] is True
    assert comparison["due_date_changed"] is True
    assert comparison["invoice_no_changed"] is True
    conn.close()


def test_run_results_compare_without_changing_decisions_or_audit(settings, db, key, ledger) -> None:
    first, second = _setup_two_bills(settings, db, key, ledger)

    assert first["decision"] == "PROCEED"
    assert second["decision"] == "PROCEED"
    assert first["previous_bill"] is None
    comparison = second["previous_bill"]
    assert comparison["previous_bill_id"] == first["bill_id"]
    assert comparison["amount_delta_minor"] == 25000
    assert comparison["account_changed"] is False
    assert comparison["due_date_changed"] is True

    conn = db.connect()
    try:
        payloads = [str(row[0]) for row in conn.execute("SELECT payload FROM audit_log")]
    finally:
        conn.close()
    assert all("previous_bill" not in payload for payload in payloads)
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_run_status_and_approvals_show_the_previous_bill(home, settings, db, key, ledger) -> None:
    first = _run_first_bill(settings, db, key)
    (settings.inbox / "02-second-bill.txt").write_text(_second_bill_text(), encoding="utf-8")

    run_result = _run_cli(home, "run")
    assert run_result.returncode == 0, run_result.stderr
    assert f"previous_bill={first['bill_id']}" in run_result.stdout
    assert "amount_delta_minor=25000" in run_result.stdout
    assert "account_changed=false" in run_result.stdout
    assert "due_date_changed=true" in run_result.stdout

    prepare_payments(settings, db, key.value, ledger)
    status = _run_cli(home, "status")
    assert status.returncode == 0, status.stderr
    assert f"previous_bill={first['bill_id']}" in status.stdout
    assert "previous_amount_delta_minor=25000" in status.stdout

    approvals = _run_cli(home, "approvals")
    assert approvals.returncode == 0, approvals.stderr
    assert f"previous_bill={first['bill_id']}" in approvals.stdout
    assert "amount_delta_minor=25000" in approvals.stdout
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_approval_view_shows_the_read_only_comparison(settings, db, key, ledger) -> None:
    first, second = _setup_two_bills(settings, db, key, ledger)
    client = TestClient(create_app(settings))

    page = client.get("/approvals")

    assert page.status_code == 200
    assert "Previous bill (read only)" in page.text
    comparison = second["previous_bill"]
    assert comparison is not None
    assert comparison["previous_bill_id"] == first["bill_id"]
    assert comparison["previous_bill_id"] in page.text
    assert "25000 minor" in page.text
    assert "due date changed" in page.text
    assert "account changed" not in page.text
