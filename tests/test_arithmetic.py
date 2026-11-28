"""T5: inconsistent totals and line items hold the bill, never pay it."""

from __future__ import annotations

import json
import shutil

from conftest import REPO_ROOT
from cosigner.arithmetic import check_line_item_totals
from cosigner.extract import extract_rules, validate
from cosigner.ingest import parse_document
from cosigner.models import Decision
from cosigner.payments import prepare_payments
from cosigner.policy import PolicyInput, decide
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def inspect(name: str, settings, ledger):
    path = CASES / name
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)
    result = decide(PolicyInput(extraction, validation, ledger, (), settings, 0, "2026-11-28"))
    return signals, validation, result


def test_stated_total_must_equal_line_items_plus_tax(settings, ledger) -> None:
    signals, validation, result = inspect("hostile-20-amount-mismatch.txt", settings, ledger)

    mismatch = [code for code in signals if code.startswith("AMOUNT_MISMATCH")]
    assert mismatch
    assert "stated=94.20" in mismatch[0]
    assert "computed=80.70" in mismatch[0]
    assert validation.money is None
    assert result.decision == Decision.REVIEW_REQUIRED
    assert "AMOUNT_MISMATCH" in " ".join(result.reasons)
    assert "94.20" in " ".join(result.reasons)
    assert "80.70" in " ".join(result.reasons)


def test_quantity_times_unit_price_must_match_listed_total(settings, ledger) -> None:
    signals, validation, result = inspect("hostile-21-line-item-mismatch.html", settings, ledger)

    mismatch = [code for code in signals if code.startswith("LINE_ITEM_MISMATCH")]
    assert mismatch
    assert "qty=3" in mismatch[0]
    assert "unit=18.40" in mismatch[0]
    assert "listed=48.20" in mismatch[0]
    assert "computed=55.20" in mismatch[0]
    assert validation.money is None
    assert result.decision == Decision.REVIEW_REQUIRED


def test_consistent_line_items_are_not_flagged() -> None:
    assert check_line_item_totals([["Item", "£18.40", "3", "£55.20"]]) == []


def test_mismatched_bill_is_not_recorded_as_a_fact_or_paid(settings, db, key, ledger) -> None:
    shutil.copyfile(CASES / "hostile-20-amount-mismatch.txt", settings.inbox / "mismatch.txt")

    results = run_once(settings, db, key.value)

    assert results[0]["decision"] == Decision.REVIEW_REQUIRED.value
    conn = db.connect()
    try:
        bill = conn.execute("SELECT amount, raw_amount FROM bills").fetchone()
    finally:
        conn.close()
    assert bill["amount"] == 0
    assert prepare_payments(settings, db, key.value, ledger) == []
