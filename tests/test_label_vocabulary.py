"""T4: broad closed-label vocabulary with strict visible-text evidence."""

from __future__ import annotations

import json
import shutil

import pytest

from conftest import REPO_ROOT
from cosigner.config import Settings
from cosigner.extract import extract_rules, find_values, validate
from cosigner.ingest import parse_document
from cosigner.ledger import Ledger
from cosigner.models import Decision
from cosigner.policy import PolicyInput, decide
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def evaluate(name: str, settings: Settings, ledger: Ledger):
    path = CASES / name
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)
    result = decide(PolicyInput(extraction, validation, ledger, (), settings, 0, "2026-11-28"))
    return visible, signals, extraction, validation, result


@pytest.mark.parametrize(
    ("field", "label", "value"),
    [
        ("amount", "total payable", "₹100.00"),
        ("amount", "balance due", "€20.50"),
        ("amount", "net payable", "$7.25"),
        ("amount", "please pay", "£94.20"),
        ("amount", "amount payable", "¥300"),
        ("due_date", "pay by", "2026-12-01"),
        ("due_date", "payable by", "2026-12-02"),
        ("due_date", "due on", "2026-12-03"),
        ("invoice_no", "bill ref", "BR-1"),
        ("invoice_no", "reference", "REF-2"),
        ("invoice_no", "ref no", "RN-3"),
    ],
)
def test_broad_labels_are_recognised(field: str, label: str, value: str) -> None:
    assert value in find_values(field, f"{label}: {value}")


def test_label_followed_by_newline_is_still_visible_evidence() -> None:
    text = "Total payable\n₹250.00\nPay by\n2026-12-15"
    assert "₹250.00" in find_values("amount", text)
    assert "2026-12-15" in find_values("due_date", text)


def test_html_table_cells_extract_a_real_bill(settings, ledger) -> None:
    _, _, extraction, validation, result = evaluate(
        "legit-17-table-and-newline-labels.html", settings, ledger
    )

    assert extraction.values["invoice_no"] == "INV-TABLE-9"
    assert extraction.values["amount"] == "1,250.00"
    assert extraction.values["currency"] == "INR"
    assert "INVALID_AMOUNT_FORMAT" not in validation.issues
    assert result.decision == Decision.PROCEED, result.reasons


def test_unknown_payee_is_review_with_extracted_fields_visible(
    settings, db, key, ledger
) -> None:
    shutil.copyfile(CASES / "hostile-19-unknown-payee-broad.txt", settings.inbox / "broad.txt")

    results = run_once(settings, db, key.value)

    assert results[0]["decision"] == Decision.REVIEW_REQUIRED.value
    assert "UNKNOWN_PAYEE" in results[0]["reasons"]
    assert results[0]["fields"]["payee"] == "Unknown Supplier"
    assert results[0]["fields"]["invoice_no"] == "INV-BROAD-77"
    assert results[0]["fields"]["amount"] == "2,400.00"
    assert results[0]["fields"]["due_date"] == "2026-12-20"
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT payload FROM audit_log WHERE action = 'POLICY_DECISION'"
        ).fetchone()
        payload = json.loads(str(row["payload"]))
    finally:
        conn.close()
    assert payload["fields"]["payee"] == "Unknown Supplier"
    assert payload["mode"] == "RULES_ONLY"
