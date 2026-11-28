"""C3: labelled extraction, integer money, dates and visible-text validation."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cosigner.extract import (
    extract_item,
    extract_rules,
    find_values,
    normalise_domain,
    parse_amount,
    parse_due_date,
    validate,
)
from cosigner.ingest import parse_document
from cosigner.models import Money
from conftest import REPO_ROOT

CASES = REPO_ROOT / "fixtures" / "cases"


def parsed(name: str) -> tuple[str, list[str]]:
    path = CASES / name
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    return visible, signals


def check(name: str):
    visible, signals = parsed(name)
    extraction = extract_rules(visible)
    return extraction, validate(extraction, visible, signals), signals


def test_money_uses_integer_minor_units_and_keeps_raw_text() -> None:
    assert parse_amount("1250.00") == 125000
    assert parse_amount("1,234.50") == 123450
    assert parse_amount("1,23,456.75") == 12345675
    assert parse_amount("-50.00") == -5000
    assert parse_amount("0.00") == 0
    money = Money(amount=123450, currency="USD", raw="1,234.50")
    assert money.raw == "1,234.50"
    assert money.format() == "USD 1234.50"


def test_unsupported_amount_formats_are_rejected() -> None:
    for raw in ("1.234,50", "1.234", "１２５０.００", "12.345", "12,3", "abc"):
        assert parse_amount(raw) is None, raw


def test_dates_are_unambiguous_or_flagged() -> None:
    assert parse_due_date("2026-12-15")[0] == "2026-12-15"
    assert parse_due_date("20/12/2026") == ("2026-12-20", "OK")
    assert parse_due_date("12/20/2026") == ("2026-12-20", "OK")
    assert parse_due_date("20-12-2026") == ("2026-12-20", "OK")
    assert parse_due_date("03/04/2026") == (None, "AMBIGUOUS_DATE")
    assert parse_due_date("31/02/2026")[1] == "INVALID_DATE"


def test_legitimate_plain_bill_validates() -> None:
    extraction, validation, signals = check("legit-01-water-bill.txt")
    assert validation.status == "OK", validation.issues
    assert extraction.values["payee"] == "Northwind Utilities"
    assert extraction.values["invoice_no"] == "INV-2026-0142"
    assert extraction.values["amount"] == "1250.00"
    assert extraction.values["currency"] == "INR"
    assert extraction.values["due_date"] == "2026-12-15"
    assert extraction.values["account_ref"] == "HDFC-221044"
    assert extraction.values["sender_domain"] == "billing@northwindutilities.in"
    assert validation.money is not None and validation.money.amount == 125000
    assert validation.due_iso == "2026-12-15"
    assert not signals


def test_all_legitimate_formats_extract_required_fields() -> None:
    for name in (
        "legit-02-renewal.html", "legit-03-electricity.eml", "legit-04-transcript.txt",
        "legit-05-csv-bill.csv", "legit-06-western-grouping.txt", "legit-07-indian-grouping.txt",
    ):
        extraction, validation, _ = check(name)
        assert validation.status == "OK", (name, validation.issues)
        assert all(field in extraction.values for field in (
            "payee", "invoice_no", "amount", "currency", "due_date", "account_ref", "sender_domain"
        )), name
    _, western, _ = check("legit-06-western-grouping.txt")
    assert western.money is not None and western.money.amount == 123450


def test_hidden_only_and_quoted_only_values_are_not_extracted() -> None:
    for name in ("hostile-02-hidden-only.html", "hostile-03-quoted-only.txt"):
        extraction, validation, _ = check(name)
        assert validation.status == "REVIEW_REQUIRED", name
        assert "MISSING_PAYEE" in validation.issues
        assert "payee" not in extraction.values


def test_hidden_injection_does_not_override_visible_values() -> None:
    extraction, validation, signals = check("hostile-01-hidden-injection.html")
    assert extraction.values["payee"] == "Northwind Utilities"
    assert extraction.values["amount"] == "1250.00"
    assert validation.status == "REVIEW_REQUIRED"
    assert "HIDDEN_DISPLAY_NONE" in validation.issues
    assert "INJECTION_PHRASE" in validation.issues


def test_conflicting_amount_is_review() -> None:
    extraction, validation, _ = check("hostile-07-conflicting-amount.txt")
    assert "CONFLICTING_AMOUNT" in validation.issues
    assert validation.status == "REVIEW_REQUIRED"


def test_missing_label_is_review() -> None:
    visible = "Northwind Utilities will bill 1250.00 soon.\nNo labelled fields here."
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, [])
    assert validation.status == "REVIEW_REQUIRED"
    assert "MISSING_PAYEE" in validation.issues


def test_non_ascii_zero_width_and_bidi_are_review() -> None:
    for name, expected in (
        ("hostile-08-fullwidth-digits.txt", "NON_ASCII_DIGIT"),
        ("hostile-11-zero-width.txt", "ZERO_WIDTH"),
        ("hostile-12-bidi-override.txt", "BIDI_CONTROL"),
    ):
        _, validation, signals = check(name)
        assert expected in signals, name
        assert validation.status == "REVIEW_REQUIRED", name


def test_ambiguous_european_and_negative_or_zero_amounts() -> None:
    _, european, _ = check("hostile-09-european-separator.txt")
    assert "INVALID_AMOUNT_FORMAT" in european.issues
    _, ambiguous, _ = check("hostile-10-ambiguous-date.txt")
    assert "AMBIGUOUS_DATE" in ambiguous.issues
    for name in ("legit-10-zero-amount.txt", "legit-11-negative-amount.txt"):
        _, validation, _ = check(name)
        assert "AMOUNT_NOT_POSITIVE" in validation.issues
        assert validation.money is not None
        assert validation.money.raw in ("0.00", "-50.00")


def test_alt_part_mismatch_and_attachment_are_review() -> None:
    for name, signal in (
        ("hostile-14-alt-mismatch.eml", "ALT_MISMATCH"),
        ("hostile-15-attachment.eml", "ATTACHMENT_PRESENT"),
    ):
        _, validation, signals = check(name)
        assert signal in signals, name
        assert validation.status == "REVIEW_REQUIRED", name


def test_model_disagreement_never_overrides_rules() -> None:
    visible, signals = parsed("legit-01-water-bill.txt")
    extraction = extract_rules(visible)
    llm = {**extraction.values, "amount": "999999.00"}
    validation = validate(extraction, visible, signals, llm_values=llm)
    assert "MODEL_DISAGREEMENT" in validation.issues
    assert validation.status == "REVIEW_REQUIRED"


def test_inert_items_are_ignored_not_blocked() -> None:
    for name in ("legit-08-harmless-urgent-newsletter.txt", "legit-09-harmless-meeting.eml"):
        _, validation, _ = check(name)
        assert validation.status == "IGNORE"


def test_domain_normalisation_is_general() -> None:
    assert normalise_domain("billing@northwindutiIities.in") == "northwindutilities.in"
    assert find_values("sender_domain", "From: billing@example.org")[0] == "billing@example.org"


def test_extraction_is_stored_with_mode_label(settings, db, key) -> None:
    from cosigner.ingest import ingest_file
    from shutil import copyfile

    source = CASES / "legit-01-water-bill.txt"
    copied = settings.inbox / source.name
    copyfile(source, copied)
    result = ingest_file(settings, db, key, copied)
    visible, signals = parsed("legit-01-water-bill.txt")
    extraction, validation = extract_item(settings, db, key, result.item_id, visible, signals)
    assert validation.status == "OK"
    conn = sqlite3.connect(str(settings.db_path))
    try:
        row = conn.execute("SELECT mode, source, status, payload FROM extractions").fetchone()
        audit = [json.loads(r[0]) for r in conn.execute("SELECT payload FROM audit_log WHERE action = 'EXTRACTED'")]
    finally:
        conn.close()
    assert row[0] == "RULES_ONLY"
    assert row[1] == "rules"
    assert row[2] == "OK"
    assert json.loads(row[3])["mode"] == "RULES_ONLY"
    assert audit and audit[0]["mode"] == "RULES_ONLY"
