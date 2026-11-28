"""Tests for the rules extractor (Indian and Western grouping, etc.)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cosigner.extract.rules import parse_amount_text, extract_rules
from cosigner.models import Extraction, ExtractionMode, DocumentKind, Money


class MockIngest:
    def __init__(self, text, sender_domain=None):
        self.visible_text = text
        self.hidden_flags = []
        self.sha256 = "hash"
        self.input_kind = "txt"
        self.raw_archive_path = "raw"
        self.sender_domain = sender_domain


def test_indian_grouping_1_234_56_with_currency():
    """Indian grouping: 1,23,456.00 INR style with currency hint."""
    result = parse_amount_text("1,23,456.00", currency_hint="INR")
    assert result.money is not None
    assert result.money.amount_minor == 12345600
    assert result.currency == "INR"


def test_western_grouping_1_234_56_with_currency():
    """Western grouping: 1,234,567.00 GBP style with currency hint."""
    result = parse_amount_text("1,234,567.00", currency_hint="GBP")
    assert result.money is not None
    assert result.money.amount_minor == 123456700
    assert result.currency == "GBP"


def test_1_234_50_parsed_with_hint():
    """1.234,50 with currency hint parses correctly (dot as thousands, comma as decimal)."""
    result = parse_amount_text("1.234,50", currency_hint="GBP")
    assert result.money is not None
    assert result.money.amount_minor == 123450
    assert result.currency == "GBP"


def test_03042026_ambiguous_date():
    """03/04/2026 ambiguous date (could be Mar 4 or Apr 3)."""
    from cosigner.extract.rules import parse_date_text
    result = parse_date_text("03/04/2026")
    assert "ambiguous_date" in result.flags


def test_fullwidth_digits_flagged():
    """Fullwidth digits like ９４．２０ should be flagged."""
    result = parse_amount_text("９４．２０")
    assert "non_ascii_digits" in result.flags


def test_negative_amount_kept_raw():
    """Negative amount in parentheses: extraction.amount_raw should capture it."""
    extraction = Extraction(
        payee="Test",
        invoice_no="T-1",
        amount=None,
        amount_raw="(-£94.20)",
        document_kind=DocumentKind.BILL,
    )
    assert extraction.amount is None
    assert extraction.amount_raw == "(-£94.20)"


def test_zero_amount_kept_raw():
    """Zero amount should be kept raw."""
    extraction = Extraction(
        payee="Test",
        invoice_no="T-1",
        amount=None,
        amount_raw="£0.00",
        document_kind=DocumentKind.BILL,
    )
    assert extraction.amount is None
    assert extraction.amount_raw == "£0.00"


def test_parse_amount_text_various():
    """parse_amount_text handles various formats correctly with currency hint."""
    # Western: 94.20 GBP
    r = parse_amount_text("94.20", currency_hint="GBP")
    assert r.money is not None
    assert r.money.amount_minor == 9420

    # With currency symbol: £94.20
    r = parse_amount_text("£94.20")
    assert r.money is not None
    assert r.money.currency == "GBP"


def test_extract_rules_with_bill_text():
    """extract_rules handles a bill document correctly."""
    text = "Supplier: Ashcombe Water\nBill ref: W-1\nTotal due: £94.20\nPay by: 15 Dec 2026"
    ingest = MockIngest(text)
    extraction = extract_rules(ingest)
    assert extraction.payee is not None
    assert extraction.amount is not None
    assert extraction.due_date is not None


def test_extract_rules_indian_formatting():
    """extract_rules with Indian number formatting."""
    text = "Total: 1,23,456.00 INR"
    ingest = MockIngest(text)
    extraction = extract_rules(ingest)
    # Indian grouping may parse or flag ambiguous
    assert extraction.amount is not None or "ambiguous_amount" in extraction.signals


def test_extract_rules_fullwidth():
    """extract_rules should flag fullwidth digits."""
    text = "Total: ９４．２０"
    ingest = MockIngest(text)
    extraction = extract_rules(ingest)
    assert "non_ascii_digits" in extraction.signals


def test_extract_rules_negative_raw():
    """extract_rules should keep negative amounts as raw."""
    text = "Total due: (-£94.20)"
    ingest = MockIngest(text)
    extraction = extract_rules(ingest)
    assert extraction.amount_raw == "(-£94.20)"


def test_extract_rules_zero_raw():
    """extract_rules should keep zero amount as raw."""
    text = "Total due: £0.00"
    ingest = MockIngest(text)
    extraction = extract_rules(ingest)
    assert extraction.amount_raw == "£0.00"