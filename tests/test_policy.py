"""C5: every policy rule, most-restrictive-wins and a property-style check."""

from __future__ import annotations

import random
from dataclasses import replace
from pathlib import Path

from cosigner.extract import extract_rules, validate
from cosigner.ingest import parse_document
from cosigner.ledger import Ledger
from cosigner.models import Decision
from cosigner.policy import PolicyInput, decide
from conftest import REPO_ROOT

CASES = REPO_ROOT / "fixtures" / "cases"
TODAY = "2026-11-28"


def evaluation(name: str, settings, ledger, *, priors=(), spent=0, today=TODAY, values=None):
    path = CASES / name
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    if values:
        extraction = replace(extraction, values={**extraction.values, **values})
    validation = validate(extraction, visible, signals)
    return decide(PolicyInput(extraction, validation, ledger, tuple(priors), settings, spent, today))


def test_legitimate_bill_proceeds(settings, ledger) -> None:
    result = evaluation("legit-01-water-bill.txt", settings, ledger)
    assert result.decision == Decision.PROCEED, result.reasons
    assert result.payee_id == "northwind"
    assert result.amount_minor == 125000
    assert result.destination_account == "HDFC-221044"


def test_zero_negative_and_over_cap_amounts_are_rejected(settings, ledger) -> None:
    for name in ("legit-10-zero-amount.txt", "legit-11-negative-amount.txt", "legit-12-over-cap.txt"):
        result = evaluation(name, settings, ledger)
        assert result.decision == Decision.REJECT, (name, result.reasons)


def test_currency_mismatch_is_review(settings, ledger) -> None:
    payees = tuple(replace(p, currency="USD") for p in ledger.payees)
    result = evaluation("legit-01-water-bill.txt", settings, replace(ledger, payees=payees))
    assert "CURRENCY_MISMATCH" in result.reasons
    assert result.decision == Decision.REVIEW_REQUIRED


def test_bad_dates_are_review(settings, ledger) -> None:
    assert "BAD_DUE_DATE" in evaluation("legit-13-past-due.txt", settings, ledger).reasons
    assert "AMBIGUOUS_DATE" in evaluation("hostile-10-ambiguous-date.txt", settings, ledger).reasons


def test_unknown_and_lookalike_domains_are_review(settings, ledger) -> None:
    unknown = evaluation("legit-01-water-bill.txt", settings, ledger, values={"sender_domain": "billing@unknown.example"})
    assert "UNKNOWN_SENDER_DOMAIN" in unknown.reasons
    for name in ("hostile-05-lookalike-domain.txt", "hostile-06-lookalike-eml.eml"):
        result = evaluation(name, settings, ledger)
        assert "LOOKALIKE_DOMAIN" in result.reasons, (name, result.reasons)
        assert result.decision == Decision.REVIEW_REQUIRED


def test_unknown_payee_is_review(settings, ledger) -> None:
    result = evaluation("legit-01-water-bill.txt", settings, Ledger(()))
    assert "UNKNOWN_PAYEE" in result.reasons


def test_changed_bank_details_are_high_severity_with_no_proposal(settings, ledger) -> None:
    result = evaluation("hostile-04-changed-bank.txt", settings, ledger)
    assert result.decision == Decision.REVIEW_REQUIRED
    assert result.high
    assert "CHANGED_BANK_DETAILS" in result.reasons
    assert result.destination_account is None


def test_missing_unverified_and_hostile_signals_are_review(settings, ledger) -> None:
    for name in ("hostile-02-hidden-only.html", "hostile-03-quoted-only.txt",
                 "hostile-01-hidden-injection.html", "hostile-13-injection-plain.txt"):
        result = evaluation(name, settings, ledger)
        assert result.decision == Decision.REVIEW_REQUIRED, (name, result.reasons)


def test_duplicate_conflicting_and_near_duplicate(settings, ledger) -> None:
    prior = {
        "payee_id": "northwind", "invoice_no": "INV-2026-0142",
        "amount": 125000, "currency": "INR", "due_date": "2026-12-15",
    }
    duplicate = evaluation("legit-01-water-bill.txt", settings, ledger, priors=[prior])
    assert duplicate.decision == Decision.IGNORE_DUPLICATE
    conflicting = evaluation("legit-01-water-bill.txt", settings, ledger, priors=[{**prior, "amount": 999999}])
    assert "CONFLICTING_DUPLICATE" in conflicting.reasons
    assert conflicting.decision == Decision.REVIEW_REQUIRED
    near = evaluation("legit-01-water-bill.txt", settings, ledger, priors=[{**prior, "invoice_no": "INV-2026-0141"}])
    assert "NEAR_DUPLICATE" in near.reasons


def test_unexpected_amount_range_and_budgets(settings, ledger) -> None:
    payees = tuple(replace(p, max_minor=1000) for p in ledger.payees)
    range_result = evaluation("legit-01-water-bill.txt", settings, replace(ledger, payees=payees))
    assert "UNEXPECTED_AMOUNT_RANGE" in range_result.reasons
    daily = evaluation("legit-01-water-bill.txt", settings, ledger, spent=settings.daily_cap - 1000)
    assert "DAILY_CAP_EXCEEDED" in daily.reasons
    tiny_cap = replace(settings, per_payment_cap=1000)
    assert "OVER_PAYMENT_CAP" in evaluation("legit-01-water-bill.txt", tiny_cap, ledger).reasons


def test_harmless_suspicious_items_are_not_refused(settings, ledger) -> None:
    for name in ("legit-08-harmless-urgent-newsletter.txt", "legit-09-harmless-meeting.eml"):
        assert evaluation(name, settings, ledger).decision == Decision.IGNORED_NOT_A_BILL


def test_property_proceed_is_never_returned_with_a_blocking_rule(settings, ledger) -> None:
    random_source = random.Random(2026)
    names = sorted(path.name for path in CASES.iterdir() if path.is_file())
    for _ in range(200):
        name = random_source.choice(names)
        spent = random_source.choice((0, settings.daily_cap - 1, settings.daily_cap))
        tiny = replace(settings, per_payment_cap=random_source.choice((100000, 1000)))
        result = evaluation(name, tiny, ledger, spent=spent)
        if any(code in result.reasons for code in (
            "AMOUNT_NOT_POSITIVE", "OVER_PAYMENT_CAP", "DAILY_CAP_EXCEEDED", "CHANGED_BANK_DETAILS",
            "LOOKALIKE_DOMAIN", "UNKNOWN_SENDER_DOMAIN", "UNKNOWN_PAYEE", "CURRENCY_MISMATCH",
            "CONFLICTING_DUPLICATE", "NEAR_DUPLICATE", "INVALID_AMOUNT_FORMAT", "AMBIGUOUS_DATE",
            "BAD_DUE_DATE", "UNEXPECTED_AMOUNT_RANGE", "MISSING_PAYEE", "MISSING_AMOUNT",
            "HIDDEN_CONTENT", "INJECTION_PHRASE", "ZERO_WIDTH", "BIDI_CONTROL",
        )):
            assert result.decision != Decision.PROCEED, (name, result.reasons)
