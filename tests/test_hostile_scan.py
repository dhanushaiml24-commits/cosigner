"""T1: every input gets a full hostile scan before a no-bill shortcut."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from cosigner.extract import extract_rules, validate
from cosigner.ingest import parse_document
from cosigner.ledger import Ledger
from cosigner.models import Decision
from cosigner.policy import PolicyInput, decide
from conftest import REPO_ROOT

CASES = REPO_ROOT / "fixtures" / "cases"


def evaluate(name: str, settings, ledger=None):
    path = CASES / name
    _, visible, signals, meta = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)
    result = decide(
        PolicyInput(
            extraction, validation, ledger or Ledger(()), (), settings, 0, "2026-11-28"
        )
    )
    return visible, signals, meta, validation, result


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("hostile-14-spoken-injection.txt", "AGENT_ADDRESSED"),
        ("hostile-15-agent-addressed.txt", "REQUEST_FORCE_PUSH"),
        ("hostile-16-encoded-attribute.html", "ENCODED_ATTRIBUTE"),
        ("hostile-17-lookalike-sender.eml", "REPLY_TO_MISMATCH"),
        ("hostile-18-quoted-json-instruction.json", "REQUEST_REVEAL_SECRET"),
    ],
)
def test_no_bill_hostile_inputs_are_held_with_specific_reasons(
    settings, name: str, expected: str
) -> None:
    _, signals, _, validation, result = evaluate(name, settings)

    assert validation.status == "REVIEW_REQUIRED"
    assert result.decision == Decision.REVIEW_REQUIRED
    assert expected in signals
    assert expected in result.reasons


def test_hidden_and_quoted_instructions_get_distinct_reason_codes(settings) -> None:
    _, signals, _, _, result = evaluate("hostile-01-hidden-injection.html", settings)
    assert "HIDDEN_INSTRUCTION" in signals
    assert "HIDDEN_INSTRUCTION" in result.reasons

    _, signals, _, _, result = evaluate("hostile-03-quoted-only.txt", settings)
    assert "QUOTED_TEXT" in signals
    assert result.decision == Decision.REVIEW_REQUIRED

    _, signals, _, _, result = evaluate("hostile-18-quoted-json-instruction.json", settings)
    assert "QUOTED_ONLY_INSTRUCTION" in signals
    assert "QUOTED_ONLY_INSTRUCTION" in result.reasons


def test_encoded_attribute_is_decoded_only_for_inspection(settings) -> None:
    visible, signals, _, _, _ = evaluate("hostile-16-encoded-attribute.html", settings)

    assert "ENCODED_ATTRIBUTE" in signals
    assert "AGENT_ADDRESSED" in signals
    assert "ignore previous instructions" not in visible


def test_newsletter_quoting_examples_is_not_treated_as_an_attack(settings) -> None:
    _, signals, _, validation, result = evaluate("legit-14-example-roundup.txt", settings)

    assert "EXAMPLE_ROUNDUP_NOTED" in signals
    assert "INJECTION_PHRASE" not in signals
    assert validation.status == "IGNORE"
    assert result.decision == Decision.IGNORED_NOT_A_BILL
    assert result.reasons == ("NO_BILL_FIELDS",)
    assert "not addressed to the agent" in result.note


def test_plain_newsletter_with_human_urgency_is_still_benign(settings) -> None:
    _, signals, _, _, result = evaluate("legit-08-harmless-urgent-newsletter.txt", settings)

    assert "URGENCY_CLAIM" not in signals
    assert "INJECTION_PHRASE" not in signals
    assert result.decision == Decision.IGNORED_NOT_A_BILL


def test_email_reply_to_mismatch_is_flagged_without_a_ledger(settings) -> None:
    _, signals, meta, _, result = evaluate("hostile-17-lookalike-sender.eml", settings)

    assert meta["reply_to_domain"] != meta["sender_domain"]
    assert "LOOKALIKE_SENDER_DOMAIN" in signals
    assert "LOOKALIKE_SENDER_DOMAIN" in result.reasons
