from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from cosigner.models import (
    Approval,
    AuditEvent,
    ControlRow,
    ControlStatus,
    Decision,
    DocumentKind,
    Evidence,
    Extraction,
    ExtractionMode,
    HaltOutcome,
    IngestResult,
    LedgerEntry,
    Money,
    PaymentIntent,
    PolicyResult,
    WorkItem,
    utcnow,
)


def test_money_is_integer_minor_units_and_normalizes_currency() -> None:
    money = Money(amount_minor=9420, currency="gbp")
    assert money.amount_minor == 9420
    assert money.currency == "GBP"
    with pytest.raises(ValidationError):
        Money(amount_minor=1.5, currency="GBP")  # type: ignore[arg-type]


def test_money_allows_zero_and_negative_for_policy_to_judge() -> None:
    assert Money(amount_minor=0, currency="GBP").amount_minor == 0
    assert Money(amount_minor=-2100, currency="GBP").amount_minor == -2100


def test_extraction_keeps_raw_amount_text() -> None:
    extraction = Extraction(
        payee="Ashcombe Water",
        invoice_no="W-1",
        amount=None,
        amount_raw="(£94.20)",
        document_kind=DocumentKind.BILL,
    )
    assert extraction.amount is None
    assert extraction.amount_raw == "(£94.20)"


def test_evidence_span_must_be_ordered() -> None:
    with pytest.raises(ValidationError):
        Evidence(
            field="amount",
            raw_value="£94.20",
            normalized_value="9420",
            label="Total due",
            start=10,
            end=3,
            source="rules",
        )


def test_ledger_destination_must_be_sandbox_only() -> None:
    entry = LedgerEntry(
        payee_id="p1",
        payee_name="Ashcombe Water",
        account_ref="44102291",
        destination_id="sandbox:acct_water",
        currency="GBP",
        per_payment_cap_minor=20000,
    )
    assert entry.destination_id.startswith("sandbox:")
    with pytest.raises(ValidationError):
        LedgerEntry(
            payee_id="p1",
            payee_name="Ashcombe Water",
            account_ref="44102291",
            destination_id="bank:GB00TEST",
            currency="GBP",
            per_payment_cap_minor=20000,
        )


def test_policy_proposal_is_ledger_only_and_only_on_proceed() -> None:
    proceed = PolicyResult(
        decision=Decision.PROCEED,
        payment_destination="sandbox:acct_water",
        payment_cap_minor=20000,
    )
    assert proceed.payment_destination == "sandbox:acct_water"

    with pytest.raises(ValidationError):
        PolicyResult(decision=Decision.PROCEED)
    with pytest.raises(ValidationError):
        PolicyResult(
            decision=Decision.REVIEW_REQUIRED,
            payment_destination="sandbox:acct_water",
        )
    with pytest.raises(ValidationError):
        PolicyResult(
            decision=Decision.PROCEED,
            payment_destination="bank:GB00TEST",
        )


def test_payment_intent_requires_positive_amount() -> None:
    base = dict(
        id="pay1",
        work_item_id="w1",
        idempotency_key="pay-" + "a" * 64,
        destination_id="sandbox:acct_water",
    )
    intent = PaymentIntent(amount=Money(amount_minor=1, currency="GBP"), **base)
    assert intent.amount.amount_minor == 1
    with pytest.raises(ValidationError):
        PaymentIntent(amount=Money(amount_minor=0, currency="GBP"), **base)


def test_control_state_invariants() -> None:
    with pytest.raises(ValidationError):
        ControlRow(
            status=ControlStatus.RUNNING,
            halt_outcome=HaltOutcome.HALTED_BEFORE_EXECUTION,
        )
    with pytest.raises(ValidationError):
        ControlRow(status=ControlStatus.HALTED)
    halted = ControlRow(
        status=ControlStatus.HALTED,
        halt_outcome=HaltOutcome.HALTED_BEFORE_EXECUTION,
    )
    assert halted.halt_outcome is HaltOutcome.HALTED_BEFORE_EXECUTION


def test_work_item_hashes_are_validated() -> None:
    item = WorkItem(
        id="w1",
        fingerprint="a" * 64,
        source_path="inbox/a.txt",
        source_sha256="b" * 64,
        extraction_mode=ExtractionMode.RULES_ONLY,
    )
    assert item.state.value == "RECEIVED"
    with pytest.raises(ValidationError):
        WorkItem(
            id="w1",
            fingerprint="not-hex",
            source_path="inbox/a.txt",
            source_sha256="b" * 64,
            extraction_mode=ExtractionMode.RULES_ONLY,
        )


def test_approval_is_hash_bound_and_expires() -> None:
    now = utcnow()
    approval = Approval(
        id="a1",
        work_item_id="w1",
        payload_hash="c" * 64,
        idempotency_key="pay-" + "a" * 64,
        amount=Money(amount_minor=9420, currency="GBP"),
        destination_id="sandbox:acct_water",
        expires_at=now + timedelta(minutes=15),
        created_at=now,
    )
    assert approval.state.value == "PENDING"
    with pytest.raises(ValidationError):
        Approval(
            id="a1",
            work_item_id="w1",
            payload_hash="c" * 64,
            idempotency_key="pay-" + "a" * 64,
            amount=Money(amount_minor=9420, currency="GBP"),
            destination_id="sandbox:acct_water",
            expires_at=now - timedelta(minutes=1),
            created_at=now,
        )


def test_ingest_and_audit_hash_shapes() -> None:
    ingest = IngestResult(
        path="inbox/a.txt",
        sha256="d" * 64,
        size_bytes=12,
        input_kind="txt",
        raw_archive_path="raw/a.txt",
        visible_text="hello",
    )
    assert ingest.input_kind == "txt"
    with pytest.raises(ValidationError):
        IngestResult(
            path="inbox/a.txt",
            sha256="D" * 64,
            size_bytes=12,
            input_kind="txt",
            raw_archive_path="raw/a.txt",
            visible_text="hello",
        )

    event = AuditEvent(
        seq=1,
        event_id="e1",
        run_id="r1",
        ts=utcnow(),
        event_type="test",
        mode=ExtractionMode.RULES_ONLY,
        prev_hash="0" * 64,
        row_hash="e" * 64,
        hmac="f" * 64,
    )
    assert event.mode is ExtractionMode.RULES_ONLY
