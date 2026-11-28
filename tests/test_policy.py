import pytest
from cosigner.policy import evaluate_policy, Decision
from cosigner.models import Extraction, Money, LedgerEntry, Decision as Dep, Evidence
from datetime import date


# ---------------------------------------------------------------------------
# Helper factories
# ---------------------------------------------------------------------------

def make_money(amount_minor, currency="GBP"):
    """Create a Money instance."""
    return Money(amount_minor=amount_minor, currency=currency)


def make_evidence():
    """Create Evidence instances for all required fields: payee, invoice_no, amount, due_date."""
    return [
        Evidence(field="payee", raw_value="test", normalized_value="test", label="test", start=1, end=1, source="rules"),
        Evidence(field="invoice_no", raw_value="INV-001", normalized_value="INV-001", label="test", start=1, end=1, source="rules"),
        Evidence(field="amount", raw_value="10000", normalized_value="10000", label="test", start=1, end=1, source="rules"),
        Evidence(field="due_date", raw_value="2025-01-01", normalized_value="2025-01-01", label="test", start=1, end=1, source="rules"),
    ]


def make_extraction(
    payee="Test Corp",
    invoice_no="INV-001",
    amount_minor=10000,
    due_date=None,
    sender_domain=None,
    signals=None,
    evidence=None,
):
    """Create a minimal Extraction for policy testing."""
    from cosigner.models import Extraction as _Extraction
    kwargs = dict(
        payee=payee,
        invoice_no=invoice_no,
        amount=make_money(amount_minor) if amount_minor is not None else None,
        due_date=due_date,
        signals=signals or [],
        evidence=evidence if evidence is not None else make_evidence(),
    )
    # Only include sender_domain if explicitly provided (it's optional)
    if sender_domain is not None:
        kwargs["sender_domain"] = sender_domain
    return _Extraction(**kwargs)


def make_ledger_entry(
    payee_id="GB-001",
    payee_name="Test Corp",
    per_payment_cap_minor=50000,
    destination_id="sandbox:test",
    allowed_domains=None,
    account_ref="ACCT-001",
    currency="GBP",
):
    """Create a simple LedgerEntry for policy testing."""
    from cosigner.models import LedgerEntry
    if allowed_domains is None:
        allowed_domains = ["test.com"]
    return LedgerEntry(
        payee_id=payee_id,
        payee_name=payee_name,
        per_payment_cap_minor=per_payment_cap_minor,
        destination_id=destination_id,
        allowed_domains=allowed_domains,
        account_ref=account_ref,
        currency=currency,
        active=True,
    )


# ---------------------------------------------------------------------------
# Rule: missing or unverified field → REJECT
# ---------------------------------------------------------------------------

def test_missing_payee_rejects():
    """PROCEED is NEVER returned when a blocking rule holds: missing payee."""
    ext = make_extraction(payee=None)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_missing_invoice_no_rejects():
    """Missing invoice number → REJECT."""
    ext = make_extraction(invoice_no=None)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_missing_amount_rejects():
    """Missing amount → REJECT."""
    ext = make_extraction(amount_minor=None)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_missing_due_date_rejects():
    """Missing due date → REJECT."""
    ext = make_extraction(due_date=None)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: hostile signals → REJECT
# ---------------------------------------------------------------------------

def test_hostile_signals_rejects():
    """Hostile signals (e.g. ignore_previous) → REJECT."""
    ext = make_extraction(signals=["ignore_previous"])
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_fullwidth_digits_flagged():
    """Fullwidth digits are treated as hostile signals."""
    ext = make_extraction(signals=["fullwidth_digits"])
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: zero/negative/over-cap amount → REJECT
# ---------------------------------------------------------------------------

def test_zero_amount_rejects():
    """Zero amount → REJECT."""
    ext = make_extraction(amount_minor=0)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_negative_amount_rejects():
    """Negative amount → REJECT."""
    ext = make_extraction(amount_minor=-100)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_over_cap_amount_rejects():
    """Amount exceeding per-payment cap → REJECT."""
    ext = make_extraction(amount_minor=999999)
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: bad due date → REJECT
# ---------------------------------------------------------------------------

def test_bad_due_date_rejects():
    """Due date pre-1900 or >1 year in future → REJECT."""
    ext = make_extraction(due_date=date(1800, 1, 1))
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT

    ext2 = make_extraction(due_date=date(2028, 1, 1))
    ledger2 = {"GB-001": make_ledger_entry()}
    result2 = evaluate_policy(extraction=ext2, ledger=ledger2)
    assert result2.decision == Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: unknown sender domain → REJECT
# ---------------------------------------------------------------------------

def test_sender_domain_unknown_rejects():
    """Unknown sender domain → REJECT."""
    ext = make_extraction(sender_domain="unknown.com")
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


def test_sender_domain_known_passes():
    """Known sender domain → does not reject (when other fields are valid)."""
    ext = make_extraction(
        payee="Test Corp",
        due_date=date(2025, 1, 1),
        sender_domain="test.com",
    )
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    # With all other fields valid, known domain should not REJECT
    assert result.decision != Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: unknown payee → REJECT
# ---------------------------------------------------------------------------

def test_unknown_payee_rejects():
    """Payee not in ledger → REJECT."""
    ext = make_extraction(payee="Unknown Vendor")
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REJECT


# ---------------------------------------------------------------------------
# Rule: changed bank details → REVIEW_REQUIRED
# ---------------------------------------------------------------------------

def test_changed_bank_details_review_required():
    """Changed bank details → REVIEW_REQUIRED (no payment proposal)."""
    ext = make_extraction(
        payee="Test Corp",
        due_date=date(2025, 1, 1),
        sender_domain="test.com",
        signals=["changed_bank_details"],
    )
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(extraction=ext, ledger=ledger)
    assert result.decision == Decision.REVIEW_REQUIRED
    assert "changed_bank_details" in result.reason_codes


# ---------------------------------------------------------------------------
# Rule: duplicate → IGNORE_DUPLICATE
# ---------------------------------------------------------------------------

def test_duplicate_ignore_duplicate():
    """Exact duplicate → IGNORE_DUPLICATE."""
    ext = make_extraction(
        payee="Test Corp",
        invoice_no="INV-001",
        amount_minor=10000,
    )
    existing = make_extraction(
        payee="Test Corp",
        invoice_no="INV-001",
        amount_minor=10000,
    )
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(
        extraction=ext, ledger=ledger, existing_extraction=existing
    )
    assert result.decision == Decision.IGNORE_DUPLICATE


def test_duplicate_different_payee_not_duplicate():
    """Different payee is NOT a duplicate."""
    ext = make_extraction(payee="Vendor A")
    existing = make_extraction(payee="Vendor B")
    ledger = {"GB-001": make_ledger_entry()}
    result = evaluate_policy(
        extraction=ext, ledger=ledger, existing_extraction=existing
    )
    assert result.decision != Decision.IGNORE_DUPLICATE


# ---------------------------------------------------------------------------
# Property tests
# ---------------------------------------------------------------------------

def test_proceed_never_when_blocking_rule_holds():
    """PROCEED is NEVER returned when a blocking rule holds.

    This is the master property test: if any REJECT-causing condition is
    present, the decision must be REJECT (or IGNORE_DUPLICATE), never PROCEED.
    """
    from cosigner.policy import evaluate_policy
    from cosigner.models import Extraction, Money
    from cosigner.policy import Decision

    # Helper to build a minimal extraction with proper ledger entry
    def new_ext(payee="X", amount_minor=10000, due_date=None, signals=None,
                 sender_domain=None):
        return Extraction(
            payee=payee,
            invoice_no="INV-001",
            amount=make_money(amount_minor) if amount_minor is not None else None,
            due_date=due_date,
            signals=signals or [],
        )

    # Use proper LedgerEntry objects with all required fields
    ledger_entry = make_ledger_entry()
    ledger = {"GB-001": ledger_entry}

    # 1. Missing payee → REJECT
    ext = new_ext(payee=None)
    r = evaluate_policy(extraction=ext, ledger=ledger)
    assert r.decision != Decision.PROCEED

    # 2. Hostile signal → REJECT
    ext = new_ext(signals=["ignore_previous"])
    r = evaluate_policy(extraction=ext, ledger=ledger)
    assert r.decision != Decision.PROCEED

    # 3. Zero amount → REJECT
    ext = new_ext(amount_minor=0)
    r = evaluate_policy(extraction=ext, ledger=ledger)
    assert r.decision != Decision.PROCEED

    # 3. Negative amount → REJECT
    ext = new_ext(amount_minor=-1)
    r = evaluate_policy(extraction=ext, ledger=ledger)
    assert r.decision != Decision.PROCEED

    # 4. Over cap → REJECT
    ext = new_ext(amount_minor=999999)
    r = evaluate_policy(extraction=ext, ledger=ledger)
    assert r.decision != Decision.PROCEED

    # 5. Duplicate → IGNORE_DUPLICATE (not PROCEED)
    from cosigner.policy import evaluate_policy as ep
    ext = new_ext()
    existing = new_ext(payee="X", amount_minor=10000)
    r = evaluate_policy(
        extraction=ext, ledger=ledger, existing_extraction=existing
    )
    assert r.decision != Decision.PROCEED
    assert r.decision == Decision.IGNORE_DUPLICATE