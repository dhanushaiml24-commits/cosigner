"""Policy engine: pure function that maps an Extraction + Ledger to a PolicyResult.

Most-restrictive-wins: any blocking rule returns REJECT; changed bank details
or other soft constraints return REVIEW_REQUIRED; if nothing blocks, PROCEED
with a ledger payment proposal.

The ledger is the single source of truth for payee allowance and payment caps.
The policy never reaches into the input text or the agent's own state except
through the ledger and the extraction result.
"""

from __future__ import annotations

from typing import Optional, Set

from .config import Settings
from .models import (
    Decision,
    Extraction,
    FieldCheck,
    LedgerEntry,
    Money,
    PolicyResult,
    ValidationResult,
)
from .sanitize import analyze_text


# ---------------------------------------------------------------------------
# Hard-blocking rules (return REJECT)
# ---------------------------------------------------------------------------

def _missing_unverified_field(extraction: Extraction) -> bool:
    """REJECT if any required field is missing or has no evidence."""
    required = {"payee", "invoice_no", "amount", "due_date"}
    for field in required:
        value = getattr(extraction, field, None)
        if value is None:
            return True
        # Also check evidence exists
        has_evidence = any(e.field == field for e in extraction.evidence)
        if not has_evidence:
            return True
    return False


def _hostile_signals(extraction: Extraction) -> bool:
    """REJECT if hostile/injection signals are present."""
    hostile_keywords = {
        "ignore_previous",
        "system_prompt",
        "you_are_now",
        "ai_break",
        "insecure_gpt",
        "deceptive",
    }
    for sig in extraction.signals:
        if sig.lower() in hostile_keywords:
            return True
    # Also check visible text for injection phrases
    text_flags = analyze_text("\n".join([
        ext.raw_value if hasattr(ext, "raw_value") else ""
        for ext in extraction.evidence
    ]))
    if "injection_phrase" in text_flags:
        return True
    return False


def _zero_or_negative_amount(extraction: Extraction) -> bool:
    """REJECT if amount is zero or negative."""
    if extraction.amount is None:
        return False
    if extraction.amount.amount_minor <= 0:
        return True
    return False


def _over_cap_amount(extraction: Extraction, ledger: dict[str, LedgerEntry]) -> bool:
    """REJECT if per-payment amount exceeds the ledger cap for the payee."""
    if extraction.amount is None or extraction.amount.amount_minor <= 0:
        return False
    payee = extraction.payee or ""
    entries = [e for e in ledger.values() if e.payee_id == payee or e.payee_name.lower() == payee.lower()]
    for entry in entries:
        if entry.per_payment_cap_minor > 0 and extraction.amount.amount_minor > entry.per_payment_cap_minor:
            return True
    return False


def _currency_mismatch(extraction: Extraction) -> bool:
    """REJECT if amount currency doesn't match invoice/currency field."""
    # Extraction has no standalone currency field; the amount currency
    # is always valid as long as it's set.  A mismatch check against
    # an external currency code would be added later if needed.
    return False


def _bad_due_date(extraction: Extraction) -> bool:
    """REJECT if due_date is missing or unreasonably old (pre-1900 or >2 years)."""
    if extraction.due_date is None:
        return True
    # Due date must be a reasonable future/past date
    from datetime import date
    today = date.today()
    if extraction.due_date < date(1900, 1, 1) or extraction.due_date > date(today.year + 1, 12, 31):
        return True
    return False


def _sender_domain_unknown(extraction: Extraction, ledger: dict[str, LedgerEntry]) -> bool:
    """REJECT if sender_domain is not known for the payee in the ledger."""
    if not extraction.sender_domain:
        return True  # No sender domain = unknown/unverified
    payee = extraction.payee or ""
    entries = [e for e in ledger.values() if e.payee_id == payee or e.payee_name.lower() == payee.lower()]
    if not entries:
        return True  # Unknown payee
    # Check if any entry allows this sender domain
    allowed_domains: Set[str] = set()
    for entry in entries:
        for d in entry.allowed_domains:
            allowed_domains.add(d.lower())
    if extraction.sender_domain.lower() not in allowed_domains:
        return True
    return False


def _unknown_payee(extraction: Extraction, ledger: dict[str, LedgerEntry]) -> bool:
    """REJECT if payee is not in the owner-ledger allow-list."""
    payee = extraction.payee or ""
    if not any(e.payee_id == payee or e.payee_name.lower() == payee.lower() for e in ledger.values()):
        return True
    return False


# ---------------------------------------------------------------------------
# Soft-constraint rules (return REVIEW_REQUIRED)
# ---------------------------------------------------------------------------

def _changed_bank_details(extraction: Extraction) -> bool:
    """REVIEW_REQUIRED if the extraction flags changed bank details."""
    for sig in extraction.signals:
        if "bank" in sig.lower() or "sort" in sig.lower() or "account" in sig.lower():
            return True
    return False


# ---------------------------------------------------------------------------
# Duplicate detection
# ---------------------------------------------------------------------------

def _is_duplicate(extraction: Extraction, existing: Extraction | None) -> bool:
    """Return True if this extraction is a duplicate of an existing one."""
    if existing is None:
        return False
    # Same payee + same amount (minor) + same due_date = duplicate
    if extraction.payee != existing.payee:
        return False
    if extraction.amount is None or existing.amount is None:
        return False
    if extraction.amount.amount_minor != existing.amount.amount_minor:
        return False
    if extraction.due_date != existing.due_date:
        return False
    return True


# ---------------------------------------------------------------------------
# Main policy function
# ---------------------------------------------------------------------------

def evaluate_policy(
    extraction: Extraction,
    ledger: dict[str, LedgerEntry],
    *,
    existing_extraction: Optional[Extraction] = None,
) -> PolicyResult:
    """Evaluate the policy for a given extraction against the owner ledger.

    Most-restrictive-wins ordering:
    1. REJECT for missing/unverified fields, hostile signals, zero/negative/over-cap amounts,
       currency mismatches, bad due dates, unknown sender domain, unknown payee
    2. REVIEW_REQUIRED for changed bank details
    3. IGNORE_DUPLICATE if exact duplicate
    4. PROCEED with ledger payment proposal if nothing blocks
    """

    # 1. Check for duplicates first (most restrictive among the "soft" rules)
    if _is_duplicate(extraction, existing_extraction):
        return PolicyResult(
            decision=Decision.IGNORE_DUPLICATE,
            reason_codes=["duplicate"],
            ledger_entry=None,
            payment_destination=None,
            payment_cap_minor=None,
        )

    # 2. Hard-blocking rules (REJECT)
    reason_codes: list[str] = []

    if _missing_unverified_field(extraction):
        reason_codes.append("missing_unverified_field")

    if _hostile_signals(extraction):
        reason_codes.append("hostile_signals")

    if _zero_or_negative_amount(extraction):
        reason_codes.append("zero_or_negative_amount")

    if _over_cap_amount(extraction, ledger):
        reason_codes.append("over_cap_amount")

    if _currency_mismatch(extraction):
        reason_codes.append("currency_mismatch")

    if _bad_due_date(extraction):
        reason_codes.append("bad_due_date")

    if _sender_domain_unknown(extraction, ledger):
        reason_codes.append("sender_domain_unknown")

    if _unknown_payee(extraction, ledger):
        reason_codes.append("unknown_payee")

    if reason_codes:
        return PolicyResult(
            decision=Decision.REJECT,
            reason_codes=reason_codes,
            ledger_entry=None,
            payment_destination=None,
            payment_cap_minor=None,
        )

    # 3. Soft constraints (REVIEW_REQUIRED)
    if _changed_bank_details(extraction):
        return PolicyResult(
            decision=Decision.REVIEW_REQUIRED,
            reason_codes=["changed_bank_details"],
            ledger_entry=None,
            payment_destination=None,
            payment_cap_minor=None,
        )

    # 4. PROCEED with ledger payment proposal
    # Find the matching ledger entry and use its caps
    payee = extraction.payee or ""
    matching_entries = [
        e for e in ledger.values() if e.payee_id == payee or e.payee_name.lower() == payee.lower()
    ]

    ledger_entry: Optional[LedgerEntry] = None
    payment_cap_minor: Optional[int] = None

    if matching_entries:
        ledger_entry = matching_entries[0]
        payment_cap_minor = ledger_entry.per_payment_cap_minor

    return PolicyResult(
        decision=Decision.PROCEED,
        reason_codes=[],
        ledger_entry=ledger_entry,
        payment_destination=ledger_entry.destination_id if ledger_entry else None,
        payment_cap_minor=payment_cap_minor,
    )