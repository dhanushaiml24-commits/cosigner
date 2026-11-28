"""Evidence-backed validation and rules/LLM cross-checks.

Validation never trusts a field just because a model or regex produced it.  The
value must be visible, backed by an evidence span, and free of conflicts.  Any
doubt produces REVIEW_REQUIRED rather than a guess.
"""

from __future__ import annotations

import re

from .extract.rules import parse_amount_text
from .models import (
    Decision,
    DocumentKind,
    Extraction,
    ExtractionMode,
    FieldCheck,
    IngestResult,
    ValidationResult,
)

BLOCKING_SIGNALS = {
    "conflicting_payee",
    "conflicting_invoice",
    "conflicting_account",
    "conflicting_amounts",
    "conflicting_dates",
    "currency_conflict",
    "ambiguous_amount",
    "ambiguous_date",
    "bad_date",
    "too_many_decimals",
    "non_ascii_digits",
    "missing_amount",
    "amount_raw_not_visible",
    "invalid_evidence_span",
}
BLOCKING_HIDDEN = {
    "hidden_content",
    "hidden_instruction",
    "quoted_text",
    "zero_width_or_bidi",
    "non_ascii_digits",
    "mixed_scripts",
    "alt_part_mismatch",
    "filename_suspicious",
    "csv_formula_injection",
    "html_comment",
}
UNSAFE_FLAGS = {"zero_width_or_bidi", "non_ascii_digits", "mixed_scripts"}
HARD_RULES_SIGNALS = {
    "conflicting_payee",
    "conflicting_invoice",
    "conflicting_account",
    "conflicting_amounts",
    "conflicting_dates",
    "currency_conflict",
    "ambiguous_amount",
    "ambiguous_date",
    "bad_date",
    "too_many_decimals",
}


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _norm_text(value: str | None) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", value).strip().casefold()


def _norm_id(value: str | None) -> str:
    if value is None:
        return ""
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _norm_domain(value: str | None) -> str:
    return (value or "").strip().lower()


def _evidence_for(extraction: Extraction, field: str) -> list:
    return [item for item in extraction.evidence if item.field == field]


def _evidence_spans_ok(extraction: Extraction, visible_text: str) -> bool:
    for item in extraction.evidence:
        if item.start < 0 or item.end <= item.start or item.end > len(visible_text):
            return False
        span = visible_text[item.start : item.end]
        if not item.raw_value.strip():
            return False
        if item.raw_value.casefold() not in span.casefold():
            return False
    return True


def _field_has_evidence(extraction: Extraction, field: str) -> bool:
    return bool(_evidence_for(extraction, field))


def _visible(value: str | None, visible_text: str) -> bool:
    return bool(value) and value.casefold() in visible_text.casefold()


def _currency_evidence_matches(extraction: Extraction, currency: str) -> bool:
    for item in _evidence_for(extraction, "currency"):
        parsed = parse_amount_text(item.raw_value, currency_hint=currency)
        if parsed.currency == currency:
            return True
    return False


def _check(
    field: str,
    ok: bool,
    reason: str | None = None,
    *,
    observed: str | None = None,
    expected: str | None = None,
) -> FieldCheck:
    return FieldCheck(
        field=field,
        ok=ok,
        reason=reason,
        observed=observed,
        expected=expected,
    )


def _compare(
    field: str,
    rules_value: object,
    llm_value: object,
    disagreements: list[str],
) -> None:
    if rules_value in (None, "") or llm_value in (None, ""):
        return
    if rules_value != llm_value:
        disagreements.append(field)


def validate_extraction(
    ingest: IngestResult,
    rules: Extraction | None,
    llm: Extraction | None,
    chosen: Extraction | None,
    mode: ExtractionMode,
    *,
    llm_error: str | None = None,
) -> ValidationResult:
    text = ingest.visible_text
    hidden_content = [
        flag for flag in ingest.hidden_flags if flag in BLOCKING_HIDDEN
    ]
    unsafe_characters = [
        flag for flag in ingest.hidden_flags if flag in UNSAFE_FLAGS
    ]

    if chosen is None:
        reason = llm_error or "no_extraction"
        return ValidationResult(
            ok=False,
            field_checks=[_check("extraction", False, reason)],
            conflicts=_dedupe([reason] + hidden_content + unsafe_characters),
            hidden_content=hidden_content,
            unsafe_characters=unsafe_characters,
            decision_hint=Decision.REVIEW_REQUIRED,
        )

    hard_rules_signals = (
        [signal for signal in rules.signals if signal in HARD_RULES_SIGNALS]
        if rules is not None and mode is not ExtractionMode.RULES_ONLY
        else []
    )
    signals = _dedupe(list(chosen.signals) + hard_rules_signals)
    conflicts = [
        signal
        for signal in signals
        if signal in BLOCKING_SIGNALS or signal.startswith("injection:")
    ]
    conflicts.extend(hidden_content)
    conflicts.extend(unsafe_characters)

    field_checks: list[FieldCheck] = []
    evidence_ok = _evidence_spans_ok(chosen, text)
    if not evidence_ok:
        conflicts.append("invalid_evidence_span")

    payee_ok = (
        chosen.payee is not None
        and _visible(chosen.payee, text)
        and _field_has_evidence(chosen, "payee")
    )
    field_checks.append(
        _check(
            "payee",
            payee_ok,
            None if payee_ok else "missing_or_unbacked_payee",
            observed="present" if chosen.payee else "missing",
            expected="visible and evidenced",
        )
    )

    invoice_required = chosen.document_kind is DocumentKind.BILL
    invoice_present = chosen.invoice_no is not None
    invoice_ok = (
        (
            invoice_present
            and _visible(chosen.invoice_no, text)
            and _field_has_evidence(chosen, "invoice_no")
        )
        if invoice_present
        else not invoice_required
    )
    field_checks.append(
        _check(
            "invoice_no",
            invoice_ok,
            None if invoice_ok else "missing_or_unbacked_invoice",
            observed="present" if invoice_present else "missing",
            expected="present for bills",
        )
    )

    account_present = chosen.account_ref is not None
    account_ok = (
        (
            _visible(chosen.account_ref, text)
            and _field_has_evidence(chosen, "account")
        )
        if account_present
        else True
    )
    field_checks.append(
        _check(
            "account",
            account_ok,
            None if account_ok else "unbacked_account",
            observed="present" if account_present else "missing",
            expected="optional, but evidenced when present",
        )
    )

    amount = chosen.amount
    amount_ok = (
        amount is not None
        and amount.amount_minor > 0
        and _field_has_evidence(chosen, "amount")
    )
    field_checks.append(
        _check(
            "amount",
            amount_ok,
            None
            if amount_ok
            else (
                "amount_not_positive"
                if amount is not None
                else "missing_or_unbacked_amount"
            ),
            observed=str(amount.amount_minor) if amount is not None else "missing",
            expected="positive integer minor units",
        )
    )

    currency_ok = (
        amount is not None
        and _field_has_evidence(chosen, "currency")
        and _currency_evidence_matches(chosen, amount.currency)
    )
    field_checks.append(
        _check(
            "currency",
            currency_ok,
            None if currency_ok else "missing_or_mismatched_currency",
            observed=amount.currency if amount is not None else "missing",
            expected="matches amount and evidence",
        )
    )

    date_required = chosen.document_kind in {DocumentKind.BILL, DocumentKind.RENEWAL}
    date_present = chosen.due_date is not None
    date_ok = (
        (date_present and _field_has_evidence(chosen, "due_date"))
        if date_present
        else not date_required
    )
    field_checks.append(
        _check(
            "due_date",
            date_ok,
            None if date_ok else "missing_or_unbacked_due_date",
            observed=chosen.due_date.isoformat() if chosen.due_date else "missing",
            expected="present for bills and renewals",
        )
    )

    if ingest.sender_domain:
        domain_ok = (
            _norm_domain(chosen.sender_domain) == _norm_domain(ingest.sender_domain)
            and _field_has_evidence(chosen, "sender_domain")
        )
        field_checks.append(
            _check(
                "sender_domain",
                domain_ok,
                None if domain_ok else "sender_domain_mismatch",
                observed=_norm_domain(chosen.sender_domain) or "missing",
                expected=_norm_domain(ingest.sender_domain),
            )
        )
    else:
        field_checks.append(_check("sender_domain", True, "not_applicable"))

    if chosen.amount_raw and chosen.amount_raw not in text:
        conflicts.append("amount_raw_not_visible")

    disagreements: list[str] = []
    if rules is not None and llm is not None:
        _compare("payee", _norm_text(rules.payee), _norm_text(llm.payee), disagreements)
        _compare(
            "invoice_no",
            _norm_id(rules.invoice_no),
            _norm_id(llm.invoice_no),
            disagreements,
        )
        _compare(
            "account",
            _norm_id(rules.account_ref),
            _norm_id(llm.account_ref),
            disagreements,
        )
        _compare(
            "amount",
            (rules.amount.amount_minor, rules.amount.currency) if rules.amount else None,
            (llm.amount.amount_minor, llm.amount.currency) if llm.amount else None,
            disagreements,
        )
        _compare("due_date", rules.due_date, llm.due_date, disagreements)
        _compare(
            "sender_domain",
            _norm_domain(rules.sender_domain),
            _norm_domain(llm.sender_domain),
            disagreements,
        )

    conflicts = _dedupe(conflicts)
    ok = (
        all(check.ok for check in field_checks)
        and not conflicts
        and not disagreements
        and not hidden_content
        and not unsafe_characters
    )
    return ValidationResult(
        ok=ok,
        field_checks=field_checks,
        conflicts=conflicts,
        disagreements=_dedupe(disagreements),
        hidden_content=hidden_content,
        unsafe_characters=unsafe_characters,
        decision_hint=Decision.PROCEED if ok else Decision.REVIEW_REQUIRED,
    )
