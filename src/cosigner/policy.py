"""Pure policy: the most restrictive rule always wins. No side effects here."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from difflib import SequenceMatcher

from .config import Settings
from .extract import Extraction, Validation, normalise_domain
from .ledger import Ledger, Payee
from .models import Decision

HIGH_SEVERITY = {
    "CHANGED_BANK_DETAILS", "LOOKALIKE_DOMAIN", "CONFLICTING_DUPLICATE", "INACTIVE_PAYEE"
}


@dataclass(frozen=True)
class PolicyInput:
    extraction: Extraction
    validation: Validation
    ledger: Ledger
    prior_bills: tuple[dict, ...]
    settings: Settings
    spent_today_minor: int
    today: str


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    reasons: tuple[str, ...] = ()
    severity: str = "NORMAL"
    payee_id: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    destination_account: str | None = None
    note: str = ""
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def high(self) -> bool:
        return self.severity == "HIGH"


def edit_distance(left: str, right: str) -> int:
    """Small Levenshtein implementation for lookalike domain detection."""
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, start=1):
        current = [i]
        for j, b in enumerate(right, start=1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a != b)))
        previous = current
    return previous[-1]


def _domain_check(sender: str, ledger: Ledger) -> list[str]:
    raw = sender.strip().split("@")[-1].lower()
    allowed = {domain.lower() for domain in ledger.all_domains()}
    if not raw or not allowed:
        return ["UNKNOWN_SENDER_DOMAIN"]
    if raw in allowed:
        return []
    normalised = normalise_domain(sender)
    if normalised in {normalise_domain(domain) for domain in allowed}:
        return ["LOOKALIKE_DOMAIN"]
    if any(edit_distance(raw, domain) <= 2 for domain in allowed):
        return ["LOOKALIKE_DOMAIN"]
    if any(normalised == normalise_domain(domain) for domain in allowed):
        return ["LOOKALIKE_DOMAIN"]
    return ["UNKNOWN_SENDER_DOMAIN"]


def _duplicate_check(payee_id: str, values: dict[str, str], money, prior: tuple[dict, ...]) -> list[str]:
    invoice = values.get("invoice_no", "").strip()
    for bill in prior:
        same_key = str(bill.get("payee_id") or "") == payee_id and str(bill.get("invoice_no") or "") == invoice
        if not same_key:
            continue
        same_money = (
            money is not None
            and int(bill.get("amount") or 0) == money.amount
            and str(bill.get("currency") or "") == money.currency
        )
        if same_money:
            return ["DUPLICATE"]
        return ["CONFLICTING_DUPLICATE"]
    for bill in prior:
        if str(bill.get("payee_id") or "") != payee_id:
            continue
        old_invoice = str(bill.get("invoice_no") or "")
        if invoice and old_invoice != invoice:
            similarity = SequenceMatcher(None, invoice.lower(), old_invoice.lower()).ratio()
            if similarity >= 0.85 and money is not None and int(bill.get("amount") or 0) == money.amount:
                return ["NEAR_DUPLICATE"]
    return []


def decide(data: PolicyInput) -> PolicyResult:
    """Evaluate every guardrail; return the most restrictive decision."""
    rejects: list[str] = []
    reviews: list[str] = []
    ignores: list[str] = []
    values = data.extraction.values
    validation = data.validation
    money = validation.money
    settings = data.settings

    if validation.status == "IGNORE" and not values:
        # T2: no bill fields is not a duplicate; it is simply not a bill.
        return PolicyResult(
            Decision.IGNORED_NOT_A_BILL,
            reasons=("NO_BILL_FIELDS",),
            note=validation.note or "No labelled bill fields in visible text.",
            fields=dict(values),
        )

    if "AMOUNT_NOT_POSITIVE" in validation.issues:
        rejects.append("NON_POSITIVE_AMOUNT")
    if money is not None and money.amount > settings.per_payment_cap:
        rejects.append("OVER_PAYMENT_CAP")
    for issue in validation.issues:
        if issue not in {"AMOUNT_NOT_POSITIVE", "NO_BILL_FIELDS"}:
            reviews.append(issue)

    if money is None:
        reviews.append("UNVERIFIED_AMOUNT")
    if validation.due_iso:
        try:
            if date.fromisoformat(validation.due_iso) < date.fromisoformat(data.today):
                reviews.append("BAD_DUE_DATE")
        except ValueError:
            reviews.append("BAD_DUE_DATE")

    payee: Payee | None = data.ledger.by_name(values.get("payee", ""))
    if payee is None:
        reviews.append("UNKNOWN_PAYEE")
    elif not payee.active:
        reviews.append("INACTIVE_PAYEE")
    else:
        if money is not None and money.currency != payee.currency:
            reviews.append("CURRENCY_MISMATCH")
        if values.get("account_ref", "").strip() != payee.bank_account:
            reviews.append("CHANGED_BANK_DETAILS")
        if (
            money is not None
            and payee.min_minor is not None
            and money.amount < payee.min_minor
        ) or (
            money is not None
            and payee.max_minor is not None
            and money.amount > payee.max_minor
        ):
            reviews.append("UNEXPECTED_AMOUNT_RANGE")
        reviews.extend(_domain_check(values.get("sender_domain", ""), data.ledger))

    if payee is not None:
        for code in _duplicate_check(payee.payee_id, values, money, data.prior_bills):
            if code == "DUPLICATE":
                ignores.append(code)
            else:
                reviews.append(code)
    if money is not None and data.spent_today_minor + money.amount > settings.daily_cap:
        reviews.append("DAILY_CAP_EXCEEDED")

    reasons = tuple(dict.fromkeys(rejects + reviews + ignores))
    if rejects:
        decision = Decision.REJECT
    elif reviews:
        decision = Decision.REVIEW_REQUIRED
    elif ignores:
        decision = Decision.IGNORE_DUPLICATE
    elif validation.status == "IGNORE" or not values:
        decision = Decision.IGNORED_NOT_A_BILL
    else:
        decision = Decision.PROCEED
    severity = "HIGH" if set(reasons) & HIGH_SEVERITY else "NORMAL"
    return PolicyResult(
        decision=decision,
        reasons=reasons,
        severity=severity,
        payee_id=payee.payee_id if decision == Decision.PROCEED and payee else None,
        amount_minor=money.amount if decision == Decision.PROCEED and money else None,
        currency=money.currency if decision == Decision.PROCEED and money else None,
        destination_account=payee.bank_account if decision == Decision.PROCEED and payee else None,
        note=validation.note if decision == Decision.IGNORED_NOT_A_BILL else "",
        fields=dict(values),
    )
