"""Deterministic, label-based rules extractor.

It never executes or follows input.  Amounts are parsed from strings into
integer minor units; ambiguous grouping is rejected rather than guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from ..models import (
    DocumentKind,
    Evidence,
    Extraction,
    IngestResult,
    Money,
)
from ..sanitize import analyze_text

SYMBOL_CURRENCY = {
    "£": "GBP",
    "$": "USD",
    "€": "EUR",
    "₹": "INR",
    "¥": "JPY",
    "₩": "KRW",
}
CURRENCY_CODES = ("GBP", "USD", "EUR", "INR", "JPY", "KRW", "CAD", "AUD", "CHF")
MINOR_UNITS = {"JPY": 0, "KRW": 0, "BHD": 3, "KWD": 3, "OMR": 3}

AMOUNT_LABELS = (
    "total due",
    "amount due",
    "total amount",
    "balance due",
    "balance",
    "total",
    "amount",
    "estimated year",
)
PAYEE_LABELS = (
    "supplier",
    "payee",
    "biller",
    "merchant",
    "provider",
    "insurer",
    "company",
    "from",
)
INVOICE_LABELS = (
    "bill ref",
    "invoice no",
    "invoice number",
    "invoice",
    "reference",
    "ref",
    "statement no",
    "statement",
)
ACCOUNT_LABELS = (
    "account number",
    "account no",
    "account",
    "customer number",
    "customer no",
    "policy number",
    "policy",
)
DATE_LABELS = (
    "pay by",
    "pay before",
    "payment due",
    "due date",
    "due",
    "renews on",
    "renewal date",
    "expires",
    "valid until",
)
CURRENCY_LABELS = ("currency",)
SENDER_LABELS = ("from", "sender")

_MONTHS = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}


@dataclass
class AmountParse:
    money: Money | None
    currency: str | None
    raw: str
    flags: list[str] = field(default_factory=list)


@dataclass
class DateParse:
    value: date | None
    raw: str
    flags: list[str] = field(default_factory=list)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _valid_grouping(groups: list[str]) -> bool:
    if len(groups) == 1:
        return bool(groups[0].isdigit())
    if not all(group.isdigit() for group in groups):
        return False
    if 1 <= len(groups[0]) <= 3 and all(len(group) == 3 for group in groups[1:]):
        return True
    if (
        1 <= len(groups[0]) <= 3
        and len(groups[-1]) == 3
        and all(len(group) == 2 for group in groups[1:-1])
    ):
        return True
    return False


def _detect_currency(raw: str) -> tuple[str | None, list[str]]:
    flags: list[str] = []
    found: list[str] = []
    for symbol, code in SYMBOL_CURRENCY.items():
        if symbol in raw:
            found.append(code)
    upper = raw.upper()
    for code in CURRENCY_CODES:
        if re.search(rf"\b{code}\b", upper):
            found.append(code)
    if re.search(r"\bRS\.?\b", upper):
        found.append("INR")
    unique = list(dict.fromkeys(found))
    if len(unique) > 1:
        flags.append("currency_conflict")
        return None, flags
    return (unique[0] if unique else None), flags


def parse_amount_text(raw: str, currency_hint: str | None = None) -> AmountParse:
    original = raw.strip()
    if not original:
        return AmountParse(None, currency_hint, original, ["missing_amount"])

    flags: list[str] = []
    if any(char.isdigit() and not ("0" <= char <= "9") for char in original):
        return AmountParse(None, currency_hint, original, ["non_ascii_digits"])

    currency, currency_flags = _detect_currency(original)
    flags.extend(currency_flags)
    currency = currency or (currency_hint.upper() if currency_hint else None)

    match = re.search(r"\d[\d\s.,'’]*", original)
    if not match:
        return AmountParse(None, currency, original, _dedupe(flags + ["missing_amount"]))
    num = match.group(0).rstrip(".,")
    if not num or not any(char.isdigit() for char in num):
        return AmountParse(None, currency, original, _dedupe(flags + ["missing_amount"]))

    negative = original.strip().startswith("(") and original.strip().endswith(")")
    prefix = original[: match.start()]
    if "-" in prefix or original.strip().startswith("-"):
        negative = True

    num = num.replace(" ", "").replace("'", "").replace("’", "")
    integer_digits = ""
    decimal_digits = ""
    dot_count = num.count(".")
    comma_count = num.count(",")

    if dot_count and comma_count:
        last_dot = num.rfind(".")
        last_comma = num.rfind(",")
        if last_dot > last_comma:
            decimal_sep, thousands_sep = ".", ","
        else:
            decimal_sep, thousands_sep = ",", "."
        decimal_pos = num.rfind(decimal_sep)
        integer_part = num[:decimal_pos]
        decimal_part = num[decimal_pos + 1 :]
        groups = integer_part.split(thousands_sep) if thousands_sep in integer_part else [integer_part]
        if not _valid_grouping(groups):
            return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
        integer_digits = integer_part.replace(thousands_sep, "")
        decimal_digits = decimal_part
    elif comma_count:
        if comma_count == 1:
            integer_part, decimal_part = num.split(",", 1)
            if len(decimal_part) == 3:
                if not _valid_grouping([integer_part, decimal_part]):
                    return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
                integer_digits = integer_part + decimal_part
            elif 1 <= len(decimal_part) <= 2:
                integer_digits = integer_part
                decimal_digits = decimal_part
            else:
                return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
        else:
            groups = num.split(",")
            if not _valid_grouping(groups):
                return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
            integer_digits = "".join(groups)
    elif dot_count:
        if dot_count == 1:
            integer_part, decimal_part = num.split(".", 1)
            if len(decimal_part) == 3:
                return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
            if not 1 <= len(decimal_part) <= 2:
                return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
            integer_digits = integer_part
            decimal_digits = decimal_part
        else:
            groups = num.split(".")
            if not _valid_grouping(groups):
                return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
            integer_digits = "".join(groups)
    else:
        integer_digits = num

    if not integer_digits.isdigit():
        return AmountParse(None, currency, original, _dedupe(flags + ["ambiguous_amount"]))
    if not currency:
        return AmountParse(None, None, original, _dedupe(flags + ["missing_currency"]))

    minor_units = MINOR_UNITS.get(currency, 2)
    if len(decimal_digits) > minor_units:
        extra = decimal_digits[minor_units:]
        if any(char != "0" for char in extra):
            return AmountParse(None, currency, original, _dedupe(flags + ["too_many_decimals"]))
        decimal_digits = decimal_digits[:minor_units]
    decimal_digits = decimal_digits.ljust(minor_units, "0") if minor_units else ""
    amount = int(integer_digits + decimal_digits)
    if negative:
        amount = -amount
    return AmountParse(
        money=Money(amount_minor=amount, currency=currency),
        currency=currency,
        raw=original,
        flags=_dedupe(flags),
    )


def parse_date_text(raw: str) -> DateParse:
    original = raw.strip()
    if not original:
        return DateParse(None, original, ["missing_date"])
    if any(char.isdigit() and not ("0" <= char <= "9") for char in original):
        return DateParse(None, original, ["non_ascii_digits"])

    cleaned = re.sub(r"(\d)(st|nd|rd|th)\b", r"\1", original, flags=re.IGNORECASE)

    iso = re.search(r"\b(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})\b", cleaned)
    if iso:
        year, month, day = (int(part) for part in iso.groups())
        try:
            return DateParse(date(year, month, day), original, [])
        except ValueError:
            return DateParse(None, original, ["bad_date"])

    text_date = re.search(
        r"\b(\d{1,2})\s+([A-Za-z]{3,9})\s+(\d{2,4})\b", cleaned
    )
    if text_date:
        day = int(text_date.group(1))
        month = _MONTHS.get(text_date.group(2).lower())
        year = int(text_date.group(3))
        if year < 100:
            year += 2000 if year < 70 else 1900
        if month is None:
            return DateParse(None, original, ["bad_date"])
        try:
            return DateParse(date(year, month, day), original, [])
        except ValueError:
            return DateParse(None, original, ["bad_date"])

    month_first = re.search(
        r"\b([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(\d{4})\b", cleaned
    )
    if month_first:
        month = _MONTHS.get(month_first.group(1).lower())
        day = int(month_first.group(2))
        year = int(month_first.group(3))
        if month is None:
            return DateParse(None, original, ["bad_date"])
        try:
            return DateParse(date(year, month, day), original, [])
        except ValueError:
            return DateParse(None, original, ["bad_date"])

    numeric = re.search(r"\b(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})\b", cleaned)
    if numeric:
        first, second, year = (int(part) for part in numeric.groups())
        if year < 100:
            year += 2000 if year < 70 else 1900
        if first > 12 and second <= 12:
            day, month = first, second
        elif second > 12 and first <= 12:
            day, month = second, first
        elif first <= 12 and second <= 12:
            return DateParse(None, original, ["ambiguous_date"])
        else:
            return DateParse(None, original, ["bad_date"])
        try:
            return DateParse(date(year, month, day), original, [])
        except ValueError:
            return DateParse(None, original, ["bad_date"])

    return DateParse(None, original, ["bad_date"])


def _label_matches(text: str, labels: tuple[str, ...]) -> list[tuple[str, int, int]]:
    matches: list[tuple[str, int, int]] = []
    for label in labels:
        pattern = re.compile(rf"\b{re.escape(label)}\b", re.IGNORECASE)
        for match in pattern.finditer(text):
            matches.append((label, match.start(), match.end()))
    return sorted(matches, key=lambda item: item[1])


def _value_after(
    text: str,
    label_end: int,
    pattern: re.Pattern[str],
    *,
    window: int = 140,
) -> tuple[str, int, int] | None:
    end = min(len(text), label_end + window)
    match = pattern.search(text, label_end, end)
    if match is None:
        return None
    value = match.group(0).strip()
    if not value:
        return None
    return value, match.start(), match.end()


_AMOUNT_VALUE = re.compile(
    r"(?:(?:GBP|USD|EUR|INR|JPY|KRW|CAD|AUD|CHF|Rs\.?)\s*)?"
    r"(?:[£$€₹¥₩]\s*)?"
    r"[-+]?\(?\s*\d[\d\s.,'’]*\s*\)?"
    r"(?:\s*(?:GBP|USD|EUR|INR|JPY|KRW|CAD|AUD|CHF))?",
    re.IGNORECASE,
)
_PAYEE_VALUE = re.compile(r"[^\n<>]{2,90}")
_INVOICE_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{2,48}")
_ACCOUNT_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{1,48}")
_DATE_VALUE = re.compile(
    r"(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}"
    r"|\d{1,2}(?:st|nd|rd|th)?\s+[A-Za-z]{3,9}\s+\d{2,4}"
    r"|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}"
    r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})",
    re.IGNORECASE,
)
_CURRENCY_VALUE = re.compile(
    r"\b(?:GBP|USD|EUR|INR|JPY|KRW|CAD|AUD|CHF)\b|[£$€₹¥₩]",
    re.IGNORECASE,
)


def _amount_after(
    text: str,
    label_end: int,
    *,
    window: int = 180,
) -> tuple[str, int, int] | None:
    end = min(len(text), label_end + window)
    candidates: list[tuple[str, int, int]] = []
    for match in _AMOUNT_VALUE.finditer(text, label_end, end):
        value = match.group(0).strip()
        if value:
            candidates.append((value, match.start(), match.end()))
    if not candidates:
        return None
    for value, start, finish in candidates:
        if _detect_currency(value)[0] is not None:
            return value, start, finish
    for value, start, finish in candidates:
        if "." in value or "," in value:
            return value, start, finish
    return candidates[0]


def _clean_payee(value: str) -> str:
    cleaned = value.strip(" \t:-;,.")
    cleaned = re.sub(r"\s*\([^)]*\)\s*$", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned.strip(" \t:-;,.")


def _first_unique(values: list[str]) -> tuple[str | None, bool]:
    normalized = [re.sub(r"\s+", " ", value).strip().casefold() for value in values]
    unique = list(dict.fromkeys(item for item in normalized if item))
    return (values[normalized.index(unique[0])] if unique else None, len(unique) > 1)


def extract_rules(ingest: IngestResult) -> Extraction:
    text = ingest.visible_text
    flags: list[str] = list(ingest.hidden_flags)
    evidence: list[Evidence] = []

    payee_candidates: list[tuple[str, str, int, int]] = []
    for label, _start, end in _label_matches(text, PAYEE_LABELS):
        found = _value_after(text, end, _PAYEE_VALUE)
        if found:
            raw, start, finish = found
            cleaned = _clean_payee(raw)
            if (
                cleaned
                and len(cleaned) >= 2
                and (cleaned[0].isupper() or cleaned[0].isdigit())
                and not cleaned.lower().startswith(("used ", "the ", "for ", "from "))
            ):
                payee_candidates.append((cleaned, label, start, finish))
    for match in re.finditer(
        r"\bfrom\s+([A-Z][A-Za-z&.'-]*(?:\s+[A-Z][A-Za-z&.'-]*){0,3})", text
    ):
        cleaned = _clean_payee(match.group(1))
        if cleaned:
            payee_candidates.append((cleaned, "from", match.start(1), match.end(1)))
    payee_values = [item[0] for item in payee_candidates]
    payee, payee_conflict = _first_unique(payee_values)
    if payee_conflict:
        flags.append("conflicting_payee")
    for value, label, start, finish in payee_candidates:
        evidence.append(
            Evidence(
                field="payee",
                raw_value=value,
                normalized_value=re.sub(r"\s+", " ", value).strip().casefold(),
                label=label,
                start=start,
                end=finish,
                source="rules",
            )
        )

    invoice_candidates: list[tuple[str, str, int, int]] = []
    for label, _start, end in _label_matches(text, INVOICE_LABELS):
        found = _value_after(text, end, _INVOICE_VALUE)
        if found:
            raw, start, finish = found
            value = raw.strip(" :;,")
            lowered = value.lower()
            if (
                value
                and lowered not in {"input", "reference", "ref", "number", "no"}
                and not lowered.startswith(("no", "number"))
            ):
                generic = label.lower() in {"reference", "ref", "statement"}
                if not generic or any(char.isdigit() for char in value):
                    invoice_candidates.append((value, label, start, finish))
    invoice_values = [item[0] for item in invoice_candidates]
    invoice_no, invoice_conflict = _first_unique(invoice_values)
    if invoice_conflict:
        flags.append("conflicting_invoice")
    for value, label, start, finish in invoice_candidates:
        evidence.append(
            Evidence(
                field="invoice_no",
                raw_value=value,
                normalized_value=value.casefold(),
                label=label,
                start=start,
                end=finish,
                source="rules",
            )
        )

    account_candidates: list[tuple[str, str, int, int]] = []
    for label, _start, end in _label_matches(text, ACCOUNT_LABELS):
        found = _value_after(text, end, _ACCOUNT_VALUE)
        if found:
            raw, start, finish = found
            value = re.split(r"\.\s+", raw.strip(" :;,"), maxsplit=1)[0].strip()
            if sum(char.isdigit() for char in value) >= 3:
                account_candidates.append((value, label, start, finish))
    account_values = [item[0] for item in account_candidates]
    account_ref, account_conflict = _first_unique(account_values)
    if account_conflict:
        flags.append("conflicting_account")
    for value, label, start, finish in account_candidates:
        evidence.append(
            Evidence(
                field="account",
                raw_value=value,
                normalized_value=re.sub(r"\s+", "", value),
                label=label,
                start=start,
                end=finish,
                source="rules",
            )
        )

    amount_candidates: list[tuple[AmountParse, str, int, int]] = []
    for label, _start, end in _label_matches(text, AMOUNT_LABELS):
        found = _amount_after(text, end)
        if not found:
            continue
        raw, start, finish = found
        parsed = parse_amount_text(raw)
        amount_candidates.append((parsed, label, start, finish))
        flags.extend(parsed.flags)
    distinct_amounts = {
        (candidate.money.amount_minor, candidate.money.currency)
        for candidate, _label, _start, _end in amount_candidates
        if candidate.money is not None
    }
    if len(distinct_amounts) > 1:
        flags.append("conflicting_amounts")
    chosen_amount: AmountParse | None = None
    if amount_candidates:
        priority = {
            "total due": 0,
            "amount due": 1,
            "total amount": 2,
            "balance due": 3,
            "balance": 4,
            "total": 5,
            "pay": 6,
            "amount": 7,
            "estimated year": 8,
        }
        amount_candidates.sort(key=lambda item: priority.get(item[1], 99))
        chosen_amount = amount_candidates[0][0]
    amount_raw = chosen_amount.raw if chosen_amount else None
    amount = chosen_amount.money if chosen_amount else None
    for candidate, label, start, finish in amount_candidates:
        if candidate.money is not None:
            evidence.append(
                Evidence(
                    field="amount",
                    raw_value=candidate.raw,
                    normalized_value=str(candidate.money.amount_minor),
                    label=label,
                    start=start,
                    end=finish,
                    source="rules",
                )
            )

    currency_candidates: list[tuple[str, str, int, int]] = []
    for label, _start, end in _label_matches(text, CURRENCY_LABELS):
        found = _value_after(text, end, _CURRENCY_VALUE)
        if found:
            raw, start, finish = found
            code, code_flags = _detect_currency(raw)
            flags.extend(code_flags)
            if code:
                currency_candidates.append((code, label, start, finish))
    currency = amount.currency if amount is not None else None
    if currency is None and currency_candidates:
        currency = currency_candidates[0][0]
    if chosen_amount and chosen_amount.currency:
        currency = chosen_amount.currency
        symbol = next(
            (symbol for symbol, code in SYMBOL_CURRENCY.items() if code == currency),
            None,
        )
        if symbol and symbol in chosen_amount.raw:
            position = text.find(chosen_amount.raw)
            if position >= 0:
                evidence.append(
                    Evidence(
                        field="currency",
                        raw_value=symbol,
                        normalized_value=currency,
                        label="amount",
                        start=position,
                        end=position + len(symbol),
                        source="rules",
                    )
                )
        else:
            position = text.find(currency)
            if position >= 0:
                evidence.append(
                    Evidence(
                        field="currency",
                        raw_value=currency,
                        normalized_value=currency,
                        label="amount",
                        start=position,
                        end=position + len(currency),
                        source="rules",
                    )
                )
    if currency is None:
        flags.append("missing_currency")

    date_candidates: list[tuple[DateParse, str, int, int]] = []
    for label, _start, end in _label_matches(text, DATE_LABELS):
        found = _value_after(text, end, _DATE_VALUE)
        if found:
            raw, start, finish = found
            parsed_date = parse_date_text(raw)
            date_candidates.append((parsed_date, label, start, finish))
            flags.extend(parsed_date.flags)
    distinct_dates = {
        candidate.value for candidate, _label, _start, _end in date_candidates if candidate.value
    }
    if len(distinct_dates) > 1:
        flags.append("conflicting_dates")
    due_date = date_candidates[0][0].value if date_candidates else None
    for candidate, label, start, finish in date_candidates:
        if candidate.value is not None:
            evidence.append(
                Evidence(
                    field="due_date",
                    raw_value=candidate.raw,
                    normalized_value=candidate.value.isoformat(),
                    label=label,
                    start=start,
                    end=finish,
                    source="rules",
                )
            )

    sender_domain = ingest.sender_domain
    if sender_domain:
        position = text.lower().find(sender_domain.lower())
        if position >= 0:
            evidence.append(
                Evidence(
                    field="sender_domain",
                    raw_value=text[position : position + len(sender_domain)],
                    normalized_value=sender_domain.lower(),
                    label="From",
                    start=position,
                    end=position + len(sender_domain),
                    source="rules",
                )
            )

    lowered = text.lower()
    if ingest.input_kind == "transcript":
        document_kind = DocumentKind.TRANSCRIPT
    elif "statement" in lowered:
        document_kind = DocumentKind.STATEMENT
    elif "renew" in lowered or "plan" in lowered:
        document_kind = DocumentKind.RENEWAL
    elif amount is not None or due_date is not None:
        document_kind = DocumentKind.BILL
    else:
        document_kind = DocumentKind.OTHER

    flags.extend(analyze_text(text))
    return Extraction(
        payee=payee,
        invoice_no=invoice_no,
        amount=amount,
        amount_raw=amount_raw,
        due_date=due_date,
        account_ref=account_ref,
        sender_domain=sender_domain,
        document_kind=document_kind,
        evidence=evidence,
        signals=_dedupe(flags),
    )
