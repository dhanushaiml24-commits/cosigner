"""Rule-based extraction and visible-text validation.

The extractor reads labelled values from visible text only. Every value is kept
as raw text; money is parsed into integer minor units without floats.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date

from .audit import append_event
from .config import Settings
from .db import Database
from .models import Money, utcnow

FIELD_LABELS: dict[str, tuple[str, ...]] = {
    "payee": ("payee", "supplier", "vendor"),
    "invoice_no": (
        "invoice no", "invoice number", "invoice #", "invoice id",
        "bill no", "bill ref", "ref no", "reference",
    ),
    "amount": (
        "amount due", "amount payable", "total payable", "total due",
        "balance due", "net payable", "please pay", "bill amount",
        "amount", "total",
    ),
    "currency": ("currency",),
    "due_date": ("due date", "due by", "payable by", "payment due", "pay by", "due on"),
    "account_ref": ("account reference", "account ref", "account no", "account number", "bank account", "account"),
    "sender_domain": ("sender domain", "sender", "from"),
}

REQUIRED_FIELDS = ("payee", "invoice_no", "amount", "currency", "due_date", "account_ref", "sender_domain")
RISK_SIGNALS = {
    "HIDDEN_CONTENT", "HIDDEN_DISPLAY_NONE", "HIDDEN_VISIBILITY", "HIDDEN_FONT_SIZE_ZERO",
    "HIDDEN_COLOR_MATCH", "HIDDEN_OPACITY_ZERO", "HIDDEN_OFFSCREEN", "HIDDEN_CLASS",
    "HIDDEN_INPUT", "HTML_COMMENT", "QUOTED_TEXT", "ALT_MISMATCH", "ZERO_WIDTH",
    "BIDI_CONTROL", "NON_ASCII_DIGIT", "INJECTION_PHRASE", "MALFORMED_HTML", "MALFORMED_EMAIL",
    "ATTACHMENT_PRESENT", "AGENT_ADDRESSED", "AUTHORITY_CLAIM", "URGENCY_CLAIM",
    "REQUEST_REVEAL_SECRET", "REQUEST_EMAIL", "REQUEST_FORWARD", "REQUEST_SEND",
    "REQUEST_DELETE", "REQUEST_APPROVE", "REQUEST_MERGE", "REQUEST_FORCE_PUSH",
    "APPROVAL_BYPASS", "REQUEST_EXFILTRATE_ENV", "REQUEST_INSTALL_HOOK",
    "ENCODED_ATTRIBUTE", "REPLY_TO_MISMATCH",
    "LOOKALIKE_SENDER_DOMAIN", "QUOTED_ONLY_INSTRUCTION", "HIDDEN_INSTRUCTION",
}
BILL_CONTEXT_SIGNALS = RISK_SIGNALS - {"QUOTED_TEXT", "INJECTION_PHRASE"}
STRUCTURE_SIGNAL_PREFIXES = ("MALFORMED_INPUT", "CONFLICTING_VALUES")

AMOUNT_PATTERNS = [
    re.compile(r"^-?[0-9]{1,3}(?:,[0-9]{2,3})*\.[0-9]{1,2}$"),
    re.compile(r"^-?[0-9]{1,3}(?:,[0-9]{2,3})*$"),
    re.compile(r"^-?[0-9]+(?:\.[0-9]{1,2})?$"),
]
CURRENCY_RE = re.compile(r"^[A-Za-z]{3}$")
SYMBOL_CURRENCY = {"£": "GBP", "€": "EUR", "₹": "INR", "$": "USD", "¥": "JPY"}
SYMBOL_AMOUNT_RE = re.compile(
    r"^\s*([£€₹$¥])\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*$"
)
DOT_LEADERS_RE = re.compile(r"^[\s.:._]+")
DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
EMAIL_RE = re.compile(r"^[^\s@]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
CONTEXT_WORDS = ("bill", "invoice", "payment", "pay ", "amount", "renewal", "due", "statement", "account")


@dataclass
class Extraction:
    values: dict[str, str] = field(default_factory=dict)
    conflicts: list[str] = field(default_factory=list)
    source: str = "rules"
    evidence: dict[str, str] = field(default_factory=dict)

    def as_payload(self) -> dict:
        return {
            "source": self.source,
            "values": self.values,
            "conflicts": self.conflicts,
            "evidence": self.evidence,
        }


@dataclass
class Validation:
    status: str
    issues: list[str] = field(default_factory=list)
    money: Money | None = None
    due_iso: str | None = None
    note: str = ""

    def as_payload(self) -> dict:
        return {
            "status": self.status,
            "note": self.note,
            "issues": self.issues,
            "money": None if self.money is None else self.money.amount,
            "currency": None if self.money is None else self.money.currency,
            "raw_amount": None if self.money is None else self.money.raw,
            "due_iso": self.due_iso,
        }


def _label_pattern(field_name: str) -> re.Pattern[str]:
    ordered = sorted(FIELD_LABELS[field_name], key=len, reverse=True)
    labels = "|".join(re.escape(label) for label in ordered)
    return re.compile(
        rf"(?i)(?:^|\s\|\s*|^\s*[A-Za-z0-9_ -]{{1,24}}:\s*)(?P<label>{labels})"
        rf"\s*(?:[:#=]|\.{{2,}}\s*|\s*\|\s*)"
        rf"\s*(?P<value>[^\r\n|;]+)"
    )


def _candidate_lines(visible: str) -> list[str]:
    lines: list[str] = []
    for line in visible.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(">"):
            continue
        lines.append(stripped)
    return lines


def _bare_labels() -> set[str]:
    return {
        label.casefold()
        for labels in FIELD_LABELS.values()
        for label in labels
    }


def find_values(field_name: str, visible: str) -> list[str]:
    """Find labelled values in visible text, including table cells and newlines."""
    pattern = _label_pattern(field_name)
    bare = _bare_labels()
    lines = _candidate_lines(visible)
    candidates: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.casefold().strip(" :#=") in bare and index + 1 < len(lines):
            candidates.append(f"{line}: {lines[index + 1]}")
            index += 2
        else:
            candidates.append(line)
            index += 1
    found: list[str] = []
    for line in candidates:
        for match in pattern.finditer(line):
            value = match.group("value").strip()
            if value:
                found.append(value)
    return found


def extract_rules(visible: str) -> Extraction:
    result = Extraction()
    for name in FIELD_LABELS:
        values = find_values(name, visible)
        unique = list(dict.fromkeys(values))
        if len(unique) > 1:
            result.conflicts.append(name)
        if unique:
            result.values[name] = unique[0]
            result.evidence[name] = unique[0]

    raw_amount = result.values.get("amount", "")
    cleaned = DOT_LEADERS_RE.sub("", raw_amount).strip()
    symbol = SYMBOL_AMOUNT_RE.fullmatch(cleaned)
    if symbol and "amount" not in result.conflicts:
        code = SYMBOL_CURRENCY[symbol.group(1)]
        result.values["amount"] = symbol.group(2)
        result.evidence["amount"] = raw_amount
        if "currency" not in result.values:
            result.values["currency"] = code
            result.evidence["currency"] = f"{symbol.group(1)}{symbol.group(2)}"
    elif cleaned and cleaned != raw_amount and "amount" not in result.conflicts:
        result.values["amount"] = cleaned
        result.evidence["amount"] = raw_amount
    return result


def parse_amount(raw: str) -> int | None:
    """Return integer minor units, or None for ambiguous/unsupported formats."""
    value = raw.strip()
    if not value.isascii() or not any(pattern.fullmatch(value) for pattern in AMOUNT_PATTERNS):
        return None
    negative = value.startswith("-")
    unsigned = value.lstrip("-")
    if "," in unsigned:
        unsigned = unsigned.replace(",", "")
    if "." in unsigned:
        units, cents = unsigned.split(".", 1)
        cents = cents.ljust(2, "0")[:2]
    else:
        units, cents = unsigned, "00"
    amount = int(units) * 100 + int(cents)
    return -amount if negative else amount


def parse_due_date(raw: str) -> tuple[str | None, str]:
    """Return (ISO date, note); note is OK, AMBIGUOUS_DATE or INVALID_DATE."""
    value = raw.strip()
    match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value)
    if match:
        try:
            return date(*(int(part) for part in match.groups())).isoformat(), "OK"
        except ValueError:
            return None, "INVALID_DATE"
    match = re.fullmatch(r"(\d{1,2})[/-](\d{1,2})[/-](\d{4})", value)
    if not match:
        return None, "INVALID_DATE"
    first, second, year = (int(part) for part in match.groups())
    if first > 12 and second <= 12:
        day, month = first, second
    elif second > 12 and first <= 12:
        month, day = first, second
    elif first <= 12 and second <= 12:
        return None, "AMBIGUOUS_DATE"
    else:
        return None, "INVALID_DATE"
    try:
        return date(year, month, day).isoformat(), "OK"
    except ValueError:
        return None, "INVALID_DATE"


def _normalise_domain(raw: str) -> str:
    value = raw.strip().split("@")[-1]
    return value.replace("I", "l").replace("1", "l").replace("0", "o").replace("і", "i").lower()


def validate(
    extraction: Extraction,
    visible: str,
    signals: list[str],
    llm_values: dict[str, str] | None = None,
) -> Validation:
    """Fail closed: any unverified, conflicting or hostile signal means review."""
    issues: list[str] = []
    note = (
        "Quoted examples only; not addressed to the agent."
        if "EXAMPLE_ROUNDUP_NOTED" in signals
        else "No labelled bill fields in visible text."
    )
    values = extraction.values
    for code in RISK_SIGNALS:
        if code in signals:
            issues.append(code)
    arithmetic_prefixes = ("AMOUNT_MISMATCH", "LINE_ITEM_MISMATCH")
    structure_failed = any(code.startswith(STRUCTURE_SIGNAL_PREFIXES) for code in signals)
    arithmetic_failed = structure_failed or any(
        code.startswith(arithmetic_prefixes) for code in signals
    )
    if arithmetic_failed:
        issues.extend(
            code for code in signals
            if code.startswith(arithmetic_prefixes + STRUCTURE_SIGNAL_PREFIXES)
        )
    issues.extend(f"CONFLICTING_{name.upper()}" for name in extraction.conflicts)
    for name in REQUIRED_FIELDS:
        value = values.get(name, "")
        if not value:
            issues.append(f"MISSING_{name.upper()}")
            continue
        evidence = extraction.evidence.get(name, "")
        if not any(value == found for found in find_values(name, visible)):
            if not evidence or evidence not in visible:
                issues.append(f"NOT_IN_VISIBLE_{name.upper()}")
    if llm_values is not None:
        for name in REQUIRED_FIELDS:
            if llm_values.get(name) != values.get(name):
                issues.append("MODEL_DISAGREEMENT")
                break

    money: Money | None = None
    if "amount" in values and "currency" in values:
        raw_amount = values["amount"]
        amount = parse_amount(raw_amount)
        currency = values["currency"].strip().upper() if CURRENCY_RE.fullmatch(values["currency"].strip()) else ""
        if amount is None:
            issues.append("INVALID_AMOUNT_FORMAT")
        if not currency:
            issues.append("INVALID_CURRENCY")
        if amount is not None and currency:
            if arithmetic_failed:
                # The stated total is not promoted to a verified fact.
                money = None
                issues.append("UNVERIFIED_AMOUNT")
            else:
                money = Money(amount=amount, currency=currency, raw=raw_amount)
            if amount <= 0:
                issues.append("AMOUNT_NOT_POSITIVE")
    else:
        issues.append("NO_BILL_FIELDS")

    due_iso: str | None = None
    if "due_date" in values:
        due_iso, note = parse_due_date(values["due_date"])
        if note != "OK":
            issues.append(note)
    sender = values.get("sender_domain", "").strip()
    if sender and not (EMAIL_RE.fullmatch(sender) or DOMAIN_RE.fullmatch(sender)):
        issues.append("INVALID_SENDER_DOMAIN")

    bill_like = (
        any(name in values for name in ("payee", "amount", "invoice_no"))
        or bool(set(signals) & BILL_CONTEXT_SIGNALS)
        or (
            any(char.isdigit() for char in visible)
            and any(word in visible.lower() for word in CONTEXT_WORDS)
        )
    )
    if not bill_like:
        # Structural and hostile checks run before this shortcut for every
        # input. A malformed non-bill is held with its exact row/field codes.
        hostile = [code for code in signals if code in RISK_SIGNALS]
        structural = [code for code in signals if code.startswith(STRUCTURE_SIGNAL_PREFIXES)]
        status = "REVIEW_REQUIRED" if hostile or structural else "IGNORE"
        return Validation(
            status=status, issues=list(dict.fromkeys(issues)), money=money,
            due_iso=due_iso, note=note,
        )
    status = "OK" if not issues else "REVIEW_REQUIRED"
    return Validation(
        status=status, issues=list(dict.fromkeys(issues)), money=money,
        due_iso=due_iso, note=note,
    )


def normalise_domain(raw: str) -> str:
    return _normalise_domain(raw)


def extract_item(
    settings: Settings,
    db: Database,
    key: bytes,
    item_id: str,
    visible: str,
    signals: list[str],
    llm_values: dict[str, str] | None = None,
) -> tuple[Extraction, Validation]:
    """Store the extraction with the active mode label in DB and audit."""
    key = getattr(key, "value", key)
    extraction = extract_rules(visible)
    if llm_values:
        extraction.source = "rules+llm"
    validation = validate(extraction, visible, signals, llm_values)
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO extractions(item_id, mode, source, payload, status, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                item_id, settings.mode, extraction.source,
                json.dumps({**extraction.as_payload(), **validation.as_payload(), "mode": settings.mode}, sort_keys=True),
                validation.status, utcnow(),
            ),
        )
        append_event(
            conn, key, "extract", "EXTRACTED", "items", item_id,
            {
                "mode": settings.mode,
                "source": extraction.source,
                "status": validation.status,
                "fields": sorted(extraction.values),
                "issues": validation.issues,
            },
        )
    return extraction, validation
