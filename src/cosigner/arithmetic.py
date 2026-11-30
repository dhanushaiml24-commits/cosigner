"""General arithmetic checks on untrusted bill text and table rows.

Every reported number is derived from visible text only. A mismatch is a
reason for review; the stated total is never promoted to a verified fact.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .extract import parse_amount

CURRENCY_SYMBOL = "£€₹$¥"
AMOUNT_RE = re.compile(
    rf"(?:[{CURRENCY_SYMBOL}]\s*)?[0-9][0-9,]*(?:\.[0-9]{{1,2}})"
    rf"|[{CURRENCY_SYMBOL}]\s*[0-9][0-9,]*"
)
GRAND_TOTAL_RE = re.compile(
    r"(?i)\b(?:grand\s+total|total\s+due|total\s+payable|amount\s+due|"
    r"amount\s+payable|balance\s+due|net\s+payable|amount|total)\b"
)
SUBTOTAL_RE = re.compile(r"(?i)\b(?:sub\s*-?\s*total)\b")
TAX_RE = re.compile(r"(?i)\b(?:vat|tax|gst|hst|sales\s+tax|service\s+tax)\b")
QTY_RE = re.compile(r"^[0-9]{1,4}$")
DOT_LEADER_RE = re.compile(r"\.{2,}")


def _money(raw: str) -> int | None:
    cleaned = raw.strip().lstrip(CURRENCY_SYMBOL).strip()
    return parse_amount(cleaned)


def _fmt(minor: int) -> str:
    sign = "-" if minor < 0 else ""
    minor = abs(minor)
    return f"{sign}{minor // 100}.{minor % 100:02d}"


def check_line_item_totals(rows: Iterable[Iterable[str]]) -> list[str]:
    """Compare quantity times unit price with a listed row total."""
    codes: list[str] = []
    for row in rows:
        cells = [cell.strip() for cell in row]
        quantities = [
            (index, int(cell)) for index, cell in enumerate(cells) if QTY_RE.fullmatch(cell)
        ]
        if len(quantities) != 1:
            continue
        money_cells = [
            (index, value)
            for index, cell in enumerate(cells)
            if index != quantities[0][0]
            for match in [AMOUNT_RE.search(cell)]
            if match and (value := _money(match.group(0))) is not None
        ]
        if len(money_cells) < 2:
            continue
        qty = quantities[0][1]
        unit_index, unit = money_cells[0]
        listed_index, listed = money_cells[-1]
        if unit_index == listed_index:
            continue
        computed = qty * unit
        if computed != listed:
            codes.append(
                f"LINE_ITEM_MISMATCH:qty={qty};unit={_fmt(unit)};listed={_fmt(listed)};"
                f"computed={_fmt(computed)}"
            )
    return codes


def dot_leader_rows(visible: str) -> list[list[str]]:
    """Turn ``Item ..... £42.10`` into two cells for row-based checks."""
    rows: list[list[str]] = []
    for line in visible.splitlines():
        if not DOT_LEADER_RE.search(line):
            continue
        cells = [cell.strip() for cell in DOT_LEADER_RE.split(line) if cell.strip()]
        if len(cells) >= 2:
            rows.append(cells)
    return rows


def _mismatch(stated: int, computed: int) -> str:
    return f"AMOUNT_MISMATCH:stated={_fmt(stated)};computed={_fmt(computed)}"


def check_stated_total(visible: str) -> list[str]:
    """Compare totals with subtotal + tax and with the sum of line amounts.

    Dot leaders, including Windows-1252 pound signs decoded to ``£``, are
    ordinary visible text. Every mismatch reports both numbers and never
    promotes the stated total to a verified fact.
    """
    stated: int | None = None
    subtotal: int | None = None
    tax: list[int] = []
    components: list[int] = []
    for line in visible.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = AMOUNT_RE.search(stripped)
        if match is None:
            continue
        amount = _money(match.group(0))
        if amount is None:
            continue
        prefix = stripped[: match.start()]
        if GRAND_TOTAL_RE.search(prefix):
            if stated is None:
                stated = amount
            continue
        if SUBTOTAL_RE.search(prefix):
            if subtotal is None:
                subtotal = amount
            continue
        if TAX_RE.search(prefix):
            tax.append(amount)
            continue
        components.append(amount)
    codes: list[str] = []
    if stated is not None and subtotal is not None:
        computed = subtotal + sum(tax)
        if computed != stated:
            codes.append(_mismatch(stated, computed))
    if subtotal is not None and components:
        computed_lines = sum(components)
        if computed_lines != subtotal:
            codes.append(_mismatch(subtotal, computed_lines))
    if stated is not None and subtotal is None and len(components) >= 2:
        computed = sum(components)
        if computed != stated:
            codes.append(_mismatch(stated, computed))
    return list(dict.fromkeys(codes))


def arithmetic_signals(visible: str, rows: Iterable[Iterable[str]] = ()) -> list[str]:
    codes = check_stated_total(visible)
    codes.extend(check_line_item_totals(list(rows) + dot_leader_rows(visible)))
    return list(dict.fromkeys(codes))
