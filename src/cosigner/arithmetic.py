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
TOTAL_LABEL_RE = re.compile(
    r"(?i)\b(?:sub\s*-?\s*total|total\s+due|total\s+payable|amount\s+due|"
    r"amount\s+payable|balance\s+due|net\s+payable|amount|total)\b"
)
QTY_RE = re.compile(r"^[0-9]{1,4}$")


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


def check_stated_total(visible: str) -> list[str]:
    """Compare a stated total with the sum of item and tax amounts."""
    stated: int | None = None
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
        if TOTAL_LABEL_RE.search(stripped):
            if stated is None:
                stated = amount
            continue
        components.append(amount)
    if stated is None or len(components) < 2:
        return []
    computed = sum(components)
    if computed == stated:
        return []
    return [
        f"AMOUNT_MISMATCH:stated={_fmt(stated)};computed={_fmt(computed)}"
    ]


def arithmetic_signals(visible: str, rows: Iterable[Iterable[str]] = ()) -> list[str]:
    codes = check_stated_total(visible)
    codes.extend(check_line_item_totals(rows))
    return list(dict.fromkeys(codes))
