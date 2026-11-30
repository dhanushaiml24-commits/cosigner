"""Read-only comparison with the previous bill from the same payee.

This is an operator aid, not a policy input. It never changes a decision, a
destination or an amount: it only reports visible differences between stored
bill rows using integer minor units.
"""

from __future__ import annotations

import sqlite3

COLUMNS = (
    "rowid AS _rowid",
    "id",
    "payee_id",
    "invoice_no",
    "amount",
    "currency",
    "due_date",
    "account_ref",
)


def _row(conn: sqlite3.Connection, sql: str, params: tuple) -> dict | None:
    cursor = conn.execute(sql, params)
    found = cursor.fetchone()
    if found is None:
        return None
    if isinstance(found, sqlite3.Row):
        return dict(found)
    return {column[0]: found[index] for index, column in enumerate(cursor.description)}


def previous_bill(
    conn: sqlite3.Connection, payee_id: str | None, before_rowid: int | None = None
) -> dict | None:
    """Return the last stored bill for a payee, optionally before a known row."""
    if not payee_id:
        return None
    if before_rowid is None:
        return _row(
            conn,
            f"SELECT {', '.join(COLUMNS)} FROM bills WHERE payee_id = ? ORDER BY rowid DESC LIMIT 1",
            (payee_id,),
        )
    return _row(
        conn,
        f"SELECT {', '.join(COLUMNS)} FROM bills"
        " WHERE payee_id = ? AND rowid < ? ORDER BY rowid DESC LIMIT 1",
        (payee_id, before_rowid),
    )


def previous_for_bill(conn: sqlite3.Connection, bill_id: str) -> dict | None:
    """Return the bill stored immediately before ``bill_id`` for its payee."""
    current = _row(
        conn,
        "SELECT rowid AS _rowid, payee_id FROM bills WHERE id = ?",
        (bill_id,),
    )
    if current is None:
        return None
    return previous_bill(conn, str(current["payee_id"] or ""), int(current["_rowid"]))


def compare(candidate: dict | None, previous: dict | None) -> dict | None:
    """Describe how a bill differs from its immediate predecessor."""
    if candidate is None or previous is None:
        return None
    amount = int(candidate.get("amount") or 0)
    previous_amount = int(previous.get("amount") or 0)
    return {
        "previous_bill_id": str(previous.get("id") or ""),
        "previous_invoice_no": str(previous.get("invoice_no") or ""),
        "previous_amount_minor": previous_amount,
        "amount_delta_minor": amount - previous_amount,
        "amount_changed": amount != previous_amount,
        "currency_changed": str(candidate.get("currency") or "") != str(previous.get("currency") or ""),
        "account_changed": str(candidate.get("account_ref") or "") != str(previous.get("account_ref") or ""),
        "due_date_changed": str(candidate.get("due_date") or "") != str(previous.get("due_date") or ""),
        "invoice_no_changed": str(candidate.get("invoice_no") or "") != str(previous.get("invoice_no") or ""),
    }


def comparison_for_bill(conn: sqlite3.Connection, bill_id: str) -> dict | None:
    """Compare a stored bill with the bill immediately before it."""
    bill = _row(conn, f"SELECT {', '.join(COLUMNS)} FROM bills WHERE id = ?", (bill_id,))
    return compare(bill, previous_for_bill(conn, bill_id))


def latest_bill_with_comparison(conn: sqlite3.Connection) -> tuple[dict | None, dict | None]:
    """Return the latest stored bill and its comparison for status output."""
    bill = _row(
        conn,
        f"SELECT {', '.join(COLUMNS)} FROM bills ORDER BY rowid DESC LIMIT 1",
        (),
    )
    if bill is None:
        return None, None
    return bill, compare(bill, previous_for_bill(conn, str(bill["id"])))
