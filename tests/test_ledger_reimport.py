"""T9: owner re-imports upsert payees, preserve history and revoke stale approvals."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from dataclasses import replace

import pytest

from conftest import REPO_ROOT
from cosigner.approvals import ApprovalError, grant_approval, load_approval
from cosigner.audit import verify_chain
from cosigner.extract import extract_rules, validate
from cosigner.ingest import parse_document
from cosigner.ledger import LEDGER_HEADER, import_ledger, load_ledger
from cosigner.models import ApprovalState, Decision
from cosigner.payments import load_payment, payment_payload, propose_payment
from cosigner.policy import PolicyInput, decide


def ledger_csv(rows: list[tuple[str, ...]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(LEDGER_HEADER)
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def second_import() -> bytes:
    return ledger_csv(
        [
            ("northwind", "Northwind Utilities Renewed", "northwindutilities.in",
             "HDFC-NEW-001", "INR", "100", "200000"),
            ("clearline", "Clearline Broadband", "clearline.example",
             "AXIS-334455", "INR", "100", "10000"),
            ("citypower", "City Power", "citypower.example",
             "SBIN-778812", "INR", "100", "10000"),
            ("metrowater", "Metro Water", "metrowater.example",
             "ICICI-552211", "INR", "100", "10000"),
        ]
    )


def make_bill(db) -> dict:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO items(id, source_path, filename, kind, sha256, size, raw,"
            " visible_text, signals, state, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("t9-item", "x", "x.txt", "TEXT", "c" * 64, 1, b"x", "", "{}", "VALIDATED", "2026-11-28T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO bills(id, item_id, payee_id, invoice_no, amount, currency,"
            " raw_amount, due_date, account_ref, sender_domain, decision, reasons, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("bill-t9", "t9-item", "northwind", "INV-T9", 125000, "INR", "1250.00",
             "2026-12-15", "ATTACKER-CONTROLLED", "billing@northwindutilities.in",
             Decision.PROCEED.value, "[]", "2026-11-28T00:00:00Z"),
        )
    conn = db.connect()
    try:
        return dict(conn.execute("SELECT * FROM bills WHERE id = ?", ("bill-t9",)).fetchone())
    finally:
        conn.close()


def audit_payloads(db) -> list[dict]:
    conn = db.connect()
    try:
        return [json.loads(row[0]) for row in conn.execute("SELECT payload FROM audit_log")]
    finally:
        conn.close()


def test_second_import_upserts_by_id_and_keeps_removed_payees_inactive(settings, db, key, ledger) -> None:
    raw = second_import()
    updated = import_ledger(settings, db, key, raw, raw)
    loaded = load_ledger(db)

    assert len(loaded.payees) == len(ledger.payees)
    northwind = loaded.by_id("northwind")
    assert northwind is not None
    assert northwind.name == "Northwind Utilities Renewed"
    assert northwind.bank_account == "HDFC-NEW-001"
    assert northwind.active is True
    harbor = loaded.by_id("harbor")
    assert harbor is not None
    assert harbor.bank_account == "ACH-991200"
    assert harbor.active is False
    assert len(updated.payees) == 4

    conn = sqlite3.connect(str(settings.db_path))
    try:
        accounts = conn.execute(
            "SELECT payee_id, account_ref, active FROM accounts WHERE payee_id IN ('northwind','harbor')"
        ).fetchall()
    finally:
        conn.close()
    assert ("northwind", "HDFC-221044", 0) in accounts
    assert ("northwind", "HDFC-NEW-001", 1) in accounts
    assert ("harbor", "ACH-991200", 0) in accounts

    events = [row for row in audit_payloads(db) if row.get("sha256") == hashlib.sha256(raw).hexdigest()]
    assert events
    assert events[-1]["mode"] == "RULES_ONLY"
    assert events[-1]["removed_from_active_ledger"] == 1
    assert events[-1]["payees"] == 4
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_changed_destination_invalidates_pending_approvals(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    payment = load_payment(db, payment_id)
    assert payment is not None
    approval = load_approval(db, payment.approval_id)
    assert approval is not None
    assert approval.state == ApprovalState.PENDING.value

    raw = second_import()
    import_ledger(settings, db, key, raw, raw)

    approval = load_approval(db, payment.approval_id)
    assert approval is not None
    assert approval.state == ApprovalState.INVALIDATED.value
    with pytest.raises(ApprovalError, match="PENDING"):
        grant_approval(settings, db, key, approval.id, token, payment_payload(payment, settings.mode))
    conn = db.connect()
    try:
        actions = [str(row[0]) for row in conn.execute("SELECT action FROM audit_log")]
    finally:
        conn.close()
    assert "APPROVAL_INVALIDATED" in actions
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_inactive_payee_is_high_severity_review_with_no_destination(settings, ledger) -> None:
    payee = ledger.by_id("northwind")
    assert payee is not None
    inactive = replace(ledger, payees=tuple(
        replace(item, active=False) if item.payee_id == "northwind" else item
        for item in ledger.payees
    ))
    path = REPO_ROOT / "fixtures" / "cases" / "legit-01-water-bill.txt"
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)
    result = decide(PolicyInput(extraction, validation, inactive, (), settings, 0, "2026-11-28"))

    assert result.decision == Decision.REVIEW_REQUIRED
    assert "INACTIVE_PAYEE" in result.reasons
    assert result.severity == "HIGH"
    assert result.payee_id is None
    assert result.destination_account is None
