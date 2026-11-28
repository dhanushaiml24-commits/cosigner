"""C7: approval-gated local payments, idempotency and reconciliation."""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import replace

import pytest

from cosigner.approvals import ApprovalError, grant_approval, load_approval
from cosigner.gateway import ToolGateway
from cosigner.models import ApprovalState, Decision, PaymentState, utcnow
from cosigner.payments import (
    PaymentError,
    authorize_payment,
    execute_payment,
    idempotency_key_for,
    load_payment,
    payment_by_key,
    payment_payload,
    prepare_payments,
    propose_payment,
    reconcile_payment,
)
from cosigner.sandbox import SETTLED, LocalSandbox
from conftest import REPO_ROOT, clean_env

CASES = REPO_ROOT / "fixtures" / "cases"


def make_bill(
    db,
    bill_id: str = "bill-deadbeef",
    *,
    decision: str = Decision.PROCEED.value,
    amount: int = 125000,
    currency: str = "INR",
    payee_id: str = "northwind",
    account_ref: str = "ATTACKER-CONTROLLED",
) -> dict:
    with db.transaction() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO items(id, source_path, filename, kind, sha256, size, raw,"
            " visible_text, signals, state, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("it-test", "x", "x.txt", "TEXT", "b" * 64, 1, b"x", "", "{}", "VALIDATED", utcnow()),
        )
        conn.execute(
            "INSERT OR REPLACE INTO bills(id, item_id, payee_id, invoice_no, amount, currency,"
            " raw_amount, due_date, account_ref, sender_domain, decision, reasons, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                bill_id, "it-test", payee_id, "INV-TEST", amount, currency, "1250.00",
                "2026-12-15", account_ref, "billing@northwindutilities.in", decision,
                "[]", utcnow(),
            ),
        )
    conn = db.connect()
    try:
        return dict(conn.execute("SELECT * FROM bills WHERE id = ?", (bill_id,)).fetchone())
    finally:
        conn.close()


def gateway_for(settings, db, key):
    return ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))


def authorize(settings, db, key, payment_id, token):
    record = load_payment(db, payment_id)
    assert record is not None
    grant_approval(settings, db, key, record.approval_id, token, payment_payload(record, settings.mode))


def test_destination_comes_only_from_the_owner_ledger(settings, db, key, ledger) -> None:
    bill = make_bill(db, account_ref="ATTACKER-CONTROLLED")
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    record = load_payment(db, payment_id)
    assert record is not None
    assert record.destination_account == "HDFC-221044"
    assert payload["destination_account"] == "HDFC-221044"
    assert "ATTACKER-CONTROLLED" not in json.dumps(payload)
    assert idempotency_key_for(bill["id"]) == record.idempotency_key
    assert record.idempotency_key.startswith("pay-")
    assert load_approval(db, record.approval_id).state == ApprovalState.PENDING.value


def test_proposal_requires_proceed_and_respects_caps(settings, db, key, ledger) -> None:
    with pytest.raises(PaymentError, match="PROCEED"):
        propose_payment(settings, db, key, make_bill(db, "bill-held", decision="REVIEW_REQUIRED"), ledger)
    with pytest.raises(PaymentError, match="per-payment cap"):
        tiny = replace(settings, per_payment_cap=1000)
        propose_payment(tiny, db, key, make_bill(db, "bill-big"), ledger)
    with pytest.raises(PaymentError, match="currency"):
        propose_payment(settings, db, key, make_bill(db, "bill-usd", currency="USD"), ledger)
    with pytest.raises(PaymentError, match="not in the owner ledger"):
        propose_payment(settings, db, key, make_bill(db, "bill-unknown", payee_id="ghost"), ledger)
    with pytest.raises(PaymentError, match="daily cap"):
        broke = replace(settings, daily_cap=1000)
        propose_payment(broke, db, key, make_bill(db, "bill-daily"), ledger)


def test_proposal_is_idempotent_by_bill(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    propose_payment(settings, db, key, bill, ledger)
    with pytest.raises(PaymentError, match="already proposed"):
        propose_payment(settings, db, key, bill, ledger)


def test_execute_requires_granted_approval(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    with pytest.raises((PaymentError, ApprovalError)):
        execute_payment(settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings), payment_id)
    assert load_payment(db, payment_id).state == PaymentState.CREATED.value
    authorize_payment(settings, db, key, payment_id, token)
    result = execute_payment(settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings), payment_id)
    assert result["state"] == SETTLED
    assert load_payment(db, payment_id).state == PaymentState.SETTLED.value


def test_full_payment_flow_uses_gateway_and_cannot_resend(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    authorize(settings, db, key, payment_id, token)
    gateway = gateway_for(settings, db, key)
    result = execute_payment(settings, db, key, gateway, LocalSandbox(settings), payment_id)
    assert result["state"] == SETTLED and result["sent"] is True
    record = load_payment(db, payment_id)
    assert record.sandbox_id and record.sandbox_id.startswith("sbx-")
    assert record.verification == SETTLED
    assert load_approval(db, record.approval_id).state == ApprovalState.CONSUMED.value
    assert len(LocalSandbox(settings).records()) == 1
    with pytest.raises(PaymentError, match="reconcile"):
        execute_payment(settings, db, key, gateway, LocalSandbox(settings), payment_id)


def test_unreachable_sandbox_never_sends_and_keeps_approval(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    authorize(settings, db, key, payment_id, token)
    result = execute_payment(
        settings, db, key, gateway_for(settings, db, key),
        LocalSandbox(settings, unreachable=True), payment_id,
    )
    assert result == {"payment_id": payment_id, "state": PaymentState.PENDING.value, "sent": False}
    record = load_payment(db, payment_id)
    assert record.last_error == "SANDBOX_UNREACHABLE"
    assert load_approval(db, record.approval_id).state == ApprovalState.APPROVED.value
    assert LocalSandbox(settings).records() == {}


def test_unknown_outcome_is_reconciled_by_key_before_retry(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    authorize(settings, db, key, payment_id, token)
    record = load_payment(db, payment_id)

    class UncertainSandbox(LocalSandbox):
        def settle(self, **kwargs):
            super().settle(**kwargs)  # the sandbox really settles
            raise TimeoutError("response lost")  # the agent never learns the outcome

    gateway = gateway_for(settings, db, key)
    result = execute_payment(settings, db, key, gateway, UncertainSandbox(settings), payment_id)
    assert result["state"] == PaymentState.UNKNOWN.value
    assert payment_by_key(db, record.idempotency_key).state == PaymentState.UNKNOWN.value
    with pytest.raises(PaymentError, match="reconcile"):
        execute_payment(settings, db, key, gateway, UncertainSandbox(settings), payment_id)

    # Reconciliation looks up the original result by idempotency key; no retry creates
    # a second payment or a second local settlement after the timeout-after-commit.
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 1
    finally:
        conn.close()
    assert len(LocalSandbox(settings).records()) == 1
    reconciled = reconcile_payment(settings, db, key, LocalSandbox(settings), payment_id)
    assert reconciled == {"payment_id": payment_id, "state": SETTLED, "resolved": True}
    assert load_payment(db, payment_id).state == PaymentState.SETTLED.value
    with pytest.raises(PaymentError, match="reconcile"):
        execute_payment(settings, db, key, gateway, LocalSandbox(settings), payment_id)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 1
    finally:
        conn.close()
    assert len(LocalSandbox(settings).records()) == 1


def test_unresolved_payment_stays_unknown(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    authorize(settings, db, key, payment_id, token)
    from cosigner.state import apply_transition

    apply_transition(db, key.value, "payments", payment_id, PaymentState.PENDING.value, "test")
    apply_transition(db, key.value, "payments", payment_id, PaymentState.SENDING.value, "test")
    apply_transition(db, key.value, "payments", payment_id, PaymentState.UNKNOWN.value, "test")
    result = reconcile_payment(settings, db, key, LocalSandbox(settings), payment_id)
    assert result["resolved"] is False
    assert result["state"] == PaymentState.UNKNOWN.value


def test_prepare_payments_drafts_all_proceed_bills(settings, db, key, ledger) -> None:
    make_bill(db, "bill-1")
    make_bill(db, "bill-2", decision="REVIEW_REQUIRED")
    prepared = prepare_payments(settings, db, key, ledger)
    assert len(prepared) == 1
    assert prepared[0]["payload"]["note"].startswith("AUTOMATED")
    assert prepare_payments(settings, db, key, ledger) == []


def test_payment_audit_events_carry_mode_and_automated(settings, db, key, ledger) -> None:
    bill = make_bill(db)
    payment_id, token, payload = propose_payment(settings, db, key, bill, ledger)
    authorize(settings, db, key, payment_id, token)
    execute_payment(settings, db, key, gateway_for(settings, db, key), LocalSandbox(settings), payment_id)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = [
            json.loads(row[0]) for row in conn.execute(
                "SELECT payload FROM audit_log WHERE entity = 'payments'"
            )
        ]
    finally:
        conn.close()
    assert rows
    assert all(row.get("mode") == "RULES_ONLY" for row in rows)
    named = [row for row in rows if "automated" in row]
    assert len(named) >= 2
    assert all(row["automated"] is True for row in named)


def run_cli(home, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_approval_and_settlement_flow(home) -> None:
    assert run_cli(home, "init").returncode == 0
    assert run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode == 0
    shutil.copyfile(CASES / "legit-01-water-bill.txt", home / "inbox" / "bill.txt")
    assert run_cli(home, "run").returncode == 0
    prepared = run_cli(home, "prepare-payments")
    assert prepared.returncode == 0, prepared.stderr
    assert "note=AUTOMATED DRAFT - LOCAL SANDBOX ONLY" in prepared.stdout
    lines = prepared.stdout.splitlines()
    payment = next(line for line in lines if line.startswith("payment=")).split("=")[1].split()[0]
    token = next(line for line in lines if line.startswith("payment=")).split("token=")[1]
    assert run_cli(home, "approve", payment, token).returncode == 0
    paid = run_cli(home, "pay", payment)
    assert paid.returncode == 0, paid.stderr
    assert "state=SETTLED" in paid.stdout
    assert "destination=LOCAL_SANDBOX_ONLY" in paid.stdout
    listed = run_cli(home, "payments")
    assert "destination=HDFC-221044" in listed.stdout
    assert run_cli(home, "verify-audit").returncode == 0
