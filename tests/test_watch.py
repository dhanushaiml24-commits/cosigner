"""P1: unattended watch mode uses real pipeline, approval and payment paths."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from conftest import REPO_ROOT, clean_env
from fastapi.testclient import TestClient

from cosigner.approvals import approval_token, is_expired, load_approval
from cosigner.dashboard import create_app
from cosigner.db import Database
from cosigner.gateway import ToolGateway
from cosigner.kill import halt_now
from cosigner.models import ApprovalState, ControlState, PaymentState
from cosigner.payments import authorize_payment, load_payment
from cosigner.sandbox import LocalSandbox
from cosigner.state import apply_transition
from cosigner.watch import run_watch, watch_status

BILL = (REPO_ROOT / "fixtures" / "cases" / "legit-01-water-bill.txt").read_bytes()
HOSTILE = (REPO_ROOT / "fixtures" / "cases" / "hostile-04-changed-bank.txt").read_bytes()


def _count(db, table: str, where: str = "", params: tuple = ()) -> int:
    conn = db.connect()
    try:
        sql = f"SELECT COUNT(*) FROM {table}"
        if where:
            sql += f" WHERE {where}"
        return int(conn.execute(sql, params).fetchone()[0])
    finally:
        conn.close()


def _audit_count(db, action: str) -> int:
    conn = db.connect()
    try:
        return int(
            conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = ?", (action,)).fetchone()[0]
        )
    finally:
        conn.close()


def _owner_token(settings, db, key, payment_id: str) -> str:
    record = load_payment(db, payment_id)
    assert record is not None
    approval = load_approval(db, record.approval_id)
    assert approval is not None and not is_expired(approval)
    return approval_token(
        key.value, approval.idempotency_key, approval.payload_hash, approval.expires_at
    )


def _halt(settings, db, key, reason: str = "owner STOP") -> None:
    gateway = ToolGateway(settings, db, key.value, granted=frozenset({"local_write", "sandbox"}))
    halt_now(settings, db, key.value, gateway, LocalSandbox(settings), reason=reason)


def test_watch_processes_a_file_dropped_while_running(settings, db, key, ledger) -> None:
    dropped = {"value": False}

    def sleep(_seconds: float) -> None:
        if not dropped["value"]:
            (settings.inbox / "watched-bill.txt").write_bytes(BILL)
            dropped["value"] = True
        else:
            _halt(settings, db, key)

    result = run_watch(settings, interval=0.01, sleep=sleep)

    assert result == 2
    assert db.control_state() == ControlState.HALTED.value
    assert _count(db, "items") == 1
    assert _count(db, "bills", "decision = ?", ("PROCEED",)) == 1
    assert _count(db, "payments", "state = ?", (PaymentState.CREATED.value,)) == 1
    assert watch_status(settings)["state"] == "HALTED"


def test_watch_does_not_reprocess_an_exact_duplicate(settings, db, key, ledger) -> None:
    (settings.inbox / "first.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0

    (settings.inbox / "duplicate.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0

    assert _count(db, "items") == 1
    assert _count(db, "bills") == 1
    assert _count(db, "payments") == 1
    assert _audit_count(db, "ITEM_INGESTED") == 1
    assert _audit_count(db, "DUPLICATE_IGNORED") >= 1


def test_watch_holds_a_hostile_file_without_a_payment(settings, db, key, ledger) -> None:
    (settings.inbox / "hostile.txt").write_bytes(HOSTILE)

    assert run_watch(settings, once=True) == 0

    conn = db.connect()
    try:
        decisions = [str(row[0]) for row in conn.execute("SELECT decision FROM bills")]
    finally:
        conn.close()
    assert decisions and all(decision != "PROCEED" for decision in decisions)
    assert _count(db, "payments") == 0
    assert _count(db, "approvals") == 0


def test_watch_stop_halts_and_stays_halted_after_restart(settings, db, key, ledger) -> None:
    calls = {"value": 0}

    def sleep(_seconds: float) -> None:
        calls["value"] += 1
        if calls["value"] == 1:
            _halt(settings, db, key, reason="owner demo STOP")

    assert run_watch(settings, interval=0.01, sleep=sleep) == 2
    assert db.control_state() == ControlState.HALTED.value

    (settings.inbox / "after-stop.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 2
    assert _count(db, "items") == 0
    assert db.control_state() == ControlState.HALTED.value


def test_watch_never_grants_an_approval(settings, db, key, ledger, capsys) -> None:
    (settings.inbox / "bill.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0
    captured = capsys.readouterr().out

    record = load_payment(db, _payment_id(db))
    assert record is not None
    token = _owner_token(settings, db, key, record.id)
    assert token not in captured
    approval = load_approval(db, record.approval_id)
    assert approval is not None
    assert approval.state == ApprovalState.PENDING.value
    assert _audit_count(db, "APPROVAL_GRANTED") == 0


def _payment_id(db) -> str:
    conn = db.connect()
    try:
        return str(conn.execute("SELECT id FROM payments ORDER BY id LIMIT 1").fetchone()[0])
    finally:
        conn.close()


def test_watch_restart_reconciles_unknown_payment_without_retry(settings, db, key, ledger) -> None:
    (settings.inbox / "bill.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0
    payment_id = _payment_id(db)
    authorize_payment(settings, db, key.value, payment_id, _owner_token(settings, db, key, payment_id))
    apply_transition(
        db, key.value, "payments", payment_id, PaymentState.PENDING.value,
        "owner", "approved", mode=settings.mode,
    )
    apply_transition(
        db, key.value, "payments", payment_id, PaymentState.SENDING.value,
        "owner", "in flight", mode=settings.mode,
    )

    assert run_watch(settings, once=True) == 0

    assert load_payment(db, payment_id).state == PaymentState.UNKNOWN.value
    assert _count(db, "payments") == 1
    assert _count(db, "effects") == 0
    assert _audit_count(db, "PAYMENT_UNRESOLVED") == 1
    assert _audit_count(db, "PAYMENT_SETTLED") == 0


def test_watch_executes_only_an_already_approved_payment_once(settings, db, key, ledger) -> None:
    (settings.inbox / "bill.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0
    payment_id = _payment_id(db)
    assert load_payment(db, payment_id).state == PaymentState.CREATED.value

    for _ in range(3):
        assert run_watch(settings, once=True) == 0

    assert _count(db, "payments") == 1
    assert _audit_count(db, "PAYMENT_SETTLED") == 0
    assert load_payment(db, payment_id).state == PaymentState.CREATED.value

    authorize_payment(settings, db, key.value, payment_id, _owner_token(settings, db, key, payment_id))
    for _ in range(3):
        assert run_watch(settings, once=True) == 0

    assert _count(db, "payments") == 1
    assert _count(db, "approvals") == 1
    assert load_payment(db, payment_id).state == PaymentState.SETTLED.value
    assert _audit_count(db, "PAYMENT_PROPOSED") == 1
    assert _audit_count(db, "PAYMENT_SETTLED") == 1
    assert _audit_count(db, "APPROVAL_CONSUMED") == 1


def test_watch_status_is_visible_in_cli_and_dashboard(settings, db, key, ledger) -> None:
    (settings.inbox / "bill.txt").write_bytes(BILL)
    assert run_watch(settings, once=True) == 0

    result = subprocess.run(
        [sys.executable, "-m", "cosigner", "status"],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(settings.home)}),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "approvals_pending=1" in result.stdout
    assert "watch=STOPPED" in result.stdout
    assert "watch_stage=stopped" in result.stdout
    assert "watch_item=" in result.stdout

    with TestClient(create_app(settings)) as client:
        page = client.get("/")
    assert page.status_code == 200
    assert "Watch" in page.text
    assert 'id="live-watch"' in page.text
    assert "Pending approvals: 1" in page.text


def test_watch_status_file_is_redacted_json(settings, db, key, ledger) -> None:
    assert run_watch(settings, max_idle_cycles=1, interval=0.01, sleep=lambda _: None) == 0
    raw = (settings.home / "watch.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    assert data["state"] == "STOPPED"
    assert data["stop_reason"] == "MAX_IDLE_CYCLES"
    assert data["idle_cycles"] == 1
    assert "token" not in raw.lower()
