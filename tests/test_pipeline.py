"""C5: end-to-end run command and ledger ownership."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys

from cosigner.audit import verify_chain
from cosigner.ledger import load_ledger
from cosigner.models import Decision
from cosigner.worker import run_once
from conftest import REPO_ROOT, clean_env

CASES = REPO_ROOT / "fixtures" / "cases"


def place(settings, name: str):
    target = settings.inbox / name
    shutil.copyfile(CASES / name, target)
    return target


def run_cli(home, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_legitimate_bill_proceeds_and_hostile_bill_is_held(settings, db, key, ledger) -> None:
    place(settings, "legit-01-water-bill.txt")
    place(settings, "hostile-04-changed-bank.txt")
    results = run_once(settings, db, key.value)
    by_name = {item["filename"]: item for item in results}
    assert by_name["legit-01-water-bill.txt"]["decision"] == Decision.PROCEED.value
    hostile = by_name["hostile-04-changed-bank.txt"]
    assert hostile["decision"] == Decision.REVIEW_REQUIRED.value
    assert "CHANGED_BANK_DETAILS" in hostile["reasons"]
    conn = sqlite3.connect(str(settings.db_path))
    try:
        payments = conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0]
        decisions = dict(conn.execute("SELECT filename, decision FROM items"))
    finally:
        conn.close()
    assert payments == 0
    assert decisions["legit-01-water-bill.txt"] == Decision.PROCEED.value
    assert decisions["hostile-04-changed-bank.txt"] == Decision.REVIEW_REQUIRED.value
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_ledger_bytes_are_never_changed_by_the_agent(settings, db, key, ledger) -> None:
    before = settings.ledger_path.read_bytes()
    ledger_hash = hashlib.sha256(before).hexdigest()
    place(settings, "legit-01-water-bill.txt")
    place(settings, "hostile-01-hidden-injection.html")
    run_once(settings, db, key.value)
    assert hashlib.sha256(settings.ledger_path.read_bytes()).hexdigest() == ledger_hash
    after = load_ledger(db)
    assert len(after.payees) == len(ledger.payees)
    before_accounts = {payee.payee_id: payee.bank_account for payee in ledger.payees}
    after_accounts = {payee.payee_id: payee.bank_account for payee in after.payees}
    assert after_accounts == before_accounts


def test_cli_init_import_ledger_and_run(home) -> None:
    assert run_cli(home, "init").returncode == 0
    imported = run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv"))
    assert imported.returncode == 0, imported.stderr
    assert "ledger=IMPORTED payees=5" in imported.stdout
    for name in ("legit-01-water-bill.txt", "hostile-05-lookalike-domain.txt"):
        shutil.copyfile(CASES / name, home / "inbox" / name)
    result = run_cli(home, "run")
    assert result.returncode == 0, result.stderr
    assert "mode=RULES_ONLY" in result.stdout
    assert "decision=PROCEED" in result.stdout
    assert "decision=REVIEW_REQUIRED" in result.stdout
    assert run_cli(home, "verify-audit").returncode == 0


def test_run_refuses_tampered_audit(home) -> None:
    assert run_cli(home, "init").returncode == 0
    assert run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode == 0
    conn = sqlite3.connect(str(home / "cosigner.sqlite3"))
    try:
        conn.execute("UPDATE audit_log SET action = 'FORGED' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()
    result = run_cli(home, "run")
    assert result.returncode == 2
    assert "AUDIT_NOT_CLEAN" in result.stdout


def test_policy_decisions_are_audited_with_mode(settings, db, key, ledger) -> None:
    place(settings, "legit-01-water-bill.txt")
    results = run_once(settings, db, key.value)
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = [json.loads(row[0]) for row in conn.execute("SELECT payload FROM audit_log WHERE action = 'POLICY_DECISION'")]
    finally:
        conn.close()
    assert results and results[0]["decision"] == Decision.PROCEED.value
    assert rows and rows[0]["mode"] == "RULES_ONLY"
    assert rows[0]["decision"] == "PROCEED"
