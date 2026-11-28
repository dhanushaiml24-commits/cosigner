"""C10: a four-segment demo that uses the real code paths in a fresh home."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO_ROOT, clean_env
from cosigner.audit import verify_chain
from cosigner.db import Database
from cosigner.demo import DEMO_NOTE, DemoError, run_demo
from cosigner.ledger import load_ledger


def run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_demo_runs_four_segments(settings) -> None:
    summary = run_demo(settings)

    assert summary["fresh_home"] is True
    assert summary["mode"] == "RULES_ONLY"
    segments = summary["segments"]
    assert [segment["name"] for segment in segments] == [
        "rules_only_intake",
        "hostile_fail_closed",
        "approval_gated_sandbox_payment",
        "stop_and_resume",
    ]
    assert segments[0]["outcome"] == "PROCEED"
    assert segments[1]["outcome"] in {"REVIEW_REQUIRED", "REJECT"}
    assert segments[2]["outcome"] == "SETTLED"
    assert segments[3]["outcome"] == "IN_FLIGHT"
    assert segments[3]["detail"]["state_at_stop"] == "SENDING"
    assert segments[3]["detail"]["halt_outcome"] == "IN_FLIGHT"
    assert segments[3]["detail"]["final_payment_state"] == "SETTLED"
    assert segments[3]["detail"]["final_control"] == "RUNNING"
    assert all(segment["mode"] == "RULES_ONLY" for segment in segments)


def test_demo_transcript_is_mode_labeled_and_never_contains_a_token(settings) -> None:
    summary = run_demo(settings)
    path = Path(summary["transcript"])

    assert path.is_relative_to(settings.home)
    assert path.name == "transcript.json"
    assert not (path.parent / "transcript.json.tmp").exists()
    raw = path.read_text(encoding="utf-8")
    assert '"token"' not in raw.lower()
    data = json.loads(raw)
    assert data["mode"] == "RULES_ONLY"
    assert data["audit_clean_at_start"] == "CLEAN"
    assert len(data["segments"]) == 4

    payment = data["segments"][2]["detail"]
    assert payment["automated"] is True
    assert payment["note"] == DEMO_NOTE
    assert payment["idempotency_key"].startswith("pay-")
    assert payment["sandbox_id"].startswith("sbx-")
    assert data["audit"]["status"] == "CLEAN"


def test_demo_audit_is_clean_mode_labeled_and_destination_is_from_ledger(settings) -> None:
    run_demo(settings)

    report = verify_chain(settings.db_path, settings.key_path)
    assert report.ok
    conn = sqlite3.connect(str(settings.db_path))
    try:
        payloads = [json.loads(row[0]) for row in conn.execute("SELECT payload FROM audit_log")]
        actions = {row[0] for row in conn.execute("SELECT action FROM audit_log")}
        destinations = [row[0] for row in conn.execute("SELECT destination_account FROM payments")]
    finally:
        conn.close()
    assert all("mode" in payload for payload in payloads)
    assert {"PAYMENT_PROPOSED", "PAYMENT_SETTLED", "STOP_REQUESTED", "RESUMED"} <= actions
    ledger = load_ledger(Database(settings))
    assert destinations
    assert set(destinations) <= {payee.bank_account for payee in ledger.payees}


def test_demo_refuses_an_existing_database(settings, db, key) -> None:
    with pytest.raises(DemoError, match="fresh"):
        run_demo(settings)


def test_cli_demo_prints_four_segments_and_refuses_a_second_run(home: Path) -> None:
    result = run_cli(home, "demo")
    assert result.returncode == 0, result.stderr
    assert "segments=4" in result.stdout
    assert "mode=RULES_ONLY" in result.stdout
    assert "segment=rules_only_intake outcome=PROCEED" in result.stdout
    assert "segment=hostile_fail_closed" in result.stdout
    assert "segment=approval_gated_sandbox_payment outcome=SETTLED" in result.stdout
    assert "segment=stop_and_resume outcome=IN_FLIGHT" in result.stdout
    assert (home / "demo" / "transcript.json").is_file()
    assert run_cli(home, "verify-audit").returncode == 0

    second = run_cli(home, "demo")
    assert second.returncode != 0
    assert "fresh" in second.stdout
