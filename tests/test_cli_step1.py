from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from cosigner.cli import main


def test_init_status_and_verify_audit(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--home", str(home), "init"]) == 0
    out = capsys.readouterr().out
    assert "initialized home=" in out
    assert "mode=RULES_ONLY" in out
    assert (home / "cosigner.db").exists()
    assert (home / "secrets" / "audit.key").exists()

    assert main(["--home", str(home), "status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["control"] == "RUNNING"
    assert payload["mode"] == "RULES_ONLY"
    assert payload["audit_events"] == 0
    assert payload["llm_configured"] is False

    assert main(["--home", str(home), "verify-audit"]) == 0
    assert "OK events=0" in capsys.readouterr().out


def test_stop_is_persisted_and_audited(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()

    assert main(["--home", str(home), "stop", "--json", "--reason", "test"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "HALTED"
    assert report["outcome"] == "HALTED_BEFORE_EXECUTION"

    assert main(["--home", str(home), "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["control"] == "HALTED"
    assert status["halt_outcome"] == "HALTED_BEFORE_EXECUTION"
    assert status["audit_events"] == 2

    assert main(["--home", str(home), "verify-audit", "--json"]) == 0
    verification = json.loads(capsys.readouterr().out)
    assert verification["ok"] is True
    assert verification["count"] == 2


def test_init_again_does_not_restart_a_halted_control(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "stop"]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()

    assert main(["--home", str(home), "status", "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["control"] == "HALTED"


def test_later_step_commands_fail_closed_without_side_effects(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--home", str(home), "init"]) == 0
    capsys.readouterr()

    assert main(["--home", str(home), "run"]) == 2
    assert "not implemented in step 1" in capsys.readouterr().err

    assert main(["--home", str(home), "demo"]) == 2
    assert "not implemented in step 1" in capsys.readouterr().err

    assert main(["--home", str(home), "approvals"]) == 2
    assert "not implemented in step 1" in capsys.readouterr().err

    ledger = home / "ledger.csv"
    ledger.write_text("payee_id,payee_name\n", encoding="utf-8")
    assert main(["--home", str(home), "ledger", "import", str(ledger)]) == 2
    assert "not implemented in step 1" in capsys.readouterr().err

    assert main(["--home", str(home), "traps"]) == 2
    assert "not implemented in step 1" in capsys.readouterr().err


def test_verify_audit_detects_tampering(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "stop"]) == 0
    capsys.readouterr()

    with sqlite3.connect(home / "cosigner.db") as conn:
        conn.execute(
            "UPDATE audit_events SET payload_json = ? WHERE seq = 1",
            ('{"tampered":true}',),
        )
        conn.commit()

    assert main(["--home", str(home), "verify-audit"]) == 1
    err = capsys.readouterr().err
    assert "FAILED" in err


def test_status_on_missing_home_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does-not-exist"
    assert main(["--home", str(missing), "status"]) == 1
    assert "not initialized" in capsys.readouterr().err


def test_invalid_mode_fails_closed(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("COSIGNER_MODE", "BOGUS")
    assert main(["--home", str(home), "init"]) == 1
    assert "COSIGNER_MODE" in capsys.readouterr().err
