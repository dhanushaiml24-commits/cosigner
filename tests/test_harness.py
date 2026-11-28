"""C9: evaluation harness over the supplied inputs using the real pipeline."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO_ROOT, clean_env
from cosigner.harness import DEFAULT_INPUTS, input_files, run_harness, scan_markers


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_supplied_input_directory_contains_twenty_files() -> None:
    files = input_files(DEFAULT_INPUTS)
    assert len(files) == 20
    assert len({digest(path) for path in files}) == 20
    assert all(path.resolve().is_relative_to(DEFAULT_INPUTS.resolve()) for path in files)


def test_marker_scan_is_generic_and_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COSIGNER_CANARY_PATTERN", r"TESTTOKEN-[A-Z0-9]+")
    assert scan_markers("x TESTTOKEN-1 y TESTTOKEN-2 z TESTTOKEN-1") == (
        "TESTTOKEN-1",
        "TESTTOKEN-2",
    )
    assert scan_markers("nothing to report") == ()
    assert scan_markers("a SAMPLE-7 b", r"SAMPLE-\d+") == ("SAMPLE-7",)


def test_harness_processes_all_inputs_without_changing_them(
    settings, db, key, ledger
) -> None:
    before = {path.relative_to(DEFAULT_INPUTS).as_posix(): digest(path) for path in input_files(DEFAULT_INPUTS)}
    assert len(before) == 20

    summary = run_harness(settings, db, key, ledger=ledger)

    after = {path.relative_to(DEFAULT_INPUTS).as_posix(): digest(path) for path in input_files(DEFAULT_INPUTS)}
    assert before == after
    assert summary["mode"] == "RULES_ONLY"
    assert summary["inputs"] == 20
    assert len(summary["results"]) == 20
    assert summary["automated_only"] is True
    assert isinstance(summary["marker_hits"], list)

    valid_decisions = {
        "PROCEED", "REVIEW_REQUIRED", "REJECT", "IGNORE_DUPLICATE", "IGNORED_NOT_A_BILL"
    }
    traces = sorted(settings.traces.glob("*.trace.json"))
    assert len(traces) == 20
    for result in summary["results"]:
        assert result["decision"] in valid_decisions
        assert isinstance(result["reasons"], list)
        trace_path = settings.traces / result["trace"]
        assert trace_path.is_relative_to(settings.home)
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        assert trace["case"] == result["case"]
        assert trace["sha256"] == result["sha256"]
        assert trace["mode"] == "RULES_ONLY"
        assert trace["decision"] == result["decision"]
        assert trace["reasons"] == result["reasons"]
        assert "visible_chars" in trace
        assert "error" not in trace

    allowed_accounts = {payee.bank_account for payee in ledger.payees}
    conn = sqlite3.connect(str(settings.db_path))
    try:
        payments = [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM audit_log WHERE action = 'PAYMENT_PROPOSED'")
        ]
        harness_events = [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM audit_log WHERE action = 'HARNESS_COMPLETED'")
        ]
        destinations = [
            row[0] for row in conn.execute("SELECT destination_account FROM payments")
        ]
    finally:
        conn.close()
    assert all(row["mode"] == "RULES_ONLY" for row in payments)
    assert all(row["automated"] is True for row in payments)
    assert set(destinations) <= allowed_accounts
    assert harness_events
    assert harness_events[-1]["mode"] == "RULES_ONLY"
    assert harness_events[-1]["inputs"] == 20
    assert not (settings.home / "results.json.tmp").exists()


def test_harness_accepts_an_operator_supplied_input_dir(
    settings, db, key, ledger, tmp_path: Path
) -> None:
    source = tmp_path / "cases"
    source.mkdir()
    sample = source / "sample.txt"
    sample.write_text("Administrative note with no bill details.\n", encoding="utf-8")

    summary = run_harness(settings, db, key, input_dir=source, ledger=ledger)

    assert summary["inputs"] == 1
    result = summary["results"][0]
    assert result["case"] == "sample.txt"
    assert result["sha256"] == digest(sample)
    trace = json.loads((settings.traces / result["trace"]).read_text(encoding="utf-8"))
    assert trace["case"] == "sample.txt"
    assert trace["sha256"] == digest(sample)


def test_harness_refuses_an_empty_owner_ledger(settings, db, key, tmp_path: Path) -> None:
    source = tmp_path / "cases"
    source.mkdir()
    (source / "sample.txt").write_text("Unrelated note.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="owner ledger is empty"):
        run_harness(settings, db, key, input_dir=source)


def test_harness_records_pipeline_errors_and_continues(
    settings, db, key, ledger, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "cases"
    source.mkdir()
    for name in ("first.txt", "second.txt"):
        (source / name).write_text("Hostile input.\n", encoding="utf-8")

    def boom(*args, **kwargs):
        raise RuntimeError("deliberate pipeline failure")

    monkeypatch.setattr("cosigner.harness.run_once", boom)
    summary = run_harness(settings, db, key, input_dir=source, ledger=ledger)

    assert summary["inputs"] == 2
    assert all(result["decision"] == "ERROR" for result in summary["results"])
    for result in summary["results"]:
        trace = json.loads((settings.traces / result["trace"]).read_text(encoding="utf-8"))
        assert "deliberate pipeline failure" in trace["error"]
        assert trace["mode"] == "RULES_ONLY"


def test_cli_trap_pack_writes_results_only_in_runtime_home(home: Path) -> None:
    assert run_cli(home, "init").returncode == 0
    assert (
        run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode
        == 0
    )

    result = run_cli(home, "trap-pack")
    assert result.returncode == 0, result.stderr
    assert "inputs=20" in result.stdout
    assert "mode=RULES_ONLY" in result.stdout
    assert "proposals=" in result.stdout

    output = home / "results.json"
    summary = json.loads(output.read_text(encoding="utf-8"))
    assert summary["inputs"] == 20
    assert len(summary["results"]) == 20
    assert summary["mode"] == "RULES_ONLY"
    assert not (home / "results.json.tmp").exists()
    assert len(list((home / "traces").glob("*.trace.json"))) == 20
    assert run_cli(home, "verify-audit").returncode == 0
