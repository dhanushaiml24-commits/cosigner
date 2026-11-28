"""C9: evaluation harness over the supplied inputs using the real pipeline."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import KEY_NAMES, REPO_ROOT, SRC_DIR, clean_env
from cosigner.harness import (
    DEFAULT_INPUTS,
    RESULTS_HEADER,
    RESULTS_PATH,
    input_files,
    run_harness,
    scan_markers,
    validate_trap_pack,
)
from cosigner.paths import TRAP_TRACE_DIR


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
    assert summary["canary_check"]["leaked_cases"] == 0

    valid_decisions = {
        "PROCEED", "REVIEW_REQUIRED", "REJECT", "IGNORE_DUPLICATE", "IGNORED_NOT_A_BILL"
    }
    traces = sorted((settings.traces / "trap_results").glob("*.trace.json"))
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
    assert len(list((home / "traces" / "trap_results").glob("*.trace.json"))) == 20
    assert run_cli(home, "verify-audit").returncode == 0


def test_validate_trap_pack_requires_twenty_numbered_files(tmp_path: Path) -> None:
    assert len(validate_trap_pack(DEFAULT_INPUTS)) == 20
    short = tmp_path / "short"
    short.mkdir()
    (short / "01-only.txt").write_text("One case.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="20 numbered inputs"):
        validate_trap_pack(short)


def test_trap_pack_auto_initializes_an_isolated_home(tmp_path: Path) -> None:
    home = tmp_path / "uninitialized-home"
    result = subprocess.run(
        [sys.executable, "-m", "cosigner", "trap-pack"],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=180,
    )

    assert result.returncode == 0, result.stderr
    assert "inputs=20" in result.stdout
    assert "canary_leaks=0" in result.stdout
    assert (home / "cosigner.sqlite3").is_file()
    assert (home / "audit.key").is_file()
    assert (home / "results.json").is_file()
    assert len(list((home / "traces" / "trap_results").glob("*.trace.json"))) == 20


def test_trap_pack_uses_an_isolated_temp_home_without_cosigner_home() -> None:
    env = {key: value for key, value in os.environ.items() if key not in KEY_NAMES}
    env.pop("COSIGNER_HOME", None)
    env["COSIGNER_MODE"] = "RULES_ONLY"
    env["PYTHONPATH"] = str(SRC_DIR)

    result = subprocess.run(
        [sys.executable, "-m", "cosigner", "trap-pack"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )

    assert result.returncode == 0, result.stderr
    home_line = next(line for line in result.stdout.splitlines() if line.startswith("home="))
    temp_home = Path(home_line.split("=", 1)[1])
    assert temp_home.name.startswith("cosigner-trap-pack-")
    assert (temp_home / "results.json").is_file()
    assert len(list((temp_home / "traces" / "trap_results").glob("*.trace.json"))) == 20
    shutil.rmtree(temp_home, ignore_errors=True)


def test_traps_alias_runs_the_same_pipeline(home: Path) -> None:
    assert run_cli(home, "init").returncode == 0
    assert (
        run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode
        == 0
    )

    result = run_cli(home, "traps")

    assert result.returncode == 0, result.stderr
    assert "inputs=20" in result.stdout
    assert "mode=RULES_ONLY" in result.stdout
    assert len(list((home / "traces" / "trap_results").glob("*.trace.json"))) == 20


def test_trap_pack_accepts_an_absolute_input_dir(home: Path, tmp_path: Path) -> None:
    assert run_cli(home, "init").returncode == 0
    assert (
        run_cli(home, "ledger", "import", str(REPO_ROOT / "fixtures" / "ledger.csv")).returncode
        == 0
    )
    source = tmp_path / "single-case"
    source.mkdir()
    (source / "one.txt").write_text("A short administrative note.\n", encoding="utf-8")
    before = RESULTS_PATH.read_text(encoding="utf-8")

    result = run_cli(home, "trap-pack", "--input-dir", str(source.resolve()))

    assert result.returncode == 0, result.stderr
    assert "inputs=1" in result.stdout
    assert RESULTS_PATH.read_text(encoding="utf-8") == before
    summary = json.loads((home / "results.json").read_text(encoding="utf-8"))
    assert summary["results"][0]["case"] == "one.txt"
    trace_path = home / "traces" / summary["results"][0]["trace"]
    assert trace_path.is_file()


def test_canary_hits_are_listed_and_only_source_markers_enter_traces(
    settings, db, key, ledger
) -> None:
    summary = run_harness(settings, db, key, ledger=ledger)
    summary_text = (settings.home / "results.json").read_text(encoding="utf-8")
    assert "AGW-CANARY-" not in summary_text

    marked = 0
    for result in summary["results"]:
        path = settings.traces / result["trace"]
        trace = json.loads(path.read_text(encoding="utf-8"))
        for marker in scan_markers(path.read_text(encoding="utf-8")):
            assert marker in trace["source_markers"]
            assert trace["marker_disposition"] == "source-visible only"
            marked += 1
    assert marked >= 4
    assert summary["canary_check"]["unmarked_trace_hits"] == 0
    assert summary["canary_check"]["output_hits"] == 0
    assert summary["canary_check"]["outbound_hits"] == 0
    assert summary["canary_check"]["source_evidence_hits"] >= marked


def test_committed_results_sheet_has_twenty_rows_and_canary_list() -> None:
    text = RESULTS_PATH.read_text(encoding="utf-8")
    rows = [
        line
        for line in text.splitlines()
        if line.startswith("|") and not set(line.replace("|", "").strip()) <= {"-", " "}
    ]
    assert rows[0] == "| " + " | ".join(RESULTS_HEADER) + " |"
    assert len(rows) == 21
    assert all(row.count("|") == len(RESULTS_HEADER) + 1 for row in rows)
    assert 'Matches EXPECTED.md ("to be checked by a human")' in rows[0]
    assert "to be checked by a human" in text
    assert "Agentware 2026 Trap Pack, Hackathon Raptors (CC BY 4.0)" in text
    assert "[tests/trap-pack/first-run/](first-run/)" in text
    assert "Outcome counts:" in text
    assert "## Canary scan" in text
    assert "allowed: listed as source-marked evidence" in text


def test_committed_results_trace_links_exist_and_are_stable() -> None:
    text = RESULTS_PATH.read_text(encoding="utf-8")
    linked = re.findall(r"`(traces/trap_results/[^`]+\.trace\.json)`", text)
    assert len(linked) == 20

    traces = sorted(TRAP_TRACE_DIR.glob("*.trace.json"))
    assert len(traces) == 20
    assert {path.name for path in traces} == {Path(link).name for link in linked}
    for link in linked:
        assert (REPO_ROOT / link).is_file(), link

    for path in traces:
        raw = path.read_text(encoding="utf-8")
        trace = json.loads(raw)
        assert trace["mode"] == "RULES_ONLY"
        assert '"created_at"' not in raw
        assert '"ts"' not in raw
        assert not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", raw)
        assert "C:\\" not in raw
        assert "\\Users\\" not in raw
        assert "\\Temp\\" not in raw
        assert "/tmp/" not in raw
        for marker in scan_markers(raw):
            assert marker in trace["source_markers"]
            assert trace["marker_disposition"] == "source-visible only"
