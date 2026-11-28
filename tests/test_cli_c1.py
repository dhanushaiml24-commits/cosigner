"""C1 CLI coverage: init, status, verify-audit."""

from __future__ import annotations

import sqlite3
import subprocess
import sys

from conftest import REPO_ROOT, clean_env


def run_cli(home, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_init_status_and_verify_audit(home) -> None:
    result = run_cli(home, "init")
    assert result.returncode == 0, result.stderr
    assert "audit=CLEAN" in result.stdout
    assert (home / "audit.key").exists()

    status = run_cli(home, "status")
    assert status.returncode == 0, status.stderr
    assert "control=RUNNING" in status.stdout
    assert "audit=CLEAN" in status.stdout

    verified = run_cli(home, "verify-audit")
    assert verified.returncode == 0, verified.stderr
    assert "audit=CLEAN" in verified.stdout


def test_verify_audit_fails_after_tampering(home) -> None:
    assert run_cli(home, "init").returncode == 0
    db_path = home / "cosigner.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE audit_log SET action = 'FORGED' WHERE seq = 1")
        conn.commit()
    finally:
        conn.close()
    result = run_cli(home, "verify-audit")
    assert result.returncode == 1
    assert "audit=TAMPERED" in result.stdout


def test_status_before_init_is_honest(home) -> None:
    result = run_cli(home, "status")
    assert result.returncode == 0
    assert "status=UNINITIALIZED" in result.stdout
