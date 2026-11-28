"""C0 smoke tests: the package runs as a module without any credentials."""

from __future__ import annotations

import subprocess
import sys

from conftest import REPO_ROOT, clean_env


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_module_help_works() -> None:
    result = run_cli("--help")
    assert result.returncode == 0, result.stderr
    assert "usage: cosigner" in result.stdout
    assert "Cosigner" in result.stdout


def test_mode_command_reports_rules_only() -> None:
    result = run_cli("mode")
    assert result.returncode == 0, result.stderr
    assert "mode=RULES_ONLY" in result.stdout
    assert "home=" in result.stdout


def test_runtime_home_is_isolated_from_repository(home) -> None:
    result = run_cli("mode")
    assert str(home) in result.stdout
    assert not (REPO_ROOT / "cosigner.sqlite3").exists()
