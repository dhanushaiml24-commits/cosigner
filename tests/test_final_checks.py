"""C12: documentation accuracy, repository hygiene and final guardrails."""

from __future__ import annotations

import argparse
import subprocess

import pytest

from conftest import REPO_ROOT
from cosigner.cli import build_parser
from cosigner.gateway import EffectError, ToolGateway

REQUIRED_DOCS = (
    "README.md",
    "AGENT.md",
    "SAFETY.md",
    "THIRD_PARTY.md",
    "docs/DESIGN.md",
    "docs/BUILD_RULES.md",
    ".env.example",
    "PROGRESS.md",
    "LICENSE",
)


def tracked_files() -> tuple[str, ...]:
    result = subprocess.run(
        ["git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0
    return tuple(line.strip() for line in result.stdout.splitlines() if line.strip())


def test_required_documentation_exists_and_is_substantive() -> None:
    for name in REQUIRED_DOCS:
        path = REPO_ROOT / name
        assert path.is_file(), name
        assert len(path.read_text(encoding="utf-8")) > 200, name

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    agent = (REPO_ROOT / "AGENT.md").read_text(encoding="utf-8")
    safety = (REPO_ROOT / "SAFETY.md").read_text(encoding="utf-8")
    third_party = (REPO_ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")

    assert "AI coding tools" in readme
    assert "tamper-evident" in readme.lower() or "tamper-evident" in safety
    for label in ("RULES_ONLY", "REPLAY", "LIVE_LLM"):
        assert label in readme and label in agent
    assert "MIT" in readme and "MIT" in third_party
    assert "no API key" in readme.lower() or "No API key" in readme


def test_env_example_contains_no_secret_values() -> None:
    raw = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    values: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, value = stripped.split("=", 1)
        values[name.strip()] = value.strip()
    assert values["COSIGNER_MODE"] == "RULES_ONLY"
    assert values["COSIGNER_LLM_KEY"] == ""
    secret_names = [name for name in values if name.endswith(("KEY", "TOKEN", "SECRET"))]
    assert secret_names
    assert all(values[name] == "" for name in secret_names)


def test_readme_documents_real_cli_commands() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    parser = build_parser()
    help_text = parser.format_help()
    commands = (
        "init",
        "status",
        "verify-audit",
        "run",
        "prepare-payments",
        "approve",
        "pay",
        "reconcile",
        "stop",
        "resume",
        "trap-pack",
        "demo",
        "serve",
        "traps",
    )
    for command in commands:
        assert command in help_text
        assert command in readme
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    assert "--repo" in subparsers.choices["audit-export"].format_help()
    assert "audit-export --repo" in readme


def test_repository_does_not_track_runtime_data_or_secrets() -> None:
    files = tracked_files()
    forbidden_extensions = (".sqlite3", ".key", ".db", ".env")
    for name in files:
        lowered = name.lower()
        assert not lowered.endswith(forbidden_extensions), name
        assert lowered not in {"results.json", "transcript.json"}, name
        if lowered.endswith("/results.json") or lowered.endswith("/transcript.json"):
            assert lowered.startswith("tests/trap-pack/first-run/"), name
    assert (REPO_ROOT / ".env.example").is_file()


def test_progress_marks_every_checkpoint_done() -> None:
    progress = (REPO_ROOT / "PROGRESS.md").read_text(encoding="utf-8")
    unchecked = [line for line in progress.splitlines() if line.startswith("- [ ] C")]
    assert len(unchecked) <= 1
    assert all(line.startswith("- [ ] C12") for line in unchecked)
    assert progress.count("- [x] C") >= 12
    assert (
        "NEXT: C12 Docs and final checks" in progress
        or "NEXT: all checkpoints complete" in progress
    )


def test_gateway_detects_a_repeated_effect_and_audits_it(settings, db, key) -> None:
    gateway = ToolGateway(settings, db, key)
    effect_id = gateway.enqueue("write_trace", {"name": "loop", "body": {}}, "loop-1")
    gateway.run(effect_id)
    with pytest.raises(EffectError, match="loop"):
        gateway.run(effect_id)
    assert gateway.steps == 1
