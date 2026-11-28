"""Shared test fixtures: a fresh runtime home for every test, no credentials."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cosigner.config import Settings, load_settings

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
KEY_NAMES = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "COSIGNER_LLM_KEY", "COSIGNER_LLM_URL")


@pytest.fixture(autouse=True)
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("COSIGNER_HOME", str(home))
    monkeypatch.setenv("COSIGNER_MODE", "RULES_ONLY")
    for name in KEY_NAMES:
        monkeypatch.delenv(name, raising=False)
    result = load_settings()
    result.ensure_dirs()
    return result


@pytest.fixture
def home(settings: Settings) -> Path:
    return settings.home


@pytest.fixture
def key(settings: Settings):
    from cosigner.audit import AuditKey

    return AuditKey(settings.key_path, create=True)


@pytest.fixture
def db(settings: Settings, key):
    from cosigner.db import Database

    database = Database(settings)
    database.initialize(key.value)
    return database


@pytest.fixture
def ledger(settings: Settings, db, key):
    from cosigner.ledger import import_ledger

    path = REPO_ROOT / "fixtures" / "ledger.csv"
    return import_ledger(settings, db, key, path, path.read_bytes())


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for subprocess tests: isolated home, no keys, importable package."""
    env = {key: value for key, value in os.environ.items() if key not in KEY_NAMES}
    env["COSIGNER_HOME"] = str(os.environ.get("COSIGNER_HOME", ""))
    env["COSIGNER_MODE"] = os.environ.get("COSIGNER_MODE", "RULES_ONLY")
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + existing if existing else "")
    if extra:
        env.update(extra)
    return env
