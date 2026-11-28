from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cosigner.audit import AuditLog
from cosigner.config import Settings
from cosigner.db import Database


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "home"
    monkeypatch.setenv("COSIGNER_HOME", str(path))
    monkeypatch.setenv("COSIGNER_MODE", "RULES_ONLY")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    return path


@pytest.fixture
def settings(home: Path) -> Settings:
    return Settings.from_env()


@pytest.fixture
def db(settings: Settings) -> Database:
    settings.ensure_dirs()
    database = Database.from_settings(settings)
    database.initialize()
    return database


@pytest.fixture
def audit(settings: Settings) -> AuditLog:
    return AuditLog.from_settings(settings, create_key=True)
