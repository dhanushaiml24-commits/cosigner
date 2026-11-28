from __future__ import annotations

from pathlib import Path

import pytest

from cosigner.config import Settings


def test_cosigner_home_is_respected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom-home"
    monkeypatch.setenv("COSIGNER_HOME", str(custom))
    settings = Settings.from_env()
    assert settings.home == custom.resolve()
    assert settings.db_path == custom.resolve() / "cosigner.db"
    assert settings.inbox_dir == custom.resolve() / "inbox"


def test_default_home_falls_back_to_userprofile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("COSIGNER_HOME", raising=False)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    settings = Settings.from_env()
    assert settings.home == (tmp_path / "profile" / ".cosigner").resolve()


def test_llm_configuration_comes_from_env_and_key_is_not_in_repr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "test-model")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9999/v1/")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-secret")
    settings = Settings.from_env()
    assert settings.llm_model == "test-model"
    assert settings.llm_base_url == "http://127.0.0.1:9999/v1"
    assert settings.llm_api_key == "sk-test-secret"
    assert settings.has_llm_key is True
    assert "sk-test-secret" not in repr(settings)


def test_invalid_mode_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COSIGNER_MODE", "NOT_A_MODE")
    with pytest.raises(ValueError, match="COSIGNER_MODE"):
        Settings.from_env()


def test_invalid_cap_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COSIGNER_PER_PAYMENT_CAP_MINOR", "0")
    with pytest.raises(ValueError, match="PER_PAYMENT_CAP"):
        Settings.from_env()
