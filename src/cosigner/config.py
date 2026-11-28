"""Runtime configuration.

All secrets are read from the environment / .env and are never written into
the repository.  ``COSIGNER_HOME`` is respected; the fallback is
``%USERPROFILE%\\.cosigner`` on Windows and ``~/.cosigner`` elsewhere.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from .models import ExtractionMode

DEFAULT_HOME_NAME = ".cosigner"


def _default_home() -> Path:
    profile = os.environ.get("USERPROFILE")
    if profile:
        return Path(profile).expanduser() / DEFAULT_HOME_NAME
    return Path.home() / DEFAULT_HOME_NAME


def _path_from_env(name: str, default: Path) -> Path:
    raw = os.environ.get(name)
    if raw is not None and raw.strip():
        return Path(raw).expanduser()
    return default


def _int_from_env(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _mode_from_env() -> ExtractionMode:
    raw = os.environ.get("COSIGNER_MODE", ExtractionMode.RULES_ONLY.value)
    normalized = raw.strip().upper()
    try:
        return ExtractionMode(normalized)
    except ValueError as exc:
        allowed = ", ".join(mode.value for mode in ExtractionMode)
        raise ValueError(
            f"COSIGNER_MODE must be one of {allowed}, got {raw!r}"
        ) from exc


@dataclass(frozen=True)
class Settings:
    home: Path
    db_path: Path
    inbox_dir: Path
    raw_dir: Path
    outbox_dir: Path
    traces_dir: Path
    secrets_dir: Path
    audit_key_path: Path
    owner_token_path: Path
    mode: ExtractionMode
    llm_model: str
    llm_base_url: str
    llm_api_key: str | None = field(default=None, repr=False)
    llm_timeout_seconds: float = 30.0
    per_payment_cap_minor: int = 50_000
    daily_cap_minor: int = 100_000
    max_steps: int = 200
    max_llm_calls: int = 40
    max_llm_cost_micros: int = 200_000
    max_input_bytes: int = 5_000_000
    sandbox_base_url: str = "http://127.0.0.1:8765"

    @property
    def has_llm_key(self) -> bool:
        return bool(self.llm_api_key)

    def ensure_dirs(self) -> None:
        for path in (
            self.home,
            self.inbox_dir,
            self.raw_dir,
            self.outbox_dir,
            self.traces_dir,
            self.secrets_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, home_override: Path | None = None) -> "Settings":
        load_dotenv(override=False)

        if home_override is not None:
            home = Path(home_override).expanduser()
        else:
            home = _path_from_env("COSIGNER_HOME", _default_home())
        home = home.resolve()

        secrets_dir = home / "secrets"
        llm_api_key = (
            os.environ.get("LLM_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or None
        )

        return cls(
            home=home,
            db_path=home / "cosigner.db",
            inbox_dir=home / "inbox",
            raw_dir=home / "raw",
            outbox_dir=home / "outbox",
            traces_dir=home / "traces",
            secrets_dir=secrets_dir,
            audit_key_path=secrets_dir / "audit.key",
            owner_token_path=secrets_dir / "owner-token.json",
            mode=_mode_from_env(),
            llm_model=(os.environ.get("LLM_MODEL") or "gpt-4o-mini").strip(),
            llm_base_url=(
                os.environ.get("LLM_BASE_URL") or "https://api.openai.com/v1"
            ).strip().rstrip("/"),
            llm_api_key=llm_api_key,
            llm_timeout_seconds=float(
                os.environ.get("LLM_TIMEOUT_SECONDS") or "30"
            ),
            per_payment_cap_minor=_int_from_env(
                "COSIGNER_PER_PAYMENT_CAP_MINOR", 50_000, minimum=1
            ),
            daily_cap_minor=_int_from_env(
                "COSIGNER_DAILY_CAP_MINOR", 100_000, minimum=1
            ),
            max_steps=_int_from_env("COSIGNER_MAX_STEPS", 200, minimum=1),
            max_llm_calls=_int_from_env("COSIGNER_MAX_LLM_CALLS", 40, minimum=0),
            max_llm_cost_micros=_int_from_env(
                "COSIGNER_MAX_LLM_COST_MICROS", 200_000, minimum=0
            ),
            max_input_bytes=_int_from_env(
                "COSIGNER_MAX_INPUT_BYTES", 5_000_000, minimum=1024
            ),
            sandbox_base_url=(
                os.environ.get("COSIGNER_SANDBOX_BASE_URL")
                or "http://127.0.0.1:8765"
            ).rstrip("/"),
        )

    def budget_limits(self) -> "BudgetLimits":
        from .models import BudgetLimits

        return BudgetLimits(
            per_payment_cap_minor=self.per_payment_cap_minor,
            daily_cap_minor=self.daily_cap_minor,
            max_steps=self.max_steps,
            max_llm_calls=self.max_llm_calls,
            max_llm_cost_micros=self.max_llm_cost_micros,
        )
