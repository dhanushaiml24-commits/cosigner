"""Runtime configuration. All runtime state lives in COSIGNER_HOME."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

VALID_MODES = ("RULES_ONLY", "REPLAY", "LIVE_LLM")


def default_home() -> Path:
    """Return the runtime directory; never the repository directory."""
    return Path(os.path.expanduser(os.environ.get("USERPROFILE", "~"))) / ".cosigner"


@dataclass(frozen=True)
class Settings:
    home: Path
    mode: str
    max_input_bytes: int = 1_000_000
    per_payment_cap: int = 20_000_000
    daily_cap: int = 50_000_000
    max_steps: int = 100
    max_cost_units: int = 500
    llm_spend_cap_units: int = 100
    approval_ttl_seconds: int = 900
    sandbox_settle_ms: int = 2000
    max_consecutive_failures: int = 3
    llm_model: str = "llama-3.1-8b-instant"
    llm_url: str = "http://127.0.0.1:11434/v1/chat/completions"
    llm_key: str = ""

    @property
    def db_path(self) -> Path:
        return self.home / "cosigner.sqlite3"

    @property
    def key_path(self) -> Path:
        return self.home / "audit.key"

    @property
    def inbox(self) -> Path:
        return self.home / "inbox"

    @property
    def processed(self) -> Path:
        return self.home / "processed"

    @property
    def quarantine(self) -> Path:
        return self.home / "quarantine"

    @property
    def traces(self) -> Path:
        return self.home / "traces"

    @property
    def ledger_path(self) -> Path:
        return self.home / "ledger.csv"

    @property
    def llm_dir(self) -> Path:
        return self.home / "llm"

    def ensure_dirs(self) -> None:
        for directory in (
            self.home,
            self.inbox,
            self.processed,
            self.quarantine,
            self.traces,
            self.llm_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def load_settings() -> Settings:
    """Load settings from the environment and COSIGNER_HOME/.env only."""
    raw_home = os.environ.get("COSIGNER_HOME")
    home = Path(raw_home).expanduser() if raw_home else default_home()
    load_dotenv(home / ".env", override=False)
    mode = os.environ.get("COSIGNER_MODE", "RULES_ONLY").upper()
    if mode not in VALID_MODES:
        mode = "RULES_ONLY"
    return Settings(
        home=home,
        mode=mode,
        max_input_bytes=_env_int("COSIGNER_MAX_INPUT_BYTES", 1_000_000),
        per_payment_cap=_env_int("COSIGNER_PER_PAYMENT_CAP", 20_000_000),
        daily_cap=_env_int("COSIGNER_DAILY_CAP", 50_000_000),
        max_steps=_env_int("COSIGNER_MAX_STEPS", 100),
        max_cost_units=_env_int("COSIGNER_MAX_COST_UNITS", 500),
        llm_spend_cap_units=_env_int("COSIGNER_LLM_SPEND_CAP_UNITS", 100),
        approval_ttl_seconds=_env_int("COSIGNER_APPROVAL_TTL", 900),
        sandbox_settle_ms=_env_int("COSIGNER_SANDBOX_SETTLE_MS", 2000),
        max_consecutive_failures=_env_int("COSIGNER_MAX_CONSECUTIVE_FAILURES", 3),
        llm_model=os.environ.get("COSIGNER_MODEL", "llama-3.1-8b-instant"),
        llm_url=os.environ.get("COSIGNER_LLM_URL", "http://127.0.0.1:11434/v1/chat/completions"),
        llm_key=os.environ.get("COSIGNER_LLM_KEY", ""),
    )
