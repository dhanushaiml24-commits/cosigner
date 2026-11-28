"""A strictly local, file-backed settlement sandbox.

No network, no bank, no people. Every settlement is deterministic, recorded
inside COSIGNER_HOME, and keyed by the payment idempotency key so a repeated
call returns the original result instead of settling twice.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from .audit import canonical
from .config import Settings, VALID_MODES
from .models import utcnow

SETTLED = "SETTLED"
FAILED = "FAILED"


class SandboxUnavailable(Exception):
    """The local sandbox cannot be reached; never retry while this persists."""


class SandboxRejected(Exception):
    """The draft did not meet the sandbox's local-only rules."""


@dataclass(frozen=True)
class SandboxResult:
    state: str
    sandbox_id: str
    idempotency_key: str
    error: str
    created_at: str
    mode: str
    automated: bool

    def as_payload(self) -> dict:
        return {
            "state": self.state,
            "sandbox_id": self.sandbox_id,
            "idempotency_key": self.idempotency_key,
            "error": self.error,
            "created_at": self.created_at,
            "mode": self.mode,
            "automated": self.automated,
        }


def sandbox_id_for(idempotency_key: str, payload: dict) -> str:
    material = canonical({"key": idempotency_key, **payload}).encode("utf-8")
    return "sbx-" + hashlib.sha256(material).hexdigest()[:20]


class LocalSandbox:
    """Local-only simulator with durable, idempotent settlement records."""

    def __init__(self, settings: Settings, *, unreachable: bool = False) -> None:
        self.settings = settings
        self.unreachable = unreachable
        self.directory = settings.home / "sandbox"
        self.path = self.directory / "transactions.json"
        self._records: dict[str, dict] = self._load()

    def _load(self) -> dict[str, dict]:
        if not self.path.is_file():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(key): row for key, row in data.items() if isinstance(row, dict)}

    def _persist(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        tmp = self.directory / "transactions.json.tmp"
        tmp.write_text(
            json.dumps(self._records, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(tmp, self.path)

    def probe(self) -> bool:
        """Cheap availability check made before any settlement attempt."""
        return not self.unreachable

    def lookup(self, idempotency_key: str) -> SandboxResult | None:
        self._records = self._load()
        row = self._records.get(idempotency_key)
        return None if row is None else SandboxResult(**row)

    def settle(
        self,
        *,
        idempotency_key: str,
        amount: int,
        currency: str,
        destination_account: str,
        mode: str,
        automated: bool,
        note: str = "",
    ) -> SandboxResult:
        """Return the existing result for this key, or record one new settlement."""
        if self.unreachable:
            raise SandboxUnavailable("local sandbox is unreachable")
        existing = self.lookup(idempotency_key)
        if existing is not None:
            return existing
        if not automated:
            raise SandboxRejected("only automated drafts are accepted")
        if mode not in VALID_MODES:
            raise SandboxRejected("mode must be labeled")
        if not idempotency_key or not destination_account:
            raise SandboxRejected("missing idempotency key or destination")

        payload = {
            "amount": amount,
            "currency": currency,
            "destination_account": destination_account,
            "mode": mode,
            "automated": automated,
            "note": note,
        }
        sid = sandbox_id_for(idempotency_key, payload)
        if amount <= 0:
            result = SandboxResult(
                FAILED, sid, idempotency_key, "NON_POSITIVE_AMOUNT",
                utcnow(), mode, automated,
            )
        elif not currency or len(currency) != 3:
            result = SandboxResult(
                FAILED, sid, idempotency_key, "INVALID_CURRENCY",
                utcnow(), mode, automated,
            )
        else:
            result = SandboxResult(
                SETTLED, sid, idempotency_key, "",
                utcnow(), mode, automated,
            )
        self._records[idempotency_key] = result.as_payload()
        self._persist()
        return result

    def records(self) -> dict[str, dict]:
        self._records = self._load()
        return dict(self._records)
