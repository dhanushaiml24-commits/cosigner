"""The single choke point for every side effect.

All effects are queued in the outbox (``effects`` table), claimed through an
audited compare-and-set transition, and executed by a handler that the gateway
selects. The gateway checks the persisted control state, step/cost budgets and
an explicit permission set. Network-capable tools are refused whenever a
database transaction is open on this thread.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .audit import append_event
from .config import Settings
from .db import Database, cas_transition
from .models import ControlState, EffectState, utcnow
from .state import apply_transition

DEFAULT_PERMISSIONS = frozenset({"local_write"})


@dataclass(frozen=True)
class ToolSpec:
    name: str
    network: bool
    cost_units: int
    permission: str
    description: str = ""


TOOLS: dict[str, ToolSpec] = {
    "write_trace": ToolSpec(
        "write_trace", False, 1, "local_write", "Write a trace file inside COSIGNER_HOME"
    ),
    "archive": ToolSpec(
        "archive", False, 1, "local_write", "Move an input file inside COSIGNER_HOME"
    ),
    "sandbox_call": ToolSpec(
        "sandbox_call", True, 1, "sandbox", "Call the local-only sandbox (network)"
    ),
}


class ToolDenied(Exception):
    """The tool is unknown or not permitted."""


class ToolBudgetExceeded(Exception):
    """A step or cost budget would be exceeded."""


class ControlHalted(Exception):
    """The persisted control state is not RUNNING."""


class NetworkInTransaction(Exception):
    """A network-capable tool was requested with a DB transaction open."""


class EffectError(Exception):
    """The outbox row is missing or in the wrong state."""


def safe_name(name: str) -> str:
    """Validate a filename that will be created inside COSIGNER_HOME."""
    if not name or name != os.path.basename(name):
        raise ToolDenied("unsafe effect name")
    if ".." in name or ":" in name or "/" in name or "\\" in name:
        raise ToolDenied("unsafe effect name")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")[:80]
    if not cleaned:
        raise ToolDenied("unsafe effect name")
    return cleaned


def write_trace_handler(settings: Settings) -> Callable[[dict], dict]:
    """Local-only effect: atomically write JSON to the traces directory."""

    def handler(payload: dict) -> dict:
        name = safe_name(str(payload.get("name", "")))
        body = payload.get("body", {})
        if not isinstance(body, dict):
            raise ToolDenied("trace body must be an object")
        directory = settings.traces.resolve()
        target = directory / f"{name}.json"
        tmp = directory / f"{name}.json.tmp"
        raw = (json.dumps(body, sort_keys=True, indent=2) + "\n").encode("utf-8")
        directory.mkdir(parents=True, exist_ok=True)
        with open(tmp, "wb") as stream:
            stream.write(raw)
        os.replace(tmp, target)
        return {"path": str(target), "bytes": len(raw)}

    return handler


def archive_handler(settings: Settings) -> Callable[[dict], dict]:
    """Local-only effect: move an input file between directories in COSIGNER_HOME."""

    def handler(payload: dict) -> dict:
        source = Path(str(payload.get("source", "")))
        bucket = str(payload.get("bucket", "processed"))
        if bucket not in {"processed", "quarantine"}:
            raise ToolDenied("unknown archive bucket")
        home = settings.home.resolve()
        if not source.resolve().is_relative_to(home):
            raise ToolDenied("archive source outside COSIGNER_HOME")
        directory = (settings.processed if bucket == "processed" else settings.quarantine).resolve()
        if not directory.is_relative_to(home):
            raise ToolDenied("archive target outside COSIGNER_HOME")
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / safe_name(source.name)
        os.replace(source, target)
        return {"path": str(target)}

    return handler


class ToolGateway:
    """Queue, guard and execute effects. One instance tracks step/cost budgets."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        key: bytes,
        granted: frozenset[str] | set[str] = DEFAULT_PERMISSIONS,
    ) -> None:
        self.settings = settings
        self.db = db
        self.key = getattr(key, "value", key)
        self.granted = frozenset(granted)
        self._steps = 0
        self._cost = 0
        self._seen: set[str] = set()
        self._handlers: dict[str, Callable[[dict], dict]] = {
            "write_trace": write_trace_handler(settings),
            "archive": archive_handler(settings),
        }

    @property
    def steps(self) -> int:
        return self._steps

    @property
    def cost_units(self) -> int:
        return self._cost

    def register(self, name: str, handler: Callable[[dict], dict]) -> None:
        """Attach a handler for a declared tool (used by the sandbox in C7)."""
        if name not in TOOLS:
            raise ToolDenied(f"unknown tool {name}")
        self._handlers[name] = handler

    def _guard(self, name: str, network: bool | None = None) -> ToolSpec:
        spec = TOOLS.get(name)
        if spec is None:
            raise ToolDenied(f"unknown tool {name}")
        if spec.permission not in self.granted:
            raise ToolDenied(f"permission {spec.permission} not granted for {name}")
        state = self.db.control_state()
        if state != ControlState.RUNNING.value:
            raise ControlHalted(f"control state is {state}")
        if network is None:
            network = spec.network
        if network and self.db.in_transaction():
            raise NetworkInTransaction("network tool requested with an open database transaction")
        if self._steps + 1 > self.settings.max_steps:
            raise ToolBudgetExceeded("step budget exhausted")
        if self._cost + spec.cost_units > self.settings.max_cost_units:
            raise ToolBudgetExceeded("cost budget exhausted")
        return spec

    def enqueue(
        self,
        kind: str,
        payload: dict,
        idempotency_key: str,
        item_id: str | None = None,
    ) -> str:
        """Add an effect to the outbox. Replaying the same key is a no-op."""
        if kind not in TOOLS:
            raise ToolDenied(f"unknown tool {kind}")
        if not idempotency_key:
            raise ToolDenied("idempotency key is required")
        effect_id = "eff-" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
        with self.db.transaction() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO effects"
                " (id, item_id, kind, payload, idempotency_key, state, result, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
                (
                    effect_id, item_id, kind,
                    json.dumps(payload, sort_keys=True), idempotency_key,
                    EffectState.PENDING.value, utcnow(), utcnow(),
                ),
            )
            if cur.rowcount == 1:
                append_event(
                    conn, self.key, "gateway", "EFFECT_QUEUED", "effects", effect_id,
                    {"mode": self.settings.mode, "kind": kind, "key": idempotency_key},
                )
        return effect_id

    def pending(self) -> tuple[str, ...]:
        conn = self.db.connect()
        try:
            rows = conn.execute(
                "SELECT id FROM effects WHERE state = ? ORDER BY created_at, id",
                (EffectState.PENDING.value,),
            ).fetchall()
            return tuple(str(row[0]) for row in rows)
        finally:
            conn.close()

    def run(self, effect_id: str, handler: Callable[[dict], dict] | None = None) -> dict:
        """Claim one pending effect, run its handler outside any transaction, finish it."""
        conn = self.db.connect()
        try:
            row = conn.execute("SELECT * FROM effects WHERE id = ?", (effect_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise EffectError(f"unknown effect {effect_id}")
        if effect_id in self._seen:
            with self.db.transaction() as conn:
                append_event(
                    conn, self.key, "gateway", "EFFECT_LOOP_DETECTED", "effects", effect_id,
                    {"mode": self.settings.mode, "key": str(row["idempotency_key"])},
                )
            raise EffectError(f"effect loop detected: {effect_id}")
        kind = str(row["kind"])
        spec = self._guard(kind)
        if str(row["state"]) != EffectState.PENDING.value:
            raise EffectError(f"effect {effect_id} is {row['state']}, expected PENDING")

        apply_transition(
            self.db, self.key, "effects", effect_id, EffectState.SENDING.value,
            "gateway", "claimed", mode=self.settings.mode,
        )
        self._steps += 1
        self._cost += spec.cost_units
        self._seen.add(effect_id)
        payload = json.loads(str(row["payload"]))
        fn = handler or self._handlers.get(kind)
        if fn is None:
            self.finish(effect_id, EffectState.FAILED.value, "EFFECT_FAILED", {"error": "NO_HANDLER"})
            raise ToolDenied(f"no handler registered for {kind}")
        try:
            result = fn(payload)
        except BaseException as exc:
            self.finish(
                effect_id, EffectState.FAILED.value, "EFFECT_FAILED",
                {"error": f"{type(exc).__name__}: {str(exc)[:200]}"},
            )
            raise
        if not isinstance(result, dict):
            self.finish(
                effect_id, EffectState.FAILED.value, "EFFECT_FAILED",
                {"error": "handler result must be an object"},
            )
            raise ToolDenied("handler result must be an object")
        self.finish(effect_id, EffectState.DONE.value, "EFFECT_DONE", result)
        return result

    def finish(self, effect_id: str, new_state: str, action: str, result: dict) -> None:
        """CAS SENDING -> terminal state and store the result in one transaction."""
        with self.db.transaction() as conn:
            cas_transition(
                conn, self.key, "effects", effect_id,
                EffectState.SENDING.value, new_state, "gateway", action,
                mode=self.settings.mode,
            )
            conn.execute(
                "UPDATE effects SET result = ?, updated_at = ? WHERE id = ?",
                (json.dumps(result, sort_keys=True), utcnow(), effect_id),
            )
            append_event(
                conn, self.key, "gateway", action, "effects", effect_id,
                {"mode": self.settings.mode, "result_keys": sorted(result)},
            )

    def fail(self, effect_id: str, error: str) -> None:
        """Mark a claimed effect FAILED (used by callers that need explicit failure)."""
        self.finish(
            effect_id, EffectState.FAILED.value, "EFFECT_FAILED",
            {"error": error[:500]},
        )

    def cancel_pending(self, reason: str = "halt") -> tuple[str, ...]:
        """Cancel every queued effect when the control state is halted."""
        cancelled: list[str] = []
        for effect_id in self.pending():
            apply_transition(
                self.db, self.key, "effects", effect_id,
                EffectState.CANCELLED.value, "gateway", reason[:200],
                mode=self.settings.mode,
            )
            cancelled.append(effect_id)
        return tuple(cancelled)
