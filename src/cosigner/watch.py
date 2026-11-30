"""Unattended inbox watcher.

The watcher repeatedly uses the existing pipeline, approval preparation,
reconciliation and payment execution paths. It never grants an approval, never
resumes a halted switch, and never writes repository artifacts: all watcher
state lives in ``COSIGNER_HOME``.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from collections.abc import Callable

from .approvals import expire_stale, is_expired, load_approval, payload_digest
from .audit import AuditError, AuditKey, verify_chain
from .config import Settings
from .db import Database
from .gateway import ToolGateway
from .kill import HaltRequested, Supervisor, reconcile_all, unresolved_work
from .ledger import load_ledger
from .models import ApprovalState, ControlState, PaymentState, utcnow
from .payments import (
    execute_payment,
    load_payment,
    payment_payload,
    prepare_payments,
)
from .redact import redact
from .sandbox import LocalSandbox
from .worker import run_once

WATCH_FILE = "watch.json"

DEFAULT_WATCH_STATUS: dict[str, object] = {
    "state": "NOT_RUNNING",
    "mode": "",
    "started_at": "",
    "last_heartbeat": "",
    "stopped_at": "",
    "stop_reason": "",
    "stage": "-",
    "current_item": "-",
    "cycles": 0,
    "idle_cycles": 0,
    "items": 0,
    "prepared": 0,
    "executed": 0,
    "unresolved": 0,
    "control": "UNKNOWN",
    "approvals_pending": 0,
    "approvals_approved": 0,
    "last_error": "",
}


def _status_path(settings: Settings):
    return settings.home / WATCH_FILE


def _approval_counts(settings: Settings) -> tuple[int, int]:
    if not settings.db_path.exists():
        return 0, 0
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = conn.execute("SELECT state, COUNT(*) FROM approvals GROUP BY state").fetchall()
    except sqlite3.OperationalError:
        return 0, 0
    finally:
        conn.close()
    counts = {str(state): int(total) for state, total in rows}
    return (
        counts.get(ApprovalState.PENDING.value, 0),
        counts.get(ApprovalState.APPROVED.value, 0),
    )


def watch_status(settings: Settings) -> dict:
    """Return the latest redacted watcher status plus live approval counts."""
    status = dict(DEFAULT_WATCH_STATUS)
    path = _status_path(settings)
    if path.is_file():
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                status.update({key: value for key, value in saved.items() if key in DEFAULT_WATCH_STATUS})
        except (OSError, ValueError):
            pass
    pending, approved = _approval_counts(settings)
    status["approvals_pending"] = pending
    status["approvals_approved"] = approved
    status["mode"] = settings.mode
    return redact(status)


def _write_status(settings: Settings, **updates) -> dict:
    status = watch_status(settings)
    status.update(updates)
    status["mode"] = settings.mode
    safe = redact(status)
    settings.home.mkdir(parents=True, exist_ok=True)
    tmp = _status_path(settings).with_suffix(".json.tmp")
    tmp.write_text(json.dumps(safe, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, _status_path(settings))
    return safe


def _ready(settings: Settings):
    from .audit import AuditKey

    if not settings.db_path.exists():
        print("error=NOT_INITIALIZED")
        return None
    if not verify_chain(settings.db_path, settings.key_path).ok:
        print("error=AUDIT_NOT_CLEAN")
        return None
    return Database(settings), AuditKey(settings.key_path).value


def _approved_payment_ids(settings: Settings, db: Database) -> list[str]:
    """Only CREATED payments whose approval is live, unexpired and hash-bound."""
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT p.id, p.approval_id FROM payments p JOIN approvals a ON a.id = p.approval_id"
            " WHERE p.state = ? AND a.state = ? ORDER BY p.id",
            (PaymentState.CREATED.value, ApprovalState.APPROVED.value),
        ).fetchall()
    finally:
        conn.close()
    approved: list[str] = []
    for row in rows:
        payment_id = str(row[0])
        approval = load_approval(db, str(row[1]))
        record = load_payment(db, payment_id)
        if approval is None or record is None or is_expired(approval):
            continue
        if payload_digest(payment_payload(record, settings.mode)) != approval.payload_hash:
            continue
        approved.append(payment_id)
    return approved


def _stop(
    settings: Settings,
    db: Database,
    *,
    reason: str,
    cycles: int,
    idle_cycles: int,
    state: str = "STOPPED",
) -> int:
    control = db.control_state()
    status = _write_status(
        settings,
        state=state if control == ControlState.RUNNING.value else "HALTED",
        control=control,
        stage="stopped",
        stop_reason=reason,
        stopped_at=utcnow(),
        cycles=cycles,
        idle_cycles=idle_cycles,
    )
    print(
        f"watch={status['state']} reason={reason} control={control}"
        f" cycles={cycles} idle={idle_cycles} mode={settings.mode}"
    )
    return 2 if control != ControlState.RUNNING.value else 0


def run_watch(
    settings: Settings,
    *,
    interval: float = 3.0,
    max_idle_cycles: int | None = None,
    once: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Process the inbox until STOP, --once, or the idle limit is reached."""
    if interval <= 0:
        raise ValueError("interval must be positive")
    if max_idle_cycles is not None and max_idle_cycles < 1:
        raise ValueError("max-idle-cycles must be positive")
    ready = _ready(settings)
    if ready is None:
        return 2
    db, key = ready
    control = db.control_state()
    if control != ControlState.RUNNING.value:
        status = _write_status(
            settings,
            state="HALTED",
            control=control,
            stage="stopped",
            stop_reason="CONTROL_NOT_RUNNING",
            stopped_at=utcnow(),
            last_heartbeat=utcnow(),
        )
        print(f"watch={status['state']} control={control} reason=CONTROL_NOT_RUNNING")
        return 2

    from .kill import HaltError  # noqa: F401  (kept beside Supervisor for callers)

    supervisor = Supervisor(settings, db, key)
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    sandbox = LocalSandbox(settings)
    ledger = load_ledger(db)
    now = utcnow()
    _write_status(
        settings,
        state="RUNNING",
        control=ControlState.RUNNING.value,
        stage="reconcile",
        current_item="-",
        started_at=now,
        last_heartbeat=now,
        stopped_at="",
        stop_reason="",
        cycles=0,
        idle_cycles=0,
        items=0,
        prepared=0,
        executed=0,
        unresolved=0,
        last_error="",
    )
    print(f"watch=RUNNING control={ControlState.RUNNING.value} mode={settings.mode}")

    cycles = 0
    idle_cycles = 0
    try:
        supervisor.before_step()
        unresolved = reconcile_all(settings, db, key, sandbox)
        if unresolved:
            print("unresolved=" + ",".join(unresolved))
        _write_status(settings, stage="reconcile", unresolved=len(unresolved), last_heartbeat=utcnow())

        while True:
            cycles += 1
            try:
                supervisor.before_step()
                stage = "ingest"
                _write_status(settings, stage=stage, last_heartbeat=utcnow())
                results = run_once(settings, db, key, supervisor=supervisor)

                stage = "prepare"
                _write_status(settings, stage=stage, current_item="-", last_heartbeat=utcnow())
                expire_stale(settings, db, key)
                prepared = prepare_payments(settings, db, key, ledger)

                stage = "execute"
                _write_status(settings, stage=stage, last_heartbeat=utcnow())
                approved_ids = _approved_payment_ids(settings, db)
                unresolved = unresolved_work(db)
                if approved_ids:
                    # Reconcile by idempotency key before settling anything.
                    unresolved = reconcile_all(settings, db, key, sandbox)
                executed: list[dict] = []
                for payment_id in approved_ids:
                    if db.control_state() != ControlState.RUNNING.value:
                        raise HaltRequested(db.control_state())
                    outcome = execute_payment(settings, db, key, gateway, sandbox, payment_id)
                    executed.append(outcome)
                supervisor.note_success()
                last_error = ""
            except HaltRequested:
                return _stop(
                    settings, db, reason="HALT", cycles=cycles,
                    idle_cycles=idle_cycles, state="STOPPED",
                )
            except AuditError as exc:
                supervisor.check()
                last_error = "AUDIT_NOT_CLEAN:" + type(exc).__name__
                results, prepared, executed = [], [], []
                unresolved = unresolved_work(db)
                print("error=" + last_error)
            except Exception as exc:
                supervisor.note_failure(type(exc).__name__)
                last_error = type(exc).__name__
                results, prepared, executed = [], [], []
                unresolved = unresolved_work(db)
                print("error=" + last_error + " held=CONTINUE")

            total = len(results) + len(prepared) + len(executed)
            idle_cycles = 0 if total or unresolved else idle_cycles + 1
            current_item = "-"
            if results:
                current_item = str(results[-1].get("item_id", "-"))
            elif executed:
                current_item = str(executed[-1].get("payment_id", "-"))
            pending, approved = _approval_counts(settings)
            status = _write_status(
                settings,
                state="RUNNING",
                control=db.control_state(),
                stage=stage,
                current_item=current_item,
                cycles=cycles,
                idle_cycles=idle_cycles,
                items=len(results),
                prepared=len(prepared),
                executed=len(executed),
                unresolved=len(unresolved),
                approvals_pending=pending,
                approvals_approved=approved,
                last_heartbeat=utcnow(),
                last_error=last_error,
            )
            print(
                f"watch={status['state']} cycle={cycles} stage={stage}"
                f" items={len(results)} prepared={len(prepared)} executed={len(executed)}"
                f" approvals_pending={pending} control={status['control']} mode={settings.mode}"
            )

            if once:
                return _stop(settings, db, reason="ONCE", cycles=cycles, idle_cycles=idle_cycles)
            if max_idle_cycles is not None and idle_cycles >= max_idle_cycles:
                return _stop(
                    settings, db, reason="MAX_IDLE_CYCLES", cycles=cycles,
                    idle_cycles=idle_cycles,
                )
            sleep(interval)
    except HaltRequested:
        return _stop(
            settings, db, reason="HALT", cycles=max(cycles, 1),
            idle_cycles=idle_cycles, state="STOPPED",
        )
    except KeyboardInterrupt:
        return _stop(settings, db, reason="INTERRUPT", cycles=cycles, idle_cycles=idle_cycles)
