"""Command-line entry point.

Step 1 implements init/status/stop/verify-audit and registers the remaining
commands so the surface is stable.  Commands that belong to later build steps
fail closed with a clear message instead of pretending to work.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .config import Settings
from .control import ControlService, heartbeat_age_seconds, read_control
from .db import Database
from .models import utcnow
from .worker import run_once


class CliError(RuntimeError):
    pass


def _settings(args: argparse.Namespace) -> Settings:
    try:
        return Settings.from_env(home_override=args.home)
    except ValueError as exc:
        raise CliError(str(exc)) from exc


def _require_db(settings: Settings) -> Database:
    db = Database.from_settings(settings)
    if not db.exists:
        raise CliError(
            f"not initialized at {settings.home}; run `python -m cosigner init`"
        )
    return db


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def cmd_init(args: argparse.Namespace) -> int:
    settings = _settings(args)
    settings.ensure_dirs()
    db = Database.from_settings(settings)
    db.initialize()
    AuditLog.from_settings(settings, create_key=True)

    print(f"initialized home={settings.home}")
    print(f"db={settings.db_path}")
    print(f"inbox={settings.inbox_dir}")
    print(f"mode={settings.mode.value}")
    print(f"llm_configured={'yes' if settings.has_llm_key else 'no'}")
    return 0


def _status_payload(settings: Settings, db: Database) -> dict[str, object]:
    control = read_control(db)
    with db.read() as conn:
        counts = conn.execute(
            "SELECT"
            " (SELECT COUNT(*) FROM work_items) AS work_items,"
            " (SELECT COUNT(*) FROM approvals WHERE state = 'PENDING') AS approvals_pending,"
            " (SELECT COUNT(*) FROM effects WHERE state IN ('PENDING','IN_FLIGHT','UNKNOWN')) AS effects_open,"
            " (SELECT COUNT(*) FROM payment_intents WHERE state IN ('SUBMITTED','UNKNOWN')) AS payments_open,"
            " (SELECT COUNT(*) FROM audit_events) AS audit_events"
        ).fetchone()

    age = heartbeat_age_seconds(control)
    return {
        "home": str(settings.home),
        "db": str(settings.db_path),
        "mode": settings.mode.value,
        "llm_configured": settings.has_llm_key,
        "llm_model": settings.llm_model,
        "control": control.status.value,
        "halt_outcome": control.halt_outcome.value if control.halt_outcome else None,
        "halt_reason": control.halt_reason,
        "heartbeat_age_seconds": age,
        "generation": control.generation,
        "work_items": int(counts["work_items"]),
        "approvals_pending": int(counts["approvals_pending"]),
        "effects_open": int(counts["effects_open"]),
        "payments_open": int(counts["payments_open"]),
        "audit_events": int(counts["audit_events"]),
    }


def cmd_status(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db = _require_db(settings)
    payload = _status_payload(settings, db)
    if args.json:
        _print_json(payload)
        return 0

    age = payload["heartbeat_age_seconds"]
    age_text = "never" if age is None else f"{float(age):.1f}s"
    print(f"home={payload['home']}")
    print(f"db={payload['db']}")
    print(f"mode={payload['mode']}")
    print(f"llm_configured={'yes' if payload['llm_configured'] else 'no'}")
    print(f"control={payload['control']}")
    print(f"halt_outcome={payload['halt_outcome'] or 'none'}")
    print(f"halt_reason={payload['halt_reason'] or 'none'}")
    print(f"heartbeat_age={age_text}")
    print(f"generation={payload['generation']}")
    print(f"work_items={payload['work_items']}")
    print(f"approvals_pending={payload['approvals_pending']}")
    print(f"effects_open={payload['effects_open']}")
    print(f"payments_open={payload['payments_open']}")
    print(f"audit_events={payload['audit_events']}")
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db = _require_db(settings)
    audit = AuditLog.from_settings(settings, create_key=True)
    service = ControlService(
        db,
        audit,
        mode=settings.mode,
        run_id=f"stop-{utcnow().strftime('%Y%m%dT%H%M%SZ')}",
    )
    report = service.request_stop(args.reason)
    if args.json:
        _print_json(report.model_dump(mode="json"))
        return 0

    print(f"control={report.status.value}")
    print(f"outcome={report.outcome.value if report.outcome else 'none'}")
    print(f"detail={report.detail}")
    print(f"in_flight_effects={report.in_flight_effects}")
    print(f"unknown_effects={report.unknown_effects}")
    print(f"in_flight_payments={report.in_flight_payments}")
    print(f"unknown_payments={report.unknown_payments}")
    print(f"settled_payments={report.settled_payments}")
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    settings = _settings(args)
    db = _require_db(settings)

    try:
        audit = AuditLog.from_settings(settings, create_key=False)
    except FileNotFoundError:
        count = int(db.scalar("SELECT COUNT(*) FROM audit_events") or 0)
        if count == 0:
            payload = {"ok": True, "count": 0, "error": None, "bad_seq": None}
            if args.json:
                _print_json(payload)
            else:
                print("OK events=0 (no audit key yet)")
            return 0
        payload = {
            "ok": False,
            "count": count,
            "error": "audit key missing",
            "bad_seq": None,
        }
        if args.json:
            _print_json(payload)
        else:
            print("FAILED: audit key missing", file=sys.stderr)
        return 1

    with db.read() as conn:
        result = audit.verify(conn)

    payload = {
        "ok": result.ok,
        "count": result.count,
        "error": result.error,
        "bad_seq": result.bad_seq,
    }
    if args.json:
        _print_json(payload)
    elif result.ok:
        print(f"OK events={result.count}")
    else:
        print(
            f"FAILED seq={result.bad_seq} error={result.error}",
            file=sys.stderr,
        )
    return 0 if result.ok else 1


def _not_implemented(command: str, planned_step: int) -> int:
    print(
        f"{command}: not implemented in step 1; planned for build step {planned_step}. "
        "No side effects were taken.",
        file=sys.stderr,
    )
    return 2


def cmd_run(args: argparse.Namespace) -> int:
    settings = _settings(args)
    summary = run_once(settings)
    if args.json:
        _print_json(summary.model_dump(mode="json"))
        return 0 if summary.status != "FAILED" else 1

    print(f"run_id={summary.run_id}")
    print(f"mode={summary.mode.value}")
    print(f"status={summary.status}")
    print(f"accepted={summary.accepted}")
    print(f"duplicates={summary.duplicates}")
    print(f"quarantined={summary.quarantined}")
    print(f"validated={summary.validated}")
    print(f"review_required={summary.review_required}")
    print(f"failed={summary.failed}")
    for outcome in summary.outcomes:
        print(
            f"  {outcome.status} {outcome.work_item_id} "
            f"reason={outcome.reason or '-'} moved={outcome.moved_to or '-'}"
        )
    if summary.note:
        print(f"note={summary.note}")
    return 0 if summary.status != "FAILED" else 1


def cmd_demo(args: argparse.Namespace) -> int:
    return _not_implemented("demo", 8)


def cmd_approvals(args: argparse.Namespace) -> int:
    return _not_implemented("approvals", 6)


def cmd_ledger_import(args: argparse.Namespace) -> int:
    return _not_implemented("ledger import", 4)


def cmd_traps(args: argparse.Namespace) -> int:
    return _not_implemented("traps", 8)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cosigner",
        description="Unattended bill/renewal agent with safe payment gates.",
    )
    parser.add_argument(
        "--home",
        type=Path,
        default=None,
        help="override COSIGNER_HOME for this command",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"cosigner {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create COSIGNER_HOME, database and audit key")
    init.set_defaults(func=cmd_init)

    run = sub.add_parser("run", help="process the watched inbox once")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    demo = sub.add_parser("demo", help="run the scripted end-to-end demo (step 8)")
    demo.set_defaults(func=cmd_demo)

    stop = sub.add_parser("stop", help="persist an owner kill switch")
    stop.add_argument("--reason", default="owner requested stop")
    stop.add_argument("--json", action="store_true")
    stop.set_defaults(func=cmd_stop)

    status = sub.add_parser("status", help="show control state and counters")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    approvals = sub.add_parser("approvals", help="list/approve parked payments (step 6)")
    approvals.set_defaults(func=cmd_approvals)

    ledger = sub.add_parser("ledger", help="owner-only ledger management")
    ledger_sub = ledger.add_subparsers(dest="ledger_command", required=True)
    ledger_import = ledger_sub.add_parser("import", help="import owner ledger CSV")
    ledger_import.add_argument("path", type=Path)
    ledger_import.set_defaults(func=cmd_ledger_import)

    verify = sub.add_parser("verify-audit", help="verify the audit hash chain")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(func=cmd_verify_audit)

    traps = sub.add_parser("traps", help="run the Trap Pack harness (step 8)")
    traps.set_defaults(func=cmd_traps)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (RuntimeError, ValueError, FileNotFoundError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
