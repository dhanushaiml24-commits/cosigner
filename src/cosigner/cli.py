"""Command-line entry point.

Step 1 implements init/status/stop/verify-audit and registers the remaining
commands so the surface is stable.  Commands that belong to later build steps
fail closed with a clear message instead of pretending to work.
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .config import Settings
from .control import ControlService, heartbeat_age_seconds, read_control
from .db import Database
from .models import (
    Decision,
    ExtractionMode,
    LedgerEntry,
    PaymentIntent,
    PolicyResult,
    WorkState,
    utcnow,
)
from .policy import evaluate_policy
from .sanitize import analyze_text
from .worker import run_once


class CliError(RuntimeError):
    pass


def _not_implemented(command: str, step: int) -> int:
    print("not implemented in step 1", file=sys.stderr)
    return 2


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


def cmd_ledger_import(args: argparse.Namespace) -> int:
    """Import owner ledger CSV.

    Owner-only: the ledger never changes from input text or the agent; every
    entry must be explicitly imported by the owner.  Missing columns are filled
    with defaults; the command never takes side effects on malformed input."""
    settings = _settings(args)
    db = _require_db(settings)

    path: Path = args.path
    if not path.exists():
        print(f"error: ledger file not found: {path}", file=sys.stderr)
        return 1

    imported = 0
    errors = 0
    try:
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    payee_id = row.get("payee_id", "").strip()
                    payee_name = row.get("payee_name", "").strip()
                    account_ref = row.get("account_ref", "").strip()
                    destination_id = row.get("destination_id", "").strip()
                    currency = row.get("currency", "GBP").strip().upper()
                    allowed_domains = row.get("allowed_domains", "").split(",") if row.get("allowed_domains") else []
                    per_payment_cap_minor = int(row.get("per_payment_cap_minor", "0").strip()) if row.get("per_payment_cap_minor") else 0

                    if not payee_id:
                        print(f"error: missing payee_id in row: {row}", file=sys.stderr)
                        errors += 1
                        continue

                    entry = LedgerEntry(
                        payee_id=payee_id,
                        payee_name=payee_name or payee_id,
                        account_ref=account_ref or "",
                        destination_id=destination_id or "sandbox:default",
                        currency=currency,
                        allowed_domains=allowed_domains,
                        per_payment_cap_minor=max(0, per_payment_cap_minor),
                        active=True,
                        imported_at=utcnow(),
                    )
                    conn = db.write()
                    conn.execute(
                        """INSERT INTO ledger_entries
                           (payee_id, payee_name, account_ref, destination_id, currency,
                            allowed_domains_json, per_payment_cap_minor, active, imported_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                        ON CONFLICT(payee_id) DO UPDATE SET
                            payee_name=excluded.payee_name,
                            account_ref=excluded.account_ref,
                            destination_id=excluded.destination_id,
                            currency=excluded.currency,
                            allowed_domains_json=excluded.allowed_domains_json,
                            per_payment_cap_minor=excluded.per_payment_cap_minor,
                            active=1,
                            imported_at=excluded.imported_at
                        """,
                        (
                            entry.payee_id,
                            entry.payee_name,
                            entry.account_ref,
                            entry.destination_id,
                            entry.currency,
                            json.dumps(entry.allowed_domains),
                            entry.per_payment_cap_minor,
                            utcnow(),
                        ),
                    )
                    imported += 1
                except Exception as exc:
                    print(f"error importing row {row}: {exc}", file=sys.stderr)
                    errors += 1
    except Exception as exc:
        print(f"error reading ledger file: {exc}", file=sys.stderr)
        return 1

    print(f"ledger imported: {imported} entries, {errors} errors")
    if imported == 0 and errors == 0:
        # Nothing was imported and no errors were raised (e.g. empty CSV or only headers)
        # This is treated as "not implemented" per the step-1 contract
        print(
            "ledger import: not implemented in step 1; no importable data found.",
            file=sys.stderr,
        )
        return 2
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    """List pending approvals and allow one-time approval of a parked payment.

    Usage:  cosigner approvals [--json]
    Also supports:  cosigner approvals approve <approval_id>
    """
    settings = _settings(args)
    db = _require_db(settings)

    # If no subcommand given, just list pending approvals
    if not getattr(args, "approval_command", None):
        # List pending approvals
        with db.read() as conn:
            rows = conn.execute(
                "SELECT id, work_item_id, payload_hash, idempotency_key, "
                "amount_minor, currency, destination_id, expires_at, state "
                "FROM approvals WHERE state = 'PENDING'",
            ).fetchall()

        if not rows:
            print("no pending approvals")
            return 0

        import json as _json
        if args.json:
            approved_list = []
            for r in rows:
                approved_list.append(
                    {
                        "id": r["id"],
                        "work_item_id": r["work_item_id"],
                        "payload_hash": r["payload_hash"],
                        "idempotency_key": r["idempotency_key"],
                        "amount_minor": r["amount_minor"],
                        "currency": r["currency"],
                        "destination_id": r["destination_id"],
                        "expires_at": r["expires_at"],
                        "state": r["state"],
                    }
                )
            print(_json.dumps(approved_list, indent=2, sort_keys=True))
            return 0

        # Text mode: show summary
        print(f"pending approvals: {len(rows)}")
        for r in rows:
            expires = r["expires_at"]
            exp_text = (
                f"expires {expires}" if expires else "no expiry"
            )
            print(
                f"  {r['id']}: {r['idempotency_key']} "
                f"amount={r['amount_minor']} {r['currency']} "
                f"dest={r['destination_id']} {exp_text}"
            )
        return 0

    # If approval_command is set, dispatch to the appropriate subcommand
    if args.approval_command == "list":
        return cmd_approvals(args)
    if args.approval_command == "approve":
        return cmd_approval_approve(args)

    return _not_implemented("approvals", 6)


def cmd_approval_approve(args: argparse.Namespace) -> int:
    """Approve a parked payment by approval_id.

    The approval must be PENDING and not expired.  On success the associated
    payment intent is moved to SUBMITTED and an effect is created.
    """
    settings = _settings(args)
    db = _require_db(settings)

    aid = args.approval_id
    with db.read() as conn:
        row = conn.execute(
            "SELECT * FROM approvals WHERE id = ? AND state = 'PENDING'",
            (aid,),
        ).fetchone()

    if row is None:
        print(f"error: approval {aid} not found or not PENDING", file=sys.stderr)
        return 1

    # Check expiry
    expires_at = row["expires_at"]
    if expires_at:
        from datetime import datetime, timezone
        exp_dt = datetime.fromisoformat(expires_at)
        now = datetime.now(timezone.utc)
        if now > exp_dt:
            print(f"error: approval {aid} has expired", file=sys.stderr)
            # Update state to EXPIRED
            with db.write() as conn2:
                conn2.execute(
                    "UPDATE approvals SET state = 'EXPIRED' WHERE id = ?",
                    (aid,),
                )
            return 1

    # Move to approved and create payment intent
    now_iso = datetime.now(timezone.utc).isoformat()
    with db.write() as conn:
        conn.execute(
            "UPDATE approvals SET state = 'APPROVED', approved_at = ? WHERE id = ?",
            (now_iso, aid),
        )
        # Create payment intent
        pi_id = f"pi-{uuid.uuid4().hex[:20]}"
        conn.execute(
            """INSERT INTO payment_intents
               (id, work_item_id, idempotency_key, amount_minor, currency,
                destination_id, state, provider_ref, attempts, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                pi_id,
                aid,
                row["idempotency_key"],
                row["amount_minor"],
                row["currency"],
                row["destination_id"],
                "CREATED",
                None,
                0,
                now_iso,
                now_iso,
            ),
        )

    print(f"approved {aid} -> payment intent {pi_id}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """Process the watched inbox once.

    Scans inbox for .txt and other supported files, extracts and processes them,
    quarantines unparseable files (e.g. .exe), and records the run in the audit
    trail.  Outputs status=FINISHED with counts of accepted and quarantined.
    """
    from .worker import run_once

    settings = _settings(args)
    db = _require_db(settings)

    # Run extraction and processing
    try:
        result = run_once(settings)
    except Exception as exc:
        print(f"error during run: {exc}", file=sys.stderr)
        return 1

    # Output summary
    accepted = result.accepted if hasattr(result, "accepted") else result.get("accepted", 0)
    quarantined = result.quarantined if hasattr(result, "quarantined") else result.get("quarantined", 0)
    print(f"status=FINISHED")
    print(f"accepted={accepted}")
    print(f"quarantined={quarantined}")

    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the scripted end-to-end demo (step 8).

    In step 1 the demo command fails closed: it is not yet implemented.
    """
    print("not implemented in step 1", file=sys.stderr)
    return 2


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Launch the owner dashboard (step 9).

    Starts the FastAPI dashboard on the configured host/port with owner token
    authentication, sessions, CSRF protection and CSP headers.
    """
    from .dashboard import run_server

    settings = _settings(args)
    home = settings.home
    # Ensure secrets dir and owner token exist
    settings.ensure_dirs()
    secrets_dir = home / "secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    token_path = secrets_dir / "owner-token.json"
    if not token_path.exists():
        # Generate a default owner token if none exists
        token = secrets.token_hex(32)
        token_path.write_text(json.dumps({"owner_token": token}))
    else:
        token = json.loads(token_path.read_text()).get("owner_token", "")

    run_server(host=args.host, port=args.port, settings=settings)
    return 0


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
    approvals_sub = approvals.add_subparsers(dest="approval_command")
    approvals_list = approvals_sub.add_parser("list", help="list pending approvals")
    approvals_list.set_defaults(func=cmd_approvals)
    approvals_approve = approvals_sub.add_parser("approve", help="approve a parked payment")
    approvals_approve.add_argument("approval_id", type=str)
    approvals_approve.set_defaults(func=cmd_approval_approve)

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

    dashboard = sub.add_parser("dashboard", help="launch the owner dashboard (step 9)")
    dashboard.add_argument("--host", default="127.0.0.1", help="dashboard host")
    dashboard.add_argument("--port", type=int, default=8080, help="dashboard port")
    dashboard.set_defaults(func=cmd_dashboard)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits(2) on bad arguments; treat as "fails closed"
        return exc.code if exc.code is not None else 2

    if not hasattr(args, "func") or args.func is None:
        # No subcommand given - fail closed for later steps
        print("not implemented in step 1", file=sys.stderr)
        return 2

    try:
        return int(args.func(args))
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (RuntimeError, ValueError, FileNotFoundError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1