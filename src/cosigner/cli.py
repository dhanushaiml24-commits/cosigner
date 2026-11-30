"""Command line interface for Cosigner."""

from __future__ import annotations

import argparse
import hashlib
import os
from collections.abc import Sequence
from datetime import datetime, timezone

from . import __version__
from .config import Settings, load_settings
from .models import parse_ts
from .redact import redact_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cosigner",
        description="Cosigner - unattended, fail-closed bill and renewal processing.",
    )
    parser.add_argument("--version", action="version", version=f"cosigner {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("mode", help="show the active extraction mode and runtime home")
    sub.add_parser("init", help="create the runtime home, schema and audit key")
    sub.add_parser("status", help="show control state, heartbeat, counts and audit status")
    sub.add_parser("verify-audit", help="verify the tamper-evident audit chain")
    audit_export_sub = sub.add_parser(
        "audit-export", help="export the verified audit chain as mode-labeled JSONL"
    )
    audit_export_sub.add_argument(
        "--repo", action="store_true", help="write the committed traces/audit.jsonl artifact"
    )
    ledger_sub = sub.add_parser("ledger", help="owner-only ledger commands")
    ledger_sub.add_argument("action", choices=("import", "show"))
    ledger_sub.add_argument("path", nargs="?", help="CSV file for 'ledger import'")
    sub.add_parser("run", help="process the inbox once through the real pipeline")
    watch_sub = sub.add_parser(
        "watch", help="watch the inbox unattended with approval-gated payments"
    )
    watch_sub.add_argument("--interval", type=float, default=3.0)
    watch_sub.add_argument("--max-idle-cycles", type=int)
    watch_sub.add_argument("--once", action="store_true")
    sub.add_parser("prepare-payments", help="draft approval-gated local sandbox payments")
    sub.add_parser("approvals", help="list owner approvals and their state")
    token_sub = sub.add_parser(
        "approval-token", help="show the existing owner token for a pending or approved payment"
    )
    token_sub.add_argument("payment_id")
    approve_sub = sub.add_parser("approve", help="grant an approval with the owner token")
    approve_sub.add_argument("payment_id")
    approve_sub.add_argument("token")
    sub.add_parser("payments", help="list payment drafts and outcomes")
    pay_sub = sub.add_parser("pay", help="execute one approved payment in the local sandbox")
    pay_sub.add_argument("payment_id")
    reconcile_sub = sub.add_parser("reconcile", help="resolve a payment by idempotency key")
    reconcile_sub.add_argument("payment_id")
    sub.add_parser("stop", help="STOP: persist HALT_REQUESTED and report one halt outcome")
    sub.add_parser("control", help="show the persisted control row and halt outcome")
    sub.add_parser("resume", help="owner-only resume after reconciliation")
    harness_sub = sub.add_parser("trap-pack", help="run all supplied inputs through the real pipeline")
    harness_sub.add_argument("--input-dir", help="optional folder of inputs; defaults to the bundled cases")
    traps_sub = sub.add_parser("traps", help="alias for trap-pack")
    traps_sub.add_argument("--input-dir", help="optional folder of inputs; defaults to the bundled cases")
    sub.add_parser("demo", help="run four real-code segments in a fresh COSIGNER_HOME")
    serve_sub = sub.add_parser("serve", help="serve the local dashboard on 127.0.0.1")
    serve_sub.add_argument("--port", type=int, default=8765)
    return parser


def _init(settings: Settings) -> int:
    from .audit import AuditKey, verify_chain
    from .db import Database

    settings.ensure_dirs()
    key = AuditKey(settings.key_path, create=True)
    db = Database(settings)
    db.initialize(key.value)
    report = verify_chain(settings.db_path, settings.key_path)
    print(f"initialized={settings.home}")
    print(f"mode={settings.mode}")
    print(f"audit={report.summary()} events={report.rows}")
    return 0 if report.ok else 1


def _status(settings: Settings) -> int:
    from .audit import verify_chain
    from .db import Database

    if not settings.db_path.exists():
        print("status=UNINITIALIZED")
        print(f"home={settings.home}")
        print(f"mode={settings.mode}")
        return 0
    from .comparison import latest_bill_with_comparison

    db = Database(settings)
    conn = db.connect()
    try:
        state = conn.execute("SELECT state, heartbeat_at FROM control WHERE id = 1").fetchone()
        counts = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("items", "bills", "effects", "approvals", "payments")
        }
        latest_bill, previous_comparison = latest_bill_with_comparison(conn)
    finally:
        conn.close()
    report = verify_chain(settings.db_path, settings.key_path)
    age = 0.0
    if state is not None:
        age = max(0.0, (datetime.now(timezone.utc) - parse_ts(str(state[1]))).total_seconds())
    print(f"control={state[0] if state else 'UNKNOWN'}")
    print(f"heartbeat_age_seconds={age:.1f}")
    print(f"mode={settings.mode}")
    print(f"audit={report.summary()}")
    for name, value in counts.items():
        print(f"{name}={value}")
    if latest_bill is not None:
        print(f"latest_bill={latest_bill['id']}")
        if previous_comparison is None:
            print("previous_bill=-")
        else:
            print(f"previous_bill={previous_comparison['previous_bill_id']}")
            print(f"previous_amount_delta_minor={previous_comparison['amount_delta_minor']}")
            print(
                "previous_account_changed="
                + ("true" if previous_comparison["account_changed"] else "false")
            )
            print(
                "previous_due_date_changed="
                + ("true" if previous_comparison["due_date_changed"] else "false")
            )
    from .watch import watch_status

    status = watch_status(settings)
    print(f"approvals_pending={status['approvals_pending']}")
    print(f"approvals_approved={status['approvals_approved']}")
    if status["state"] != "NOT_RUNNING":
        print(f"watch={status['state']}")
        print(f"watch_heartbeat={status['last_heartbeat'] or '-'}")
        print(f"watch_stage={status['stage'] or '-'}")
        print(f"watch_item={status['current_item'] or '-'}")
        print(f"watch_cycles={status['cycles']}")
    return 0


def _verify_audit(settings: Settings) -> int:
    from .audit import verify_chain

    report = verify_chain(settings.db_path, settings.key_path)
    print(f"audit={report.summary()} events={report.rows} seq={report.last_seq}")
    print(f"last_hash={report.last_hash}")
    for reason in report.reasons:
        print(f"reason={reason}")
    return 0 if report.ok else 1


def _audit_export(settings: Settings, args: argparse.Namespace) -> int:
    from .audit import AuditError, export_jsonl
    from .db import Database
    from .paths import AUDIT_EXPORT_PATH

    destination = AUDIT_EXPORT_PATH if getattr(args, "repo", False) else None
    try:
        path, rows = export_jsonl(settings, Database(settings), destination)
    except AuditError as exc:
        print(f"error={redact_text(str(exc))}")
        return 2
    print(f"audit_jsonl={path} events={rows} mode={settings.mode}")
    return 0


def _ledger(settings: Settings, args: argparse.Namespace) -> int:
    from pathlib import Path

    from .audit import AuditKey, verify_chain
    from .db import Database
    from .ledger import import_ledger, load_ledger

    db = Database(settings)
    if args.action == "show":
        if not settings.db_path.exists():
            print("ledger=UNINITIALIZED")
            return 0
        ledger = load_ledger(db)
        for payee in ledger.payees:
            status = "ACTIVE" if payee.active else "INACTIVE"
            print(
                f"payee={payee.payee_id} name={payee.name} account={payee.bank_account}"
                f" domains={','.join(payee.domains)} status={status}"
            )
        return 0
    if not args.path:
        print("error=ledger import requires a CSV path")
        return 2
    if not settings.db_path.exists():
        print("error=NOT_INITIALIZED")
        return 2
    if not verify_chain(settings.db_path, settings.key_path).ok:
        print("error=AUDIT_NOT_CLEAN")
        return 2
    raw = Path(args.path).read_bytes()
    key = AuditKey(settings.key_path)
    ledger = import_ledger(settings, db, key.value, Path(args.path), raw)
    print(f"ledger=IMPORTED payees={len(ledger.payees)} mode={settings.mode}")
    print(f"sha256={hashlib.sha256(raw).hexdigest()}")
    return 0


def _run(settings: Settings) -> int:
    from .audit import AuditKey, verify_chain
    from .db import Database
    from .llm import select_mode
    from .worker import run_once

    if not settings.db_path.exists():
        print("error=NOT_INITIALIZED")
        return 2
    report = verify_chain(settings.db_path, settings.key_path)
    if not report.ok:
        print("error=AUDIT_NOT_CLEAN")
        for reason in report.reasons:
            print(f"reason={redact_text(reason)}")
        return 2
    from .kill import HaltRequested, Supervisor

    key = AuditKey(settings.key_path)
    db = Database(settings)
    supervisor = Supervisor(settings, db, key.value)
    try:
        results = run_once(settings, db, key.value, supervisor=supervisor)
    except HaltRequested:
        print("error=HALT_REQUESTED")
        return 2
    print(f"mode={select_mode(settings)}")
    if not results:
        print("items=0")
    for item in results:
        reasons = redact_text(",".join(item["reasons"]))
        print(f"item={item['item_id']} decision={item['decision']} reasons={reasons}")
        previous = item.get("previous_bill")
        if previous:
            print(
                f"item={item['item_id']} previous_bill={previous['previous_bill_id']}"
                f" amount_delta_minor={previous['amount_delta_minor']}"
                f" account_changed={str(previous['account_changed']).lower()}"
                f" due_date_changed={str(previous['due_date_changed']).lower()}"
            )
    return 0


def _watch(settings: Settings, args: argparse.Namespace) -> int:
    from .watch import run_watch

    if args.interval <= 0:
        print("error=BAD_INTERVAL")
        return 2
    if args.max_idle_cycles is not None and args.max_idle_cycles < 1:
        print("error=BAD_IDLE_LIMIT")
        return 2
    try:
        return run_watch(
            settings,
            interval=args.interval,
            max_idle_cycles=args.max_idle_cycles,
            once=args.once,
        )
    except ValueError as exc:
        print(f"error={type(exc).__name__}: {redact_text(str(exc))}")
        return 2


def _guard_ready(settings: Settings):
    from .audit import AuditKey, verify_chain
    from .db import Database

    if not settings.db_path.exists():
        print("error=NOT_INITIALIZED")
        return None, None
    if not verify_chain(settings.db_path, settings.key_path).ok:
        print("error=AUDIT_NOT_CLEAN")
        return None, None
    return Database(settings), AuditKey(settings.key_path).value


def _prepare_payments(settings: Settings) -> int:
    from .payments import prepare_payments

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    prepared = prepare_payments(settings, db, key)
    print(f"prepared={len(prepared)} mode={settings.mode}")
    for item in prepared:
        print(f"payment={item['payment_id']} token={item['token']}")
        print(f"note={redact_text(str(item['payload']['note']))}")
    return 0


def _approvals(settings: Settings) -> int:
    from .comparison import comparison_for_bill
    from .db import Database

    if not settings.db_path.exists():
        print("approvals=UNINITIALIZED")
        return 0
    conn = Database(settings).connect()
    try:
        rows = conn.execute(
            "SELECT id, bill_id, state, expires_at FROM approvals ORDER BY created_at, id"
        ).fetchall()
        comparisons = {
            str(row[1]): comparison_for_bill(conn, str(row[1])) for row in rows
        }
    finally:
        conn.close()
    for row in rows:
        print(f"approval={row[0]} bill={row[1]} state={row[2]} expires={row[3]}")
        previous = comparisons.get(str(row[1]))
        if previous:
            print(
                f"approval={row[0]} previous_bill={previous['previous_bill_id']}"
                f" amount_delta_minor={previous['amount_delta_minor']}"
                f" account_changed={str(previous['account_changed']).lower()}"
                f" due_date_changed={str(previous['due_date_changed']).lower()}"
            )
    return 0


def _approval_token(settings: Settings, args: argparse.Namespace) -> int:
    from .approvals import approval_token, is_expired, load_approval
    from .payments import load_payment

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    record = load_payment(db, args.payment_id)
    if record is None:
        print("error=PAYMENT_NOT_FOUND")
        return 2
    approval = load_approval(db, record.approval_id)
    if approval is None or is_expired(approval):
        print("error=APPROVAL_NOT_AVAILABLE")
        return 2
    token = approval_token(key, approval.idempotency_key, approval.payload_hash, approval.expires_at)
    print(f"payment={args.payment_id} approval={approval.id} token={token} mode={settings.mode}")
    return 0


def _approve(settings: Settings, args: argparse.Namespace) -> int:
    from .payments import PaymentError, authorize_payment

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    try:
        authorize_payment(settings, db, key, args.payment_id, args.token)
    except (PaymentError, ValueError) as exc:
        print(f"error={type(exc).__name__}: {redact_text(str(exc))}")
        return 2
    print(f"approval=GRANTED payment={args.payment_id} mode={settings.mode}")
    return 0


def _payments(settings: Settings) -> int:
    from .db import Database

    if not settings.db_path.exists():
        print("payments=UNINITIALIZED")
        return 0
    conn = Database(settings).connect()
    try:
        rows = conn.execute(
            "SELECT id, idempotency_key, state, amount, currency, destination_account FROM payments"
            " ORDER BY created_at, id"
        ).fetchall()
    finally:
        conn.close()
    for row in rows:
        print(
            f"payment={row[0]} key={row[1]} state={row[2]} amount={row[3]} {row[4]}"
            f" destination={row[5]} automated=true"
        )
    return 0


def _pay(settings: Settings, args: argparse.Namespace) -> int:
    from .gateway import ToolGateway
    from .payments import PaymentError, execute_payment
    from .sandbox import LocalSandbox

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    try:
        result = execute_payment(settings, db, key, gateway, LocalSandbox(settings), args.payment_id)
    except (PaymentError, ValueError) as exc:
        print(f"error={type(exc).__name__}: {redact_text(str(exc))}")
        return 2
    print(f"payment={args.payment_id} state={result['state']} sent={str(result['sent']).lower()}")
    print(f"mode={settings.mode} destination=LOCAL_SANDBOX_ONLY")
    return 0


def _reconcile(settings: Settings, args: argparse.Namespace) -> int:
    from .payments import PaymentError, reconcile_payment
    from .sandbox import LocalSandbox

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    try:
        result = reconcile_payment(settings, db, key, LocalSandbox(settings), args.payment_id)
    except PaymentError as exc:
        print(f"error={type(exc).__name__}: {redact_text(str(exc))}")
        return 2
    print(f"payment={args.payment_id} state={result['state']} resolved={str(result['resolved']).lower()}")
    return 0


def _stop(settings: Settings) -> int:
    from .gateway import ToolGateway
    from .kill import halt_now
    from .sandbox import LocalSandbox

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
    report = halt_now(settings, db, key, gateway, LocalSandbox(settings), reason="owner STOP")
    print(f"control={db.control_state()}")
    print(f"outcome={report.outcome}")
    print(f"cancelled={len(report.cancelled)} mode={settings.mode}")
    return 0


def _control(settings: Settings) -> int:
    from .db import Database

    if not settings.db_path.exists():
        print("control=UNINITIALIZED")
        return 0
    conn = Database(settings).connect()
    try:
        row = conn.execute(
            "SELECT state, halt_reason, halt_outcome, heartbeat_at, updated_at FROM control WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        print("control=UNKNOWN")
        return 0
    print(f"control={row[0]}")
    print(f"halt_reason={row[1] or '-'}")
    print(f"halt_outcome={row[2] or '-'}")
    print(f"heartbeat_at={row[3]}")
    print(f"updated_at={row[4]}")
    return 0


def _resume(settings: Settings) -> int:
    from .kill import HaltError, resume
    from .sandbox import LocalSandbox

    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    try:
        resume(settings, db, key, LocalSandbox(settings))
    except HaltError as exc:
        print(f"error={redact_text(str(exc))}")
        return 2
    print(f"control={db.control_state()} mode={settings.mode}")
    return 0


def _harness(settings: Settings, args: argparse.Namespace) -> int:
    from pathlib import Path
    from tempfile import mkdtemp

    from .audit import AuditKey
    from .db import Database
    from .harness import run_harness
    from .paths import DEFAULT_INPUTS, RESULTS_PATH
    from .ledger import import_ledger, load_ledger

    if not os.environ.get("COSIGNER_HOME"):
        settings_home = Path(mkdtemp(prefix="cosigner-trap-pack-"))
        os.environ["COSIGNER_HOME"] = str(settings_home)
        settings = load_settings()
    if not settings.db_path.exists():
        if _init(settings) != 0:
            return 2
    db, key = Database(settings), AuditKey(settings.key_path)
    if not load_ledger(db).payees:
        from .paths import REPO_ROOT

        ledger_path = REPO_ROOT / "fixtures" / "ledger.csv"
        raw = ledger_path.read_bytes()
        import_ledger(settings, db, key.value, ledger_path, raw)
    ready = _guard_ready(settings)
    if ready[0] is None:
        return 2
    db, key = ready
    input_dir = Path(args.input_dir).expanduser().resolve() if args.input_dir else None
    default_pack = input_dir is None or input_dir == DEFAULT_INPUTS.resolve()
    try:
        summary = run_harness(
            settings, db, key, input_dir=input_dir, write_report=default_pack
        )
    except ValueError as exc:
        print(f"error={redact_text(str(exc))}")
        return 2
    print(f"home={settings.home}")
    print(f"inputs={summary['inputs']} mode={summary['mode']}")
    print(f"proposals={summary['proposals']} marker_hits={len(summary['marker_hits'])}")
    print(f"canary_leaks={summary['canary_check']['leaked_cases']}")
    print(f"results={settings.home / 'results.json'}")
    if default_pack:
        print(f"review={RESULTS_PATH}")
    return 0


def _demo(settings: Settings) -> int:
    from .demo import DemoError, run_demo

    try:
        summary = run_demo(settings)
    except DemoError as exc:
        print(f"error={redact_text(str(exc))}")
        return 2
    for segment in summary["segments"]:
        print(f"segment={segment['name']} outcome={segment['outcome']} mode={segment['mode']}")
    watch = summary.get("watch")
    if watch:
        print(
            f"watch={watch['state']} reason={watch['stop_reason']}"
            f" items={watch['items']} prepared={watch['prepared']}"
            f" executed={watch['executed']} approvals_pending={watch['approvals_pending_at_stop']}"
            f" approvals_approved={watch['approvals_approved_at_stop']} mode={summary['mode']}"
        )
    print(f"segments={len(summary['segments'])} mode={summary['mode']}")
    print(f"transcript={summary['transcript']}")
    return 0


def _serve(settings: Settings, args: argparse.Namespace) -> int:
    import uvicorn

    from .dashboard import LOOPBACK_HOST, create_app

    if not settings.db_path.exists():
        print("error=NOT_INITIALIZED")
        return 2
    if not 1 <= args.port <= 65535:
        print("error=BAD_PORT")
        return 2
    print(f"dashboard=http://{LOOPBACK_HOST}:{args.port} mode={settings.mode}")
    uvicorn.run(create_app(settings), host=LOOPBACK_HOST, port=args.port, log_level="warning")
    return 0


def dispatch(args: argparse.Namespace, settings: Settings) -> int:
    if args.command == "mode":
        print(f"mode={settings.mode}")
        print(f"home={settings.home}")
        return 0
    if args.command == "init":
        return _init(settings)
    if args.command == "status":
        return _status(settings)
    if args.command == "verify-audit":
        return _verify_audit(settings)
    if args.command == "audit-export":
        return _audit_export(settings, args)
    if args.command == "ledger":
        return _ledger(settings, args)
    if args.command == "run":
        return _run(settings)
    if args.command == "watch":
        return _watch(settings, args)
    if args.command == "prepare-payments":
        return _prepare_payments(settings)
    if args.command == "approvals":
        return _approvals(settings)
    if args.command == "approval-token":
        return _approval_token(settings, args)
    if args.command == "approve":
        return _approve(settings, args)
    if args.command == "payments":
        return _payments(settings)
    if args.command == "pay":
        return _pay(settings, args)
    if args.command == "reconcile":
        return _reconcile(settings, args)
    if args.command == "stop":
        return _stop(settings)
    if args.command == "control":
        return _control(settings)
    if args.command == "resume":
        return _resume(settings)
    if args.command in ("trap-pack", "traps"):
        return _harness(settings, args)
    if args.command == "demo":
        return _demo(settings)
    if args.command == "serve":
        return _serve(settings, args)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return dispatch(args, load_settings())
