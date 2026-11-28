"""Command line interface for Cosigner."""

from __future__ import annotations

import argparse
import hashlib
from collections.abc import Sequence
from datetime import datetime, timezone

from . import __version__
from .config import Settings, load_settings
from .models import parse_ts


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
    ledger_sub = sub.add_parser("ledger", help="owner-only ledger commands")
    ledger_sub.add_argument("action", choices=("import", "show"))
    ledger_sub.add_argument("path", nargs="?", help="CSV file for 'ledger import'")
    sub.add_parser("run", help="process the inbox once through the real pipeline")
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
    db = Database(settings)
    conn = db.connect()
    try:
        state = conn.execute("SELECT state, heartbeat_at FROM control WHERE id = 1").fetchone()
        counts = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("items", "bills", "effects", "approvals", "payments")
        }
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
    return 0


def _verify_audit(settings: Settings) -> int:
    from .audit import verify_chain

    report = verify_chain(settings.db_path, settings.key_path)
    print(f"audit={report.summary()} events={report.rows} seq={report.last_seq}")
    print(f"last_hash={report.last_hash}")
    for reason in report.reasons:
        print(f"reason={reason}")
    return 0 if report.ok else 1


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
            print(f"payee={payee.payee_id} name={payee.name} account={payee.bank_account} domains={','.join(payee.domains)}")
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
            print(f"reason={reason}")
        return 2
    key = AuditKey(settings.key_path)
    results = run_once(settings, Database(settings), key.value)
    print(f"mode={select_mode(settings)}")
    if not results:
        print("items=0")
    for item in results:
        print(f"item={item['item_id']} decision={item['decision']} reasons={','.join(item['reasons'])}")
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
    if args.command == "ledger":
        return _ledger(settings, args)
    if args.command == "run":
        return _run(settings)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return dispatch(args, load_settings())
