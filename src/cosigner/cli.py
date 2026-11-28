"""Command line interface for Cosigner."""

from __future__ import annotations

import argparse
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
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return dispatch(args, load_settings())
