"""Owner-only ledger import via CLI.

The ledger is a read-only allowance catalogue that the agent can never modify.
Only the owner (via CLI) can add or remove entries.  The agent may only
read the ledger to inform policy.evaluate().

CLI entry point:  cosigner ledger import  <path>
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

from cosigner.config import Settings
from cosigner.db import Database
from cosigner.models import LedgerEntry


def _ledger_home(args) -> Path:
    """Return the ledger‑associated home directory (same as COSIGNER_HOME)."""
    return Path(args.home) if args.home else Path(".cosigner_ledger")


def _ensure_ledger_db(ledger_home: Path) -> Database:
    """Return a Database instance pointing at the ledger SQLite file."""
    db_path = ledger_home / "ledger.db"
    db = Database.from_settings(Settings.from_env())
    db.initialize()
    return db


def _ledger_entries(conn) -> dict[str, LedgerEntry]:
    """Return a dict payee_id -> LedgerEntry from the ledger table."""
    rows = conn.execute(
        "SELECT payee_id, payee_name, per_payment_cap_minor, "
        "destination_id, allowed_domains FROM ledger_entries"
    ).fetchall()
    result: dict[str, LedgerEntry] = {}
    for row in rows:
        payee_id, payee_name, cap, dest, domains_json = row
        import json
        allowed = json.loads(domains_json) if domains_json else []
        result[payee_id] = LedgerEntry(
            payee_id=payee_id,
            payee_name=payee_name,
            per_payment_cap_minor=cap or 0,
            destination_id=dest,
            allowed_domains=allowed,
        )
    return result


def cmd_ledger_import(args: "argparse.Namespace") -> int:
    """Import a CSV file into the owner ledger.

    CSV format (header row required):
        payee_id,payee_name,per_payment_cap_minor,destination_id,allowed_domains

    The ledger is owner‑only: the agent may never write to it.
    Import fails with exit code 2 (not implemented in step 1) if called
    without a valid CSV path.
    """
    ledger_home = _ledger_home(args)
    ledger_home.mkdir(parents=True, exist_ok=True)
    db = _ensure_ledger_db(ledger_home)

    if not args.path:
        print("Usage: cosigner ledger import <csv_path>", file=sys.stderr)
        return 2

    csv_path = Path(args.path)
    if not csv_path.exists():
        print(f"CSV file not found: {csv_path}", file=sys.stderr)
        return 1

    # Read CSV and insert entries – the ledger is owner‑only;
    # the agent cannot redirect this flow.
    with db.conn as conn:
        reader = csv.reader(open(csv_path, newline=""))
        header = next(reader, None)
        if not header:
            print("CSV file is empty", file=sys.stderr)
            return 1

        # Validate header columns
        expected = {"payee_id", "payee_name", "per_payment_cap_minor",
                    "destination_id", "allowed_domains"}
        if not set(h.strip().lower() for h in header).issubset(expected):
            print(f"Invalid CSV header: {header}", file=sys.stderr)
            return 1

        for row in reader:
            if len(row) < 5:
                continue
            payee_id, payee_name, cap_str, dest, domains_str = row[0], row[1], row[2], row[3], row[4]
            try:
                cap = int(cap_str) if cap_str else 0
            except ValueError:
                cap = 0
            import json
            allowed = json.loads(domains_str) if domains_str else []

            conn.execute(
                """INSERT OR REPLACE INTO ledger_entries
                   (payee_id, payee_name, per_payment_cap_minor,
                    destination_id, allowed_domains)
                   VALUES (?, ?, ?, ?, ?)""",
                (payee_id, payee_name, cap, dest, json.dumps(allowed)),
            )
        conn.commit()

    print(f"Ledger imported from {csv_path} ({sum(1 for _ in open(csv_path)) - 1} entries)")
    return 0


def register_parser(subparser) -> None:
    """Register the ``ledger import`` sub‑command."""
    parser = subparser.add_parser("ledger", help="Owner ledger management")
    sub = parser.add_parser("import", help="Import a CSV file into the owner ledger")
    sub.add_argument("path", help="Path to the CSV file to import")