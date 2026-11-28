"""SQLite WAL database: one transaction wraps each state change and its audit event."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from collections.abc import Iterator
from typing import Any

from .config import Settings
from .models import ControlState, utcnow

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY,
    source_path TEXT NOT NULL,
    filename TEXT NOT NULL,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    raw BLOB NOT NULL,
    visible_text TEXT NOT NULL,
    signals TEXT NOT NULL,
    state TEXT NOT NULL,
    decision TEXT,
    fingerprint TEXT,
    error TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS extractions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES items(id),
    mode TEXT NOT NULL,
    source TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payees (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    allowed_domains TEXT NOT NULL,
    bank_account TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT '',
    expected_min INTEGER,
    expected_max INTEGER,
    ledger_version TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    imported_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_domains (
    payee_id TEXT NOT NULL REFERENCES payees(id),
    domain TEXT NOT NULL,
    PRIMARY KEY (payee_id, domain)
);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    payee_id TEXT NOT NULL REFERENCES payees(id),
    account_ref TEXT NOT NULL,
    currency TEXT NOT NULL,
    bank_name TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS bills (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES items(id),
    payee_id TEXT,
    invoice_no TEXT,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    raw_amount TEXT NOT NULL,
    due_date TEXT,
    account_ref TEXT,
    sender_domain TEXT,
    decision TEXT NOT NULL,
    reasons TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS effects (
    id TEXT PRIMARY KEY,
    item_id TEXT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    result TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    bill_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    approval_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);
CREATE TABLE IF NOT EXISTS payments (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    bill_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL,
    destination_account TEXT NOT NULL,
    state TEXT NOT NULL,
    sandbox_id TEXT,
    last_error TEXT,
    verification TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_spend (
    day TEXT PRIMARY KEY,
    units INTEGER NOT NULL,
    calls INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL,
    halt_reason TEXT,
    halt_outcome TEXT,
    heartbeat_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL,
    audit_seq INTEGER
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL,
    hmac TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq INTEGER NOT NULL,
    last_hash TEXT NOT NULL,
    head_hmac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_sha256 ON items(sha256);
CREATE INDEX IF NOT EXISTS idx_bills_state ON bills(decision);
CREATE INDEX IF NOT EXISTS idx_effects_state ON effects(state);
CREATE INDEX IF NOT EXISTS idx_payments_key ON payments(idempotency_key);
CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_approval ON payments(approval_id);
CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_log(seq);
"""

STATE_COLUMNS: dict[str, tuple[str, str]] = {
    "control": ("state", "id"),
    "items": ("state", "id"),
    "effects": ("state", "id"),
    "approvals": ("state", "id"),
    "payments": ("state", "id"),
}


class StateConflict(Exception):
    """Raised when a compare-and-set transition does not match current state."""


class Database:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._local = threading.local()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.settings.db_path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE; any exception rolls back data AND audit rows together."""
        if getattr(self._local, "conn", None) is not None:
            raise RuntimeError("nested database transaction")
        conn = self.connect()
        self._local.conn = conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            self._local.conn = None
            conn.close()

    def in_transaction(self) -> bool:
        """True on this thread while a write transaction is open."""
        return getattr(self._local, "conn", None) is not None

    def initialize(self, key: bytes) -> None:
        """Create the schema and the first audit event (idempotent)."""
        from .audit import append_event, head_hmac_value

        conn = self.connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            versions = {int(row[0]) for row in conn.execute("SELECT version FROM schema_version")}
        finally:
            conn.close()
        migrated_from = max(versions) if versions and SCHEMA_VERSION not in versions else None
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO schema_version(version, applied_at) VALUES (?, ?)",
                (SCHEMA_VERSION, utcnow()),
            )
            if migrated_from is not None:
                # T2: the decision enum changed; record the migration in the
                # same transaction as the version row, with the active mode.
                conn.execute("DELETE FROM schema_version WHERE version < ?", (SCHEMA_VERSION,))
                append_event(
                    conn, key, "system", "SCHEMA_MIGRATED", "control", "1",
                    {
                        "mode": self.settings.mode,
                        "from_version": migrated_from,
                        "to_version": SCHEMA_VERSION,
                        "reason": "IGNORED_NOT_A_BILL decision added",
                    },
                )
            conn.execute(
                "INSERT OR IGNORE INTO control(id, state, halt_reason, halt_outcome, heartbeat_at, updated_at)"
                " VALUES (1, ?, NULL, NULL, ?, ?)",
                (ControlState.RUNNING.value, utcnow(), utcnow()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO audit_head(id, last_seq, last_hash, head_hmac) VALUES (1, 0, ?, ?)",
                ("0" * 64, head_hmac_value(key, 0, "0" * 64)),
            )
            if conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0:
                append_event(
                    conn, key, "system", "INIT", "control", "1",
                    {"schema": SCHEMA_VERSION, "mode": self.settings.mode},
                )

    def current_state(self, table: str, entity_id: Any) -> str | None:
        """Read one entity's state column outside a transaction."""
        if table not in STATE_COLUMNS:
            raise ValueError("unsupported transition table")
        column, id_column = STATE_COLUMNS[table]
        conn = self.connect()
        try:
            row = conn.execute(
                f"SELECT {column} FROM {table} WHERE {id_column} = ?", (entity_id,)
            ).fetchone()
            return None if row is None else str(row[0])
        finally:
            conn.close()

    def control_state(self) -> str:
        conn = self.connect()
        try:
            row = conn.execute("SELECT state FROM control WHERE id = 1").fetchone()
            return str(row[0]) if row else ControlState.HALTED.value
        finally:
            conn.close()


def cas_transition(
    conn: sqlite3.Connection,
    key: bytes,
    table: str,
    entity_id: Any,
    expected: str,
    new: str,
    actor: str,
    reason: str = "",
    mode: str = "",
) -> int:
    """Compare-and-set a state column, writing transition and audit rows in one txn."""
    from .audit import append_event

    if table not in STATE_COLUMNS:
        raise ValueError("unsupported transition table")
    if not conn.in_transaction:
        raise RuntimeError("transitions require an open transaction")
    column, id_column = STATE_COLUMNS[table]
    row = conn.execute(
        f"SELECT {column} FROM {table} WHERE {id_column} = ?", (entity_id,)
    ).fetchone()
    if row is None:
        raise StateConflict(f"{table}:{entity_id} does not exist")
    if str(row[0]) != expected:
        raise StateConflict(f"{table}:{entity_id} is {row[0]}, expected {expected}")
    cur = conn.execute(
        f"UPDATE {table} SET {column} = ? WHERE {id_column} = ? AND {column} = ?",
        (new, entity_id, expected),
    )
    if cur.rowcount != 1:
        raise StateConflict("state changed concurrently")
    transition_payload: dict[str, str] = {"from": expected, "to": new, "reason": reason}
    if mode:
        transition_payload["mode"] = mode
    seq = append_event(
        conn,
        key,
        actor,
        "TRANSITION",
        table,
        str(entity_id),
        transition_payload,
    )
    conn.execute(
        "INSERT INTO transitions(entity, entity_id, from_state, to_state, reason, actor, created_at, audit_seq)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (table, str(entity_id), expected, new, reason[:500], actor[:100], utcnow(), seq),
    )
    return seq
