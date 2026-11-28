"""SQLite bootstrap and transaction helpers.

SQLite (WAL) is the single source of truth for state and audit.  Callers get
short-lived connections and explicit transactions; no network call may run
while a transaction is open.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import Settings
from .models import utcnow, to_iso

SCHEMA_VERSION = "2"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    status TEXT NOT NULL CHECK (status IN ('RUNNING','HALT_REQUESTED','HALTED')),
    halt_outcome TEXT CHECK (
        halt_outcome IS NULL OR halt_outcome IN (
            'HALTED_BEFORE_EXECUTION','IN_FLIGHT','CANCELLATION_CONFIRMED',
            'SETTLED_BEFORE_STOP','OUTCOME_UNKNOWN'
        )
    ),
    halt_reason TEXT,
    heartbeat_at TEXT,
    generation INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS work_items (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    source_path TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    received_at TEXT NOT NULL,
    extraction_mode TEXT NOT NULL,
    state TEXT NOT NULL,
    duplicate_of TEXT,
    policy TEXT NOT NULL DEFAULT 'pending',
    reason TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_work_items_fingerprint
    ON work_items(fingerprint);
CREATE INDEX IF NOT EXISTS idx_work_items_state
    ON work_items(state);

CREATE TABLE IF NOT EXISTS ledger_entries (
    payee_id TEXT PRIMARY KEY,
    payee_name TEXT NOT NULL,
    account_ref TEXT NOT NULL,
    destination_id TEXT NOT NULL CHECK (destination_id LIKE 'sandbox:%'),
    currency TEXT NOT NULL,
    allowed_domains_json TEXT NOT NULL DEFAULT '[]',
    per_payment_cap_minor INTEGER NOT NULL CHECK (per_payment_cap_minor >= 0),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    work_item_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    currency TEXT NOT NULL,
    destination_id TEXT NOT NULL CHECK (destination_id LIKE 'sandbox:%'),
    expires_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('PENDING','APPROVED','CONSUMED','EXPIRED','REVOKED')
    ),
    approved_at TEXT,
    approved_by TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_state ON approvals(state);
CREATE INDEX IF NOT EXISTS idx_approvals_work_item ON approvals(work_item_id);

CREATE TABLE IF NOT EXISTS payment_intents (
    id TEXT PRIMARY KEY,
    work_item_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
    currency TEXT NOT NULL,
    destination_id TEXT NOT NULL CHECK (destination_id LIKE 'sandbox:%'),
    state TEXT NOT NULL CHECK (
        state IN ('CREATED','SUBMITTED','SETTLED','FAILED','UNKNOWN','CANCELLED')
    ),
    provider_ref TEXT,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payment_intents_state
    ON payment_intents(state);

CREATE TABLE IF NOT EXISTS effects (
    id TEXT PRIMARY KEY,
    work_item_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL CHECK (
        state IN ('PENDING','IN_FLIGHT','DONE','FAILED','UNKNOWN','CANCELLED')
    ),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_effects_state ON effects(state);
CREATE UNIQUE INDEX IF NOT EXISTS idx_effects_idempotency
    ON effects(idempotency_key);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    work_item_id TEXT,
    mode TEXT NOT NULL,
    degraded INTEGER NOT NULL DEFAULT 0 CHECK (degraded IN (0,1)),
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL,
    hmac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_type
    ON audit_events(event_type);

CREATE TABLE IF NOT EXISTS llm_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    completion_tokens INTEGER NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
    cost_micros INTEGER NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL,
    note TEXT
);

CREATE TABLE IF NOT EXISTS transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_item_id TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    transition_ts TEXT NOT NULL,
    transition_type TEXT NOT NULL DEFAULT 'policy',
    actor TEXT NOT NULL DEFAULT 'worker',
    payload_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL,
    hmac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transitions_work_item
    ON transitions(work_item_id);
CREATE INDEX IF NOT EXISTS idx_transitions_from_to
    ON transitions(from_state, to_state);
"""


def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Migrate a step-1 database to step 2.

    Adds the ``policy`` / ``reason`` columns to ``work_items`` and ensures
    the ``transitions`` table exists (already covered by SCHEMA)."""
    try:
        conn.execute(
            "ALTER TABLE work_items ADD COLUMN policy TEXT NOT NULL DEFAULT 'pending'"
        )
    except sqlite3.OperationalError:
        # Column already exists
        pass
    try:
        conn.execute(
            "ALTER TABLE work_items ADD COLUMN reason TEXT"
        )
    except sqlite3.OperationalError:
        # Column already exists
        pass


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)

    @classmethod
    def from_settings(cls, settings: Settings) -> "Database":
        return cls(settings.db_path)

    @property
    def exists(self) -> bool:
        return self.path.exists()

    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.path),
            timeout=30.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def initialize(self) -> None:
        conn = self.connect()
        try:
            conn.executescript(SCHEMA)

            # Check current schema version
            existing = conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()

            if existing is None:
                # Fresh database: insert initial control row and mark version
                now = to_iso(utcnow())
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO control(id, status, halt_outcome, halt_reason, heartbeat_at, generation, updated_at)"
                    " VALUES (1, 'RUNNING', NULL, NULL, NULL, 0, ?)",
                    (now,),
                )
            elif existing["value"] != SCHEMA_VERSION:
                # Migrate from an older version
                _migrate_v1_to_v2(conn)
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
            else:
                # Already at current version
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
                    (SCHEMA_VERSION,),
                )
        finally:
            conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    def scalar(self, sql: str, params: tuple[object, ...] = ()) -> object:
        with self.read() as conn:
            row = conn.execute(sql, params).fetchone()
            return None if row is None else row[0]