"""Owner-imported payee ledger. Runtime code only reads it."""

from __future__ import annotations

import csv
import hashlib
import io
import os
from dataclasses import dataclass

from .audit import append_event
from .config import Settings
from .db import Database
from .extract import parse_amount
from .models import utcnow

LEDGER_HEADER = ("payee_id", "payee_name", "allowed_domains", "bank_account", "currency", "expected_min", "expected_max")


@dataclass(frozen=True)
class Payee:
    payee_id: str
    name: str
    domains: tuple[str, ...]
    bank_account: str
    currency: str
    min_minor: int | None
    max_minor: int | None


@dataclass(frozen=True)
class Ledger:
    payees: tuple[Payee, ...]

    def by_id(self, payee_id: str) -> Payee | None:
        for payee in self.payees:
            if payee.payee_id == payee_id:
                return payee
        return None

    def by_name(self, name: str) -> Payee | None:
        key = name.strip().lower()
        for payee in self.payees:
            if payee.name.strip().lower() == key:
                return payee
        return None

    def by_domain(self, domain: str) -> Payee | None:
        key = domain.strip().lower()
        for payee in self.payees:
            if key in {item.lower() for item in payee.domains}:
                return payee
        return None

    def all_domains(self) -> tuple[str, ...]:
        return tuple(domain for payee in self.payees for domain in payee.domains)

    @property
    def version(self) -> str:
        digest = hashlib.sha256(
            "|".join(f"{p.payee_id}:{p.name}:{p.bank_account}" for p in self.payees).encode("utf-8")
        ).hexdigest()
        return digest[:16]


def parse_ledger(raw: bytes) -> tuple[Ledger, str]:
    """Strict CSV parse: the owner controls the schema and content."""
    text = raw.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    if tuple(reader.fieldnames or ()) != LEDGER_HEADER:
        raise ValueError("ledger header must be " + ",".join(LEDGER_HEADER))
    payees: list[Payee] = []
    seen: set[str] = set()
    for row in reader:
        payee_id = (row.get("payee_id") or "").strip()
        name = (row.get("payee_name") or "").strip()
        domains = tuple(
            item.strip().lower() for item in (row.get("allowed_domains") or "").split("|") if item.strip()
        )
        if not payee_id or not name or not domains or not (row.get("bank_account") or "").strip():
            raise ValueError("ledger row is missing required fields")
        if payee_id in seen:
            raise ValueError("duplicate payee_id in ledger")
        seen.add(payee_id)
        minimum = parse_amount((row.get("expected_min") or "").strip() or "0")
        maximum_raw = (row.get("expected_max") or "").strip()
        maximum = parse_amount(maximum_raw) if maximum_raw else None
        payees.append(
            Payee(
                payee_id=payee_id,
                name=name,
                domains=domains,
                bank_account=row["bank_account"].strip(),
                currency=(row.get("currency") or "").strip().upper(),
                min_minor=minimum,
                max_minor=maximum,
            )
        )
    if not payees:
        raise ValueError("ledger has no payees")
    return Ledger(tuple(payees)), hashlib.sha256(raw).hexdigest()


def load_ledger(db: Database) -> Ledger:
    conn = db.connect()
    try:
        rows = conn.execute("SELECT * FROM payees ORDER BY id").fetchall()
        accounts = conn.execute("SELECT * FROM accounts WHERE active = 1").fetchall()
        domain_rows = conn.execute("SELECT payee_id, domain FROM ledger_domains").fetchall()
    finally:
        conn.close()
    by_payee: dict[str, list[str]] = {}
    for account in accounts:
        by_payee.setdefault(str(account["payee_id"]), []).append(str(account["account_ref"]))
    domain_map: dict[str, list[str]] = {}
    for row in domain_rows:
        domain_map.setdefault(str(row["payee_id"]), []).append(str(row["domain"]))
    payees = tuple(
        Payee(
            payee_id=str(row["id"]),
            name=str(row["display_name"]),
            domains=tuple(domain_map.get(str(row["id"]), ())),
            bank_account=(by_payee.get(str(row["id"]), [""])[0]),
            currency=str(row["currency"]),
            min_minor=None if row["expected_min"] is None else int(row["expected_min"]),
            max_minor=None if row["expected_max"] is None else int(row["expected_max"]),
        )
        for row in rows
    )
    return Ledger(payees)


def import_ledger(settings: Settings, db: Database, key: bytes, source, raw: bytes) -> Ledger:
    """Import owner-provided bytes; only this function writes ledger data."""
    key = getattr(key, "value", key)
    ledger, digest = parse_ledger(raw)
    with db.transaction() as conn:
        conn.execute("DELETE FROM accounts")
        conn.execute("DELETE FROM payees")
        conn.execute("DELETE FROM ledger_domains")
        for payee in ledger.payees:
            conn.execute(
                "INSERT INTO payees(id, display_name, allowed_domains, bank_account, currency, expected_min, expected_max,"
                " ledger_version, source_hash, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (payee.payee_id, payee.name, "|".join(payee.domains), payee.bank_account,
                 payee.currency, payee.min_minor, payee.max_minor,
                 ledger.version, digest, utcnow()),
            )
            conn.execute(
                "INSERT INTO accounts(id, payee_id, account_ref, currency, bank_name, first_seen, active)"
                " VALUES (?, ?, ?, ?, 'owner-ledger', ?, 1)",
                (f"acct-{payee.payee_id}", payee.payee_id, payee.bank_account,
                 payee.currency, utcnow()),
            )
            for domain in payee.domains:
                conn.execute(
                    "INSERT INTO ledger_domains(payee_id, domain) VALUES (?, ?)",
                    (payee.payee_id, domain),
                )
        append_event(
            conn, key, "owner", "LEDGER_IMPORTED", "ledger", ledger.version,
            {"mode": settings.mode, "sha256": digest, "payees": len(ledger.payees)},
        )
    temp = settings.home / "ledger.import.tmp"
    temp.write_bytes(raw)
    os.replace(temp, settings.ledger_path)
    return ledger
