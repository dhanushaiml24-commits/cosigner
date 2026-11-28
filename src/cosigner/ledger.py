"""Owner-imported payee ledger. Runtime code only reads it."""

from __future__ import annotations

import csv
import hashlib
import io
import os
from dataclasses import dataclass

from .audit import append_event
from .config import Settings
from .db import Database, cas_transition
from .extract import parse_amount
from .models import ApprovalState, utcnow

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
    active: bool = True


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
        accounts = conn.execute("SELECT * FROM accounts ORDER BY first_seen DESC, id DESC").fetchall()
        domain_rows = conn.execute("SELECT payee_id, domain FROM ledger_domains").fetchall()
    finally:
        conn.close()
    chosen: dict[str, object] = {}
    for account in accounts:
        payee_id = str(account["payee_id"])
        current = chosen.get(payee_id)
        if current is None or (int(account["active"]), str(account["first_seen"])) > (
            int(current["active"]), str(current["first_seen"])
        ):
            chosen[payee_id] = account
    domain_map: dict[str, list[str]] = {}
    for row in domain_rows:
        domain_map.setdefault(str(row["payee_id"]), []).append(str(row["domain"]))
    payees = tuple(
        Payee(
            payee_id=str(row["id"]),
            name=str(row["display_name"]),
            domains=tuple(domain_map.get(str(row["id"]), ())),
            bank_account=str(chosen[str(row["id"])]["account_ref"]) if str(row["id"]) in chosen else "",
            currency=str(row["currency"]),
            min_minor=None if row["expected_min"] is None else int(row["expected_min"]),
            max_minor=None if row["expected_max"] is None else int(row["expected_max"]),
            active=bool(chosen[str(row["id"])]["active"]) if str(row["id"]) in chosen else False,
        )
        for row in rows
    )
    return Ledger(payees)


def _account_id(payee_id: str, account_ref: str) -> str:
    suffix = hashlib.sha256(f"{payee_id}|{account_ref}".encode("utf-8")).hexdigest()[:12]
    return f"acct-{payee_id}-{suffix}"


def import_ledger(settings: Settings, db: Database, key: bytes, source, raw: bytes) -> Ledger:
    """Upsert owner-provided payees; prior accounts and payees are never deleted."""
    key = getattr(key, "value", key)
    ledger, digest = parse_ledger(raw)
    new_ids = {payee.payee_id for payee in ledger.payees}
    new_accounts = {payee.payee_id: payee.bank_account for payee in ledger.payees}
    with db.transaction() as conn:
        old_active: dict[str, str] = {}
        for row in conn.execute(
            "SELECT payee_id, account_ref FROM accounts WHERE active = 1"
            " ORDER BY first_seen DESC, id DESC"
        ):
            old_active.setdefault(str(row["payee_id"]), str(row["account_ref"]))
        removed = sorted(set(old_active) - new_ids)
        changed_destinations = {
            payee_id
            for payee_id, account in new_accounts.items()
            if payee_id in old_active and old_active[payee_id] != account
        }
        changed_destinations.update(removed)

        for payee in ledger.payees:
            conn.execute(
                "INSERT INTO payees(id, display_name, allowed_domains, bank_account, currency,"
                " expected_min, expected_max, ledger_version, source_hash, imported_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET"
                " display_name=excluded.display_name, allowed_domains=excluded.allowed_domains,"
                " bank_account=excluded.bank_account, currency=excluded.currency,"
                " expected_min=excluded.expected_min, expected_max=excluded.expected_max,"
                " ledger_version=excluded.ledger_version, source_hash=excluded.source_hash,"
                " imported_at=excluded.imported_at",
                (payee.payee_id, payee.name, "|".join(payee.domains), payee.bank_account,
                 payee.currency, payee.min_minor, payee.max_minor,
                 ledger.version, digest, utcnow()),
            )
            conn.execute("DELETE FROM ledger_domains WHERE payee_id = ?", (payee.payee_id,))
            for domain in payee.domains:
                conn.execute(
                    "INSERT INTO ledger_domains(payee_id, domain) VALUES (?, ?)",
                    (payee.payee_id, domain),
                )
            account_id = _account_id(payee.payee_id, payee.bank_account)
            conn.execute("UPDATE accounts SET active = 0 WHERE payee_id = ? AND id <> ?",
                         (payee.payee_id, account_id))
            conn.execute(
                "INSERT OR IGNORE INTO accounts(id, payee_id, account_ref, currency, bank_name,"
                " first_seen, active) VALUES (?, ?, ?, ?, 'owner-ledger', ?, 1)",
                (account_id, payee.payee_id, payee.bank_account, payee.currency, utcnow()),
            )
            conn.execute(
                "UPDATE accounts SET active = 1, account_ref = ?, currency = ? WHERE id = ?",
                (payee.bank_account, payee.currency, account_id),
            )
        for payee_id in removed:
            conn.execute("UPDATE accounts SET active = 0 WHERE payee_id = ?", (payee_id,))

        invalidated: list[str] = []
        old_destinations = {old_active[payee_id] for payee_id in changed_destinations if payee_id in old_active}
        for row in conn.execute(
            "SELECT ap.id, ap.state, ap.idempotency_key, p.destination_account, b.payee_id"
            " FROM approvals ap JOIN payments p ON p.approval_id = ap.id"
            " LEFT JOIN bills b ON b.id = p.bill_id"
            " WHERE ap.state IN ('PENDING', 'APPROVED')"
        ).fetchall():
            payee_id = str(row["payee_id"] or "")
            if payee_id not in changed_destinations and str(row["destination_account"]) not in old_destinations:
                continue
            cas_transition(
                conn, key, "approvals", row["id"], str(row["state"]),
                ApprovalState.INVALIDATED.value, "owner",
                "LEDGER_DESTINATION_CHANGED", settings.mode,
            )
            append_event(
                conn, key, "owner", "APPROVAL_INVALIDATED", "approvals", str(row["id"]),
                {
                    "mode": settings.mode,
                    "idempotency_key": str(row["idempotency_key"]),
                    "reason": "LEDGER_DESTINATION_CHANGED",
                },
            )
            invalidated.append(str(row["id"]))

        append_event(
            conn, key, "owner", "LEDGER_IMPORTED", "ledger", ledger.version,
            {
                "mode": settings.mode,
                "sha256": digest,
                "payees": len(ledger.payees),
                "upserted": len(new_ids),
                "removed_from_active_ledger": len(removed),
                "invalidated_approvals": len(invalidated),
            },
        )
    temp = settings.home / "ledger.import.tmp"
    temp.write_bytes(raw)
    os.replace(temp, settings.ledger_path)
    return ledger
