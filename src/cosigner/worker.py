"""Unattended pipeline: ingest -> extract -> validate -> policy (one pass)."""

from __future__ import annotations

import json
from dataclasses import replace

from .audit import AuditError, append_event, verify_chain
from .comparison import compare, previous_bill
from .config import Settings
from .db import Database
from .extract import extract_item
from .ingest import ingest_inbox
from .ledger import load_ledger
from .llm import prepare_values, select_mode
from .models import Decision, ItemState, utcnow
from .policy import PolicyInput, decide
from .redact import redact


def _prior_bills(db: Database) -> tuple[dict, ...]:
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT payee_id, invoice_no, amount, currency, due_date, account_ref FROM bills"
        ).fetchall()
        return tuple(dict(row) for row in rows)
    finally:
        conn.close()


def _spent_today(db: Database, today: str) -> int:
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments"
            " WHERE substr(created_at, 1, 10) = ? AND state NOT IN ('CANCELLED','FAILED')",
            (today,),
        ).fetchone()
        return int(row[0])
    finally:
        conn.close()


def run_once(settings: Settings, db: Database, key: bytes, supervisor=None) -> list[dict]:
    """Process everything currently in the inbox; fail closed on bad audit."""
    report = verify_chain(settings.db_path, settings.key_path)
    if not report.ok:
        raise AuditError("audit chain is not clean: " + "; ".join(report.reasons))
    if supervisor is None:
        from .kill import Supervisor

        supervisor = Supervisor(settings, db, key)
    supervisor.before_step()
    settings.ensure_dirs()
    active = replace(settings, mode=select_mode(settings))
    ledger = load_ledger(db)
    results: list[dict] = []
    for ingested in ingest_inbox(settings, db, key):
        supervisor.before_step()
        item_id = ingested.item_id
        if ingested.decision == Decision.IGNORE_DUPLICATE.value:
            results.append({"item_id": item_id, "decision": Decision.IGNORE_DUPLICATE.value, "reasons": ["EXACT_DUPLICATE"]})
            continue
        conn = db.connect()
        try:
            row = conn.execute("SELECT visible_text, signals, fingerprint, filename FROM items WHERE id = ?", (item_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            continue
        visible = str(row["visible_text"])
        signals = list(json.loads(str(row["signals"])).get("codes", []))
        llm_values = prepare_values(active, db, key, visible, item_id)
        extraction, validation = extract_item(active, db, key, item_id, visible, signals, llm_values)
        today = utcnow()[:10]
        outcome = decide(
            PolicyInput(
                extraction=extraction,
                validation=validation,
                ledger=ledger,
                prior_bills=_prior_bills(db),
                settings=active,
                spent_today_minor=_spent_today(db, today),
                today=today,
            )
        )
        bill_id = f"bill-{str(row['fingerprint'])}"
        values = extraction.values
        comparison_payee = ledger.by_name(values.get("payee", ""))
        candidate = {
            "id": bill_id,
            "invoice_no": values.get("invoice_no", ""),
            "amount": 0 if validation.money is None else validation.money.amount,
            "currency": "" if validation.money is None else validation.money.currency,
            "due_date": validation.due_iso,
            "account_ref": values.get("account_ref", ""),
        }
        if comparison_payee is None:
            comparison = None
        else:
            conn = db.connect()
            try:
                prior = previous_bill(conn, comparison_payee.payee_id)
            finally:
                conn.close()
            comparison = compare(candidate, prior)
        if outcome.decision == Decision.PROCEED:
            item_state = ItemState.VALIDATED.value
        elif outcome.decision in (Decision.IGNORE_DUPLICATE, Decision.IGNORED_NOT_A_BILL):
            item_state = ItemState.DONE.value
        elif outcome.decision == Decision.REJECT:
            item_state = ItemState.ERROR.value
        else:
            item_state = ItemState.HELD.value
        with db.transaction() as txn:
            txn.execute(
                "INSERT OR REPLACE INTO bills(id, item_id, payee_id, invoice_no, amount, currency, raw_amount,"
                " due_date, account_ref, sender_domain, decision, reasons, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    bill_id, item_id, outcome.payee_id, values.get("invoice_no"),
                    0 if validation.money is None else validation.money.amount,
                    "" if validation.money is None else validation.money.currency,
                    values.get("amount", ""), validation.due_iso, values.get("account_ref"),
                    values.get("sender_domain"), outcome.decision.value,
                    json.dumps(list(outcome.reasons)), utcnow(),
                ),
            )
            txn.execute("UPDATE items SET state = ?, decision = ? WHERE id = ?", (item_state, outcome.decision.value, item_id))
            append_event(
                txn, key, "policy", "POLICY_DECISION", "items", item_id,
                {
                    "mode": active.mode,
                    "decision": outcome.decision.value,
                    "reasons": list(outcome.reasons),
                    "severity": outcome.severity,
                    "note": outcome.note,
                    "fields": dict(outcome.fields),
                },
            )
        results.append(
            redact(
                {
                    "item_id": item_id,
                    "filename": str(row["filename"]),
                    "bill_id": bill_id,
                    "decision": outcome.decision.value,
                    "reasons": list(outcome.reasons),
                    "severity": outcome.severity,
                    "note": outcome.note,
                    "fields": dict(outcome.fields),
                    "previous_bill": comparison,
                }
            )
        )
    return results
