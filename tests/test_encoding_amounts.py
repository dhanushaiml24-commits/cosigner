"""T3: encoding provenance and strict symbol/dot-leader amount parsing."""

from __future__ import annotations

import json
import shutil

from conftest import REPO_ROOT
from cosigner.extract import SYMBOL_CURRENCY, extract_rules, parse_amount, validate
from cosigner.ingest import parse_document
from cosigner.models import Decision
from cosigner.policy import PolicyInput, decide
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def test_windows1252_fallback_never_crashes_and_records_encoding(settings, db, key, ledger) -> None:
    shutil.copyfile(CASES / "legit-15-windows1252-bill.txt", settings.inbox / "encoded.txt")

    results = run_once(settings, db, key.value)

    assert results[0]["decision"] == Decision.PROCEED.value
    conn = db.connect()
    try:
        signals = json.loads(str(conn.execute("SELECT signals FROM items").fetchone()[0]))
        row = conn.execute(
            "SELECT payload FROM audit_log WHERE action = 'ITEM_INGESTED'"
        ).fetchone()
        payload = json.loads(str(row["payload"]))
    finally:
        conn.close()
    assert signals["meta"]["encoding"] == "WINDOWS-1252"
    assert "WINDOWS1252_FALLBACK" in signals["codes"]
    assert payload["encoding"] == "WINDOWS-1252"
    assert payload["mode"] == "RULES_ONLY"


def test_undecodable_bytes_use_replacement_without_a_crash(tmp_path, settings) -> None:
    path = tmp_path / "bad.bin"
    path.write_bytes(b"Bill \x81 \xff total")

    kind, visible, signals, meta = parse_document(path, path.read_bytes())

    assert meta["encoding"] == "UTF-8_REPLACED"
    assert "ENCODING_REPLACED" in signals
    assert "Bill" in visible


def test_dot_leader_and_currency_symbol_are_extracted_from_visible_text(settings, ledger) -> None:
    path = CASES / "legit-16-dot-leader-bill.txt"
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)
    result = decide(PolicyInput(extraction, validation, ledger, (), settings, 0, "2026-11-28"))

    assert extraction.values["amount"] == "1,250.00"
    assert extraction.values["currency"] == "INR"
    assert "₹1,250.00" in extraction.evidence["amount"]
    assert "INVALID_AMOUNT_FORMAT" not in validation.issues
    assert result.decision == Decision.PROCEED, result.reasons
    assert result.amount_minor == 125000


def test_all_supported_symbols_map_to_iso_codes() -> None:
    assert SYMBOL_CURRENCY == {
        "£": "GBP", "€": "EUR", "₹": "INR", "$": "USD", "¥": "JPY"
    }
    assert parse_amount("94.20") == 9420
    assert parse_amount("1,250.00") == 125000
