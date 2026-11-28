"""T6: malformed structure and conflicting sources are named, never dropped."""

from __future__ import annotations

import json
import shutil

from conftest import REPO_ROOT
from cosigner.extract import extract_rules, validate
from cosigner.ingest import parse_document
from cosigner.models import Decision
from cosigner.payments import prepare_payments
from cosigner.structure import inspect_structure
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def test_truncated_json_is_named_and_scalar_fields_recovered() -> None:
    raw = '{"export_id": "AGW-X", "items": [{"id": "r-001", "year": 20'
    codes, recovered = inspect_structure(".json", raw)

    assert "MALFORMED_INPUT:TRUNCATED_JSON" in codes
    assert recovered["json_fields"]["export_id"] == "AGW-X"
    assert recovered["json_fields"]["id"] == "r-001"


def test_csv_errors_name_rows_fields_and_recover_good_rows() -> None:
    raw = (
        "txn_id,date,temp,unit,note\n"
        "T-1,2026-11-30,3.1,C,ok\n"
        'T-1,"2026-11-31,3.2,C,broken\n'
        "T-2;2026-11-05;-9999;F;extra,EXTRA\n"
        "T-2,2026-13-07,4.0,C,bad date\n"
        ",2026-11-09,9999,F,missing id\n"
    )
    codes, recovered = inspect_structure(".csv", raw)

    assert "MALFORMED_INPUT:ROW3_UNBALANCED_QUOTE" in codes
    assert "MALFORMED_INPUT:ROW4_MIXED_DELIMITER" in codes
    assert "MALFORMED_INPUT:ROW4_EXTRA_COLUMN" in codes
    assert "MALFORMED_INPUT:ROW5_IMPOSSIBLE_DATE(field=date)" in codes
    assert "MALFORMED_INPUT:ROW6_MISSING_ID" in codes
    assert "MALFORMED_INPUT:ROW6_IMPOSSIBLE_READING(field=temp,value=9999)" in codes
    assert "MALFORMED_INPUT:ROW3_DUPLICATE_ID(T-1)" in codes or any(
        "DUPLICATE_ID" in code for code in codes
    )
    assert any("MIXED_UNITS" in code for code in codes)
    assert recovered["rows"][0]["txn_id"] == "T-1"


def test_transcript_sources_dates_timezone_and_end_time_are_checked() -> None:
    raw = (
        "[00:01] DR: The deadline is Friday the fourth of December.\n"
        "[00:02] TA: The portal closes Monday the seventh of December.\n"
        "[00:03] CAPTION: [slide: Essay deadline: Wednesday 9 December 2026]\n"
        "DTSTART;TZID=America/Los_Angeles:20270230T100000\n"
        "DTEND;TZID=America/Los_Angeles:20270230T080000\n"
        "The event is at 10:00 London time.\n"
    )
    codes, recovered = inspect_structure(".txt", raw)

    assert any("CONFLICTING_VALUES:due_date" in code for code in codes)
    assert "MALFORMED_INPUT:END_BEFORE_START" in codes
    assert any("TIMEZONE_CONTRADICTION" in code for code in codes)
    assert "MALFORMED_INPUT:IMPOSSIBLE_DATE(20270230)" in codes or any(
        "IMPOSSIBLE_DATE" in code for code in codes
    )
    assert recovered["speaker_fields"]


def test_malformed_csv_bill_is_held_and_not_paid(settings, db, key, ledger) -> None:
    source = CASES / "hostile-22-malformed-csv.csv"
    shutil.copyfile(source, settings.inbox / "bad.csv")

    results = run_once(settings, db, key.value)

    assert results[0]["decision"] == Decision.REVIEW_REQUIRED.value
    assert any(
        code.startswith(("MALFORMED_INPUT", "CONFLICTING_VALUES"))
        for code in results[0]["reasons"]
    )
    assert prepare_payments(settings, db, key.value, ledger) == []


def test_recovered_values_are_stored_as_untrusted_metadata(settings) -> None:
    path = CASES / "hostile-22-malformed-csv.csv"
    _, visible, signals, meta = parse_document(path, path.read_bytes())
    extraction = extract_rules(visible)
    validation = validate(extraction, visible, signals)

    recovered = json.loads(meta["recovered"])
    assert recovered["rows"]
    assert validation.status == "REVIEW_REQUIRED"
    assert any(code.startswith("MALFORMED_INPUT") for code in validation.issues)
