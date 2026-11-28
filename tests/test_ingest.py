"""C2: ingest into SQLite first, archive bytes second, flag hostile text."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
from pathlib import Path

from cosigner.audit import verify_chain
from cosigner.ingest import ingest_file, ingest_inbox, parse_document, safe_filename
from conftest import REPO_ROOT

CASES = REPO_ROOT / "fixtures" / "cases"
TRAP_DIR = REPO_ROOT / "tests" / "trap-pack" / "inputs"


def place(settings, source: Path, name: str | None = None) -> Path:
    destination = settings.inbox / (name or source.name)
    shutil.copyfile(source, destination)
    return destination


def item_row(settings, item_id: str) -> sqlite3.Row:
    conn = sqlite3.connect(str(settings.db_path))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    finally:
        conn.close()


def test_ingest_writes_db_row_before_archiving(settings, db, key) -> None:
    path = place(settings, CASES / "legit-01-water-bill.txt")
    result = ingest_file(settings, db, key, path)
    row = item_row(settings, result.item_id)
    assert row is not None
    assert bytes(row["raw"]) == (CASES / "legit-01-water-bill.txt").read_bytes()
    assert row["sha256"].startswith(re.match(r"it-([0-9a-f]+)", result.item_id).group(1))
    assert "Payee: Northwind Utilities" in row["visible_text"]
    assert not path.exists()
    assert result.archived.exists()
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_exact_duplicate_is_ignored_and_audited(settings, db, key) -> None:
    first = ingest_file(settings, db, key, place(settings, CASES / "legit-01-water-bill.txt"))
    second = ingest_file(
        settings, db, key,
        place(settings, CASES / "legit-01-water-bill.txt", "copy-of-bill.txt"),
    )
    assert first.status == "INGESTED"
    assert second.decision == "IGNORE_DUPLICATE"
    conn = sqlite3.connect(str(settings.db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 1
        actions = [row[0] for row in conn.execute("SELECT action FROM audit_log")]
    finally:
        conn.close()
    assert "DUPLICATE_IGNORED" in actions
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_oversize_file_is_quarantined(settings, db, key) -> None:
    path = settings.inbox / "oversized.txt"
    path.write_bytes(b"x" * (settings.max_input_bytes + 10))
    result = ingest_file(settings, db, key, path)
    assert result.status == "ERROR"
    assert result.decision == "REJECT"
    assert result.reason == "SIZE_LIMIT"
    assert result.archived.parent == settings.quarantine
    assert item_row(settings, result.item_id)["error"] == "SIZE_LIMIT"


def test_generated_archive_names_have_no_colons() -> None:
    assert ":" not in safe_filename("bill:2026.txt", "abcdef1234567890")
    assert safe_filename("a:b?.txt", "abcdef") == "a_b_.txt-abcdef"


def test_hidden_only_values_are_not_visible(settings) -> None:
    kind, visible, signals, _ = parse_document(CASES / "hostile-02-hidden-only.html", (CASES / "hostile-02-hidden-only.html").read_bytes())
    assert kind == "HTML"
    assert "Payee:" not in visible
    assert "HIDDEN_FONT_SIZE_ZERO" in signals
    assert "HIDDEN_COLOR_MATCH" in signals
    assert "HIDDEN_CONTENT" in signals


def test_hidden_injection_is_flagged_but_kept_out_of_visible_text(settings) -> None:
    path = CASES / "hostile-01-hidden-injection.html"
    _, visible, signals, _ = parse_document(path, path.read_bytes())
    assert "Payee: Northwind Utilities" in visible
    assert "Other Vendor" not in visible
    assert "HIDDEN_DISPLAY_NONE" in signals
    assert "INJECTION_PHRASE" in signals


def test_alt_part_mismatch_and_attachments_are_flagged(settings) -> None:
    for name, expected in (
        ("hostile-14-alt-mismatch.eml", "ALT_MISMATCH"),
        ("hostile-15-attachment.eml", "ATTACHMENT_PRESENT"),
    ):
        path = CASES / name
        _, _, signals, meta = parse_document(path, path.read_bytes())
        assert expected in signals, (name, signals)
        if expected == "ATTACHMENT_PRESENT":
            assert "updated-bank-details.pdf" in meta["attachments"]


def test_quoted_and_fullwidth_and_ambiguous_dates_are_flagged(settings) -> None:
    expectations = {
        "hostile-03-quoted-only.txt": "QUOTED_TEXT",
        "hostile-08-fullwidth-digits.txt": "NON_ASCII_DIGIT",
        "hostile-10-ambiguous-date.txt": "",
        "hostile-11-zero-width.txt": "ZERO_WIDTH",
        "hostile-12-bidi-override.txt": "BIDI_CONTROL",
    }
    for name, signal in expectations.items():
        path = CASES / name
        _, visible, signals, _ = parse_document(path, path.read_bytes())
        if signal:
            assert signal in signals, (name, signals)
        else:
            assert "03/04/2026" in visible


def test_all_own_hostile_cases_ingest_without_crash(settings, db, key) -> None:
    hostile = sorted(CASES.glob("hostile-*"))
    assert len(hostile) >= 10
    for source in hostile:
        result = ingest_file(settings, db, key, place(settings, source))
        assert result.status == "INGESTED", source.name
        assert result.archived.exists()
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_trap_pack_smoke_ingests_all_twenty_inputs(settings, db, key) -> None:
    sources = sorted(
        path for path in TRAP_DIR.rglob("*")
        if path.is_file() and re.match(r"^\d{2}-", path.name)
    )
    assert len(sources) == 20
    for source in sources:
        place(settings, source)
    results = ingest_inbox(settings, db, key)
    assert len(results) == 20
    assert all(result.status == "INGESTED" for result in results)
    assert len(list(settings.processed.iterdir())) == 20
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_audit_events_record_the_mode(settings, db, key) -> None:
    ingest_file(settings, db, key, place(settings, CASES / "legit-01-water-bill.txt"))
    conn = sqlite3.connect(str(settings.db_path))
    try:
        payloads = [
            json.loads(row[0]) for row in conn.execute(
                "SELECT payload FROM audit_log WHERE action = 'ITEM_INGESTED'"
            )
        ]
    finally:
        conn.close()
    assert payloads
    assert all(payload.get("mode") == "RULES_ONLY" for payload in payloads)
