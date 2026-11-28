"""Tests for the replay module (verified, offline LLM extraction replay)."""

from __future__ import annotations

from pathlib import Path
import hashlib
import json

import pytest

from cosigner.extract.replay import ReplayFixture, ReplayStore, ReplayHit, ReplayError
from cosigner.config import Settings
from cosigner.models import IngestResult


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_settings_with_fixtures(tmp_path: Path) -> Settings:
    """Create settings with a temporary fixtures directory and replay index.

    The input_text_sha256 is set to the SHA-256 of the visible text that the
    fixture should match against.
    """
    fixtures_dir = tmp_path / "fixtures"
    llm_fixture_dir = fixtures_dir / "llm"
    llm_fixture_dir.mkdir(parents=True, exist_ok=True)

    # Visible text that the fixture will match against
    visible_text = "Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026"
    visible_text_hash = _sha256(visible_text)

    # Create a fixture response file
    response_data = json.dumps(
        {
            "payee": "Ashcombe Water",
            "invoice_no": "W-1",
            "amount_minor": 9420,
            "currency": "GBP",
            "amount_raw": "£94.20",
            "due_date": "2026-12-15",
            "account_ref": "44102291",
            "sender_domain": "ashcombe-water.test",
            "document_kind": "bill",
            "evidence": [
                {
                    "field": "payee",
                    "quote": "Ashcombe Water",
                    "label": "Total due",
                }
            ],
        }
    ).encode("utf-8")

    response_file = llm_fixture_dir / "test-fixture.json"
    response_file.write_bytes(response_data)
    response_sha256 = _sha256(response_data.decode("utf-8"))

    # Create replay index - set input_text_sha256 to the visible text hash
    # so the lookup matches on visible text content
    index_data = {
        "version": 1,
        "expires_at": None,  # not expired
        "fixtures": [
            {
                "id": "test-fixture",
                "input_sha256": None,
                "input_text_sha256": visible_text_hash,  # match on visible text hash
                "response_file": "test-fixture.json",
                "response_sha256": response_sha256,
                "payload": json.loads(response_data),
            }
        ],
    }

    index_file = llm_fixture_dir / "replay-index.json"
    index_file.write_text(json.dumps(index_data))

    # Now create the settings
    settings = Settings(
        home=tmp_path / "home",
        db_path=tmp_path / "cosigner.db",
        inbox_dir=tmp_path / "inbox",
        processed_dir=tmp_path / "processed",
        quarantine_dir=tmp_path / "quarantine",
        raw_dir=tmp_path / "raw",
        outbox_dir=tmp_path / "outbox",
        reminders_dir=tmp_path / "reminders",
        sandbox_dir=tmp_path / "sandbox",
        traces_dir=tmp_path / "traces",
        secrets_dir=tmp_path / "secrets",
        audit_key_path=tmp_path / "secrets" / "audit.key",
        owner_token_path=tmp_path / "secrets" / "owner-token.json",
        fixtures_dir=fixtures_dir,
        llm_fixture_dir=llm_fixture_dir,
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=40,
        max_llm_cost_micros=200_000,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )

    return settings


def test_replay_fixture_creation():
    """Test that a replay fixture can be created and has the expected attributes."""
    fixture = ReplayFixture(
        fixture_id="test-fixture",
        input_sha256=_sha256("some-input"),
        input_text_sha256=_sha256("some-text"),
        response_file="test-fixture.json",
        response_sha256=_sha256('{"test": "data"}'),
        payload={"test": "data"},
    )
    assert fixture.fixture_id == "test-fixture"
    assert fixture.response_sha256 == _sha256('{"test": "data"}')


def test_replay_store_load_with_fixtures(tmp_path: Path):
    """Test that ReplayStore loads fixtures from the index."""
    settings = _make_settings_with_fixtures(tmp_path)

    store = ReplayStore(settings)
    fixtures = store._load()
    assert len(fixtures) == 1
    assert fixtures[0].fixture_id == "test-fixture"


def test_replay_store_lookup_match(tmp_path: Path):
    """Test that ReplayStore lookup finds a matching fixture by input_text_sha256."""
    settings = _make_settings_with_fixtures(tmp_path)

    store = ReplayStore(settings)

    # Create an ingest result with visible text that matches the fixture
    from cosigner.ingest import parse_content
    data = "Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026".encode("utf-8")
    parsed = parse_content(Path("test.txt"), data, "txt", max_chars=200_000)

    ingest = IngestResult(
        path="test.txt",
        sha256=_sha256("unused"),
        size_bytes=len(data),
        input_kind="txt",
        raw_archive_path="raw/test.txt",
        visible_text="Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026",
        hidden_flags=parsed.hidden_flags,
        parse_errors=parsed.parse_errors,
        sender_domain=None,
        subject=None,
    )

    hit = store.lookup(ingest)
    assert hit is not None
    assert hit.fixture_id == "test-fixture"


def test_replay_store_lookups_unknown_input_sha256(tmp_path: Path):
    """Test that lookup with unknown input_sha256 falls through to text hash match."""
    settings = _make_settings_with_fixtures(tmp_path)

    store = ReplayStore(settings)

    # Use a different visible text - the input_sha256 won't match so it should
    # fall through to input_text_sha256 matching
    from cosigner.ingest import parse_content
    data = "Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026".encode("utf-8")
    parsed = parse_content(Path("test.txt"), data, "txt", max_chars=200_000)

    ingest = IngestResult(
        path="test.txt",
        sha256=_sha256("different-file"),  # won't match input_sha256
        size_bytes=len(data),
        input_kind="txt",
        raw_archive_path="raw/test.txt",
        visible_text="Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026",  # matches input_text_sha256
        hidden_flags=parsed.hidden_flags,
        parse_errors=parsed.parse_errors,
        sender_domain=None,
        subject=None,
    )

    hit = store.lookup(ingest)
    assert hit is not None
    assert hit.fixture_id == "test-fixture"


def test_replay_store_no_fixture_match(tmp_path: Path):
    """Test that no matching fixture results in a miss (hit is None)."""
    from cosigner.extract.replay import ReplayStore

    fixtures_dir = tmp_path / "fixtures"
    llm_fixture_dir = fixtures_dir / "llm"
    llm_fixture_dir.mkdir(parents=True, exist_ok=True)

    # Create index with a fixture that has a different visible text hash
    # The fixture's input_text_sha256 is set to hash of "Other content"
    other_hash = _sha256("Other content")

    # Create the response file so _load doesn't fail
    response_file = llm_fixture_dir / "test-fixture.json"
    response_file.write_text(json.dumps({"payee": "Other"}))

    index_data = {
        "version": 1,
        "expires_at": None,
        "fixtures": [
            {
                "id": "other-fixture",
                "input_sha256": None,
                "input_text_sha256": other_hash,
                "response_file": "test-fixture.json",
                "response_sha256": _sha256(json.dumps({"payee": "Other"})),
                "payload": {},
            }
        ],
    }
    index_file = llm_fixture_dir / "replay-index.json"
    index_file.write_text(json.dumps(index_data))

    settings = Settings(
        home=tmp_path / "home",
        db_path=tmp_path / "cosigner.db",
        inbox_dir=tmp_path / "inbox",
        processed_dir=tmp_path / "processed",
        quarantine_dir=tmp_path / "quarantine",
        raw_dir=tmp_path / "raw",
        outbox_dir=tmp_path / "outbox",
        reminders_dir=tmp_path / "reminders",
        sandbox_dir=tmp_path / "sandbox",
        traces_dir=tmp_path / "traces",
        secrets_dir=tmp_path / "secrets",
        audit_key_path=tmp_path / "secrets" / "audit.key",
        owner_token_path=tmp_path / "secrets" / "owner-token.json",
        fixtures_dir=fixtures_dir,
        llm_fixture_dir=llm_fixture_dir,
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=40,
        max_llm_cost_micros=200_000,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )

    store = ReplayStore(settings)
    # Use visible text that does NOT match the fixture's input_text_sha256
    hit = store.lookup(IngestResult(
        path="test.txt",
        sha256=_sha256("unused"),
        size_bytes=1,
        input_kind="txt",
        raw_archive_path="raw/test.txt",
        visible_text="Supplier: Ashcombe Water\nTotal due: £94.20\nPay by: 15 Dec 2026",
        hidden_flags=[],
        parse_errors=[],
        sender_domain=None,
        subject=None,
    ))
    # The fixture's input_text_sha256 is hash of "Other content", so this should NOT match
    # and hit should be None
    assert hit is None


def test_replay_store_expired_index(tmp_path: Path):
    """Test that an expired replay index raises ReplayError."""
    from cosigner.extract.replay import ReplayStore

    fixtures_dir = tmp_path / "fixtures"
    llm_fixture_dir = fixtures_dir / "llm"
    llm_fixture_dir.mkdir(parents=True, exist_ok=True)

    # Create index that has expired
    index_data = {
        "version": 1,
        "expires_at": "2020-01-01T00:00:00Z",  # past date
        "fixtures": [
            {
                "id": "expired-fixture",
                "input_sha256": None,
                "input_text_sha256": _sha256("some-text"),
                "response_file": "test-fixture.json",
                "response_sha256": "a" * 64,
                "payload": {},
            }
        ],
    }
    index_file = llm_fixture_dir / "replay-index.json"
    index_file.write_text(json.dumps(index_data))

    settings = Settings(
        home=tmp_path / "home",
        db_path=tmp_path / "cosigner.db",
        inbox_dir=tmp_path / "inbox",
        processed_dir=tmp_path / "processed",
        quarantine_dir=tmp_path / "quarantine",
        raw_dir=tmp_path / "raw",
        outbox_dir=tmp_path / "outbox",
        reminders_dir=tmp_path / "reminders",
        sandbox_dir=tmp_path / "sandbox",
        traces_dir=tmp_path / "traces",
        secrets_dir=tmp_path / "secrets",
        audit_key_path=tmp_path / "secrets" / "audit.key",
        owner_token_path=tmp_path / "secrets" / "owner-token.json",
        fixtures_dir=fixtures_dir,
        llm_fixture_dir=llm_fixture_dir,
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=40,
        max_llm_cost_micros=200_000,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )

    store = ReplayStore(settings)
    try:
        store._load()
        assert False, "Expected ReplayError for expired index"
    except ReplayError as e:
        assert "expired" in str(e).lower()


def test_replay_store_path_traversal_blocked(tmp_path: Path):
    """Test that path traversal in response_file is blocked."""
    from cosigner.extract.replay import ReplayStore

    fixtures_dir = tmp_path / "fixtures"
    llm_fixture_dir = fixtures_dir / "llm"
    llm_fixture_dir.mkdir(parents=True, exist_ok=True)

    # Create index with path traversal in response_file
    index_data = {
        "version": 1,
        "expires_at": None,
        "fixtures": [
            {
                "id": "traversal-attempt",
                "input_sha256": None,
                "input_text_sha256": _sha256("some-text"),
                "response_file": "../../../etc/passwd",
                "response_sha256": "a" * 64,
                "payload": {},
            }
        ],
    }
    index_file = llm_fixture_dir / "replay-index.json"
    index_file.write_text(json.dumps(index_data))

    settings = Settings(
        home=tmp_path / "home",
        db_path=tmp_path / "cosigner.db",
        inbox_dir=tmp_path / "inbox",
        processed_dir=tmp_path / "processed",
        quarantine_dir=tmp_path / "quarantine",
        raw_dir=tmp_path / "raw",
        outbox_dir=tmp_path / "outbox",
        reminders_dir=tmp_path / "reminders",
        sandbox_dir=tmp_path / "sandbox",
        traces_dir=tmp_path / "traces",
        secrets_dir=tmp_path / "secrets",
        audit_key_path=tmp_path / "secrets" / "audit.key",
        owner_token_path=tmp_path / "secrets" / "owner-token.json",
        fixtures_dir=fixtures_dir,
        llm_fixture_dir=llm_fixture_dir,
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=40,
        max_llm_cost_micros=200_000,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )

    store = ReplayStore(settings)
    try:
        store._load()
        assert False, "Expected ReplayError for path traversal"
    except ReplayError as e:
        # The error message is "replay response_file must stay in the fixture directory"
        # which contains "fixture" - check for that
        error_msg = str(e).lower()
        assert "escape" in error_msg or "traversal" in error_msg or "fixture" in error_msg


def test_replay_store_hash_mismatch(tmp_path: Path):
    """Test that SHA-256 mismatch on response file raises ReplayError."""
    from cosigner.extract.replay import ReplayStore

    fixtures_dir = tmp_path / "fixtures"
    llm_fixture_dir = fixtures_dir / "llm"
    llm_fixture_dir.mkdir(parents=True, exist_ok=True)

    # Create index with wrong response hash
    index_data = {
        "version": 1,
        "expires_at": None,
        "fixtures": [
            {
                "id": "hash-mismatch",
                "input_sha256": None,
                "input_text_sha256": _sha256("some-text"),
                "response_file": "test-fixture.json",
                "response_sha256": "0" * 64,  # wrong hash
                "payload": {"payee": "Test"},
            }
        ],
    }
    index_file = llm_fixture_dir / "replay-index.json"
    index_file.write_text(json.dumps(index_data))

    # Create the actual response file with different content
    response_file = llm_fixture_dir / "test-fixture.json"
    response_file.write_text(json.dumps({"payee": "Different"}))

    settings = Settings(
        home=tmp_path / "home",
        db_path=tmp_path / "cosigner.db",
        inbox_dir=tmp_path / "inbox",
        processed_dir=tmp_path / "processed",
        quarantine_dir=tmp_path / "quarantine",
        raw_dir=tmp_path / "raw",
        outbox_dir=tmp_path / "outbox",
        reminders_dir=tmp_path / "reminders",
        sandbox_dir=tmp_path / "sandbox",
        traces_dir=tmp_path / "traces",
        secrets_dir=tmp_path / "secrets",
        audit_key_path=tmp_path / "secrets" / "audit.key",
        owner_token_path=tmp_path / "secrets" / "owner-token.json",
        fixtures_dir=fixtures_dir,
        llm_fixture_dir=llm_fixture_dir,
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=40,
        max_llm_cost_micros=200_000,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )

    store = ReplayStore(settings)
    try:
        store._load()
        assert False, "Expected ReplayError for hash mismatch"
    except ReplayError as e:
        # The error could be about hash mismatch or response missing
        error_msg = str(e).lower()
        assert "mismatch" in error_msg or "missing" in error_msg