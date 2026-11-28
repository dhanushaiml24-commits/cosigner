"""Tests for the extraction service (offline, verified)."""

from __future__ import annotations

from datetime import date

import pytest

from cosigner.audit import AuditLog
from cosigner.config import Settings
from cosigner.control import read_control
from cosigner.db import Database
from cosigner.extract.service import ExtractionService, ExtractionCounts, ExtractionBundle
from cosigner.ingest import IngestResult, IngestOutcome
from cosigner.models import (
    Decision,
    ExtractionMode,
    Extraction,
    Evidence,
    Money,
    ValidationResult,
    to_iso,
    utcnow,
)

# 32-byte audit key for test fixtures
_AUDIT_KEY = b"\xaa" * 32


def _make_mock_audit():
    """Create a minimal audit log that records to a dict instead of DB."""
    records: list[dict] = []

    class MockAudit:
        def append(self, *args, **kwargs):
            records.append(
                {
                    "event_type": args[2] if len(args) > 2 else kwargs.get("event_type"),
                    "mode": args[3] if len(args) > 3 else kwargs.get("mode"),
                    "work_item_id": args[4] if len(args) > 4 else kwargs.get("work_item_id"),
                    "degraded": args[5] if len(args) > 5 else kwargs.get("degraded"),
                    "payload": args[6] if len(args) > 6 else kwargs.get("payload"),
                }
            )

    audit = MockAudit()
    return audit, records


def _make_extraction() -> Extraction:
    return Extraction(
        payee="Test Corp",
        invoice_no="T-001",
        amount=Money(amount_minor=1000, currency="GBP"),
        amount_raw="£10.00",
        due_date=date(2026, 12, 15),
        account_ref="12345678",
        sender_domain="test.example",
        document_kind="bill",
        evidence=[
            Evidence(
                field="payee",
                raw_value="Test Corp",
                normalized_value="test corp",
                label="Payee",
                start=0,
                end=8,
                source="rules",
            )
        ],
        signals=[],
    )


def _make_ingest_result_for_service() -> IngestResult:
    return IngestResult(
        path="test.txt",
        sha256="a" * 64,
        size_bytes=42,
        input_kind="txt",
        raw_archive_path="raw/test.txt",
        visible_text="Supplier: Test Corp\nTotal due: £10.00\nPay by: 15 Dec 2026",
        hidden_flags=[],
        parse_errors=[],
        sender_domain=None,
        subject=None,
    )


def _init_db(tmp_path):
    """Initialize a fresh Database with all required tables."""
    db = Database(tmp_path / "cosigner.db")
    db.initialize()
    return db


def _make_settings(
    tmp_path: object,
    mode: ExtractionMode,
    max_llm_calls: int = 40,
    max_llm_cost_micros: int = 5_000_000,
) -> Settings:
    """Create settings for a given mode."""
    return Settings(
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
        fixtures_dir=tmp_path / "fixtures",
        llm_fixture_dir=tmp_path / "fixtures" / "llm",
        mode_preference="AUTO",
        mode=None,
        llm_model="gpt-4o-mini",
        llm_base_url="https://api.openai.com/v1",
        llm_api_key=None,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=50_000,
        daily_cap_minor=100_000,
        max_steps=200,
        max_llm_calls=max_llm_calls,
        max_llm_cost_micros=max_llm_cost_micros,
        max_input_bytes=5_000_000,
        sandbox_base_url="http://127.0.0.1:8765",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )


def test_service_audit_events_carry_mode_label(tmp_path):
    """Test that audit events carry the mode label from ExtractionService."""
    from cosigner.extract.service import ExtractionService

    audit, records = _make_mock_audit()

    settings = _make_settings(tmp_path, ExtractionMode.RULES_ONLY)

    db = _init_db(tmp_path)
    service = ExtractionService(
        db=db,
        audit=audit,
        settings=settings,
        run_id="test-run-001",
        mode=ExtractionMode.RULES_ONLY,
    )

    ingest = _make_ingest_result_for_service()
    extraction = _make_extraction()

    bundle = ExtractionBundle(
        rules=extraction,
        llm=None,
        chosen=extraction,
        validation=ValidationResult(
            ok=True, decision_hint=Decision.PROCEED
        ),
        mode=ExtractionMode.RULES_ONLY,
        degraded=False,
        replay_fixture=None,
        llm_error=None,
    )

    service._record(work_item_id="wi-001", ingest=ingest, bundle=bundle)

    # Check that audit events carry the mode label
    assert len(records) == 2, f"Expected 2 audit records, got {len(records)}"

    # First record: extraction.completed - mode is stored as ExtractionMode enum
    extraction_event = records[0]
    assert extraction_event["mode"] == ExtractionMode.RULES_ONLY, (
        f"Expected mode={ExtractionMode.RULES_ONLY}, got '{extraction_event['mode']}'"
    )

    # Second record: validation.completed
    validation_event = records[1]
    assert validation_event["mode"] == ExtractionMode.RULES_ONLY, (
        f"Expected mode={ExtractionMode.RULES_ONLY}, got '{validation_event['mode']}'"
    )


def test_service_audit_events_live_llm_mode(tmp_path):
    """Test that audit events carry 'live_llm' mode label."""
    from cosigner.extract.service import ExtractionService

    audit, records = _make_mock_audit()

    settings = _make_settings(tmp_path, ExtractionMode.LIVE_LLM)

    db = _init_db(tmp_path)
    service = ExtractionService(
        db=db,
        audit=audit,
        settings=settings,
        run_id="test-run-002",
        mode=ExtractionMode.LIVE_LLM,
    )

    ingest = _make_ingest_result_for_service()
    extraction = _make_extraction()

    bundle = ExtractionBundle(
        rules=extraction,
        llm=None,
        chosen=extraction,
        validation=ValidationResult(
            ok=True, decision_hint=Decision.PROCEED
        ),
        mode=ExtractionMode.LIVE_LLM,
        degraded=False,
        replay_fixture=None,
        llm_error=None,
    )

    service._record(work_item_id="wi-003", ingest=ingest, bundle=bundle)

    assert len(records) == 2

    extraction_event = records[0]
    assert extraction_event["mode"] == ExtractionMode.LIVE_LLM, (
        f"Expected mode={ExtractionMode.LIVE_LLM}, got '{extraction_event['mode']}'"
    )

    validation_event = records[1]
    assert validation_event["mode"] == ExtractionMode.LIVE_LLM, (
        f"Expected mode={ExtractionMode.LIVE_LLM}, got '{validation_event['mode']}'"
    )


def test_service_audit_events_replay_mode(tmp_path):
    """Test that audit events carry 'replay' mode label."""
    from cosigner.extract.service import ExtractionService

    audit, records = _make_mock_audit()

    settings = _make_settings(tmp_path, ExtractionMode.REPLAY)

    db = _init_db(tmp_path)
    service = ExtractionService(
        db=db,
        audit=audit,
        settings=settings,
        run_id="test-run-003",
        mode=ExtractionMode.REPLAY,
    )

    ingest = _make_ingest_result_for_service()
    extraction = _make_extraction()

    bundle = ExtractionBundle(
        rules=extraction,
        llm=None,
        chosen=extraction,
        validation=ValidationResult(
            ok=True, decision_hint=Decision.PROCEED
        ),
        mode=ExtractionMode.REPLAY,
        degraded=False,
        replay_fixture="test-fixture",
        llm_error=None,
    )

    service._record(work_item_id="wi-004", ingest=ingest, bundle=bundle)

    assert len(records) == 2

    extraction_event = records[0]
    assert extraction_event["mode"] == ExtractionMode.REPLAY, (
        f"Expected mode={ExtractionMode.REPLAY}, got '{extraction_event['mode']}'"
    )

    validation_event = records[1]
    assert validation_event["mode"] == ExtractionMode.REPLAY, (
        f"Expected mode={ExtractionMode.REPLAY}, got '{validation_event['mode']}'"
    )


def test_service_process_with_rules_only(tmp_path):
    """Test ExtractionService.process with RULES_ONLY mode."""
    from cosigner.extract.service import ExtractionService

    settings = _make_settings(tmp_path, ExtractionMode.RULES_ONLY)

    db = _init_db(tmp_path)
    service = ExtractionService(
        db=db,
        audit=AuditLog(_AUDIT_KEY),
        settings=settings,
        run_id="test-run-004",
        mode=ExtractionMode.RULES_ONLY,
    )

    outcome = IngestOutcome(
        status="ACCEPTED",
        result=_make_ingest_result_for_service(),
        work_item_id="wi-rules-001",
    )

    counts = service.process([outcome])
    # With RULES_ONLY mode and incomplete invoice_no from rules, validation
    # marks it as review_required (the rules extraction sets invoice_no=None)
    assert counts.review_required == 1
    assert counts.failed == 0


def test_service_process_with_live_llm_cap_reached(tmp_path):
    """Test that process handles LLM budget exceeded gracefully."""
    from cosigner.extract.service import ExtractionService

    settings = _make_settings(tmp_path, ExtractionMode.LIVE_LLM, max_llm_calls=1, max_llm_cost_micros=500)

    db = _init_db(tmp_path)
    service = ExtractionService(
        db=db,
        audit=AuditLog(_AUDIT_KEY),
        settings=settings,
        run_id="test-run-005",
        mode=ExtractionMode.LIVE_LLM,
    )

    outcome = IngestOutcome(
        status="ACCEPTED",
        result=_make_ingest_result_for_service(),
        work_item_id="wi-llm-001",
    )

    counts = service.process([outcome])
    # When LLM call cap is reached, service degrades to review_required
    assert counts.review_required == 1
    assert counts.failed == 0