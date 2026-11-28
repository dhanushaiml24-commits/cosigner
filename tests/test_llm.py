"""Tests for the LLM client (offline, mocked transport)."""

from __future__ import annotations

import json
from unittest.mock import patch, MagicMock

import pytest

from cosigner.extract.llm import (
    LLMError,
    LLMBudgetExceeded,
    LLMContractError,
    parse_llm_extraction,
    LiveLLMClient,
)
from cosigner.config import Settings
from cosigner.models import Extraction, Evidence, Money


def _minimal_llm_result() -> dict:
    return {
        "payee": "Test Corp",
        "invoice_no": "T-001",
        "amount_minor": 1000,
        "currency": "GBP",
        "amount_raw": "£10.00",
        "due_date": "2026-12-15",
        "account_ref": "12345678",
        "sender_domain": "test.example",
        "document_kind": "bill",
        "evidence": [
            {
                "field": "payee",
                "quote": "Test Corp",
                "label": "Payee",
            }
        ],
    }


def _make_mock_response(payload: dict, usage: dict | None = None) -> MagicMock:
    """Create a mock urllib response that supports the context manager protocol."""
    mock = MagicMock()
    mock.read.return_value = json.dumps({
        "choices": [{"message": {"content": json.dumps(payload)}}],
        "usage": usage or {"prompt_tokens": 10, "completion_tokens": 5}
    }).encode("utf-8")
    mock.__enter__ = MagicMock(return_value=mock)
    mock.__exit__ = MagicMock(return_value=None)
    return mock


def _make_settings(
    tmp_path: object,
    llm_api_key: str | None = None,
    max_llm_calls: int = 10,
    max_llm_cost_micros: int = 5_000_000,
) -> Settings:
    from cosigner.config import Settings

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
        llm_api_key=llm_api_key,
        llm_timeout_seconds=30.0,
        per_payment_cap_minor=1_000_000,
        daily_cap_minor=2_000_000,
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


def test_llm_client_invalid_schema_rejected(tmp_path: object):
    """Test that invalid/unsupported schema fields are rejected."""
    settings = _make_settings(tmp_path, llm_api_key="sk-test-123", max_llm_calls=10)

    client = LiveLLMClient(settings)

    bad_payloads = [
        # Unknown field
        {
            "payee": "Test",
            "invoice_no": "T-001",
            "amount_minor": 1000,
            "currency": "GBP",
            "amount_raw": "£10.00",
            "due_date": "2026-12-15",
            "account_ref": "12345678",
            "sender_domain": "test.example",
            "document_kind": "bill",
            "evidence": [],
            "unknown_field": "should be rejected",
        },
        # amount_minor without currency
        {
            "payee": "Test",
            "invoice_no": "T-001",
            "amount_minor": 1000,
            "due_date": "2026-12-15",
            "account_ref": "12345678",
            "sender_domain": "test.example",
            "document_kind": "bill",
            "evidence": [],
        },
        # amount_minor without currency (reverse)
        {
            "payee": "Test",
            "invoice_no": "T-001",
            "currency": "GBP",
            "due_date": "2026-12-15",
            "account_ref": "12345678",
            "sender_domain": "test.example",
            "document_kind": "bill",
            "evidence": [],
        },
        # bad due_date format
        {
            "payee": "Test",
            "invoice_no": "T-001",
            "amount_minor": 1000,
            "currency": "GBP",
            "amount_raw": "£10.00",
            "due_date": "not-a-date",
            "account_ref": "12345678",
            "sender_domain": "test.example",
            "document_kind": "bill",
            "evidence": [],
        },
        # evidence quote not in visible text
        {
            "payee": "Test",
            "invoice_no": "T-001",
            "amount_minor": 1000,
            "currency": "GBP",
            "amount_raw": "£10.00",
            "due_date": "2026-12-15",
            "account_ref": "12345678",
            "sender_domain": "test.example",
            "document_kind": "bill",
            "evidence": [{"field": "payee", "quote": "Invisible Text", "label": "Payee"}],
        },
    ]

    for payload in bad_payloads:
        with patch("cosigner.extract.llm.urllib.request") as mock_request:
            mock_request.urlopen.return_value = _make_mock_response(payload)

            try:
                client.extract("Supplier: Test Corp\nTotal due: £10.00\nPay by: 15 Dec 2026")
                assert False, f"Expected LLMContractError for payload: {payload}"
            except LLMContractError:
                pass


def test_llm_client_spend_cap_stops_calls(tmp_path: object):
    """Test that max_llm_calls cap prevents exceeding the call limit."""
    settings = _make_settings(tmp_path, llm_api_key="sk-test-123", max_llm_calls=3)

    client = LiveLLMClient(settings)

    # First three calls should succeed
    with patch("cosigner.extract.llm.urllib.request") as mock_request:
        for _ in range(3):
            mock_request.urlopen.return_value = _make_mock_response(_minimal_llm_result())
            result = client.extract("Supplier: Test Corp\nTotal due: £10.00\nPay by: 15 Dec 2026")
            assert result is not None

    # Fourth call should raise LLMBudgetExceeded
    with patch("cosigner.extract.llm.urllib.request") as mock_request:
        mock_request.urlopen.side_effect = None
        try:
            client.extract("Supplier: Test Corp\nTotal due: £10.00\nPay by: 15 Dec 2026")
            assert False, "Expected LLMBudgetExceeded on 4th call"
        except LLMBudgetExceeded:
            pass