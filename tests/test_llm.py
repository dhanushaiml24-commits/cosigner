"""C4: optional live LLM, verified replay, no keys, no tools, hard spend cap."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from cosigner.config import load_settings
from cosigner.extract import extract_rules, validate
from cosigner.llm import (
    BudgetExceeded,
    LLMClient,
    ReplayStore,
    SchemaError,
    prepare_values,
    select_mode,
    text_sha,
)

GOOD_VALUES = {
    "payee": "Northwind Utilities",
    "invoice_no": "INV-2026-0142",
    "amount": "1250.00",
    "currency": "INR",
    "due_date": "2026-12-15",
    "account_ref": "HDFC-221044",
    "sender_domain": "billing@northwindutilities.in",
}


def mock_transport(payload, captured: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if captured is not None:
            captured.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload)}}]})
    return httpx.MockTransport(handler)


def write_replay(
    directory: Path,
    text: str,
    values: dict,
    *,
    expires: str = "2035-01-01T00:00:00Z",
    fixture_name: str = "good.json",
    tamper: bool = False,
    skip_write: bool = False,
) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(values, sort_keys=True) + "\n").encode("utf-8")
    on_disk = raw + b" " if tamper else raw
    if not skip_write and "/" not in fixture_name and ".." not in fixture_name:
        (directory / fixture_name).write_bytes(on_disk)
    digest = text_sha(text)
    index = {
        "entries": {
            digest: {
                "fixture": fixture_name,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "expires": expires,
            }
        }
    }
    (directory / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return digest


def test_live_request_has_no_tools_zero_temperature_and_untrusted_marker(settings, db, key) -> None:
    captured: list = []
    client = LLMClient(settings, db, key, transport=mock_transport(GOOD_VALUES, captured))
    try:
        values = client.extract("Payee: Northwind Utilities")
    finally:
        client.close()
    assert values == GOOD_VALUES
    body = json.loads(captured[0].content)
    assert "tools" not in body
    assert body["temperature"] == 0
    assert "untrusted" in body["messages"][0]["content"].lower()
    assert "UNTRUSTED DOCUMENT DATA BEGIN" in body["messages"][1]["content"]


def test_invalid_schema_is_rejected(settings, db, key) -> None:
    for payload in ({**GOOD_VALUES, "confidence": 0.9}, {"payee": "X"}):
        client = LLMClient(settings, db, key, transport=mock_transport(payload))
        try:
            with pytest.raises(SchemaError):
                client.extract("Payee: X")
        finally:
            client.close()


def test_hard_spend_cap_is_persisted(settings, db, key) -> None:
    limited = replace(settings, llm_spend_cap_units=1)
    first = LLMClient(limited, db, key, transport=mock_transport(GOOD_VALUES))
    try:
        assert first.extract("one") == GOOD_VALUES
    finally:
        first.close()
    second = LLMClient(limited, db, key, transport=mock_transport(GOOD_VALUES))
    try:
        with pytest.raises(BudgetExceeded):
            second.extract("two")
    finally:
        second.close()


def test_replay_hit_uses_verified_fixture(tmp_path) -> None:
    digest = write_replay(tmp_path, "visible text", GOOD_VALUES)
    result = ReplayStore(tmp_path).lookup(digest)
    assert result.hit and result.values == GOOD_VALUES
    assert ReplayStore(tmp_path).has_verified_fixture()


def test_replay_hash_mismatch_is_a_miss(tmp_path) -> None:
    digest = write_replay(tmp_path, "visible text", GOOD_VALUES, tamper=True)
    result = ReplayStore(tmp_path).lookup(digest)
    assert not result.hit and result.reason == "HASH_MISMATCH"
    assert not ReplayStore(tmp_path).has_verified_fixture()


def test_missing_stale_and_expired_fixtures_are_misses(tmp_path) -> None:
    store = ReplayStore(tmp_path)
    assert store.lookup("0" * 64).reason == "STALE_INPUT"
    digest = write_replay(tmp_path, "visible text", GOOD_VALUES, fixture_name="missing.json", skip_write=True)
    assert store.lookup(digest).reason == "MISSING_FIXTURE"
    expired = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    digest = write_replay(tmp_path, "visible text", GOOD_VALUES, expires=expired)
    assert store.lookup(digest).reason == "EXPIRED"


def test_path_traversal_is_blocked(tmp_path) -> None:
    digest = write_replay(tmp_path, "visible text", GOOD_VALUES, fixture_name="../evil.json")
    result = ReplayStore(tmp_path).lookup(digest)
    assert not result.hit and result.reason == "PATH_TRAVERSAL"


def test_invalid_replay_schema_is_a_miss(tmp_path) -> None:
    digest = write_replay(tmp_path, "visible text", {"payee": "X"})
    assert ReplayStore(tmp_path).lookup(digest).reason == "INVALID_SCHEMA"


def test_mode_selection_without_keys_or_fixtures(monkeypatch, settings, tmp_path) -> None:
    monkeypatch.delenv("COSIGNER_MODE", raising=False)
    monkeypatch.delenv("COSIGNER_LLM_KEY", raising=False)
    assert select_mode(settings, tmp_path / "none") == "RULES_ONLY"
    replay = tmp_path / "replay"
    write_replay(replay, "visible text", GOOD_VALUES)
    assert select_mode(settings, replay) == "REPLAY"
    monkeypatch.setenv("COSIGNER_LLM_KEY", "test-only-key")
    with_key = load_settings()
    assert select_mode(with_key, tmp_path / "none") == "LIVE_LLM"
    monkeypatch.setenv("COSIGNER_MODE", "RULES_ONLY")
    assert select_mode(load_settings(), replay) == "RULES_ONLY"


def test_replay_provenance_is_audited(settings, db, key, tmp_path) -> None:
    replay = tmp_path / "replay"
    digest = write_replay(replay, "visible text", GOOD_VALUES)
    replay_settings = replace(settings, mode="REPLAY")
    values = prepare_values(replay_settings, db, key, "visible text", "it-test", replay_dir=replay)
    assert values == GOOD_VALUES
    assert digest == text_sha("visible text")
    miss = prepare_values(replay_settings, db, key, "other text", "it-test2", replay_dir=replay)
    assert miss is None
    conn = db.connect()
    try:
        events = [
            (row[0], json.loads(row[1]))
            for row in conn.execute("SELECT action, payload FROM audit_log WHERE action IN ('LLM_USED','LLM_MISS')")
        ]
    finally:
        conn.close()
    assert [action for action, _ in events] == ["LLM_USED", "LLM_MISS"]
    assert all(payload["mode"] == "REPLAY" for _, payload in events)
    assert events[1][1]["reason"] == "STALE_INPUT"


def test_replay_disagreement_still_goes_to_review(settings, db, key, tmp_path) -> None:
    visible = "Automated bill notice.\nPayee: Northwind Utilities\nAmount: 1250.00\n"
    replay = tmp_path / "replay"
    write_replay(replay, visible, {**GOOD_VALUES, "amount": "999999.00"})
    values = prepare_values(
        replace(settings, mode="REPLAY"), db, key, visible, "it-test", replay_dir=replay
    )
    rules = extract_rules(visible)
    validation = validate(rules, visible, [], llm_values=values)
    assert "MODEL_DISAGREEMENT" in validation.issues
    assert validation.status == "REVIEW_REQUIRED"


def test_shipped_replay_fixtures_verify(tmp_path) -> None:
    store = ReplayStore()
    assert store.has_verified_fixture()
