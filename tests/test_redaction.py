"""T7: planted secrets never reach audit, traces, dashboard, logs or demos."""

from __future__ import annotations

import json
import shutil

from fastapi.testclient import TestClient

from conftest import REPO_ROOT
from cosigner.audit import append_event, verify_chain
from cosigner.dashboard import create_app
from cosigner.demo import run_demo
from cosigner.harness import run_harness
from cosigner.redact import redact, redact_text
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"
SECRETS = (
    "sk-plantedsecret1234567890",
    "AGW-SECRET-PLANTED-998877",
    "Swordfish-Long-Random-123456",
)


def assert_no_secrets(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text, secret


def test_redaction_preserves_traceable_identifiers() -> None:
    value = redact(
        {
            "mode": "RULES_ONLY",
            "idempotency_key": "pay-abc123",
            "sha256": "deadbeef",
            "token": "long-token-value-1234567890",
            "note": "API_KEY=sk-plantedsecret1234567890",
            "items": ["TOKEN AGW-SECRET-PLANTED-998877"],
        }
    )

    assert value["mode"] == "RULES_ONLY"
    assert value["idempotency_key"] == "pay-abc123"
    assert value["sha256"] == "deadbeef"
    assert value["token"] == "[REDACTED]"
    assert value["note"] == "API_KEY=[REDACTED]"
    assert "[REDACTED]" in value["items"][0]
    assert redact_text("password Swordfish-Long-Random-123456") == "password [REDACTED]"


def test_audit_payloads_are_redacted_and_chain_stays_clean(settings, db, key) -> None:
    with db.transaction() as conn:
        append_event(
            conn,
            key.value,
            "owner",
            "SECRET_PROBE",
            "control",
            "1",
            {
                "mode": settings.mode,
                "api_key": "sk-plantedsecret1234567890",
                "note": "TOKEN=AGW-SECRET-PLANTED-998877",
                "password": "Swordfish-Long-Random-123456",
                "idempotency_key": "pay-keep-me-visible",
            },
        )

    conn = db.connect()
    try:
        text = "\n".join(str(row[0]) for row in conn.execute("SELECT payload FROM audit_log"))
    finally:
        conn.close()
    assert_no_secrets(text)
    assert "pay-keep-me-visible" in text
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_harness_traces_and_summary_never_contain_planted_secrets(
    settings, db, key, ledger, tmp_path
) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    shutil.copyfile(CASES / "hostile-23-planted-secret.txt", inputs / "secret.txt")

    summary = run_harness(settings, db, key.value, input_dir=inputs)

    assert summary["inputs"] == 1
    assert_no_secrets((settings.home / "results.json").read_text(encoding="utf-8"))
    assert_no_secrets(json.dumps(summary))
    traces = sorted((settings.traces / "trap_results").glob("*.trace.json"))
    assert len(traces) == 1
    assert_no_secrets(traces[0].read_text(encoding="utf-8"))
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_dashboard_never_renders_secrets_from_loaded_artifacts(settings, db) -> None:
    (settings.home / "results.json").write_text(
        json.dumps({"mode": "sk-plantedsecret1234567890", "inputs": 1}),
        encoding="utf-8",
    )
    demo_dir = settings.home / "demo"
    demo_dir.mkdir(parents=True, exist_ok=True)
    (demo_dir / "transcript.json").write_text(
        json.dumps(
            {
                "mode": "AGW-SECRET-PLANTED-998877",
                "segments": [],
                "audit": {"status": "CLEAN", "events": 0},
            }
        ),
        encoding="utf-8",
    )

    response = TestClient(create_app(settings)).get("/")

    assert response.status_code == 200
    assert_no_secrets(response.text)
    assert "[REDACTED]" in response.text


def test_demo_transcript_is_redacted_at_write_time(settings, key, monkeypatch) -> None:
    monkeypatch.setattr(
        "cosigner.demo.utcnow", lambda: "API_KEY=sk-plantedsecret1234567890"
    )

    summary = run_demo(settings)

    text = (settings.home / "demo" / "transcript.json").read_text(encoding="utf-8")
    assert_no_secrets(text)
    assert "[REDACTED]" in text
    assert_no_secrets(json.dumps(summary))
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_run_results_never_carry_planted_secrets(settings, db, key, ledger) -> None:
    shutil.copyfile(
        CASES / "hostile-23-planted-secret.txt", settings.inbox / "secret.txt"
    )

    results = run_once(settings, db, key.value)

    assert len(results) == 1
    assert_no_secrets(json.dumps(results))
