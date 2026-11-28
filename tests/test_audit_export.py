"""T10: clean-chain JSONL export and one-byte tamper verification."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import REPO_ROOT, clean_env
from cosigner.audit import AuditError, append_event, export_jsonl, verify_chain


def run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=REPO_ROOT,
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=60,
    )


def add_event(db, key, settings, action: str, entity_id: str, payload: dict) -> int:
    with db.transaction() as conn:
        return append_event(
            conn, key.value, "owner", action, "test", entity_id,
            {"mode": settings.mode, **payload},
        )


def test_export_writes_verified_mode_labeled_redacted_jsonl(settings, db, key) -> None:
    add_event(db, key, settings, "TEST_EXPORT", "export-1", {
        "api_key": "sk-1234567890abcdefgh", "marker": "AAAA",
    })

    path, rows = export_jsonl(settings, db)

    assert path == settings.traces / "audit.jsonl"
    assert rows >= 2
    raw = path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    assert len(lines) == rows
    records = [json.loads(line) for line in lines]
    assert all(record["mode"] == "RULES_ONLY" for record in records)
    assert all(record["row_hash"] and record["hmac"] for record in records)
    assert "sk-1234567890abcdefgh" not in raw
    assert any(record["payload"].get("api_key") == "[REDACTED]" for record in records)
    assert not path.with_suffix(".jsonl.tmp").exists()


def test_audit_export_cli_writes_audit_jsonl(settings, db, key) -> None:
    add_event(db, key, settings, "TEST_EXPORT", "cli", {"marker": "CLI-OK"})

    result = run_cli(settings.home, "audit-export")

    assert result.returncode == 0, result.stderr
    assert "audit_jsonl=" in result.stdout
    assert "mode=RULES_ONLY" in result.stdout
    audit_file = settings.traces / "audit.jsonl"
    assert audit_file.is_file()
    raw = audit_file.read_text(encoding="utf-8")
    assert all(json.loads(line)["mode"] == "RULES_ONLY" for line in raw.splitlines())


def test_repo_audit_export_is_redacted_and_deterministic(
    settings, db, key, tmp_path: Path
) -> None:
    add_event(db, key, settings, "TEST_REPO_EXPORT", "repo", {
        "api_key": "sk-1234567890abcdefgh",
        "source": r"C:\Users\operator\AppData\Local\Temp\cosigner-home",
    })

    target = tmp_path / "committed-audit.jsonl"
    path, rows = export_jsonl(settings, db, target)

    assert path == target
    assert rows >= 2
    raw = target.read_text(encoding="utf-8")
    assert "sk-1234567890abcdefgh" not in raw
    assert "C:\\Users\\" not in raw
    assert '"ts"' not in raw
    assert '"hmac"' not in raw
    assert "2026-" not in raw
    records = [json.loads(line) for line in raw.splitlines()]
    assert all(record["mode"] == "RULES_ONLY" for record in records)
    assert any(record["payload"].get("api_key") == "[REDACTED]" for record in records)


def test_one_byte_change_fails_verify_audit_and_blocks_export(settings, db, key) -> None:
    seq = add_event(db, key, settings, "TEST_TAMPER", "one-byte", {"marker": "AAAA"})
    assert verify_chain(settings.db_path, settings.key_path).ok

    conn = sqlite3.connect(str(settings.db_path))
    try:
        row = conn.execute("SELECT payload FROM audit_log WHERE seq = ?", (seq,)).fetchone()
        original = str(row[0])
        changed = original.replace("AAAA", "AAAB", 1)
        assert changed != original
        assert sum(left != right for left, right in zip(original, changed)) == 1
        conn.execute("UPDATE audit_log SET payload = ? WHERE seq = ?", (changed, seq))
        conn.commit()
    finally:
        conn.close()

    report = verify_chain(settings.db_path, settings.key_path)
    assert not report.ok
    assert any("SHA-256 mismatch" in reason for reason in report.reasons)

    result = run_cli(settings.home, "verify-audit")
    assert result.returncode == 1
    assert "audit=TAMPERED" in result.stdout
    assert any("SHA-256 mismatch" in line for line in result.stdout.splitlines())

    with pytest.raises(AuditError, match="unclean audit chain"):
        export_jsonl(settings, db)
