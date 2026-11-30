"""P5: the demo shows unattended watch preparation without owner-granting."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import clean_env

from cosigner.audit import verify_chain
from cosigner.demo import run_demo


def _run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cosigner", *args],
        cwd=Path(__file__).resolve().parents[1],
        env=clean_env({"COSIGNER_HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_demo_watch_evidence_is_prepare_only_and_owner_gated(settings) -> None:
    summary = run_demo(settings)
    watch = summary["watch"]

    assert watch["state"] == "STOPPED"
    assert watch["stop_reason"] == "ONCE"
    assert int(watch["items"]) >= 1
    assert int(watch["prepared"]) >= 1
    assert watch["executed"] == 0
    assert int(watch["approvals_pending_at_stop"]) >= 1
    assert watch["approvals_approved_at_stop"] == 0
    assert watch["watcher_granted"] is False
    assert watch["owner_grant_required"] is True

    segments = summary["segments"]
    assert len(segments) == 4
    assert segments[2]["name"] == "approval_gated_sandbox_payment"
    assert segments[2]["outcome"] == "SETTLED"
    assert segments[2]["detail"]["watch"] == watch


def test_demo_transcript_and_watch_status_never_expose_the_owner_grant(settings) -> None:
    summary = run_demo(settings)
    transcript_path = Path(summary["transcript"])
    transcript = transcript_path.read_text(encoding="utf-8")
    watch_path = settings.home / "watch.json"
    watch_raw = watch_path.read_text(encoding="utf-8")

    assert json.loads(transcript)["watch"]["watcher_granted"] is False
    assert "token" not in transcript.lower()
    assert "token" not in watch_raw.lower()
    assert json.loads(watch_raw)["state"] == "STOPPED"
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_cli_demo_prints_watch_evidence_without_adding_a_segment(home: Path) -> None:
    result = _run_cli(home, "demo")

    assert result.returncode == 0, result.stderr
    assert "watch=STOPPED reason=ONCE" in result.stdout
    assert "prepared=" in result.stdout
    assert "executed=0" in result.stdout
    assert "segments=4" in result.stdout
    assert "segment=approval_gated_sandbox_payment outcome=SETTLED" in result.stdout
    assert "token=" not in result.stdout.lower()
