"""C11: local dashboard with sessions, CSRF, mode banner and SSE."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from conftest import REPO_ROOT
from cosigner.audit import verify_chain
from cosigner.cli import _serve, build_parser
from cosigner.dashboard import LOOPBACK_HOST, create_app
from cosigner.payments import prepare_payments
from cosigner.worker import run_once

CASES = REPO_ROOT / "fixtures" / "cases"


def csrf_token(html: str) -> str:
    match = re.search(r'name="csrf"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_dashboard_sets_a_local_session_and_mode_banner(settings, db) -> None:
    client = TestClient(create_app(settings))
    response = client.get("/")

    assert response.status_code == 200
    assert "Mode: <strong id=\"live-mode\">RULES_ONLY</strong>" in response.text
    assert "Session " in response.text
    assert "cosigner_session" in client.cookies
    assert csrf_token(response.text)


@pytest.mark.parametrize("path", ["/", "/approvals", "/payments", "/audit"])
def test_dashboard_pages_render_with_mode(settings, db, path: str) -> None:
    client = TestClient(create_app(settings))
    response = client.get(path)
    assert response.status_code == 200
    assert "RULES_ONLY" in response.text
    assert "AUTOMATED DRAFT - LOCAL SANDBOX ONLY" in response.text


def test_dashboard_rejects_a_wrong_csrf_token_without_side_effects(settings, db, key) -> None:
    client = TestClient(create_app(settings))
    assert db.control_state() == "RUNNING"
    client.get("/")

    response = client.post("/control/stop", data={"csrf": "wrong-token"})

    assert response.status_code == 403
    assert response.json()["detail"] == "CSRF_TOKEN_MISMATCH"
    assert db.control_state() == "RUNNING"


def test_dashboard_stop_and_owner_resume_use_valid_csrf(settings, db, key) -> None:
    client = TestClient(create_app(settings))
    token = csrf_token(client.get("/").text)

    stopped = client.post("/control/stop", data={"csrf": token}, follow_redirects=False)

    assert stopped.status_code == 303
    assert "STOPPED" in unquote(stopped.headers["location"])
    assert db.control_state() == "HALTED"

    token = csrf_token(client.get("/").text)
    resumed = client.post("/control/resume", data={"csrf": token}, follow_redirects=False)
    assert resumed.status_code == 303
    assert "RESUMED" in unquote(resumed.headers["location"])
    assert db.control_state() == "RUNNING"
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_dashboard_approves_settles_and_reconciles_with_real_code(
    settings, db, key, ledger
) -> None:
    shutil.copyfile(CASES / "legit-01-water-bill.txt", settings.inbox / "dashboard-bill.txt")
    assert len(run_once(settings, db, key.value)) == 1
    prepared = prepare_payments(settings, db, key.value, ledger)
    assert len(prepared) == 1
    payment_id, approval_token = prepared[0]["payment_id"], prepared[0]["token"]

    client = TestClient(create_app(settings))
    token = csrf_token(client.get("/payments").text)
    approved = client.post(
        "/approve",
        data={"csrf": token, "payment_id": payment_id, "token": approval_token},
        follow_redirects=False,
    )
    assert approved.status_code == 303
    assert "APPROVED" in unquote(approved.headers["location"])

    token = csrf_token(client.get("/payments").text)
    paid = client.post(
        "/pay", data={"csrf": token, "payment_id": payment_id}, follow_redirects=False
    )
    assert paid.status_code == 303
    assert "PAYMENT:SETTLED" in unquote(paid.headers["location"])

    token = csrf_token(client.get("/payments").text)
    reconciled = client.post(
        "/reconcile", data={"csrf": token, "payment_id": payment_id}, follow_redirects=False
    )
    assert reconciled.status_code == 303
    assert "RECONCILED:SETTLED" in unquote(reconciled.headers["location"])
    assert verify_chain(settings.db_path, settings.key_path).ok


def test_dashboard_sse_streams_mode_labeled_control_events(settings, db) -> None:
    client = TestClient(create_app(settings))
    with client.stream("GET", "/events") as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        chunk = next(response.iter_text())
    assert "event: status" in chunk
    assert '"mode": "RULES_ONLY"' in chunk
    assert '"control"' in chunk
    assert '"counts"' in chunk


def test_dashboard_handles_an_uninitialized_home(settings) -> None:
    client = TestClient(create_app(settings))
    page = client.get("/")
    assert page.status_code == 200
    assert "UNINITIALIZED" in page.text

    token = csrf_token(page.text)
    blocked = client.post("/control/stop", data={"csrf": token}, follow_redirects=False)
    assert blocked.status_code == 303
    assert "NOT_READY" in unquote(blocked.headers["location"])


def test_cli_serve_binds_only_to_loopback(settings, db, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(app, host, port, log_level):
        captured.update(app=app, host=host, port=port, log_level=log_level)

    monkeypatch.setattr("uvicorn.run", fake_run)
    args = build_parser().parse_args(["serve", "--port", "9876"])
    assert _serve(settings, args) == 0
    assert captured["host"] == LOOPBACK_HOST == "127.0.0.1"
    assert captured["port"] == 9876
