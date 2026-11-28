"""Local-only FastAPI dashboard: sessions, CSRF, mode banner and live SSE.

The server binds to 127.0.0.1 only. It never stores credentials; a signed
cookie identifies a short-lived local session whose CSRF token is bound to
every state-changing form.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .audit import AuditKey, verify_chain
from .config import Settings
from .db import Database
from .demo import DEMO_NOTE
from .gateway import ToolGateway
from .kill import HaltError, halt_now, resume
from .payments import PaymentError, authorize_payment, execute_payment, reconcile_payment
from .redact import redact
from .sandbox import LocalSandbox

TEMPLATES = Path(__file__).resolve().parent / "templates"
STATIC = Path(__file__).resolve().parent / "static"
SESSION_COOKIE = "cosigner_session"
SESSION_TTL = 3600
LOOPBACK_HOST = "127.0.0.1"


@dataclass(frozen=True)
class LocalSession:
    csrf: str
    created_at: float


def _sign(value: str, secret: bytes) -> str:
    return hmac.new(secret, f"dashboard-session:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]


class SessionStore:
    """Server-side local sessions; no credentials and no durable secrets."""

    def __init__(self, secret: bytes) -> None:
        self.secret = secret
        self.items: dict[str, LocalSession] = {}

    def create(self) -> tuple[str, LocalSession, bool]:
        sid = secrets.token_urlsafe(24)
        session = LocalSession(csrf=secrets.token_urlsafe(32), created_at=time.time())
        self.items[sid] = session
        return sid, session, True

    def load(self, request: Request) -> tuple[str, LocalSession, bool]:
        cookie = request.cookies.get(SESSION_COOKIE, "")
        sid, _, signature = cookie.partition(".")
        existing = self.items.get(sid)
        if (
            existing is not None
            and signature
            and hmac.compare_digest(signature, _sign(sid, self.secret))
            and time.time() - existing.created_at < SESSION_TTL
        ):
            return sid, existing, False
        return self.create()

    def forget(self, sid: str) -> None:
        self.items.pop(sid, None)


def _load_secret(settings: Settings) -> bytes:
    if settings.key_path.is_file():
        return AuditKey(settings.key_path).value
    return hashlib.sha256(f"uninitialized:{settings.home}".encode("utf-8")).digest()


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="Cosigner local dashboard", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES))
    sessions = SessionStore(_load_secret(settings))

    @app.middleware("http")
    async def session_cookie(request: Request, call_next):
        sid, session, created = sessions.load(request)
        request.state.session_id = sid
        request.state.session = session
        response = await call_next(request)
        if created:
            response.set_cookie(
                SESSION_COOKIE,
                f"{sid}.{_sign(sid, sessions.secret)}",
                httponly=True,
                samesite="lax",
                secure=False,
                path="/",
                max_age=SESSION_TTL,
            )
        return response

    def context(request: Request, **extra) -> dict:
        base = {
            "request": request,
            "mode": settings.mode,
            "csrf": request.state.session.csrf,
            "session_id": request.state.session_id[:8],
            "note": DEMO_NOTE,
            "local_host": LOOPBACK_HOST,
        }
        base.update(extra)
        return base

    def render(request: Request, name: str, **extra):
        return templates.TemplateResponse(request=request, name=name, context=context(request, **extra))

    def ready():
        from .audit import verify_chain

        if not settings.db_path.exists() or not verify_chain(settings.db_path, settings.key_path).ok:
            return None
        return Database(settings), AuditKey(settings.key_path).value

    def snapshot() -> dict:
        if not settings.db_path.exists():
            return redact(
                {
                    "control": "UNINITIALIZED",
                    "audit": "UNINITIALIZED",
                    "audit_events": 0,
                    "counts": {},
                    "recent": [],
                    "approvals": [],
                    "payments": [],
                    "traces": [],
                    "harness": None,
                    "demo": None,
                }
            )
        report = verify_chain(settings.db_path, settings.key_path)
        conn = sqlite3.connect(str(settings.db_path))
        conn.row_factory = sqlite3.Row
        try:
            control = conn.execute("SELECT state, heartbeat_at, halt_reason, halt_outcome FROM control WHERE id = 1").fetchone()
            counts = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("items", "bills", "effects", "approvals", "payments")
            }
            recent = [
                dict(row)
                for row in conn.execute(
                    "SELECT seq, action, entity, entity_id, ts FROM audit_log ORDER BY seq DESC LIMIT 12"
                )
            ]
            approvals = [
                dict(row)
                for row in conn.execute(
                    "SELECT id, bill_id, state, expires_at FROM approvals ORDER BY created_at DESC LIMIT 12"
                )
            ]
            payments = [
                dict(row)
                for row in conn.execute(
                    "SELECT id, idempotency_key, state, amount, currency, destination_account"
                    " FROM payments ORDER BY created_at DESC LIMIT 12"
                )
            ]
        finally:
            conn.close()
        harness_path = settings.home / "results.json"
        demo_path = settings.home / "demo" / "transcript.json"
        harness = json.loads(harness_path.read_text(encoding="utf-8")) if harness_path.is_file() else None
        demo = json.loads(demo_path.read_text(encoding="utf-8")) if demo_path.is_file() else None
        return redact(
            {
                "control": dict(control) if control else "UNKNOWN",
                "audit": report.summary(),
                "audit_events": report.rows,
                "counts": counts,
                "recent": recent,
                "approvals": approvals,
                "payments": payments,
                "traces": sorted(path.name for path in settings.traces.glob("*.trace.json")),
                "harness": harness,
                "demo": demo,
            }
        )

    def redirect(message: str) -> RedirectResponse:
        return RedirectResponse(url="/?" + urlencode({"message": message}), status_code=303)

    async def csrf_or_403(request: Request) -> bool:
        form = await request.form()
        supplied = str(form.get("csrf") or request.headers.get("x-csrf-token") or "")
        if not hmac.compare_digest(supplied, request.state.session.csrf):
            raise HTTPException(status_code=403, detail="CSRF_TOKEN_MISMATCH")
        return True

    @app.get("/")
    def index(request: Request, message: str = ""):
        return render(request, "index.html", status=snapshot(), message=message)

    @app.get("/approvals")
    def approvals_page(request: Request):
        return render(request, "approvals.html", status=snapshot())

    @app.get("/payments")
    def payments_page(request: Request):
        return render(request, "payments.html", status=snapshot())

    @app.get("/audit")
    def audit_page(request: Request):
        return render(request, "audit.html", status=snapshot())

    @app.get("/api/status")
    def api_status(request: Request):
        """JSON status endpoint for the AI assistant panel (read-only)."""
        return redact(snapshot())

    @app.get("/events")
    async def events(request: Request):
        async def stream():
            last = ""
            for _ in range(3600):
                status = snapshot()
                signature = json.dumps(
                    {
                        "control": status.get("control"),
                        "audit": status.get("audit"),
                        "counts": status.get("counts"),
                    },
                    sort_keys=True,
                )
                if signature != last:
                    payload = {
                        "mode": settings.mode,
                        "control": status.get("control"),
                        "audit": status.get("audit"),
                        "counts": status.get("counts"),
                    }
                    yield f"event: status\ndata: {json.dumps(payload, sort_keys=True)}\n\n"
                    last = signature
                await asyncio.sleep(1)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/control/stop")
    async def stop(request: Request):
        await csrf_or_403(request)
        pair = ready()
        if pair is None:
            return redirect("NOT_READY")
        db, key = pair
        try:
            gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
            report = halt_now(settings, db, key, gateway, LocalSandbox(settings), reason="owner dashboard STOP")
        except Exception as exc:
            return redirect("STOP_FAILED:" + type(exc).__name__)
        return redirect("STOPPED:" + report.outcome)

    @app.post("/control/resume")
    async def resume_control(request: Request):
        await csrf_or_403(request)
        pair = ready()
        if pair is None:
            return redirect("NOT_READY")
        db, key = pair
        try:
            resume(settings, db, key, LocalSandbox(settings))
        except HaltError as exc:
            return redirect("RESUME_REFUSED:" + str(exc)[:80])
        return redirect("RESUMED")

    @app.post("/approve")
    async def approve(request: Request):
        await csrf_or_403(request)
        pair = ready()
        if pair is None:
            return redirect("NOT_READY")
        form = await request.form()
        db, key = pair
        try:
            authorize_payment(settings, db, key, str(form.get("payment_id") or ""), str(form.get("token") or ""))
        except (PaymentError, ValueError) as exc:
            return redirect("APPROVE_FAILED:" + type(exc).__name__)
        return redirect("APPROVED")

    @app.post("/pay")
    async def pay(request: Request):
        await csrf_or_403(request)
        pair = ready()
        if pair is None:
            return redirect("NOT_READY")
        form = await request.form()
        db, key = pair
        try:
            gateway = ToolGateway(settings, db, key, granted=frozenset({"local_write", "sandbox"}))
            result = execute_payment(
                settings, db, key, gateway, LocalSandbox(settings), str(form.get("payment_id") or "")
            )
        except (PaymentError, ValueError) as exc:
            return redirect("PAY_FAILED:" + type(exc).__name__)
        return redirect("PAYMENT:" + str(result["state"]))

    @app.post("/reconcile")
    async def reconcile(request: Request):
        await csrf_or_403(request)
        pair = ready()
        if pair is None:
            return redirect("NOT_READY")
        form = await request.form()
        db, key = pair
        try:
            result = reconcile_payment(
                settings, db, key, LocalSandbox(settings), str(form.get("payment_id") or "")
            )
        except PaymentError as exc:
            return redirect("RECONCILE_FAILED:" + type(exc).__name__)
        return redirect("RECONCILED:" + str(result["state"]))

    return app
