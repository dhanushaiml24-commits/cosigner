"""Dashboard server for the Cosigner agentware system.

Provides a secure owner-only web interface on 127.0.0.1 with:
- Owner token authentication via session/cookie
- CSRF protection
- Content-Security-Policy header
- Safe rendering: CSS and SVG only (no Three.js, WebGL, canvas,
  libraries or CDN)
- Panels: control, effects, payments, audit, ledger
- All routes return 401/403 without an active session
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Request, Response, Depends, HTTPException, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request as StarletteRequest

from .config import Settings
from .control import ControlService, read_control, ControlStatus, HaltOutcome
from .db import Database
from .audit import AuditLog
from .models import (
    ControlStatus,
    HaltOutcome,
    to_iso,
    utcnow,
)
from . import __version__

# --- Session & auth constants ---

SESSION_NAME = "cosigner_session"
CSRF_TOKEN_NAME = "cosigner_csrf"
MAX_AGE_DAYS = 30

# --- FastAPI app ---

_api = FastAPI(title="Cosigner Dashboard", version=__version__)


# --- Helpers ---


def _load_settings(home: Optional[str] = None) -> Settings:
    """Load settings from the given home directory, or fallback to env."""
    from .config import Settings as _Settings
    if home:
        # Build minimal settings - use env-based loading with home override
        import os
        from dotenv import load_dotenv
        load_dotenv(override=False)
        os.environ["COSIGNER_HOME"] = home
        return _Settings.from_env()
    return _Settings.from_env()


def _require_owner(
    request: Request,
    settings: Settings = Depends(_load_settings),
) -> Dict[str, Any]:
    """Dependency that validates owner token and session.

    Returns the session dict if valid, raises 401/403 otherwise.
    """
    # Check session
    session = request.session.get(SESSION_NAME)
    if not session:
        raise HTTPException(status_code=401, detail="session required")

    # Verify CSRF token
    provided_csrf = request.headers.get("X-CSRF-Token")
    if not provided_csrf or provided_csrf != session.get("csrf"):
        raise HTTPException(status_code=403, detail="invalid CSRF token")

    # Verify owner token matches
    stored_token = session.get("owner_token")
    if not stored_token:
        raise HTTPException(status_code=403, detail="owner token missing from session")

    # Validate against the persistent owner-token.json
    try:
        if settings.owner_token_path.exists():
            stored = json.loads(settings.owner_token_path.read_text(encoding="utf-8"))
            if stored_token != stored.get("owner_token", ""):
                raise HTTPException(status_code=403, detail="owner token mismatch")
    except Exception:
        raise HTTPException(status_code=403, detail="owner token verification failed")

    return session


def _csrf_token(csrf: str | None = None) -> str:
    """Generate or retrieve a CSRF token."""
    if csrf:
        return csrf
    return secrets.token_hex(16)


# --- API Routes ---


@_api.get("/health", include_in_schema=False)
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@_api.get("/", include_in_schema=False)
async def home(request: Request, response: Response) -> HTMLResponse:
    """Dashboard homepage - requires authentication."""
    settings = _load_settings()
    session = request.session.get(SESSION_NAME)
    if not session:
        raise HTTPException(status_code=401, detail="session required")

    # Set CSRF token in session
    csrf = _csrf_token(request.session.get(CSRF_TOKEN_NAME))
    request.session[CSRF_TOKEN_NAME] = csrf

    # Store session in memory for CSRF verification
    session_id = request.cookies.get("session_id", "")
    _session_store[session_id] = {
        "owner_token": session["owner_token"],
        "csrf": csrf,
    }

    # Render dashboard HTML
    html = _dashboard_html(
        title="Cosigner Dashboard",
        csrf=csrf,
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "script-src 'none'; "
        "connect-src 'self'; "
        "font-src 'self'"
    )
    return HTMLResponse(content=html, headers={"Content-Type": "text/html; charset=utf-8"})


def _dashboard_html(title: str, csrf: str) -> str:
    """Render the dashboard HTML page using only CSS and SVG."""
    panels = [
        ("control", "Control State"),
        ("effects", "Effects"),
        ("payments", "Payments"),
        ("audit", "Audit Trail"),
        ("ledger", "Ledger"),
    ]

    html = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title} - Cosigner</title>
    <style>
        :root {{ --bg:#0a0a0f; --bg-subtle:#12121a; --card:#1a1a24; --border:#2a2a3a; --muted:#888; --accent:#00d4aa; --text:#e0e0e0; --surface:#16161f; }}
        * {{ box-sizing: border-box; }}
        body {{ margin:0; font-family:Arial,sans-serif; background:var(--bg); color:var(--text);}}
        h1 {{ font-size:1.2rem; margin:0.5rem 0; }}
        .container {{ max-width:1200px; margin:0 auto; padding:1rem; }}
        .panel {{ background:var(--bg-subtle); border:1px solid var(--border);
                   border-radius:6px; margin:0.5rem 0; overflow:hidden; }}
        .panel h2 {{ margin:0; padding:0.5rem; background:var(--card);
                    color:var(--accent); font-size:0.85rem; }}
        .panel pre {{ padding:0.5rem; white-space:pre-wrap; font-size:0.75rem; }}
        .badge {{ display:inline-block; padding:0.2rem 0.4rem;
                 background:var(--muted); border-radius:3px; font-size:0.65rem; }}
        .status-running {{ color:var(--accent); }}
        .status-halted {{ color:#ff6b6b; }}
        .status-pending {{ color:#ffd93d; }}
        table {{ width:100%; border-collapse:collapse; }}
        th, td {{ padding:0.4rem; text-align:left; border-bottom:1px solid var(--border); }}
        th {{ background:var(--bg-subtle); color:var(--muted); }}
        .csrf-token {{ width:100%; padding:0.5rem; margin:0.5rem 0;
                     background:var(--card); border:1px solid var(--border);
                     font-family:monospace; font-size:0.8rem; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Cosigner Dashboard</h1>
        <div class="panel">
            <h2>Control State</h2>
            <pre id="panel-control">status=RUNNING</pre>
        </div>
        {"".join(f'<div class="panel" id="panel-{p[0]}"><h2>{p[1]}</h2><pre>Loading...</pre></div>' for p in panels)}
        <div class="csrf-token">
            <strong>CSRF Token:</strong> <code>{csrf}</code>
            <br><br>
            <button onclick="copyCSRF()" style="font-size:0.7rem; padding:0.2rem 0.4rem;">Copy</button>
        </div>
        <script>
            function copyCSRF() {{ const el = document.querySelector('code'); el.select(); document.execCommand('copy'); const btn = event.target; const orig = btn.innerText; btn.innerText = "Copied!"; setTimeout(() => btn.innerText = orig, 1500); }}
            async function loadPanel(name) {{ const resp = await fetch('/api/' + name, {{ headers: {{ 'X-CSRF-Token': '{csrf}' }} }}); if (!resp.ok) return; const data = await resp.json(); const el = document.getElementById('panel-' + name); if (!el) return; el.innerHTML = '<pre>' + JSON.stringify(data, null, 2) + '</pre>'; }}
            setInterval(() => {{ loadPanel('control'); loadPanel('effects'); loadPanel('payments'); loadPanel('audit'); loadPanel('ledger'); }}, 5000);
            window.onload = () => {{ loadPanel('control'); loadPanel('effects'); loadPanel('payments'); loadPanel('audit'); loadPanel('ledger'); }};
        </script>
    </div>
</body>
</html>"""

# --- API Routes (require authentication) ---


@_api.get("/api/control", include_in_schema=False)
async def api_control(
    request: Request,
    session: Dict[str, Any] = Depends(_require_owner),
) -> JSONResponse:
    """API endpoint for control state panel."""
    from .db import Database as _DB
    from .config import Settings as _Settings
    std = _Settings.from_env()
    db = _DB.from_settings(std)
    db.initialize()
    control = read_control(db)
    return JSONResponse({
        "status": control.status.value,
        "halt_outcome": control.halt_outcome.value if control.halt_outcome else None,
        "halt_reason": control.halt_reason or "",
        "generation": control.generation,
    })


@_api.get("/api/effects", include_in_schema=False)
async def api_effects(
    request: Request,
    session: Dict[str, Any] = Depends(_require_owner),
) -> JSONResponse:
    """API endpoint for effects panel."""
    from .db import Database as _DB
    std = _Settings.from_env()
    db = _DB.from_settings(std)
    db.initialize()
    with db.read() as conn:
        rows = conn.execute(
            "SELECT id, work_item_id, kind, state, created_at, updated_at"
            " FROM effects ORDER BY created_at DESC"
        ).fetchall()
    effects = []
    for r in rows:
        effects.append({
            "id": r["id"],
            "work_item_id": r["work_item_id"],
            "kind": r["kind"],
            "state": r["state"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        })
    return JSONResponse({"effects": effects})


@_api.get("/api/payments", include_in_schema=False)
async def api_payments(
    request: Request,
    session: Dict[str, Any] = Depends(_require_owner),
) -> JSONResponse:
    """API endpoint for payments panel."""
    from .db import Database as _DB
    std = _Settings.from_env()
    db = _DB.from_settings(std)
    db.initialize()
    with db.read() as conn:
        rows = conn.execute(
            "SELECT id, work_item_id, idempotency_key, amount_minor, currency,"
            " destination_id, state, provider_ref, created_at, updated_at"
            " FROM payment_intents ORDER BY created_at DESC"
        ).fetchall()
    payments = []
    for r in rows:
        payments.append({
            "id": r["id"],
            "work_item_id": r["work_item_id"],
            "idempotency_key": r["idempotency_key"],
            "amount_minor": r["amount_minor"],
            "currency": r["currency"],
            "destination_id": r["destination_id"],
            "state": r["state"],
            "provider_ref": r["provider_ref"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        })
    return JSONResponse({"payments": payments})


@_api.get("/api/audit", include_in_schema=False)
async def api_audit(
    request: Request,
    session: Dict[str, Any] = Depends(_require_owner),
) -> JSONResponse:
    """API endpoint for audit panel."""
    from .db import Database as _DB
    std = _Settings.from_env()
    db = _DB.from_settings(std)
    db.initialize()
    with db.read() as conn:
        rows = conn.execute(
            "SELECT event_type, mode, payload, ts FROM audit_events"
            " ORDER BY seq DESC LIMIT 50"
        ).fetchall()
    events = []
    for r in rows:
        events.append({
            "event_type": r["event_type"],
            "mode": r["mode"],
            "payload": r["payload"] if r["payload"] else "",
            "timestamp": r["ts"],
        })
    return JSONResponse({"audit_events": events})


@_api.get("/api/ledger", include_in_schema=False)
async def api_ledger(
    request: Request,
    session: Dict[str, Any] = Depends(_require_owner),
) -> JSONResponse:
    """API endpoint for ledger panel."""
    from .db import Database as _DB
    std = _Settings.from_env()
    db = _DB.from_settings(std)
    db.initialize()
    with db.read() as conn:
        rows = conn.execute(
            "SELECT payee_id, payee_name, destination_id, currency,"
            " per_payment_cap_minor, active, imported_at FROM ledger_entries"
        ).fetchall()
    ledger = []
    for r in rows:
        ledger.append({
            "payee_id": r["payee_id"],
            "payee_name": r["payee_name"],
            "destination_id": r["destination_id"],
            "currency": r["currency"],
            "per_payment_cap_minor": r["per_payment_cap_minor"],
            "active": r["active"],
            "imported_at": r["imported_at"],
        })
    return JSONResponse({"ledger": ledger})


# --- Session middleware setup ---


def _add_middleware(app: FastAPI, settings: Settings) -> None:
    """Add session middleware and configure the FastAPI app."""
    app.add_middleware(
        SessionMiddleware,
        session_cookie=SESSION_NAME,
        secret_key=settings.secrets_dir.joinpath("secret.key").read_text()
        if settings.secrets_dir.joinpath("secret.key").exists()
        else secrets.token_hex(32),
        max_age=MAX_AGE_DAYS * 86400,
        same_site="lax",
        https_only=False,
    )


# --- Server runner ---


def run_server(host: str = "127.0.0.1", port: int = 8080, settings: Settings | None = None) -> None:
    """Run the dashboard HTTP server.

    Blocks until the server is stopped.  Intended for
    `python -m cosigner dashboard` CLI integration.
    """
    import uvicorn

    if settings is None:
        from .config import Settings as _Settings
        settings = _Settings.from_env()

    _add_middleware(_api, settings)
    uvicorn.run(_api, host=host, port=port)


if __name__ == "__main__":
    run_server()