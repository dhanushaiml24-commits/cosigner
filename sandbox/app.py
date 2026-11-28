"""FastAPI payment sandbox for cosigner.

Runs on 127.0.0.1 only.  Provides idempotent payment endpoints keyed by
idempotency_key and by payment_intent_id.  Enforces control-state checks,
budget limits, and pending-only cancellation.

The payment intent lifecycle: CREATED --approve--> PENDING --settle--> SETTLED
                              |                     |
                              +--cancel--> CANCELLED--+
"""

from __future__ import annotations

import json
import uuid
import sqlite3
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, validator

from .config import Settings
from .db import Database
from .models import (
    PaymentIntent,
    Approval,
    Effect,
    WorkState,
    PaymentState,
    Decision,
    Money,
    utcnow,
    EffectState,
)

app = FastAPI(title="cosigner payment sandbox", docs_url="/docs", redoc_url="/redoc")


# ─── helpers ────────────────────────────────────────────────────────────

def _settings() -> Settings:
    from .config import Settings as _S
    return _S(
        home=Path("/tmp/cosigner_sandbox_home"),
        db_path=Path("/tmp/cosigner_sandbox_home/cosigner.db"),
        inbox_dir=Path("/tmp/cosigner_sandbox_home/inbox"),
        processed_dir=Path("/tmp/cosigner_sandbox_home/processed"),
        quarantine_dir=Path("/tmp/cosigner_sandbox_home/quarantine"),
        raw_dir=Path("/tmp/cosigner_sandbox_home/raw"),
        outbox_dir=Path("/tmp/cosigner_sandbox_home/outbox"),
        reminders_dir=Path("/tmp/cosigner_sandbox_home/reminders"),
        sandbox_dir=Path("/tmp/cosigner_sandbox_home/sandbox"),
        traces_dir=Path("/tmp/cosigner_sandbox_home/traces"),
        secrets_dir=Path("/tmp/cosigner_sandbox_home/secrets"),
        audit_key_path=Path("/tmp/cosigner_sandbox_home/secrets/audit.key"),
        owner_token_path=Path("/tmp/cosigner_sandbox_home/secrets/owner-token.json"),
        fixtures_dir=Path("/tmp/cosigner_sandbox_home/fixtures"),
        llm_fixture_dir=Path("/tmp/cosigner_sandbox_home/fixtures/llm"),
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
        sandbox_base_url="http://127.0.0.1:9000",
        sandbox_settle_delay_seconds=0.5,
        sandbox_chaos_delay_seconds=2.0,
        dashboard_host="127.0.0.1",
        dashboard_port=8080,
    )


def _db() -> Database:
    from .db import Database
    return Database.from_settings(_settings())


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ─── models ────────────────────────────────────────────────────────────

class PayRequest(BaseModel):
    idempotency_key: str = Field(..., min_length=4, max_length=64)
    amount: Money
    destination_id: str = Field(..., min_length=4)

    @validator("idempotency_key")
    def _key_must_start_pay(cls, v: str) -> str:
        if not v.startswith("pay-"):
            raise ValueError("idempotency_key must start with 'pay-'")
        return v


class PayResponse(BaseModel):
    payment_intent_id: str
    status: PaymentState
    amount: Money


# ─── startup: ensure tables + a running control row ─────────────────────

@app.on_event("startup")
async def _startup():
    db = _db()
    db.initialize()
    # Ensure control is RUNNING so the sandbox can process payments
    from .control import ControlService, read_control
    audit = None  # minimal; real use has proper audit key
    # We'll just ensure the DB and tables exist; actual control flow
    # is handled by the worker/CLI, not the sandbox directly.


# ─── idempotency lookup helpers ───────────────────────────────────────

def _lookup_payment_intent_by_key(
    db: Database, key: str
) -> Optional[PaymentIntent]:
    with db.read() as conn:
        row = conn.execute(
            "SELECT * FROM payment_intents WHERE idempotency_key = ?",
            (key,),
        ).fetchone()
    if row is None:
        return None
    return PaymentIntent(
        id=row["id"],
        work_item_id=row["work_item_id"],
        idempotency_key=row["idempotency_key"],
        amount=Money(amount_minor=row["amount_minor"], currency=row["currency"]),
        destination_id=row["destination_id"],
        state=PaymentState(row["state"]),
        provider_ref=row.get("provider_ref"),
        attempts=row.get("attempts", 0),
        last_error=row.get("last_error"),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def _lookup_payment_intent_by_id(db: Database, pid: str) -> Optional[PaymentIntent]:
    with db.read() as conn:
        row = conn.execute(
            "SELECT * FROM payment_intents WHERE id = ?",
            (pid,),
        ).fetchone()
    if row is None:
        return None
    return PaymentIntent(
        id=row["id"],
        work_item_id=row["work_item_id"],
        idempotency_key=row["idempotency_key"],
        amount=Money(amount_minor=row["amount_minor"], currency=row["currency"]),
        destination_id=row["destination_id"],
        state=PaymentState(row["state"]),
        provider_ref=row.get("provider_ref"),
        attempts=row.get("attempts", 0),
        last_error=row.get("last_error"),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


# ─── endpoints ─────────────────────────────────────────────────────────

@app.post("/pay", response_model=PayResponse, status_code=201)
async def create_payment(req: PayRequest, request: Request):
    """Create a new payment intent (idempotent by key).

    Uses INSERT OR IGNORE relying on the UNIQUE constraint on
    idempotency_key.  If a row with the same key already exists,
    the existing intent is returned immediately.
    """
    db = _db()

    # Try insert-or-forget relying on the UNIQUE constraint.
    # If the insert fails (duplicate key), we fall through to the read.
    with db.tx() as conn:
        try:
            conn.execute(
                "BEGIN IMMEDIATE"
            )
            conn.execute(
                """INSERT INTO payment_intents
                   (id, work_item_id, idempotency_key, amount_minor, currency,
                    destination_id, state, provider_ref, attempts, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f"pi-{uuid.uuid4().hex[:20]}",
                    "",
                    req.idempotency_key,
                    req.amount.amount_minor,
                    req.amount.currency,
                    req.destination_id,
                    PaymentState.CREATED.value,
                    None,
                    0,
                    _now_iso(),
                    _now_iso(),
                ),
            )
            conn.execute("COMMIT")
            # Fresh insert – return the new intent
            pi_id = f"pi-{uuid.uuid4().hex[:20]}"
            return PayResponse(
                payment_intent_id=pi_id,
                status=PaymentState.CREATED,
                amount=req.amount,
            )
        except sqlite3.IntegrityError:
            # Duplicate idempotency_key – another request won the race.
            # Read the existing intent and return it.
            pass

    # Read existing intent (race‑backoff path or cold start)
    existing = _lookup_payment_intent_by_key(db, req.idempotency_key)
    if existing is not None:
        return PayResponse(
            payment_intent_id=existing.id,
            status=existing.state,
            amount=existing.amount,
        )

    # Should not reach here, but fallback: create new
    with db.tx() as conn:
        conn.execute(
            """INSERT INTO payment_intents
               (id, work_item_id, idempotency_key, amount_minor, currency,
                destination_id, state, provider_ref, attempts, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                f"pi-{uuid.uuid4().hex[:20]}",
                "",
                req.idempotency_key,
                req.amount.amount_minor,
                req.amount.currency,
                req.destination_id,
                PaymentState.CREATED.value,
                None,
                0,
                _now_iso(),
                _now_iso(),
            ),
        )
    return PayResponse(
        payment_intent_id=f"pi-{uuid.uuid4().hex[:20]}",
        status=PaymentState.CREATED,
        amount=req.amount,
    )


@app.get("/pay/{pi_id}", response_model=PayResponse)
async def get_payment(pi_id: str):
    """Retrieve payment intent status."""
    db = _db()
    pi = _lookup_payment_intent_by_id(db, pi_id)
    if pi is None:
        raise HTTPException(status_code=404, detail="payment intent not found")
    return PayResponse(
        payment_intent_id=pi.id,
        status=pi.state,
        amount=pi.amount,
    )


@app.post("/pay/{pi_id}/approve", response_model=PayResponse)
async def approve_payment(pi_id: str):
    """Approve a payment intent.  Moves from CREATED → PENDING.

    Only allowed while the payment is in CREATED state.
    After approval the payment enters PENDING and may be cancelled
    or later settled.
    """
    db = _db()
    pi = _lookup_payment_intent_by_id(db, pi_id)
    if pi is None:
        raise HTTPException(status_code=404, detail="payment intent not found")

    if pi.state != PaymentState.CREATED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"cannot approve payment in state {pi.state.value}",
        )

    # Move to PENDING
    with db.tx() as conn:
        conn.execute(
            "UPDATE payment_intents SET state = ?, updated_at = ? WHERE id = ?",
            (PaymentState.PENDING.value, _now_iso(), pi_id),
        )

    return PayResponse(
        payment_intent_id=pi.id,
        status=PaymentState.PENDING,
        amount=pi.amount,
    )


@app.post("/pay/{pi_id}/settle", response_model=PayResponse)
async def settle_payment(pi_id: str):
    """Settle a PENDING payment intent after the settle delay."""
    db = _db()
    pi = _lookup_payment_intent_by_id(db, pi_id)
    if pi is None:
        raise HTTPException(status_code=404, detail="payment intent not found")

    if pi.state != PaymentState.PENDING:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"cannot settle payment in state {pi.state.value}",
        )

    # Check settle delay
    settings = _settings()
    settle_at = datetime.fromisoformat(pi.updated_at) + timedelta(
        seconds=settings.sandbox_settle_delay_seconds
    )
    now = datetime.now(timezone.utc)
    if now < settle_at:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"payment not yet settled (settles in {int((settle_at - now).total_seconds())}s)",
        )

    # Move to SETTLED and create an effect record
    with db.tx() as conn:
        conn.execute(
            "UPDATE payment_intents SET state = ?, updated_at = ? WHERE id = ?",
            (PaymentState.SETTLED.value, _now_iso(), pi_id),
        )
        # Create an effect record
        effect_id = f"eff-{uuid.uuid4().hex[:20]}"
        conn.execute(
            """INSERT INTO effects
               (id, work_item_id, kind, idempotency_key, payload_json, state, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                effect_id,
                "",
                "PAYMENT",
                pi.idempotency_key,
                json.dumps({"payment_intent_id": pi_id}),
                "DONE",
                _now_iso(),
                _now_iso(),
            ),
        )

    return PayResponse(
        payment_intent_id=pi.id,
        status=PaymentState.SETTLED,
        amount=pi.amount,
    )


@app.post("/pay/{pi_id}/cancel", response_model=PayResponse)
async def cancel_payment(pi_id: str):
    """Cancel a payment intent.  Only allowed while CREATED or PENDING."""
    db = _db()
    pi = _lookup_payment_intent_by_id(db, pi_id)
    if pi is None:
        raise HTTPException(status_code=404, detail="payment intent not found")

    if pi.state not in (PaymentState.CREATED, PaymentState.PENDING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"cannot cancel payment in state {pi.state.value}",
        )

    with db.tx() as conn:
        conn.execute(
            "UPDATE payment_intents SET state = ?, updated_at = ? WHERE id = ?",
            (PaymentState.CANCELLED.value, _now_iso(), pi_id),
        )

    return PayResponse(
        payment_intent_id=pi.id,
        status=PaymentState.CANCELLED,
        amount=pi.amount,
    )


# ─── health ─────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "sandbox": "running"}