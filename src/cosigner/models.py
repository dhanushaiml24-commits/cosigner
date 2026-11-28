"""Core contracts for Cosigner.

Everything that crosses a trust boundary is represented here as a Pydantic
model.  Money is always integer minor units plus an ISO-4217 currency code.
Input-derived text is kept as *data* (``Extraction.amount_raw`` etc.) and is
never used to build a tool call directly.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    field_validator,
    model_validator,
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp used everywhere in the system."""

    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class ExtractionMode(str, Enum):
    LIVE_LLM = "LIVE_LLM"
    REPLAY = "REPLAY"
    RULES_ONLY = "RULES_ONLY"


class Decision(str, Enum):
    PROCEED = "PROCEED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    REJECT = "REJECT"
    IGNORE_DUPLICATE = "IGNORE_DUPLICATE"


class ControlStatus(str, Enum):
    RUNNING = "RUNNING"
    HALT_REQUESTED = "HALT_REQUESTED"
    HALTED = "HALTED"


class HaltOutcome(str, Enum):
    HALTED_BEFORE_EXECUTION = "HALTED_BEFORE_EXECUTION"
    IN_FLIGHT = "IN_FLIGHT"
    CANCELLATION_CONFIRMED = "CANCELLATION_CONFIRMED"
    SETTLED_BEFORE_STOP = "SETTLED_BEFORE_STOP"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


class WorkState(str, Enum):
    RECEIVED = "RECEIVED"
    INGESTED = "INGESTED"
    QUARANTINED = "QUARANTINED"
    EXTRACTED = "EXTRACTED"
    VALIDATED = "VALIDATED"
    POLICY_APPLIED = "POLICY_APPLIED"
    EFFECTS_READY = "EFFECTS_READY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    PAYMENT_PENDING = "PAYMENT_PENDING"
    PAID = "PAID"
    VERIFIED = "VERIFIED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    REJECTED = "REJECTED"
    DUPLICATE = "DUPLICATE"
    FAILED = "FAILED"
    HALTED = "HALTED"


class EffectKind(str, Enum):
    LEDGER_RECORD = "LEDGER_RECORD"
    CALENDAR_REMINDER = "CALENDAR_REMINDER"
    PAYMENT = "PAYMENT"
    AUDIT = "AUDIT"


class EffectState(str, Enum):
    PENDING = "PENDING"
    IN_FLIGHT = "IN_FLIGHT"
    DONE = "DONE"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    CANCELLED = "CANCELLED"


class PaymentState(str, Enum):
    CREATED = "CREATED"
    SUBMITTED = "SUBMITTED"
    SETTLED = "SETTLED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    CANCELLED = "CANCELLED"


class ApprovalState(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class DocumentKind(str, Enum):
    BILL = "bill"
    RENEWAL = "renewal"
    STATEMENT = "statement"
    TRANSCRIPT = "transcript"
    OTHER = "other"


class CosignerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Money(CosignerModel):
    """Integer minor units only.  Negative/zero values are intentionally
    representable so policy can reject them rather than the parser failing."""

    amount_minor: StrictInt
    currency: str = Field(min_length=3, max_length=3)

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not _CURRENCY.fullmatch(normalized):
            raise ValueError("currency must be a three-letter ISO-4217 code")
        return normalized


class Evidence(CosignerModel):
    field: Literal[
        "payee",
        "invoice_no",
        "amount",
        "currency",
        "due_date",
        "account",
        "sender_domain",
    ]
    raw_value: str
    normalized_value: str
    label: str
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    source: Literal["rules", "llm"]

    @model_validator(mode="after")
    def _span_is_ordered(self) -> "Evidence":
        if self.end < self.start:
            raise ValueError("evidence end must be >= start")
        return self


class FieldCheck(CosignerModel):
    field: str
    ok: bool
    reason: str | None = None
    observed: str | None = None
    expected: str | None = None


class ValidationResult(CosignerModel):
    ok: bool
    field_checks: list[FieldCheck] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    disagreements: list[str] = Field(default_factory=list)
    hidden_content: list[str] = Field(default_factory=list)
    unsafe_characters: list[str] = Field(default_factory=list)
    decision_hint: Decision


class IngestResult(CosignerModel):
    path: str
    sha256: str
    size_bytes: int = Field(ge=0)
    input_kind: Literal["eml", "html", "txt", "csv", "transcript", "other"]
    raw_archive_path: str
    visible_text: str
    hidden_flags: list[str] = Field(default_factory=list)
    hidden_snippets: list[str] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)
    sender_domain: str | None = None
    subject: str | None = None
    received_at: datetime = Field(default_factory=utcnow)

    @field_validator("sha256")
    @classmethod
    def _sha256_is_hex(cls, value: str) -> str:
        if not _HEX64.fullmatch(value):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return value


class IngestOutcome(CosignerModel):
    work_item_id: str
    status: Literal["ACCEPTED", "DUPLICATE", "QUARANTINED"]
    result: IngestResult | None = None
    duplicate_of: str | None = None
    archive_path: str | None = None
    moved_to: str | None = None
    reason: str | None = None


class Extraction(CosignerModel):
    payee: str | None = None
    invoice_no: str | None = None
    amount: Money | None = None
    amount_raw: str | None = None
    due_date: date | None = None
    account_ref: str | None = None
    sender_domain: str | None = None
    document_kind: DocumentKind = DocumentKind.OTHER
    evidence: list[Evidence] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)


class ExtractionBundle(CosignerModel):
    rules: Extraction | None = None
    llm: Extraction | None = None
    chosen: Extraction | None = None
    validation: ValidationResult
    mode: ExtractionMode
    degraded: bool = False
    replay_fixture: str | None = None
    llm_error: str | None = None


class LedgerEntry(CosignerModel):
    """Owner-imported allow-list entry.  ``destination_id`` is a local sandbox
    token and is the *only* permitted source of a payment destination."""

    payee_id: str
    payee_name: str
    account_ref: str
    destination_id: str
    currency: str = Field(min_length=3, max_length=3)
    allowed_domains: list[str] = Field(default_factory=list)
    per_payment_cap_minor: int = Field(ge=0)
    active: bool = True

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not _CURRENCY.fullmatch(normalized):
            raise ValueError("currency must be a three-letter ISO-4217 code")
        return normalized

    @field_validator("destination_id")
    @classmethod
    def _sandbox_destination_only(cls, value: str) -> str:
        if not value.startswith("sandbox:"):
            raise ValueError("destination_id must be a local sandbox token")
        return value


class PolicyResult(CosignerModel):
    decision: Decision
    reason_codes: list[str] = Field(default_factory=list)
    ledger_entry: LedgerEntry | None = None
    payment_destination: str | None = None
    payment_cap_minor: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _payment_proposal_is_ledger_only(self) -> "PolicyResult":
        if self.payment_destination is not None:
            if not self.payment_destination.startswith("sandbox:"):
                raise ValueError("payment_destination must come from the ledger")
            if self.decision is not Decision.PROCEED:
                raise ValueError("only PROCEED may carry a payment proposal")
        if self.decision is Decision.PROCEED and self.payment_destination is None:
            raise ValueError("PROCEED requires a ledger payment destination")
        return self


class WorkItem(CosignerModel):
    id: str
    fingerprint: str
    source_path: str
    source_sha256: str
    received_at: datetime = Field(default_factory=utcnow)
    extraction_mode: ExtractionMode
    extraction: Extraction | None = None
    validation: ValidationResult | None = None
    policy: PolicyResult | None = None
    state: WorkState = WorkState.RECEIVED
    duplicate_of: str | None = None

    @field_validator("fingerprint", "source_sha256")
    @classmethod
    def _hash_is_hex(cls, value: str) -> str:
        if not _HEX64.fullmatch(value):
            raise ValueError("hash must be 64 lowercase hex characters")
        return value


class Approval(CosignerModel):
    id: str
    work_item_id: str
    payload_hash: str
    idempotency_key: str
    amount: Money
    destination_id: str
    expires_at: datetime
    state: ApprovalState = ApprovalState.PENDING
    created_at: datetime = Field(default_factory=utcnow)
    approved_at: datetime | None = None
    approved_by: str | None = None

    @field_validator("payload_hash")
    @classmethod
    def _payload_hash_is_hex(cls, value: str) -> str:
        if not _HEX64.fullmatch(value):
            raise ValueError("payload_hash must be 64 lowercase hex characters")
        return value

    @field_validator("idempotency_key")
    @classmethod
    def _payment_key_shape(cls, value: str) -> str:
        if not value.startswith("pay-"):
            raise ValueError("idempotency_key must start with 'pay-'")
        return value

    @field_validator("destination_id")
    @classmethod
    def _sandbox_destination_only(cls, value: str) -> str:
        if not value.startswith("sandbox:"):
            raise ValueError("destination_id must be a local sandbox token")
        return value

    @model_validator(mode="after")
    def _expiry_after_creation(self) -> "Approval":
        if self.expires_at <= self.created_at:
            raise ValueError("approval must expire after it is created")
        return self


class PaymentIntent(CosignerModel):
    id: str
    work_item_id: str
    idempotency_key: str
    amount: Money
    destination_id: str
    state: PaymentState = PaymentState.CREATED
    provider_ref: str | None = None
    attempts: int = Field(default=0, ge=0)
    last_error: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)

    @field_validator("idempotency_key")
    @classmethod
    def _payment_key_shape(cls, value: str) -> str:
        if not value.startswith("pay-"):
            raise ValueError("idempotency_key must start with 'pay-'")
        return value

    @field_validator("destination_id")
    @classmethod
    def _sandbox_destination_only(cls, value: str) -> str:
        if not value.startswith("sandbox:"):
            raise ValueError("destination_id must be a local sandbox token")
        return value

    @model_validator(mode="after")
    def _positive_payment(self) -> "PaymentIntent":
        if self.amount.amount_minor <= 0:
            raise ValueError("payment amount must be positive")
        return self


class Effect(CosignerModel):
    id: str
    work_item_id: str
    kind: EffectKind
    idempotency_key: str
    payload: dict[str, Any] = Field(default_factory=dict)
    state: EffectState = EffectState.PENDING
    attempts: int = Field(default=0, ge=0)
    last_error: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class AuditEvent(CosignerModel):
    seq: int = Field(ge=1)
    event_id: str
    run_id: str
    ts: datetime
    event_type: str
    work_item_id: str | None = None
    mode: ExtractionMode
    degraded: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    row_hash: str
    hmac: str

    @field_validator("prev_hash", "row_hash", "hmac")
    @classmethod
    def _audit_hash_is_hex(cls, value: str) -> str:
        if not _HEX64.fullmatch(value):
            raise ValueError("audit hash must be 64 lowercase hex characters")
        return value


class ControlRow(CosignerModel):
    status: ControlStatus
    halt_outcome: HaltOutcome | None = None
    halt_reason: str | None = None
    heartbeat_at: datetime | None = None
    generation: int = Field(default=0, ge=0)
    updated_at: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _halt_state_is_consistent(self) -> "ControlRow":
        if self.status is ControlStatus.RUNNING and self.halt_outcome is not None:
            raise ValueError("RUNNING must not carry a halt outcome")
        if self.status is ControlStatus.HALTED and self.halt_outcome is None:
            raise ValueError("HALTED requires a halt outcome")
        return self


class HaltReport(CosignerModel):
    status: ControlStatus
    outcome: HaltOutcome | None
    detail: str
    in_flight_effects: int = 0
    unknown_effects: int = 0
    in_flight_payments: int = 0
    unknown_payments: int = 0
    settled_payments: int = 0
    cancelled_payments: int = 0


class BudgetLimits(CosignerModel):
    per_payment_cap_minor: int = Field(ge=1)
    daily_cap_minor: int = Field(ge=1)
    max_steps: int = Field(ge=1)
    max_llm_calls: int = Field(ge=0)
    max_llm_cost_micros: int = Field(ge=0)


class LLMUsage(CosignerModel):
    run_id: str
    mode: ExtractionMode
    model: str
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    cost_micros: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utcnow)


class RunRecord(CosignerModel):
    id: str
    mode: ExtractionMode
    started_at: datetime = Field(default_factory=utcnow)
    ended_at: datetime | None = None
    status: str = "RUNNING"
    note: str | None = None


class RunSummary(CosignerModel):
    run_id: str
    mode: ExtractionMode
    status: str
    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0
    validated: int = 0
    review_required: int = 0
    failed: int = 0
    outcomes: list[IngestOutcome] = Field(default_factory=list)
    note: str | None = None
