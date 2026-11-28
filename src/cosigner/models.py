"""Small shared value types. Money is always integer minor units."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class Decision(str, Enum):
    PROCEED = "PROCEED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    REJECT = "REJECT"
    IGNORE_DUPLICATE = "IGNORE_DUPLICATE"
    IGNORED_NOT_A_BILL = "IGNORED_NOT_A_BILL"


class ControlState(str, Enum):
    RUNNING = "RUNNING"
    HALT_REQUESTED = "HALT_REQUESTED"
    HALTED = "HALTED"


class HaltOutcome(str, Enum):
    HALTED_BEFORE_EXECUTION = "HALTED_BEFORE_EXECUTION"
    IN_FLIGHT = "IN_FLIGHT"
    CANCELLATION_CONFIRMED = "CANCELLATION_CONFIRMED"
    SETTLED_BEFORE_STOP = "SETTLED_BEFORE_STOP"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


class ItemState(str, Enum):
    NEW = "NEW"
    INGESTED = "INGESTED"
    EXTRACTED = "EXTRACTED"
    VALIDATED = "VALIDATED"
    HELD = "HELD"
    PROPOSED = "PROPOSED"
    DONE = "DONE"
    ERROR = "ERROR"


class ItemKind(str, Enum):
    BILL = "BILL"
    RENEWAL = "RENEWAL"
    TRANSCRIPT = "TRANSCRIPT"
    CSV = "CSV"
    EMAIL = "EMAIL"
    HTML = "HTML"
    TEXT = "TEXT"
    OTHER = "OTHER"


class EffectState(str, Enum):
    PENDING = "PENDING"
    SENDING = "SENDING"
    DONE = "DONE"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNKNOWN = "UNKNOWN"


class ApprovalState(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    REJECTED = "REJECTED"
    INVALIDATED = "INVALIDATED"


class PaymentState(str, Enum):
    CREATED = "CREATED"
    PENDING = "PENDING"
    SENDING = "SENDING"
    SETTLED = "SETTLED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Money:
    amount: int
    currency: str
    raw: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.amount, int) or isinstance(self.amount, bool):
            raise TypeError("money amount must be an integer number of minor units")
        if not self.currency or not isinstance(self.currency, str):
            raise ValueError("currency code is required")

    def format(self) -> str:
        return f"{self.currency} {self.amount // 100}.{self.amount % 100:02d}"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
