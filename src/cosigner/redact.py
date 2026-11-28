"""Redact secret-looking values at every durable or rendered boundary.

This is a safety net, not a substitute for keeping credentials out of input.
It never changes decisions; it only rewrites values before they reach audit
payloads, traces, dashboard responses, logs or demo transcripts.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

REDACTED = "[REDACTED]"

# Non-secret identifiers that happen to contain "key" or "hash". Keeping them
# visible is necessary for reconciliation and audit traceability.
VISIBLE_HASH_FIELDS = frozenset(
    {
        "idempotency_key",
        "payload_hash",
        "approval_hash",
        "token_digest",
        "sha256",
        "source_hash",
        "key_path",
        "keys",
    }
)

SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?:^|_)(?:api[_-]?key|key|token|password|passphrase|secret|credential)(?:$|_)"
)
ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[ _-]?key|key|token|password|passphrase|secret|credential)\s*[:=]\s*"
    r"([^\s,;\"']+)"
)
FOLLOWED_RE = re.compile(
    r"(?i)\b(api[ _-]?key|key|token|password|passphrase|secret|credential)\b"
    r"(?:\s+(?:is|was|=|:)\s+|\s+)([A-Za-z0-9_\-]{16,})"
)
LABELLED_VALUE_RE = re.compile(
    r"(?i)\b(?:AGW[-_]?)?(?:api[-_]?key|key|token|secret|password|passphrase)"
    r"[-_][A-Za-z0-9_-]{8,}"
)
STANDALONE_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
)

# Absolute filesystem paths are runtime-dependent. Committed evidence keeps the
# fact that a path was present without leaking a temp home or local username.
ABSOLUTE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z]:[\\/]|\\\\{1,2}|/)[^\s\"',;\]}]+"
)
ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)


def redact_text(text: str) -> str:
    """Replace secret-looking spans in a single string."""
    result = ASSIGNMENT_RE.sub(lambda match: f"{match.group(1)}={REDACTED}", text)
    result = FOLLOWED_RE.sub(lambda match: f"{match.group(1)} {REDACTED}", result)
    result = LABELLED_VALUE_RE.sub(REDACTED, result)
    for pattern in STANDALONE_PATTERNS:
        result = pattern.sub(REDACTED, result)
    return result


def _sensitive_field(name: object) -> bool:
    if not isinstance(name, str) or name in VISIBLE_HASH_FIELDS:
        return False
    return bool(SENSITIVE_FIELD_RE.search(name))


def scrub_paths(value):
    """Replace absolute paths with a stable marker in a JSON-like value."""
    if isinstance(value, str):
        return ABSOLUTE_PATH_RE.sub("[PATH]", value)
    if isinstance(value, Mapping):
        return {key: scrub_paths(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_paths(item) for item in value]
    return value


def scrub_timestamps(value):
    """Replace runtime ISO timestamps with a stable marker in a JSON-like value."""
    if isinstance(value, str):
        return ISO_TIMESTAMP_RE.sub("[TIMESTAMP]", value)
    if isinstance(value, Mapping):
        return {key: scrub_timestamps(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_timestamps(item) for item in value]
    return value


def redact(value):
    """Recursively redact a JSON-like value while preserving its structure."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            key: REDACTED if _sensitive_field(key) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value
