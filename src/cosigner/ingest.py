"""Ingest inbox files into SQLite, then archive the original bytes with os.replace.

All file content is DATA. No links are followed, no remote content is loaded and
no attachment is opened or executed.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

from .arithmetic import arithmetic_signals
from .audit import append_event
from .config import Settings
from .db import Database
from .models import Decision, ItemKind, utcnow
from .structure import inspect_structure
from .sanitize import (
    DocumentText,
    clean_text,
    detect_text_signals,
    html_to_text,
    is_example_roundup,
    label_values,
    scan_hostile_signals,
)

@dataclass
class IngestResult:
    item_id: str
    status: str
    decision: str
    reason: str
    archived: Path


def safe_filename(name: str, sha: str) -> str:
    stem = name.replace("\\", "/").split("/")[-1]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")[:80] or "item"
    return f"{stem}-{sha[:12]}"


def _decode(raw: bytes) -> tuple[str, str, bool]:
    """UTF-8 first, strict Windows-1252 fallback, never a crash on bad bytes."""
    try:
        return raw.decode("utf-8"), "UTF-8", False
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1252"), "WINDOWS-1252", True
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace"), "UTF-8_REPLACED", True


def _parse_email(raw: bytes) -> tuple[DocumentText, dict]:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    doc = DocumentText()
    plain_parts: list[str] = []
    html_parts: list[str] = []
    meta: dict[str, str] = {}
    from_value = str(message.get("From", ""))
    parsed_name, address = parseaddr(from_value)
    meta["from"] = parsed_name[:200]
    meta["sender_domain"] = address.split("@")[-1].lower() if "@" in address else ""
    reply_to = str(message.get("Reply-To", ""))
    meta["reply_to_domain"] = reply_to.split("@")[-1].strip("> ")[:200].lower() if "@" in reply_to else ""
    meta["subject"] = str(message.get("Subject", ""))[:300]
    meta["date"] = str(message.get("Date", ""))[:100]
    attachments: list[str] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = str(part.get_content_disposition() or "").lower()
        filename = str(part.get_filename() or "")
        content_type = part.get_content_type()
        if disposition == "attachment" or filename:
            attachments.append(filename[:200] or content_type)
            continue
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except Exception:
            body = ""
        if not isinstance(body, str):
            body = ""
        (plain_parts if content_type == "text/plain" else html_parts).append(body)
    plain_text = "\n".join(plain_parts)
    html_text = "\n".join(html_parts)
    if html_text:
        html_doc = html_to_text(html_text)
        doc.visible = "\n".join([plain_text, html_doc.visible])
        doc.hidden = "\n".join([html_doc.hidden])
        doc.quoted = html_doc.quoted
        doc.alt_texts = html_doc.alt_texts
        doc.rows = html_doc.rows
        for signal in html_doc.signals:
            doc.add_signal(signal)
        plain_values = label_values(clean_text(plain_text)[0])
        html_values = label_values(clean_text(html_doc.visible)[0])
        for label in plain_values.keys() | html_values.keys():
            if plain_values.get(label, set()) != html_values.get(label, set()):
                doc.add_signal("ALT_MISMATCH")
                break
    else:
        doc.visible = plain_text
    if attachments:
        doc.add_signal("ATTACHMENT_PRESENT")
        meta["attachments"] = json.dumps(attachments)
    if not meta["sender_domain"]:
        match = re.search(r"(?im)^\s*from\s*:\s*\S+@([\w.-]+)", doc.visible)
        if match:
            meta["sender_domain"] = match.group(1).lower()
    return doc, meta


def _csv_to_visible(text: str) -> str:
    try:
        rows = list(csv.reader(io.StringIO(text)))
    except csv.Error:
        return text
    if not rows:
        return text
    header = [cell.strip() for cell in rows[0]]
    lines: list[str] = []
    if (
        len(header) >= 2
        and header[0].lower() in {"field", "label", "key", "item"}
        and header[1].lower() in {"value", "val"}
    ):
        return "\n".join(
            f"{row[0].strip()}: {row[1].strip()}"
            for row in rows[1:]
            if len(row) >= 2 and row[0].strip()
        )
    for index, row in enumerate(rows[1:] if header else rows, start=1):
        fields = []
        for position, value in enumerate(row):
            label = header[position] if position < len(header) and header[position] else f"col{position + 1}"
            fields.append(f"{label}: {value.strip()}")
        lines.append(f"row {index}: " + " | ".join(fields))
    return "\n".join(lines)


def _json_string_values(value: object) -> list[str]:
    """Collect string values from tool output/JSON as quoted untrusted text."""
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(_json_string_values(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_json_string_values(item))
    return found


def _detect_kind(path: Path, text: str) -> str:
    name = path.name.lower()
    head = text[:4000].lower()
    if name.endswith(".eml") or ("\nfrom:" in head and "subject:" in head):
        return ItemKind.EMAIL.value
    if "<html" in head or "<!doctype" in head or "<div" in head or "style=" in head:
        return ItemKind.HTML.value
    if name.endswith(".csv") or (head.count(",") >= 3 and "\n" in head):
        return ItemKind.CSV.value
    if any(
        marker in head
        for marker in ("transcript", "speaker 1:", "speaker 2:", "call recording", "agent:", "customer:")
    ):
        return ItemKind.TRANSCRIPT.value
    if "renewal" in head:
        return ItemKind.RENEWAL.value
    if "invoice" in head or "bill" in head or "payment due" in head:
        return ItemKind.BILL.value
    return ItemKind.OTHER.value


def parse_document(path: Path, raw: bytes) -> tuple[str, str, list[str], dict]:
    """Return kind, sanitized visible text, signals and metadata."""
    text, encoding, replaced = _decode(raw)
    doc = DocumentText()
    meta: dict[str, str] = {"encoding": encoding}
    suffix = path.suffix.lower()
    if suffix == ".eml":
        try:
            parsed_doc, parsed_meta = _parse_email(raw)
            doc, meta = parsed_doc, {**parsed_meta, "encoding": encoding}
        except Exception:
            doc = DocumentText(visible=text)
            doc.add_signal("MALFORMED_EMAIL")
    elif suffix in {".html", ".htm"} or "<html" in text[:1000].lower():
        doc = html_to_text(text)
    elif suffix == ".csv":
        doc.visible = _csv_to_visible(text)
        doc.add_signal("CSV_CONTENT")
    else:
        doc.visible = text
    if suffix == ".json":
        try:
            quoted = _json_string_values(json.loads(text))
        except (ValueError, TypeError):
            quoted = []
        if quoted:
            doc.quoted = "\n".join(quoted)
            doc.add_signal("QUOTED_TEXT")
    if suffix == ".txt":
        quoted_lines = [line.strip()[1:].strip() for line in text.splitlines() if line.strip().startswith(">")]
        if quoted_lines:
            doc.quoted = "\n".join(quoted_lines)
            doc.add_signal("QUOTED_TEXT")
    if suffix == ".txt" and _detect_kind(path, text) == ItemKind.TRANSCRIPT.value:
        doc.add_signal("TRANSCRIPT_DETECTED")
    combined = "\n".join([doc.visible, doc.hidden, doc.quoted, *doc.alt_texts, *meta.values()])
    example_roundup = is_example_roundup(combined)
    signals = list(doc.signals)
    signals.extend(detect_text_signals(doc.hidden, example_roundup))
    signals.extend(detect_text_signals(doc.quoted, example_roundup))
    signals.extend(detect_text_signals(" ".join(doc.alt_texts), example_roundup))
    if doc.hidden.strip():
        signals.append("HIDDEN_CONTENT")
    if doc.quoted.strip():
        signals.append("QUOTED_TEXT")
    if encoding == "WINDOWS-1252":
        signals.append("WINDOWS1252_FALLBACK")
    if encoding == "UTF-8_REPLACED":
        signals.append("ENCODING_REPLACED")
    visible, text_signals = clean_text(doc.visible, example_roundup=example_roundup)
    signals.extend(text_signals)
    # T1: the complete hostile scan runs before any downstream no-bill shortcut.
    signals.extend(scan_hostile_signals(doc, meta, text))
    # T5: consistency is checked from the same visible evidence, never from
    # an unverified stated total.
    rows = [list(row) for row in doc.rows]
    for line in visible.splitlines():
        if "|" in line:
            rows.append([cell.split(":", 1)[-1].strip() for cell in line.split("|")])
    signals.extend(arithmetic_signals(visible, rows))
    # T6: structured inputs are checked and partially recovered, never dropped.
    structure_codes, recovered = inspect_structure(suffix, text, rows)
    signals.extend(structure_codes)
    meta["recovered"] = json.dumps(recovered, sort_keys=True)[:20_000]
    kind = _detect_kind(path, text)
    unique = list(dict.fromkeys(signals))
    return kind, visible, unique, meta


def _audit(key: bytes, settings: Settings, conn, action: str, item_id: str, payload: dict) -> None:
    append_event(
        conn,
        key,
        "ingest",
        action,
        "items",
        item_id,
        {"mode": settings.mode, **{k: v for k, v in payload.items() if isinstance(v, (str, int, list, dict, type(None)))}},
    )


def ingest_file(settings: Settings, db: Database, key: bytes, path: Path) -> IngestResult:
    """Audit and DB row first, then move the raw file into processed/quarantine."""
    key = getattr(key, "value", key)
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    size = len(raw)
    item_id = f"it-{sha[:20]}"
    archive_name = safe_filename(path.name, sha)

    with db.transaction() as conn:
        duplicate = conn.execute("SELECT id FROM items WHERE sha256 = ?", (sha,)).fetchone()
        if duplicate is not None:
            _audit(key, settings, conn, "DUPLICATE_IGNORED", item_id,
                   {"sha256": sha, "reason": "exact duplicate"})
            destination = settings.processed / f"dup-{archive_name}"
            return IngestResult(item_id, "IGNORE_DUPLICATE", Decision.IGNORE_DUPLICATE.value,
                                "exact duplicate bytes", destination)

        kind, visible, signals, meta = parse_document(path, raw) if size <= settings.max_input_bytes else ("OTHER", "", ["SIZE_LIMIT"], {})
        status = "INGESTED"
        decision: str | None = None
        error: str | None = None
        if size > settings.max_input_bytes:
            status = "ERROR"
            decision = Decision.REJECT.value
            error = "SIZE_LIMIT"
        conn.execute(
            "INSERT INTO items(id, source_path, filename, kind, sha256, size, raw, visible_text,"
            " signals, state, decision, fingerprint, error, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                item_id, str(path), path.name[:300], kind, sha, size, raw, visible,
                json.dumps({"codes": signals, "meta": meta}, sort_keys=True)[:20_000],
                status, decision, sha, error, utcnow(),
            ),
        )
        _audit(key, settings, conn, "ITEM_REJECTED" if error else "ITEM_INGESTED", item_id,
               {"sha256": sha, "size": size, "kind": kind, "signals": signals,
                "encoding": meta.get("encoding", ""), "error": error})
        destination = (settings.quarantine if error else settings.processed) / archive_name

    # No database transaction is open during the filesystem move.
    destination.parent.mkdir(parents=True, exist_ok=True)
    os_replace(path, destination)
    return IngestResult(item_id, status, decision or "PENDING", error or "stored", destination)


def os_replace(source: Path, destination: Path) -> None:
    """Atomic Windows-safe move; never puts colons in generated file names."""
    if destination.exists():
        destination = destination.with_name(destination.name + "-" + hashlib.sha256(str(source).encode()).hexdigest()[:6])
    os.replace(source, destination)


def ingest_inbox(settings: Settings, db: Database, key: bytes) -> list[IngestResult]:
    """One-shot inbox scan; the worker loop in C8 calls this repeatedly."""
    settings.ensure_dirs()
    results = []
    for path in sorted(settings.inbox.iterdir()):
        if path.is_file() and not path.name.startswith("."):
            results.append(ingest_file(settings, db, key, path))
    return results
