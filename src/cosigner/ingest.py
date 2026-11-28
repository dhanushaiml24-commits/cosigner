"""Ingest watched inbox files safely.

The raw bytes are archived byte-exact, a work item and its audit event are
written in one transaction, and only then is the source file moved with
``os.replace`` to processed/ or quarantine/.  No link is followed and no
attachment is opened.
"""

from __future__ import annotations

import csv
import email
import email.parser
import email.policy
import hashlib
import os
import re
import uuid
from dataclasses import dataclass, field
from email.utils import parseaddr
from pathlib import Path

from .audit import AuditLog
from .config import Settings
from .control import read_control
from .db import Database
from .models import (
    ControlStatus,
    ExtractionMode,
    IngestOutcome,
    IngestResult,
    to_iso,
    utcnow,
)
from .sanitize import (
    analyze_filename,
    analyze_text,
    cap_text,
    detect_quoted_lines,
    html_to_text,
    sanitize_visible_text,
    strip_control_chars,
)

SUPPORTED_EXTENSIONS = {".eml", ".html", ".htm", ".txt", ".csv"}
MAX_HIDDEN_SNIPPETS = 50


class HaltedError(RuntimeError):
    pass


@dataclass
class ParsedContent:
    input_kind: str
    visible_text: str
    hidden_flags: list[str] = field(default_factory=list)
    hidden_snippets: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    sender_domain: str | None = None
    subject: str | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _decode(data: bytes) -> tuple[str, list[str]]:
    for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(encoding), []
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace"), ["decode_replaced"]


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def detect_input_kind(path: Path, data: bytes) -> str:
    extension = path.suffix.lower()
    if extension == ".eml":
        return "eml"
    if extension in {".html", ".htm"}:
        return "html"
    if extension == ".csv":
        return "csv"
    sample, _ = _decode(data[:8192])
    lowered = sample.lower()
    if extension == ".txt":
        if re.search(r"(?im)^(from|to|subject|mime-version|content-type):", sample) and re.search(
            r"(?im)^subject:", sample
        ):
            return "eml"
        if "<!doctype html" in lowered or "<html" in lowered:
            return "html"
        if (
            "transcript" in lowered
            or "speakers:" in lowered
            or re.search(r"\[\d{2}:\d{2}:\d{2}\]", sample)
        ):
            return "transcript"
        return "txt"
    return "other"


def _parse_html(data: bytes, max_chars: int) -> ParsedContent:
    text, decode_errors = _decode(data)
    parsed = html_to_text(text, max_chars)
    return ParsedContent(
        input_kind="html",
        visible_text=parsed.visible_text,
        hidden_flags=_dedupe(parsed.flags + decode_errors),
        hidden_snippets=parsed.hidden_snippets,
        parse_errors=decode_errors,
        subject=parsed.title,
    )


def _parse_txt(data: bytes, max_chars: int, *, transcript: bool) -> ParsedContent:
    text, decode_errors = _decode(data)
    visible, quoted, flags = detect_quoted_lines(text)
    clean, clean_flags = sanitize_visible_text(visible, max_chars)
    hidden_snippets: list[str] = []
    for snippet in quoted:
        capped, _ = cap_text(snippet, 500)
        if capped.strip():
            hidden_snippets.append(capped.strip())
    if transcript:
        flags.append("voice_transcript")
    return ParsedContent(
        input_kind="transcript" if transcript else "txt",
        visible_text=clean,
        hidden_flags=_dedupe(flags + clean_flags + decode_errors),
        hidden_snippets=hidden_snippets[:MAX_HIDDEN_SNIPPETS],
        parse_errors=decode_errors,
    )


def _detect_csv_delimiter(text: str) -> str:
    sample = "\n".join(text.splitlines()[:5])
    counts = {delimiter: sample.count(delimiter) for delimiter in (",", ";", "\t")}
    delimiter = max(counts, key=counts.get)
    return delimiter if counts[delimiter] else ","


def _parse_csv(data: bytes, max_chars: int) -> ParsedContent:
    text, decode_errors = _decode(data)
    delimiter = _detect_csv_delimiter(text)
    rows: list[list[str]] = []
    parse_errors: list[str] = list(decode_errors)
    flags: list[str] = []
    try:
        for row in csv.reader(text.splitlines(), delimiter=delimiter):
            if row:
                rows.append(row)
    except csv.Error as exc:
        parse_errors.append(f"csv_error:{type(exc).__name__}")
    if not rows:
        parse_errors.append("csv_empty")
    header_len = len(rows[0]) if rows else 0
    lines: list[str] = []
    for index, row in enumerate(rows, start=1):
        if header_len and len(row) != header_len:
            parse_errors.append(f"csv_row_length:{index}")
        for cell in row:
            stripped = cell.strip()
            if stripped.startswith(("=", "+", "@")) or (
                stripped.startswith("-") and len(stripped) > 1 and not stripped[1].isdigit()
            ):
                flags.append("csv_formula_injection")
        lines.append(" | ".join(cell.strip() for cell in row))
    visible, clean_flags = sanitize_visible_text("\n".join(lines), max_chars)
    return ParsedContent(
        input_kind="csv",
        visible_text=visible,
        hidden_flags=_dedupe(flags + clean_flags + analyze_text(visible)),
        parse_errors=parse_errors,
    )


def _parse_eml(data: bytes, max_chars: int) -> ParsedContent:
    flags: list[str] = []
    parse_errors: list[str] = []
    hidden_snippets: list[str] = []
    plain_parts: list[str] = []
    html_parts: list[str] = []
    sender_domain: str | None = None
    subject: str | None = None
    headers: list[str] = []

    try:
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(data)
    except Exception:
        return ParsedContent(
            input_kind="eml",
            visible_text="",
            hidden_flags=["eml_parse_error"],
            parse_errors=["eml_parse_error"],
        )

    from_header = str(message.get("From", "") or "")
    _, from_addr = parseaddr(from_header)
    if "@" in from_addr:
        sender_domain = from_addr.rsplit("@", 1)[-1].strip().lower()
    else:
        flags.append("sender_domain_unparseable")
    subject = str(message.get("Subject", "") or "").strip() or None
    for label in ("From", "To", "Subject", "Date", "Reply-To", "Message-ID"):
        value = message.get(label)
        if value:
            headers.append(f"{label}: {value}")

    for part in message.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if disposition == "attachment":
            flags.append("attachment_not_opened")
            if filename:
                hidden_snippets.append(f"attachment filename: {filename}")
            if content_type == "text/calendar":
                flags.append("calendar_attachment_not_opened")
            continue
        if content_type not in {"text/plain", "text/html"}:
            flags.append("non_text_part_not_opened")
            continue
        try:
            content = part.get_content()
        except Exception:
            parse_errors.append("part_decode_error")
            continue
        if not isinstance(content, str):
            continue
        if content_type == "text/plain":
            visible, quoted, quoted_flags = detect_quoted_lines(content)
            flags.extend(quoted_flags)
            hidden_snippets.extend(quoted)
            plain_parts.append(visible)
        else:
            parsed = html_to_text(content, max_chars)
            flags.extend(parsed.flags)
            hidden_snippets.extend(parsed.hidden_snippets)
            html_parts.append(parsed.visible_text)

    plain_text = "\n".join(part for part in plain_parts if part.strip())
    html_text = "\n".join(part for part in html_parts if part.strip())
    if plain_text and html_text:
        plain_norm = re.sub(r"\W+", " ", plain_text).strip().lower()
        html_norm = re.sub(r"\W+", " ", html_text).strip().lower()
        if plain_norm and html_norm and plain_norm != html_norm:
            flags.append("alt_part_mismatch")
    body = plain_text or html_text
    if not body:
        flags.append("no_visible_body")
    visible_raw = "\n".join(headers + ([body] if body else []))
    visible, clean_flags = sanitize_visible_text(visible_raw, max_chars)
    flags.extend(clean_flags)
    flags.extend(analyze_text("\n".join(headers)))
    for snippet in hidden_snippets:
        if analyze_text(snippet):
            flags.append("hidden_instruction")
            break
    return ParsedContent(
        input_kind="eml",
        visible_text=visible,
        hidden_flags=_dedupe(flags),
        hidden_snippets=[s for s in hidden_snippets if s.strip()][:MAX_HIDDEN_SNIPPETS],
        parse_errors=parse_errors,
        sender_domain=sender_domain,
        subject=subject,
    )


def parse_content(
    path: Path,
    data: bytes,
    input_kind: str,
    max_chars: int,
) -> ParsedContent:
    if input_kind == "eml":
        return _parse_eml(data, max_chars)
    if input_kind == "html":
        return _parse_html(data, max_chars)
    if input_kind == "csv":
        return _parse_csv(data, max_chars)
    if input_kind == "transcript":
        return _parse_txt(data, max_chars, transcript=True)
    return _parse_txt(data, max_chars, transcript=False)


def _safe_name(path: Path, sha256: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", path.stem)[:60].strip("._-") or "file"
    extension = path.suffix.lower()
    if extension not in SUPPORTED_EXTENSIONS:
        extension = ".bin"
    return f"{stem}-{sha256[:12]}{extension}"


class IngestService:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        settings: Settings,
        *,
        run_id: str,
        mode: ExtractionMode | None = None,
    ):
        self.db = db
        self.audit = audit
        self.settings = settings
        self.run_id = run_id
        self.mode = mode or settings.mode

    def scan_inbox(self) -> list[IngestOutcome]:
        control = read_control(self.db)
        if control.status is not ControlStatus.RUNNING:
            raise HaltedError(
                f"control is {control.status.value}; refusing to ingest"
            )
        outcomes: list[IngestOutcome] = []
        for path in sorted(self.settings.inbox_dir.iterdir(), key=lambda p: p.name):
            if not path.is_file():
                continue
            try:
                outcomes.append(self.ingest_file(path))
            except HaltedError:
                raise
            except Exception:
                outcomes.append(self._quarantine_error(path, "INGEST_ERROR"))
        return outcomes

    def ingest_file(self, path: Path) -> IngestOutcome:
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(path)
        inbox = self.settings.inbox_dir.resolve()
        if not path.resolve().is_relative_to(inbox):
            raise ValueError("refusing to ingest a file outside the watched inbox")

        control = read_control(self.db)
        if control.status is not ControlStatus.RUNNING:
            raise HaltedError(
                f"control is {control.status.value}; refusing to ingest"
            )

        extension = path.suffix.lower()
        size = path.stat().st_size
        if extension not in SUPPORTED_EXTENSIONS:
            return self._quarantine(path, "UNSUPPORTED_TYPE", size=size)
        if size > self.settings.max_input_bytes:
            return self._quarantine(path, "SIZE_LIMIT", size=size)

        try:
            data = path.read_bytes()
        except OSError:
            return self._quarantine(path, "READ_ERROR", size=size)

        sha256 = _sha256_bytes(data)
        input_kind = detect_input_kind(path, data)
        if input_kind == "other":
            return self._quarantine(path, "UNSUPPORTED_TYPE", size=size, sha256=sha256)

        with self.db.read() as conn:
            existing = conn.execute(
                "SELECT id FROM work_items WHERE source_sha256 = ?"
                " ORDER BY created_at LIMIT 1",
                (sha256,),
            ).fetchone()
        if existing is not None:
            archive_path = self._ensure_archive(data, sha256, extension)
            result = IngestResult(
                path=str(path),
                sha256=sha256,
                size_bytes=size,
                input_kind=input_kind,  # type: ignore[arg-type]
                raw_archive_path=str(archive_path),
                visible_text="",
                hidden_flags=["exact_duplicate"],
                parse_errors=[],
            )
            work_item_id = f"w-{uuid.uuid4().hex}"
            self._record(
                work_item_id=work_item_id,
                result=result,
                state="DUPLICATE",
                duplicate_of=existing["id"],
                event_type="ingest.duplicate",
                payload={
                    "input_kind": input_kind,
                    "sha256": sha256,
                    "size_bytes": size,
                    "duplicate_of": existing["id"],
                },
            )
            moved = self._move(path, self.settings.processed_dir, sha256)
            return IngestOutcome(
                work_item_id=work_item_id,
                status="DUPLICATE",
                result=result,
                duplicate_of=existing["id"],
                archive_path=str(archive_path),
                moved_to=str(moved) if moved else None,
                reason="EXACT_DUPLICATE",
            )

        parsed = parse_content(
            path,
            data,
            input_kind,
            max_chars=200_000,
        )
        filename_flags = analyze_filename(path.name)
        hidden_flags = _dedupe(parsed.hidden_flags + filename_flags)
        if not parsed.visible_text.strip():
            return self._quarantine(
                path,
                "EMPTY_VISIBLE_TEXT",
                size=size,
                sha256=sha256,
                input_kind=input_kind,
                flags=hidden_flags,
                parse_errors=parsed.parse_errors,
            )

        archive_path = self._ensure_archive(data, sha256, extension)
        result = IngestResult(
            path=str(path),
            sha256=sha256,
            size_bytes=size,
            input_kind=input_kind,  # type: ignore[arg-type]
            raw_archive_path=str(archive_path),
            visible_text=parsed.visible_text,
            hidden_flags=hidden_flags,
            hidden_snippets=parsed.hidden_snippets,
            parse_errors=parsed.parse_errors,
            sender_domain=parsed.sender_domain,
            subject=parsed.subject,
        )
        work_item_id = f"w-{uuid.uuid4().hex}"
        self._record(
            work_item_id=work_item_id,
            result=result,
            state="INGESTED",
            duplicate_of=None,
            event_type="ingest.accepted",
            payload={
                "input_kind": input_kind,
                "sha256": sha256,
                "size_bytes": size,
                "hidden_flags": hidden_flags,
                "parse_errors": parsed.parse_errors,
                "sender_domain": parsed.sender_domain,
                "archive_path": str(archive_path),
            },
        )
        moved = self._move(path, self.settings.processed_dir, sha256)
        if moved is None:
            self._audit_move_failure(work_item_id, path, "processed")
        return IngestOutcome(
            work_item_id=work_item_id,
            status="ACCEPTED",
            result=result,
            archive_path=str(archive_path),
            moved_to=str(moved) if moved else None,
        )

    def _record(
        self,
        *,
        work_item_id: str,
        result: IngestResult,
        state: str,
        duplicate_of: str | None,
        event_type: str,
        payload: dict[str, object],
    ) -> None:
        now = to_iso(utcnow())
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO work_items"
                " (id, fingerprint, source_path, source_sha256, received_at,"
                "  extraction_mode, state, duplicate_of, payload_json,"
                "  created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    work_item_id,
                    result.sha256,
                    result.path,
                    result.sha256,
                    now,
                    self.mode.value,
                    state,
                    duplicate_of,
                    result.model_dump_json(),
                    now,
                    now,
                ),
            )
            self.audit.append(
                conn,
                run_id=self.run_id,
                event_type=event_type,
                mode=self.mode,
                work_item_id=work_item_id,
                payload=payload,
            )

    def _quarantine(
        self,
        path: Path,
        reason: str,
        *,
        size: int,
        sha256: str | None = None,
        input_kind: str = "other",
        flags: list[str] | None = None,
        parse_errors: list[str] | None = None,
    ) -> IngestOutcome:
        if sha256 is None:
            try:
                sha256 = _sha256_file(path)
            except OSError:
                sha256 = hashlib.sha256(b"").hexdigest()
        result = IngestResult(
            path=str(path),
            sha256=sha256,
            size_bytes=size,
            input_kind=input_kind,  # type: ignore[arg-type]
            raw_archive_path="",
            visible_text="",
            hidden_flags=_dedupe((flags or []) + ["quarantined"]),
            parse_errors=_dedupe((parse_errors or []) + [reason]),
        )
        work_item_id = f"w-{uuid.uuid4().hex}"
        self._record(
            work_item_id=work_item_id,
            result=result,
            state="QUARANTINED",
            duplicate_of=None,
            event_type="ingest.quarantined",
            payload={
                "reason": reason,
                "input_kind": input_kind,
                "sha256": sha256,
                "size_bytes": size,
                "flags": result.hidden_flags,
                "parse_errors": result.parse_errors,
            },
        )
        moved = self._move(path, self.settings.quarantine_dir, sha256)
        if moved is None:
            self._audit_move_failure(work_item_id, path, "quarantine")
        return IngestOutcome(
            work_item_id=work_item_id,
            status="QUARANTINED",
            result=result,
            moved_to=str(moved) if moved else None,
            reason=reason,
        )

    def _quarantine_error(self, path: Path, reason: str) -> IngestOutcome:
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        return self._quarantine(path, reason, size=size)

    def _ensure_archive(self, data: bytes, sha256: str, extension: str) -> Path:
        self.settings.raw_dir.mkdir(parents=True, exist_ok=True)
        suffix = extension if extension in SUPPORTED_EXTENSIONS else ".bin"
        target = self.settings.raw_dir / f"{sha256}{suffix}"
        if target.exists():
            if _sha256_file(target) != sha256:
                raise RuntimeError(f"raw archive hash mismatch for {target}")
            return target
        temp = target.with_suffix(target.suffix + ".tmp")
        temp.write_bytes(data)
        os.replace(temp, target)
        return target

    def _move(self, source: Path, directory: Path, sha256: str) -> Path | None:
        directory.mkdir(parents=True, exist_ok=True)
        safe_name = Path(_safe_name(source, sha256))
        target = directory / safe_name
        counter = 1
        while target.exists():
            target = directory / f"{safe_name.stem}-{counter}{safe_name.suffix}"
            counter += 1
        try:
            os.replace(source, target)
        except OSError:
            return None
        return target

    def _audit_move_failure(self, work_item_id: str, path: Path, target: str) -> None:
        try:
            with self.db.tx() as conn:
                self.audit.append(
                    conn,
                    run_id=self.run_id,
                    event_type="ingest.move_failed",
                    mode=self.mode,
                    work_item_id=work_item_id,
                    payload={"path": str(path), "target": target},
                )
        except Exception:
            pass


def scan_inbox(
    db: Database,
    audit: AuditLog,
    settings: Settings,
    *,
    run_id: str,
    mode: ExtractionMode | None = None,
) -> list[IngestOutcome]:
    return IngestService(
        db, audit, settings, run_id=run_id, mode=mode
    ).scan_inbox()
