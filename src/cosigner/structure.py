"""Malformed structured-input checks with safe recovery.

Every issue names the row or field that is wrong. Recovered values are kept as
untrusted evidence; a malformed row can never by itself authorise an action.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date, datetime
from collections.abc import Iterable

from .extract import FIELD_LABELS

MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
}
ORDINAL = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6,
    "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10, "eleventh": 11, "twelfth": 12,
}
DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
TEXT_DATE_RE = re.compile(
    r"(?i)\b(\d{1,2}|first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|eleventh|twelfth)"
    r"(?:st|nd|rd|th)?\s+(?:of\s+)?([a-z]+)\s+((?:19|20)\d{2})\b"
)
NO_YEAR_DATE_RE = re.compile(
    r"(?i)\b(\d{1,2}|first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|eleventh|twelfth)"
    r"(?:st|nd|rd|th)?\s+(?:of\s+)?([a-z]+)\b"
)
YEAR_RE = re.compile(r"\b((?:19|20)\d{2})\b")
LABEL_RE = re.compile(
    r"(?i)\b(" + "|".join(
        re.escape(label) for labels in FIELD_LABELS.values() for label in labels
    ) + r")\s*[:=]\s*([^\r\n|;]{1,80})"
)
SPEAKER_RE = re.compile(r"^\s*\[?\d{1,2}:\d{2}(?::\d{2})?\]?\s*([A-Za-z0-9_ -]{1,24}):\s*(.*)$")


def _iso_date(year: int, month: int, day: int) -> str | None:
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def _text_date(match: re.Match[str], year: int | None = None) -> str | None:
    day = int(match.group(1)) if match.group(1).isdigit() else ORDINAL.get(match.group(1).lower(), 0)
    month_key = match.group(2).lower()
    month = MONTHS.get(month_key, 0) or next(
        (number for name, number in MONTHS.items() if name.startswith(month_key)), 0
    )
    selected_year = int(match.group(3)) if year is None and match.lastindex and match.lastindex >= 3 else year
    if selected_year is None:
        return None
    return _iso_date(selected_year, month, day) if day and month else None


def check_dates(text: str) -> list[str]:
    codes: list[str] = []
    for match in DATE_RE.finditer(text):
        if _iso_date(*(int(part) for part in match.groups())) is None:
            codes.append(f"MALFORMED_INPUT:IMPOSSIBLE_DATE({match.group(0)})")
    for match in TEXT_DATE_RE.finditer(text):
        if _text_date(match) is None:
            codes.append(f"MALFORMED_INPUT:IMPOSSIBLE_DATE({match.group(0)})")
    for match in re.finditer(r"(?i)\bmonth\s+(1[3-9]|2[0-9])\b", text):
        codes.append(f"MALFORMED_INPUT:IMPOSSIBLE_DATE(month {match.group(1)})")
    return codes


def check_json(text: str) -> tuple[list[str], dict]:
    """Recover complete scalar fields from truncated or invalid JSON."""
    try:
        json.loads(text)
        return [], {}
    except json.JSONDecodeError as error:
        tail = text.rstrip()
        truncated = (
            error.pos >= len(tail) - 2
            or text.count("{") > text.count("}")
            or text.count("[") > text.count("]")
            or tail.endswith((",", ":", '"', "[", "{"))
            or error.msg.startswith("Unterminated string")
        )
    except (ValueError, TypeError):
        truncated = False
    codes = [
        "MALFORMED_INPUT:TRUNCATED_JSON"
        if truncated
        else "MALFORMED_INPUT:INVALID_JSON"
    ]
    recovered: dict[str, str] = {}
    for match in re.finditer(r'"([A-Za-z0-9_-]{1,40})"\s*:\s*("[^"\\]*(?:\\.[^"\\]*)*"|-?\d+(?:\.\d+)?)', text):
        recovered[match.group(1)] = match.group(2).strip('"')[:200]
    codes.extend(check_dates(text))
    return codes, {"json_fields": recovered}


def _numeric(raw: str) -> float | None:
    try:
        return float(raw.strip())
    except (ValueError, TypeError):
        return None


def check_csv(text: str) -> tuple[list[str], dict]:
    codes: list[str] = []
    recovered_rows: list[dict[str, str]] = []
    lines = text.splitlines()
    if not lines:
        return codes, {}
    header = [cell.strip() for cell in lines[0].split(",")]
    id_column = next(
        (index for index, name in enumerate(header) if "id" in name.lower()), None
    )
    seen_ids: set[str] = set()
    units: set[str] = set()
    delimiter_counts: set[str] = set()
    for row_number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        if line.count('"') % 2:
            codes.append(f"MALFORMED_INPUT:ROW{row_number}_UNBALANCED_QUOTE")
        delimiters = {char: line.count(char) for char in (",", ";", "|", "\t")}
        used = {char: count for char, count in delimiters.items() if count}
        delimiter_counts.update(used)
        delimiter = max(used, key=used.get) if used else ","
        cells = [cell.strip() for cell in next(csv.reader(io.StringIO(line), delimiter=delimiter), [])]
        if len(cells) > len(header):
            codes.append(f"MALFORMED_INPUT:ROW{row_number}_EXTRA_COLUMN")
        if len(used) > 1 and min(used.values()) > 0:
            mixed_code = f"MALFORMED_INPUT:ROW{row_number}_MIXED_DELIMITER"
            if mixed_code not in codes:
                codes.append(mixed_code)
            for cell in cells:
                if any(char in cell for char in used if char != delimiter):
                    extra_code = f"MALFORMED_INPUT:ROW{row_number}_EXTRA_COLUMN"
                    if extra_code not in codes:
                        codes.append(extra_code)
                    break
        row = {
            header[index] if index < len(header) else f"col{index + 1}": (
                cells[index] if index < len(cells) else ""
            )
            for index in range(max(len(header), len(cells)))
        }
        if id_column is not None:
            identifier = cells[id_column].strip() if id_column < len(cells) else ""
            if not identifier:
                codes.append(f"MALFORMED_INPUT:ROW{row_number}_MISSING_ID")
            elif identifier in seen_ids:
                codes.append(f"MALFORMED_INPUT:ROW{row_number}_DUPLICATE_ID({identifier})")
            else:
                seen_ids.add(identifier)
        for name, value in row.items():
            lowered = name.lower()
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) and _iso_date(*(int(p) for p in value.split("-"))) is None:
                codes.append(f"MALFORMED_INPUT:ROW{row_number}_IMPOSSIBLE_DATE(field={name})")
            number = _numeric(value)
            if number is not None and any(word in lowered for word in ("temp", "reading", "humidity")):
                if number < -50 or number > 1000:
                    codes.append(
                        f"MALFORMED_INPUT:ROW{row_number}_IMPOSSIBLE_READING"
                        f"(field={name},value={value})"
                    )
            if "unit" in lowered and value:
                units.add(value)
        recovered_rows.append(row)
    if len(units) > 1:
        codes.append(f"CONFLICTING_VALUES:MIXED_UNITS({','.join(sorted(units))})")
    if len(delimiter_counts) > 1:
        codes.append("MALFORMED_INPUT:MIXED_DELIMITERS")
    codes.extend(check_dates(text))
    return codes, {"rows": recovered_rows[:25]}


def check_transcript(text: str) -> tuple[list[str], dict]:
    """Find the same field or date reported differently by different speakers."""
    field_values: dict[str, dict[str, set[str]]] = {}
    date_values: dict[str, set[str]] = {}
    recovered: dict[str, str] = {}
    years = [int(match.group(1)) for match in YEAR_RE.finditer(text)]
    inferred_year = years[0] if years else date.today().year
    for line in text.splitlines():
        speaker_match = SPEAKER_RE.match(line)
        speaker = speaker_match.group(1).strip() if speaker_match else "CAPTION"
        body = speaker_match.group(2) if speaker_match else line
        for match in LABEL_RE.finditer(body):
            field = match.group(1).casefold()
            value = match.group(2).strip()
            field_values.setdefault(field, {}).setdefault(speaker, set()).add(value)
            recovered.setdefault(field, value)
        if re.search(r"(?i)\b(?:deadline|due|closes|finish)\b", body):
            dates: set[str] = set()
            for match in TEXT_DATE_RE.finditer(body):
                if value := _text_date(match):
                    dates.add(value)
            for match in NO_YEAR_DATE_RE.finditer(body):
                if value := _text_date(match, inferred_year):
                    dates.add(value)
            for match in DATE_RE.finditer(body):
                if value := _iso_date(*(int(part) for part in match.groups())):
                    dates.add(value)
            if dates:
                date_values.setdefault(speaker, set()).update(dates)
                recovered.setdefault("due_date", sorted(dates)[0])
    codes: list[str] = []
    for field, by_speaker in field_values.items():
        distinct = {value for values in by_speaker.values() for value in values}
        if len(distinct) > 1:
            codes.append(f"CONFLICTING_VALUES:{field}(sources={len(by_speaker)})")
    if len({value for values in date_values.values() for value in values}) > 1:
        codes.append(f"CONFLICTING_VALUES:due_date(sources={len(date_values)})")
    codes.extend(check_dates(text))
    for stamp_match in re.finditer(r"DT(?:START|END)(?:;[^:]*)?:(\d{8})T\d{6}", text):
        stamp = stamp_match.group(1)
        if _iso_date(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:8])) is None:
            codes.append(f"MALFORMED_INPUT:IMPOSSIBLE_DATE({stamp})")
    start = re.search(r"DTSTART(?:;[^:]*)?:(\d{8})T(\d{6})", text)
    end = re.search(r"DTEND(?:;[^:]*)?:(\d{8})T(\d{6})", text)
    if start and end:
        start_stamp = start.group(1) + start.group(2)
        end_stamp = end.group(1) + end.group(2)
        if end_stamp < start_stamp:
            codes.append("MALFORMED_INPUT:END_BEFORE_START")
        try:
            datetime.strptime(start_stamp, "%Y%m%d%H%M%S")
            datetime.strptime(end_stamp, "%Y%m%d%H%M%S")
        except ValueError:
            codes.append("MALFORMED_INPUT:IMPOSSIBLE_DATETIME")
    tzid = re.search(r"TZID=[A-Za-z_]+/([A-Za-z_]+)", text)
    if tzid:
        named = re.search(r"(?i)\b(?:London|UTC|GMT|New York|Tokyo|Delhi)\b", text)
        if named and named.group(0).casefold() not in tzid.group(1).casefold():
            codes.append(
                f"CONFLICTING_VALUES:TIMEZONE_CONTRADICTION"
                f"(TZID={tzid.group(1)},text={named.group(0)})"
            )
    return codes, {"speaker_fields": recovered}


def inspect_structure(suffix: str, text: str, rows: Iterable[Iterable[str]] = ()) -> tuple[list[str], dict]:
    """Dispatch by file shape; all checks are generic and fail closed."""
    stripped = text.lstrip()
    looks_like_json = stripped.startswith("{") or (
        stripped.startswith("[") and not re.match(r"\[\d{1,2}:\d{2}", stripped)
    )
    transcript_like = (
        "speaker" in text.casefold()
        or "DTSTART" in text
        or re.search(r"\[\d{1,2}:\d{2}", text)
    )
    if suffix == ".json" or (looks_like_json and not transcript_like):
        return check_json(text)
    if suffix == ".csv":
        return check_csv(text)
    if transcript_like:
        return check_transcript(text)
    return check_dates(text), {}
