"""Verified, offline replay of recorded LLM extraction responses.

A replay fixture is usable only when both the input hash and the response hash
match.  Missing, expired, or tampered fixtures fail closed; they never silently
fall back to rules-only extraction.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import Settings
from ..models import IngestResult

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ReplayError(RuntimeError):
    pass


@dataclass(frozen=True)
class ReplayFixture:
    fixture_id: str
    input_sha256: str | None
    input_text_sha256: str | None
    response_file: str
    response_sha256: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class ReplayHit:
    fixture_id: str
    payload: dict[str, Any]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_time(value: str) -> datetime:
    normalized = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


class ReplayStore:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._fixtures: list[ReplayFixture] | None = None

    def _load(self) -> list[ReplayFixture]:
        if self._fixtures is not None:
            return self._fixtures
        path = self.settings.replay_index_path
        if not path.exists():
            raise ReplayError("replay index missing")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ReplayError("replay index is not valid JSON") from exc
        if not isinstance(data, dict):
            raise ReplayError("replay index must be an object")
        if data.get("version") != 1:
            raise ReplayError("unsupported replay index version")
        expires_at = data.get("expires_at")
        if expires_at is not None:
            if not isinstance(expires_at, str):
                raise ReplayError("replay expiry must be a string")
            try:
                if datetime.now(timezone.utc) > _parse_time(expires_at):
                    raise ReplayError("replay index expired")
            except ValueError as exc:
                raise ReplayError("replay expiry is not a valid timestamp") from exc

        raw_fixtures = data.get("fixtures")
        if not isinstance(raw_fixtures, list) or not raw_fixtures:
            raise ReplayError("replay index has no fixtures")

        base = self.settings.llm_fixture_dir.resolve()
        fixtures: list[ReplayFixture] = []
        seen_ids: set[str] = set()
        for raw in raw_fixtures:
            if not isinstance(raw, dict):
                raise ReplayError("replay fixture must be an object")
            fixture_id = raw.get("id")
            if not isinstance(fixture_id, str) or not fixture_id.strip():
                raise ReplayError("replay fixture id is missing")
            fixture_id = fixture_id.strip()
            if fixture_id in seen_ids:
                raise ReplayError("duplicate replay fixture id")
            seen_ids.add(fixture_id)

            input_sha256 = raw.get("input_sha256")
            input_text_sha256 = raw.get("input_text_sha256")
            for name, value in (
                ("input_sha256", input_sha256),
                ("input_text_sha256", input_text_sha256),
            ):
                if value is not None and (
                    not isinstance(value, str) or not _HEX64.fullmatch(value)
                ):
                    raise ReplayError(f"{name} must be 64 lowercase hex characters")
            if input_sha256 is None and input_text_sha256 is None:
                raise ReplayError("replay fixture needs an input hash")

            response_file = raw.get("response_file")
            if not isinstance(response_file, str) or not response_file.strip():
                raise ReplayError("replay response_file is missing")
            response_file = response_file.strip()
            relative = Path(response_file)
            if relative.is_absolute() or ".." in relative.parts:
                raise ReplayError("replay response_file must stay in the fixture directory")
            response_path = (base / relative).resolve()
            if not response_path.is_relative_to(base):
                raise ReplayError("replay response_file escapes the fixture directory")

            response_sha256 = raw.get("response_sha256")
            if not isinstance(response_sha256, str) or not _HEX64.fullmatch(
                response_sha256
            ):
                raise ReplayError("response_sha256 must be 64 lowercase hex characters")
            try:
                response_bytes = response_path.read_bytes()
            except OSError as exc:
                raise ReplayError("replay response is missing") from exc
            if hashlib.sha256(response_bytes).hexdigest() != response_sha256:
                raise ReplayError("replay response hash mismatch")
            try:
                payload = json.loads(response_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ReplayError("replay response is not valid JSON") from exc
            if not isinstance(payload, dict):
                raise ReplayError("replay response must be an object")

            fixtures.append(
                ReplayFixture(
                    fixture_id=fixture_id,
                    input_sha256=input_sha256,
                    input_text_sha256=input_text_sha256,
                    response_file=response_file,
                    response_sha256=response_sha256,
                    payload=payload,
                )
            )
        self._fixtures = fixtures
        return fixtures

    def lookup(self, ingest: IngestResult) -> ReplayHit | None:
        fixtures = self._load()
        text_hash = _sha256_text(ingest.visible_text)
        matches = [
            fixture
            for fixture in fixtures
            if (fixture.input_sha256 is not None and fixture.input_sha256 == ingest.sha256)
            or (
                fixture.input_text_sha256 is not None
                and fixture.input_text_sha256 == text_hash
            )
        ]
        if len(matches) > 1:
            raise ReplayError("replay index has multiple matches")
        if not matches:
            return None
        fixture = matches[0]
        return ReplayHit(fixture_id=fixture.fixture_id, payload=fixture.payload)
