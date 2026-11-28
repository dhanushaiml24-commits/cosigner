"""Extraction + validation stage for accepted ingest outcomes."""

from __future__ import annotations

import json
from dataclasses import dataclass

from ..audit import AuditLog
from ..config import Settings
from ..control import read_control
from ..db import Database
from ..ingest import HaltedError
from ..models import (
    ControlStatus,
    Extraction,
    ExtractionBundle,
    ExtractionMode,
    IngestOutcome,
    IngestResult,
    LLMUsage,
    ValidationResult,
    to_iso,
    utcnow,
)
from .llm import LiveLLMClient, LLMResult, parse_llm_extraction
from .replay import ReplayStore
from .rules import extract_rules
from ..validate import validate_extraction


@dataclass
class ExtractionCounts:
    validated: int = 0
    review_required: int = 0
    failed: int = 0


def _extraction_summary(bundle: ExtractionBundle) -> dict[str, object]:
    chosen = bundle.chosen
    return {
        "mode": bundle.mode.value,
        "degraded": bundle.degraded,
        "replay_fixture": bundle.replay_fixture,
        "rules_present": bundle.rules is not None,
        "llm_present": bundle.llm is not None,
        "chosen_present": chosen is not None,
        "amount_minor": (
            chosen.amount.amount_minor if chosen is not None and chosen.amount else None
        ),
        "currency": (
            chosen.amount.currency if chosen is not None and chosen.amount else None
        ),
        "due_date": (
            chosen.due_date.isoformat()
            if chosen is not None and chosen.due_date
            else None
        ),
        "document_kind": (
            chosen.document_kind.value if chosen is not None else None
        ),
        "signals": chosen.signals if chosen is not None else [],
        "llm_error": bundle.llm_error,
    }


def _validation_summary(validation: ValidationResult) -> dict[str, object]:
    return {
        "ok": validation.ok,
        "decision_hint": validation.decision_hint.value,
        "field_checks": [
            {"field": check.field, "ok": check.ok, "reason": check.reason}
            for check in validation.field_checks
        ],
        "conflicts": validation.conflicts,
        "disagreements": validation.disagreements,
        "hidden_content": validation.hidden_content,
        "unsafe_characters": validation.unsafe_characters,
    }


class ExtractionService:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        settings: Settings,
        *,
        run_id: str,
        mode: ExtractionMode,
    ):
        self.db = db
        self.audit = audit
        self.settings = settings
        self.run_id = run_id
        self.mode = mode
        self.replay = ReplayStore(settings)
        self.llm: LiveLLMClient | None = None

    def process(self, outcomes: list[IngestOutcome]) -> ExtractionCounts:
        counts = ExtractionCounts()
        for outcome in outcomes:
            if outcome.status != "ACCEPTED" or outcome.result is None:
                continue
            control = read_control(self.db)
            if control.status is not ControlStatus.RUNNING:
                raise HaltedError(
                    f"control is {control.status.value}; refusing to extract"
                )
            try:
                bundle = self.extract(outcome.result)
                self._record(outcome.work_item_id, outcome.result, bundle)
            except HaltedError:
                raise
            except Exception as exc:
                self._record_failure(outcome.work_item_id, outcome.result, exc)
                counts.failed += 1
                continue
            if bundle.validation.ok:
                counts.validated += 1
            else:
                counts.review_required += 1
        return counts

    def extract(self, ingest: IngestResult) -> ExtractionBundle:
        rules = extract_rules(ingest)
        llm: Extraction | None = None
        chosen: Extraction | None = None
        replay_fixture: str | None = None
        llm_error: str | None = None
        degraded = False

        if self.mode is ExtractionMode.RULES_ONLY:
            chosen = rules
        elif self.mode is ExtractionMode.REPLAY:
            try:
                hit = self.replay.lookup(ingest)
                if hit is None:
                    llm_error = "replay_miss"
                    degraded = True
                else:
                    llm = parse_llm_extraction(hit.payload, ingest.visible_text)
                    chosen = llm
                    replay_fixture = hit.fixture_id
            except Exception as exc:
                llm_error = f"replay_error:{type(exc).__name__}"
                degraded = True
                chosen = None
        elif self.mode is ExtractionMode.LIVE_LLM:
            try:
                if self.llm is None:
                    self.llm = LiveLLMClient(self.settings)
                result: LLMResult = self.llm.extract(ingest.visible_text)
                llm = result.extraction
                chosen = llm
                self._record_llm_usage(result)
            except Exception as exc:
                llm_error = f"llm_error:{type(exc).__name__}"
                degraded = True
                chosen = None

        validation = validate_extraction(
            ingest,
            rules,
            llm,
            chosen,
            self.mode,
            llm_error=llm_error,
        )
        return ExtractionBundle(
            rules=rules,
            llm=llm,
            chosen=chosen,
            validation=validation,
            mode=self.mode,
            degraded=degraded,
            replay_fixture=replay_fixture,
            llm_error=llm_error,
        )

    def _record_llm_usage(self, result: LLMResult) -> None:
        usage = LLMUsage(
            run_id=self.run_id,
            mode=self.mode,
            model=self.settings.llm_model,
            prompt_tokens=result.prompt_tokens,
            completion_tokens=result.completion_tokens,
            cost_micros=result.cost_micros,
        )
        with self.db.tx() as conn:
            conn.execute(
                "INSERT INTO llm_usage"
                " (run_id, mode, model, prompt_tokens, completion_tokens,"
                "  cost_micros, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    usage.run_id,
                    usage.mode.value,
                    usage.model,
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    usage.cost_micros,
                    to_iso(usage.created_at),
                ),
            )

    def _record(
        self,
        work_item_id: str,
        ingest: IngestResult,
        bundle: ExtractionBundle,
    ) -> None:
        state = "VALIDATED" if bundle.validation.ok else "REVIEW_REQUIRED"
        payload = {
            "ingest": ingest.model_dump(mode="json"),
            "rules": bundle.rules.model_dump(mode="json") if bundle.rules else None,
            "llm": bundle.llm.model_dump(mode="json") if bundle.llm else None,
            "chosen": bundle.chosen.model_dump(mode="json") if bundle.chosen else None,
            "validation": bundle.validation.model_dump(mode="json"),
            "mode": bundle.mode.value,
            "degraded": bundle.degraded,
            "replay_fixture": bundle.replay_fixture,
            "llm_error": bundle.llm_error,
        }
        now = to_iso(utcnow())
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE work_items SET state = ?, payload_json = ?, updated_at = ?"
                " WHERE id = ?",
                (state, json.dumps(payload, sort_keys=True), now, work_item_id),
            )
            self.audit.append(
                conn,
                run_id=self.run_id,
                event_type="extraction.completed",
                mode=self.mode,
                work_item_id=work_item_id,
                degraded=bundle.degraded,
                payload=_extraction_summary(bundle),
            )
            self.audit.append(
                conn,
                run_id=self.run_id,
                event_type="validation.completed",
                mode=self.mode,
                work_item_id=work_item_id,
                degraded=bundle.degraded,
                payload=_validation_summary(bundle.validation),
            )

    def _record_failure(
        self,
        work_item_id: str,
        ingest: IngestResult,
        exc: Exception,
    ) -> None:
        now = to_iso(utcnow())
        payload = {
            "ingest": ingest.model_dump(mode="json"),
            "error": type(exc).__name__,
        }
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE work_items SET state = 'FAILED', payload_json = ?,"
                " updated_at = ? WHERE id = ?",
                (json.dumps(payload, sort_keys=True), now, work_item_id),
            )
            self.audit.append(
                conn,
                run_id=self.run_id,
                event_type="extraction.failed",
                mode=self.mode,
                work_item_id=work_item_id,
                degraded=True,
                payload={"error": type(exc).__name__},
            )
