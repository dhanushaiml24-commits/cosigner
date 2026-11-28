"""Unattended inbox worker.

Step 2 processes ingest only; later build steps extend ``run_once`` with
extraction, policy, effects and approvals.  Every run is labelled with its
extraction mode and refuses to start while the control row is halted.
"""

from __future__ import annotations

import uuid

from .audit import AuditLog
from .config import Settings
from .control import ControlService, read_control
from .db import Database
from .extract.service import ExtractionCounts, ExtractionService
from .ingest import HaltedError, scan_inbox
from .models import (
    ControlStatus,
    ExtractionMode,
    RunSummary,
    to_iso,
    utcnow,
)
from .policy import evaluate_policy


def run_once(
    settings: Settings,
    *,
    run_id: str | None = None,
    mode: ExtractionMode | None = None,
) -> RunSummary:
    settings.ensure_dirs()
    db = Database.from_settings(settings)
    db.initialize()
    audit = AuditLog.from_settings(settings, create_key=True)
    active_mode = mode or settings.mode
    run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"

    control = read_control(db)
    if control.status is not ControlStatus.RUNNING:
        with db.tx() as conn:
            audit.append(
                conn,
                run_id=run_id,
                event_type="run.refused_halted",
                mode=active_mode,
                payload={
                    "status": control.status.value,
                    "halt_outcome": (
                        control.halt_outcome.value if control.halt_outcome else None
                    ),
                },
            )
        return RunSummary(
            run_id=run_id,
            mode=active_mode,
            status="HALTED",
            note=f"control is {control.status.value}; no work was processed",
        )

    started = utcnow()
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO runs(id, mode, started_at, ended_at, status, note)"
            " VALUES (?, ?, ?, NULL, 'RUNNING', NULL)",
            (run_id, active_mode.value, to_iso(started)),
        )
        audit.append(
            conn,
            run_id=run_id,
            event_type="run.started",
            mode=active_mode,
            payload={
                "mode": active_mode.value,
                "mode_preference": settings.mode_preference,
            },
            ts=started,
        )

    service = ControlService(
        db, audit, mode=active_mode, run_id=run_id
    )
    service.heartbeat()

    status = "FINISHED"
    note: str | None = None
    outcomes = []
    counts = ExtractionCounts()
    try:
        outcomes = scan_inbox(
            db,
            audit,
            settings,
            run_id=run_id,
            mode=active_mode,
        )
        counts = ExtractionService(
            db,
            audit,
            settings,
            run_id=run_id,
            mode=active_mode,
        ).process(outcomes)
    except HaltedError as exc:
        status = "HALTED"
        note = str(exc)
    except Exception as exc:
        status = "FAILED"
        note = f"{type(exc).__name__}: {exc}"
    finally:
        service.heartbeat()
        ended = utcnow()
        accepted = sum(1 for item in outcomes if item.status == "ACCEPTED")
        duplicates = sum(1 for item in outcomes if item.status == "DUPLICATE")
        quarantined = sum(1 for item in outcomes if item.status == "QUARANTINED")
        with db.tx() as conn:
            conn.execute(
                "UPDATE runs SET ended_at = ?, status = ?, note = ? WHERE id = ?",
                (to_iso(ended), status, note, run_id),
            )
            audit.append(
                conn,
                run_id=run_id,
                event_type="run.finished",
                mode=active_mode,
                payload={
                    "status": status,
                    "accepted": accepted,
                    "duplicates": duplicates,
                    "quarantined": quarantined,
                    "validated": counts.validated,
                    "review_required": counts.review_required,
                    "failed": counts.failed,
                    "note": note,
                },
                ts=ended,
            )

    return RunSummary(
        run_id=run_id,
        mode=active_mode,
        status=status,
        accepted=sum(1 for item in outcomes if item.status == "ACCEPTED"),
        duplicates=sum(1 for item in outcomes if item.status == "DUPLICATE"),
        quarantined=sum(1 for item in outcomes if item.status == "QUARANTINED"),
        validated=counts.validated,
        review_required=counts.review_required,
        failed=counts.failed,
        outcomes=outcomes,
        note=note,
    )