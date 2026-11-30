# Cosigner rebuild progress

## Checklist

- [x] C0 Skeleton: pyproject.toml, src package, CLI shell, conftest, gitignore, progress files
- [x] C1 Database, models, audit: WAL schema, hash chain, CLI init/status/verify-audit, tamper tests
- [x] C2 Ingest and sanitize: inbox, parsers, archive, dedupe, visible text, hostile fixtures
- [x] C3 Rules extractor and validator: labels, Indian/Western amounts, ambiguity, validation
- [x] C4 Optional LLM and replay: schema, spend cap, verified replay fixtures, mode selection
- [x] C5 Ledger, policy and pipeline: owner ledger CSV, pure policy, run command, rule tests
- [x] C6 State, effects, gateway: CAS transitions, outbox, safe effects, ToolGateway
- [x] C7 Approvals, sandbox, payments: hash-bound approvals, local sandbox, idempotency, reconciliation
- [x] C8 Kill switch: STOP, halt outcomes, supervisor, automatic stops, in-flight tests
- [x] C9 Trap Pack harness: 20 inputs, real pipeline, traces, results, canary scan
- [x] C10 Demo: four segments in a fresh home using real code paths
- [x] C11 Dashboard: local FastAPI/Jinja2, sessions, CSRF, SSE, CSS/SVG only
- [x] C12 Docs and final checks: README, AGENT.md, SAFETY.md, THIRD_PARTY.md, design, fresh clone

NEXT: all checkpoints complete

## FINAL FIXES

- [x] T0 Preserve the first Trap Pack run unchanged
- [x] T1 Hostile scan before any no-bill shortcut
- [x] T2 Add IGNORED_NOT_A_BILL with audited NO_BILL_FIELDS and schema migration
- [x] T3 UTF-8/Windows-1252 decoding and broader amount parsing with encoding provenance
- [x] T4 Broader visible-label vocabulary and UNKNOWN_PAYEE details
- [x] T5 Arithmetic consistency checks with AMOUNT_MISMATCH
- [x] T6 Malformed structured input and conflicting-source reporting
- [x] T7 Redact secret-looking values everywhere
- [x] T8 Trap Pack run into the repo with RESULTS.md and canary/secret checks
- [x] T9 Ledger re-import upsert, inactive payees and approval invalidation
- [x] T10 Docs, demo, audit export and final checks
- [x] T11 Commit deterministic Trap Pack traces and redacted demo audit export

NEXT: all checkpoints complete

## NOTES

- Started from a clean rebuild: all previous application code was deleted intentionally.
- The 20 Trap Pack inputs under tests/trap-pack/inputs are never modified.
- Commands use Windows PowerShell; tests run with `.venv\Scripts\python.exe -m pytest -q`.
- No API key is required at any checkpoint.
- Prior checkpoint state: NEXT: all checkpoints complete (superseded by the WATCH + RELIABILITY plan).

## WATCH + RELIABILITY

- [x] P0 Preserve the current Trap Pack results in `tests/trap-pack/second-run/`
- [x] P1 Watch mode: unattended inbox supervision with safe approval handling
- [x] P2 General reliability fixes: arithmetic, structure, classification, hostile signals
- [x] P3 Re-run Trap Pack into the repo and refresh the demo audit export
- [x] P4 Previous-bill comparison in status and the approval view
- [ ] P5 Demo watcher segment, documentation and final checks

NEXT: P5 Demo watcher segment and final checks
