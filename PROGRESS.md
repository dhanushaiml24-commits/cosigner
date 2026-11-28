# Cosigner rebuild progress

## Checklist

- [x] C0 Skeleton: pyproject.toml, src package, CLI shell, conftest, gitignore, progress files
- [x] C1 Database, models, audit: WAL schema, hash chain, CLI init/status/verify-audit, tamper tests
- [x] C2 Ingest and sanitize: inbox, parsers, archive, dedupe, visible text, hostile fixtures
- [ ] C3 Rules extractor and validator: labels, Indian/Western amounts, ambiguity, validation
- [ ] C4 Optional LLM and replay: schema, spend cap, verified replay fixtures, mode selection
- [ ] C5 Ledger, policy and pipeline: owner ledger CSV, pure policy, run command, rule tests
- [ ] C6 State, effects, gateway: CAS transitions, outbox, safe effects, ToolGateway
- [ ] C7 Approvals, sandbox, payments: hash-bound approvals, local sandbox, idempotency, reconciliation
- [ ] C8 Kill switch: STOP, halt outcomes, supervisor, automatic stops, in-flight tests
- [ ] C9 Trap Pack harness: 20 inputs, real pipeline, traces, results, canary scan
- [ ] C10 Demo: four segments in a fresh home using real code paths
- [ ] C11 Dashboard: local FastAPI/Jinja2, sessions, CSRF, SSE, CSS/SVG only
- [ ] C12 Docs and final checks: README, AGENT.md, SAFETY.md, THIRD_PARTY.md, design, fresh clone

NEXT: C3 Rules extractor and validator

## NOTES

- Started from a clean rebuild: all previous application code was deleted intentionally.
- The 20 Trap Pack inputs under tests/trap-pack/inputs are never modified.
- Commands use Windows PowerShell; tests run with `.venv\Scripts\python.exe -m pytest -q`.
- No API key is required at any checkpoint.
