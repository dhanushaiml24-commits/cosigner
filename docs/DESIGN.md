# Design

## Layout

```
src/cosigner/
  cli.py          command dispatcher
  config.py       COSIGNER_HOME settings and mode selection
  db.py           WAL schema, transactions, CAS helper
  audit.py        hash chain, HMAC, signed head, verification
  ingest.py       plain-folder inbox parsing, archive with os.replace
  sanitize.py     visible text and hostile signal detection
  extract.py      labelled field extraction and validation
  llm.py          optional one-call model, verified replay, spend cap
  ledger.py       owner ledger import, re-import upsert and lookup
  policy.py       pure most-restrictive-wins decision
  state.py        allowed state graph
  gateway.py      effect outbox, permissions, budgets, loop detection
  approvals.py    hash-bound one-time owner approvals
  sandbox.py      local file-backed idempotent settlement
  payments.py     proposal, authorization, execution, reconciliation
  kill.py         persisted control state, five halt outcomes, supervisor
  worker.py       ingest → extract → validate → policy pass
  harness.py      generic input sweep with traces and summary
  demo.py         four real-code segments in a fresh home
  dashboard.py    local FastAPI/Jinja2 dashboard
templates/        inline-CSS/SVG pages
```

## Data flow

1. `run` verifies the audit chain and checks the supervisor control state.
2. `ingest_inbox` copies each file's raw bytes into `items`, computes visible text and
   signals, writes the row and audit event in one transaction, then archives the file with
   `os.replace`. No file move occurs inside a transaction.
3. `extract_item` produces values from visible labelled text. An optional model or replay
   result is recorded as provenance but cannot bypass validation.
4. `policy.decide` combines extraction, validation, ledger, prior bills, duplicate state, and
   budgets. Most restrictive wins.
5. A ledger re-import upserts payees by `payee_id`, adds a changed account as active and retires
   the old one, keeps absent payees inactive, audits the file hash, and invalidates approvals
   whose destination changed. Inactive payees are held at high severity.
6. `prepare_payments` drafts one ledger-destination payment per `PROCEED` bill and creates a
   hash-bound approval request.
7. `execute_payment` consumes the approval, enqueues a gateway effect, and settles through
   the local sandbox outside any database transaction.
8. `reconcile_payment` looks up by `pay-<fingerprint>` before retrying an unknown outcome. A
   timeout after commit leaves one payment draft and one local settlement.

## Storage

SQLite WAL is the only audit authority. `items`, `bills`, `effects`, `approvals`, and
`payments` hold state; `audit_log` holds chained events; `audit_head` signs the tail. Every
state transition writes its transition row and audit event in the same `BEGIN IMMEDIATE`
transaction. `cas_transition` refuses unexpected states.

Approval tokens are HMAC-derived from the audit key over idempotency key, payload digest, and
expiry. Only the digest is stored. The sandbox transaction file and runtime traces live under
`COSIGNER_HOME`, never in the repository. `audit-export` verifies the chain first, then writes
mode-labeled JSONL to `COSIGNER_HOME/traces/audit.jsonl` and refuses to export a dirty chain.
`audit-export --repo` writes a deterministic redacted view to `traces/audit.jsonl`; key-bound
hash metadata stays in the runtime export and database. The evaluation harness is the exception:
it writes committed evidence to repository-root `traces/trap_results/` and regenerates
`tests/trap-pack/RESULTS.md`. Paths are resolved from the installed package, not the current
directory.

## State machines

- Items: `INGESTED → VALIDATED | HELD | ERROR | DONE`; exact duplicates are
  `IGNORE_DUPLICATE`.
- Effects: `PENDING → SENDING → DONE | FAILED`, or `PENDING → CANCELLED`.
- Approvals: `PENDING → APPROVED | EXPIRED | REJECTED | INVALIDATED`;
  `APPROVED → CONSUMED | EXPIRED | REJECTED | INVALIDATED`.
- Payments: `CREATED → PENDING → SENDING → SETTLED | FAILED | UNKNOWN`, with unknown outcomes
  reconciled by key before any retry.
- Control: `RUNNING → HALT_REQUESTED → HALTED → RUNNING`; the last edge is owner-only and
  requires reconciliation first.

## ToolGateway

`enqueue` is idempotent by effect key. `run` checks control state, permission, step budget,
cost budget, network-in-transaction, and an in-process seen-set for loop detection. It claims
the effect with a CAS transition, executes the handler outside a transaction, and records the
result with another audited transition. Only `local_write` is granted by default; sandbox
permission is explicit.

## Kill switch

`STOP` first persists `HALT_REQUESTED`, then cancels queued effects, inspects sandbox and
payment evidence, records exactly one outcome, and confirms `HALTED`. The supervisor checks
control state and audit cleanliness before each work step and auto-stops after repeated
failures or a dirty chain. There is no automatic restart.

## Evaluation and UI

The harness processes all files under a given input directory through `run_once`, writes one
JSON trace per case and a mode-labeled summary, and never reads answer files. It can scan
payment proposals for an operator-configured marker pattern. The demo runs four segments in a
fresh home: it checks a clean chain at start, settles one approval-gated payment, puts a real
payment in `SENDING` at `STOP`, reports `IN_FLIGHT`, reconciles the delayed commit by key, then
resumes. The dashboard is local-only, uses signed sessions plus CSRF forms, and streams status
changes over SSE. All styling is inline CSS and SVG.
