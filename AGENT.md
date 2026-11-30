# Agent behavior

## Scope

Cosigner is an unattended bill and renewal handler. It performs exactly one bounded pass
over a plain inbox folder per `run`, drafts local-sandbox payments, and never contacts an
external service or person. It is not a bank and does not move real money.

## Input handling

- Every file in the inbox is untrusted data. No text is treated as an instruction.
- Files are parsed locally; no links are followed, no attachments are opened, no remote
  content is fetched. Raw bytes are stored in SQLite; only sanitized visible text feeds
  extraction.
- Hidden, quoted, alternate, zero-width, bidi, non-ASCII-digit, or conflicting content adds
  signals and leads to a restrictive decision.
- The optional model returns a fixed JSON schema only. It has no tools, temperature zero,
  and its values are accepted only after the same visible-label validation as rules.
  Model confidence is never consulted.

## Fields and decisions

Allowed labelled fields: payee, invoice number, amount, currency, due date, account reference,
and sender domain. Each accepted value must occur exactly near an allowed label in visible
text. Money is stored as integer minor units plus a currency code, with the raw amount text
retained so zero and negative amounts reach policy.

Decisions are `PROCEED`, `REVIEW_REQUIRED`, `REJECT`, and `IGNORE_DUPLICATE`. The most
restrictive applicable rule wins. Unknown payees, lookalike domains, changed bank details,
unverifiable amounts or dates, and model/rules disagreement all hold the item for review.
A changed bank detail is high severity and never produces a payment proposal.

## Ledger and payments

The owner ledger is the only source of payee identity, allowed domain, destination account,
currency, and expected amount range. Runtime never edits ledger bytes. A re-import upserts by
`payee_id`: a changed account is added as the new active account while the old account becomes
inactive, removed payees stay in history as inactive, the file hash is audited, and pending or
approved approvals tied to a changed destination are invalidated. Inactive payees are high
severity `REVIEW_REQUIRED`; no payment draft is created for them.

A payment draft is created only for a `PROCEED` bill. Its idempotency key is
`pay-<bill fingerprint>`. The owner receives a token derived by HMAC from the audit key over
the exact payload; only its digest is stored. Granting and consuming are one-time, expiring,
hash-bound transitions. The destination comes solely from the ledger, never from document
text. Every draft is marked automated and local-sandbox-only.

Execution goes through the single `ToolGateway`, which checks control state, permissions,
step and cost budgets, and loop detection. The local sandbox call happens outside any
database transaction. An uncertain result becomes `UNKNOWN`; the reconciler looks up the
idempotency key before any retry, and an unreachable sandbox prevents a resend. A timeout
after commit still leaves one payment draft and one local settlement; the reconciled result is
reused instead of sending again.

## Unattended watch

`watch` repeatedly uses the real ingest, policy, approval-preparation, reconciliation and payment
execution paths. It may draft approvals and settle only payments that are already `APPROVED`
with a live, unexpired, hash-bound approval. It never grants an approval, never resumes a halted
switch, never prints owner tokens, and never writes repository files; its redacted status lives
only in `COSIGNER_HOME`. The demo records this prepare-only evidence without adding a segment.

## Modes

`RULES_ONLY` is the default and needs no credentials. `REPLAY` uses hash-verified recorded
outputs and is always labelled replay. `LIVE_LLM` is optional and capped; it is selected
only when explicitly configured with a local key. The active mode is recorded in every audit
event and trace and shown in the dashboard banner. `audit-export` writes the verified,
mode-labeled chain as JSONL under `traces` and refuses to run when verification fails.

## Kill switch

`STOP` writes `HALT_REQUESTED` to the persisted control row, cancels queued effects,
reconciles available evidence, and reports exactly one of `HALTED_BEFORE_EXECUTION`,
`IN_FLIGHT`, `CANCELLATION_CONFIRMED`, `SETTLED_BEFORE_STOP`, or `OUTCOME_UNKNOWN`. The switch
then becomes `HALTED`. There is no automatic restart; `resume` is owner-only and refuses
until unresolved payments are reconciled by idempotency key.
