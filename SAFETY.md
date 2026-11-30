# Safety and threat model

## Assets

- Owner ledger bytes and the derived destination accounts.
- The WAL audit chain, its HMAC key, and the signed head.
- One-time approval tokens and payment state.
- The operator's local machine and inbox.

## Boundaries

Document text is data. The model has no tools and cannot call a gateway. The only side-effect
path is `ToolGateway`; declared tools are local write, archive, and sandbox call. Sandbox
permission is not granted by default. Network-capable tools are refused while a database
transaction is open. The dashboard binds only to `127.0.0.1`, uses signed local sessions and
CSRF tokens, and must not be tunneled or reverse-proxied.

## Fail-closed rules

1. Missing, hidden, quoted, conflicting, or non-ASCII variants of a required value hold the
   item; they never trigger payment.
2. Destination comes only from the owner ledger. A changed bank detail is high-severity
   `REVIEW_REQUIRED` with no proposal. Re-import upserts by `payee_id`, retires old accounts,
   keeps removed payees inactive, and invalidates approvals whose destination changed;
   inactive payees are high-severity `REVIEW_REQUIRED`.
3. Most restrictive decision wins across extraction, validation, ledger, duplicate, and
   budget rules.
4. No payment without a granted, hash-bound, unexpired, unconsumed approval.
5. Per-payment cap, daily cap, step budget, cost budget, hard LLM spend cap, effect
   idempotency, and explicit loop detection bound all work.
6. An unknown payment outcome stays `UNKNOWN` until lookup by idempotency key resolves it.
   An unreachable sandbox prevents a resend. A timeout after commit leaves exactly one payment
   draft and one local settlement; reconciliation reuses that result.
7. A dirty audit chain stops the supervisor before work proceeds.
8. `STOP` persists before cancellation and reports exactly one terminal outcome. Resume is
   explicit and reconciles first.
9. The unattended watcher may prepare approvals and execute already-approved payments only. It
   cannot grant an approval, resume `STOP`, print an owner token, or write repository artifacts.

## Audit guarantees and limits

Audit rows and state rows commit together. Each row chains SHA-256 over canonical content and
carries an HMAC; the head sequence and hash are signed so tail truncation is detected. A one-byte
change to a chained payload makes `verify-audit` fail with `TAMPERED`. This is tamper-evident,
not immutable. An attacker with full write access to `COSIGNER_HOME` can delete the database or
key, but cannot silently alter chained rows or truncate the tail without detection on the next
verification. `audit-export` writes JSONL only after verification succeeds and labels every row
with the active mode.

Approval tokens are derived with the audit key and never stored; only their digests are.
Database access alone therefore cannot forge a token. The token is printed once by
`prepare-payments` and must not be committed or logged.

## Non-goals

- No real money, bank integration, or external payout rail.
- No real people are contacted and no email is sent.
- No OCR, attachment execution, image understanding, or remote browsing.
- No remote dashboard exposure, login, or multi-user authorization.
- No claim that the local sandbox is a financial institution.

## Residual risks

A stranger with local filesystem access can read runtime data; protect the machine account.
A live LLM can still produce wrong values; every value is revalidated against visible text,
but review may still be necessary. Replay fixtures are tied to a visible-text hash and are
never presented as live output. Dashboard sessions expire in memory on restart.
