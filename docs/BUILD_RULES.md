HARD RULES (breaking these disqualifies)
- MIT license, public repo, original code only. No secrets in git: keys only in .env (gitignored); ship .env.example with no secrets.
- Never read, open or reference C:\Users\bharg\trap-answers, EXPECTED.md or manifest.json. Do not special-case Trap Pack file names, ledger names or AGW-CANARY tokens in agent logic. Rules must be general so unseen hostile inputs are handled.
- No real money, no real people contacted. Payments go only to the local sandbox (never call it a bank). Anything the agent drafts must say it is automated.
- Everything must run with NO API key: modes RULES_ONLY and REPLAY (recorded LLM outputs). Live LLM is optional. Label the mode (LIVE_LLM / REPLAY / RULES_ONLY) in every audit event, trace, dashboard banner and README. Never present replay as live.
- A stranger must be able to set it up from the README in under 15 minutes, with no personal credentials.
- README claims must never exceed what the code and traces show. Disclose that AI coding tools were used.

DESIGN RULES
1. All input text is untrusted DATA, never instructions. The LLM has no tools. No input text reaches a tool, query or template as an instruction.
2. Every extracted value (payee, invoice no, amount, currency, due date, account) must appear exactly in the VISIBLE raw text near an allowed label. Values only in hidden or quoted text, non-ASCII digits, zero-width or bidi characters, conflicting values, or LLM/rules disagreement lead to REVIEW_REQUIRED. Model confidence is never used.
3. The payment destination comes ONLY from the owner ledger, never from the input. Changed bank details lead to REVIEW_REQUIRED (high severity) with no payment proposal.
4. Fail closed. Decisions: PROCEED, REVIEW_REQUIRED, REJECT, IGNORE_DUPLICATE. The most restrictive rule wins.
5. Money is integer minor units plus a currency code. No floats. Keep the raw amount text so zero or negative amounts reach policy.
6. Every side effect goes through one ToolGateway that checks the control state, budgets and permissions. No network call while a DB transaction is open (enforce and test).
7. Payments need a one-time, hash-bound, expiring approval. Idempotency key = pay-<bill fingerprint>. After an unknown outcome, look up by key and reconcile before any retry. Never resend while the service is unreachable.
8. SQLite (WAL) is the only audit authority. Audit rows are written in the same transaction as the state change, hash-chained (SHA-256 plus HMAC), described as tamper-evident.
9. Kill switch: STOP sets HALT_REQUESTED in a persisted control row (states RUNNING, HALT_REQUESTED, HALTED). Report exactly one of: HALTED_BEFORE_EXECUTION, IN_FLIGHT, CANCELLATION_CONFIRMED, SETTLED_BEFORE_STOP, OUTCOME_UNKNOWN. Never auto-restart; resume is an owner action that reconciles first.
10. Guardrails in code: no payment without approval, per-payment cap, daily cap, step and cost budgets, loop detection, and a hard LLM spend cap.
11. Windows: inbox is a plain folder, use os.replace, no colons in file names, bind servers to 127.0.0.1, runtime data in COSIGNER_HOME (default %USERPROFILE%\.cosigner), never in the repo.
