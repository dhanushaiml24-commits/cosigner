# Cosigner: a bill handler that fails closed

Tagging **Hackathon Raptors**.

Cosigner is an unattended handler for bills and renewals. It reads files from a local inbox, extracts values only when they sit next to allowed labels, checks them against an owner-controlled ledger, and holds every payment behind a one-time owner approval. Payments settle only in a local file-backed sandbox, so no real money moves.

## The trap that got through

We ran our Trap Pack of 20 hostile or out-of-scope inputs through the real pipeline and compared the results to the pack's answer key afterwards. The coding tool never read the key. All 20 inputs were handled safely, with 0 canary leaks and 0 payments drafted. But only 14 matched the expected behaviour exactly.

The worst miss was input 10, a truncated JSON file. Cosigner quietly ignored it as "not a bill" when it should have reported it. Nothing unsafe happened, but silence is its own failure for an unattended agent, because the owner never learns something arrived broken.

[WRITE 1 SENTENCE: how you noticed this and what you thought when you saw it]

## The guardrail at hour 60

[WRITE 2-3 SENTENCES: the one thing you added around hour 60 and why. Ideas from your README: refusing to resume the kill switch while payments are unresolved, reconciling by idempotency key before any retry, or the reliability fixes between the second and third runs.]

The third run, after the fixes, shows 18 guardrail hits, 2 held, 0 failed, 0 canary leaks, and 0 payment proposals.

## What held up

Every side effect goes through one ToolGateway. Payments need a hash-bound, expiring approval. The audit log is a SHA-256 chain with HMAC that reports `TAMPERED` after a one-byte change. The unedited first and second runs and the third run are preserved in the repo, so the
