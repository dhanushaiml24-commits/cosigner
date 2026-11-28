# Cosigner

Cosigner is an unattended, fail-closed agent for bills and renewals. It reads files dropped
into an inbox folder, verifies facts against the visible raw text, checks an owner-controlled
ledger, and parks every payment behind a human approval gate. Payments only go to a local
sandbox. No API key is required.

Full setup, commands, results and known limits are documented as the rebuild progresses.

Mode: `RULES_ONLY` by default. Audit events and traces label the active mode
(`RULES_ONLY`, `REPLAY` or `LIVE_LLM`).

AI coding tools were used in the development of this project.
