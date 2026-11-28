# Design Documentation

## Architecture

### Parts Overview

- **Part A**: Policy evaluation (`evaluate_policy()` pure function) - most-restrictive-wins: REJECT > REVIEW_REQUIRED > IGNORE_DUPLICATE > PROCEED
- **Part B**: CLI command structure with subcommands (init, run, demo, stop, status, approvals, ledger, verify-audit, traps, dashboard)
- **Part C**: Database schema (SCHEMA_VERSION 2) with migration support and initialization
- **Part D**: Payment sandbox (`sandbox/app.py`) with payment lifecycle management
- **Part E**: Audit logging with cryptographic hash chain verification
- **Part F**: Trap Pack harness, demo command, and complete documentation

### Key Design Decisions

1. **Policy as pure function**: `evaluate_policy()` has no side effects; policy is purely computational (most-restrictive-wins)

2. **Database schema versioned**: SCHEMA_VERSION 2 with explicit migration support; each table has `created_at TEXT NOT NULL`

3. **Audit trail as hash chain**: Each audit event includes `prev_hash`, `row_hash`, and `hmac` for integrity verification; any modification to an event breaks the chain

4. **RULES_ONLY mode**: Testing mode that avoids LLM/API dependencies; used by demo and tests

5. **Trap Pack inputs**: Processed recursively from `tests/trap-pack/inputs/`, producing `tests/trap-pack/RESULTS.md` with format `| Input | Status | AGW-CANARY- | (human check)`

6. **Idempotency keys**: Unique per payment attempt to prevent duplicate processing; uses hash of home + PID + command suffix

7. **Secret management**: Owner token stored in `secrets/owner-token.json`; audit key stored in `secrets/audit.key`; neither should be tracked in version control

8. **Fresh-clone test**: No `.env` or `.db` files should be tracked in git; each run uses a temporary home directory

### Data Flow

1. Inbox files are processed by the cosigner `run` command
2. Files are categorized and processed according to their type
3. Payment lifecycles are managed through the sandbox
4. STOP requests can halt control during in-flight payments
5. Audit events are logged with cryptographic hash chain
6. Trap Pack harness processes all inputs and generates RESULTS.md

### Security Design

- Owner token authentication for dashboard
- CSP and safe CSS/SVG rendering
- No LLM API keys stored in tracked files
- RULES_ONLY mode for testing without external dependencies