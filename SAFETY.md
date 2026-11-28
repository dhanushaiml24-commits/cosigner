# Safety

## Important Safety Notes

- **Never read** `C:\Users\bharg\trap-answers`, `EXPECTED.md`, or `manifest.json` - these contain test answers and must not be accessed
- **Money values are integer minor units** - amounts are stored as minor units (e.g., £1.00 = 100 minor units), never as floating-point
- **RULES_ONLY mode** for testing - all testing should be done in RULES_ONLY mode to avoid external dependencies
- **Policy is a pure function** - most-restrictive-wins ordering: REJECT > REVIEW_REQUIRED > IGNORE_DUPLICATE > PROCEED
- **Policy is pure** - the evaluate_policy() function has no side effects

## Database Safety

- Do not track `.env` or `.db` files in version control
- Use fresh COSIGNER_HOME directories for each test run
- Database schema uses SCHEMA_VERSION 2 with migrations

## General Guidelines

- All money values must be integer minor units
- Policy evaluation is a pure function (no side effects)
- Audit chain verification uses HMAC for integrity
- The most-restrictive policy wins (REJECT > REVIEW_REQUIRED > IGNORE_DUPLICATE > PROCEED)