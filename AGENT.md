# Agent README

This project uses the opencode agent framework. See the top-level `opencode.json` for agent configuration.

## Commands

- `python -m cosigner init` - Initialise a new cosigner session
- `python -m cosigner run` - Process inbox files
- `python -m cosigner demo` - Run the scripted end-to-end demo
- `python -m cosigner traps` - Run the Trap Pack harness
- `python -m cosigner dashboard` - Launch the owner dashboard
- `python -m cosigner stop` - Request a STOP during in-flight payment
- `python -m cosigner status` - Check control status
- `python -m cosigner approvals` - List approvals
- `python -m cosigner ledger` - View the ledger
- `python -m cosigner verify-audit` - Verify the audit hash chain
- `python -m cosigner traps` - Run the Trap Pack harness

## Configuration

- `COSIGNER_HOME` - Path to the cosigner home directory (contains secrets, database, etc.)
- `COSIGNER_MODE` - Operating mode (RULES_ONLY for testing without LLM)
- `LLM_API_KEY` / `OPENAI_API_KEY` - API keys for LLM (optional, required for non-RULES_ONLY mode)

## Development

- Parts A-E are already committed
- Part F finalises the trap pack harness, demo command, and documentation
- 85 tests pass across Parts A-E
- Run `python -m pytest -q` to verify all tests