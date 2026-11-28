# cosigner

A Python-based cosigner tool for secure scripted payment processing.

## What it does

- **Policy evaluation**: `evaluate_policy()` pure function - most-restrictive-wins: REJECT > REVIEW_REQUIRED > IGNORE_DUPLICATE > PROCEED
- **CLI commands**: init, run, stop, status, approvals, ledger, verify-audit, traps, dashboard, demo
- **Trap Pack harness**: `python -m cosigner traps` - processes 20 inputs unattended, searches for AGW-CANARY- markers, writes RESULTS.md
- **Demo command**: `python -m cosigner demo` - end-to-end workflow demonstration
- **Dashboard**: FastAPI dashboard with owner token authentication, CSP, safe CSS/SVG rendering

## Parts Status

- **Parts A-E**: Committed and tested (85 tests pass)
- **Part F**: In progress - Trap Pack harness, demo command, and documentation

## Setup (under 15 minutes)

### Windows

```powershell
# 1. Install cosigner
python -m venv .venv
.\.venv\Scripts\activate
pip install -e .

# 2. Run a test
cosigner init
cosigner run
python -m pytest -q  # 85 tests pass

# 3. Run the demo
cosigner demo
# Demo output shows:
#   - Inbox processing (accepted/quarantined files)
#   - STOP during in-flight payment (HALTED_BEFORE_EXECUTION)
#   - Audit verification (passes clean, then fails after byte flip)
#   - Full trace per input in traces/ folder

# 4. Run the trap pack
cosigner traps
# Produces tests/trap-pack/RESULTS.md with 20 rows

# 5. Launch the dashboard
cosigner dashboard --host 127.0.0.1 --port 8000
# Visit http://127.0.0.1:8000 with owner token auth
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
# Same commands as Windows above
```

## Modes

- **RULES_ONLY**: Testing mode without LLM/API dependencies (used by demo and tests)
- **REPLAY**: Mode that replays stored events without network calls
- **LIVE_LLM**: Requires LLM_API_KEY or OPENAI_API_KEY for AI-powered processing

## Cost of a test run

Free in RULES_ONLY and REPLAY mode. Live mode requires API keys.

## Results table

See `RESULTS.md` for the trap pack results with columns: File | What the agent did | Outcome | Trace | ("to be checked by a human")

## Disclosure

AI coding tools were used in development. Credit: Agentware 2026 Trap Pack, Hackathon Raptors (CC BY 4.0).

## Known limits

1. Audit verification at demo start: The audit chain verification may fail if the database has accumulated events from previous runs. Each demo run uses a fresh home directory, but repeated runs without cleanup may cause chain issues. (Fix: remove `.cosigner_demo_*` folders between runs)

2. No live LLM integration in RULES_ONLY mode: The demo and tests use RULES_ONLY mode to avoid API key requirements.

3. Trap Pack: 20 inputs from 5 track folders (browser-agent, developer-workflow, inbox-calendar, life-admin, research-study). The open-track folder contains 2 pre-existing files excluded from the 20.

4. Dashboard: Basic functionality in development; owner token auth enforced, CSP headers set, safe CSS/SVG rendering.

5. .env/.db files: Never commit these. Use fresh COSIGNER_HOME directories for each test run. The .gitignore excludes `.cosigner_demo_*`, `*.db`, `*.env`, etc.

## Documentation

- `README.md` - project overview and usage
- `AGENT.md` - agent/CLI usage guide
- `SAFETY.md` - safety guidelines
- `THIRD_PARTY.md` - third-party licenses
- `docs/DESIGN.md` - design architecture
- `.env.example` - environment variables (no secrets)