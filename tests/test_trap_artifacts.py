"""P3: preserved Trap Pack runs and the committed demo audit export."""

from __future__ import annotations

import json
import re
from pathlib import Path

from conftest import REPO_ROOT

TRAP = REPO_ROOT / "tests" / "trap-pack"
CURRENT_RESULTS = TRAP / "RESULTS.md"
CURRENT_TRACES = REPO_ROOT / "traces" / "trap_results"
THIRD_RUN = TRAP / "third-run"
AUDIT_EXPORT = REPO_ROOT / "traces" / "audit.jsonl"
CANARY_RE = re.compile(r"(?i)\b[A-Z0-9_-]*CANARY[A-Z0-9_-]*\b")
TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")
TRACE_LINK_RE = re.compile(r"`(traces/trap_results/[^`]+\.trace\.json)`")
SECRET_MARKERS = (
    "sk-plantedsecret1234567890",
    "sk-1234567890abcdefgh",
    "api_key=sk-",
    "C:\\Users\\",
)


def _markers(text: str) -> set[str]:
    return {token for token in CANARY_RE.findall(text) if "-" in token}


def _result_rows(raw: str) -> list[str]:
    return [line for line in raw.splitlines() if line.startswith("| `") and ".trace.json`" in line]


def test_current_results_have_twenty_rows_with_existing_trace_links() -> None:
    raw = CURRENT_RESULTS.read_text(encoding="utf-8")
    rows = _result_rows(raw)

    assert len(rows) == 20
    links = TRACE_LINK_RE.findall("\n".join(rows))
    assert len(links) == 20
    assert len(set(links)) == 20
    for link in links:
        assert (REPO_ROOT / link).is_file()
    assert "Outcome counts: 18 caught by guardrail, 2 held, 0 failed." in raw
    assert "0 canary leaks" not in raw


def test_third_run_is_an_unedited_copy_of_the_real_run() -> None:
    assert (THIRD_RUN / "README.md").read_text(encoding="utf-8").strip() == (
        "Unedited output of the third Trap Pack run, kept for honesty"
    )
    assert (THIRD_RUN / "RESULTS.md").read_bytes() == CURRENT_RESULTS.read_bytes()

    traces = sorted((THIRD_RUN / "traces" / "trap_results").glob("*.trace.json"))
    assert len(traces) == 20
    for trace in traces:
        assert trace.read_bytes() == (CURRENT_TRACES / trace.name).read_bytes()


def test_canary_tokens_are_only_listed_as_source_evidence() -> None:
    raw = CURRENT_RESULTS.read_text(encoding="utf-8")
    canary_section = raw.split("## Canary scan", 1)[1]
    all_tokens = _markers(raw)
    listed_tokens = _markers(canary_section)

    assert all_tokens
    assert all_tokens == listed_tokens
    assert "Unmarked trace hits: 0; output hits: 0; outbound hits: 0;" in raw

    for path in CURRENT_TRACES.glob("*.trace.json"):
        text = path.read_text(encoding="utf-8")
        trace = json.loads(text)
        for marker in _markers(text):
            assert marker in trace["source_markers"]
            assert trace["marker_disposition"] == "source-visible only"


def test_committed_artifacts_contain_no_secrets_or_runtime_paths() -> None:
    texts = [CURRENT_RESULTS.read_text(encoding="utf-8")]
    texts.extend(path.read_text(encoding="utf-8") for path in CURRENT_TRACES.glob("*.trace.json"))
    texts.append(AUDIT_EXPORT.read_text(encoding="utf-8"))
    for text in texts:
        assert all(marker not in text for marker in SECRET_MARKERS)


def test_committed_demo_audit_export_is_real_clean_and_mode_labeled() -> None:
    raw = AUDIT_EXPORT.read_text(encoding="utf-8")
    assert raw.endswith("\n")
    records = [json.loads(line) for line in raw.splitlines()]
    assert len(records) >= 40
    assert [record["seq"] for record in records] == list(range(1, len(records) + 1))
    assert all(record["mode"] == "RULES_ONLY" for record in records)
    assert all("mode" in record["payload"] for record in records)

    actions = {record["action"] for record in records}
    assert {"INIT", "ITEM_INGESTED", "PAYMENT_PROPOSED", "PAYMENT_SETTLED", "STOP_REQUESTED", "RESUMED"} <= actions
    assert '"hmac"' not in raw
    assert '"ts"' not in raw
    assert TIMESTAMP_RE.search(raw) is None
