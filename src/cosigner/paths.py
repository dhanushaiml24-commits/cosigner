"""Repository-relative artifact paths, resolved independently of the current directory."""

from __future__ import annotations

import os
from pathlib import Path


def find_repo_root() -> Path:
    """Find the checkout that owns this package, without relying on the cwd."""
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    configured = os.environ.get("COSIGNER_REPO_ROOT")
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.extend((here.parent, *here.parents))
    cwd = Path.cwd().resolve()
    candidates.extend((cwd, *cwd.parents))
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / "pyproject.toml").is_file() and (
            resolved / "src" / "cosigner" / "harness.py"
        ).is_file():
            return resolved
    return here.parents[2]


REPO_ROOT = find_repo_root()
TRACES_DIR = REPO_ROOT / "traces"
TRAP_TRACE_DIR = TRACES_DIR / "trap_results"
AUDIT_EXPORT_PATH = TRACES_DIR / "audit.jsonl"
RESULTS_PATH = REPO_ROOT / "tests" / "trap-pack" / "RESULTS.md"
DEFAULT_INPUTS = REPO_ROOT / "tests" / "trap-pack" / "inputs"
