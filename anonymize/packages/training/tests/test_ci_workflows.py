"""Guard against setup-uv cache collisions across jobs.

Anonymize CI shares one setup step across parallel checks and uses a
dedicated cache suffix to avoid collisions with release workflows.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
WORKFLOW_DIR = REPO_ROOT / ".github/workflows"

_USES_RE = re.compile(r"uses:\s*astral-sh/setup-uv@")
_CACHE_SUFFIX_RE = re.compile(r"cache-suffix:\s*(.+?)\s*$")


def _setup_uv_cache_suffixes(text: str) -> list[str | None]:
    """Return the cache-suffix (or None) of every setup-uv step in a workflow."""
    lines = text.splitlines()
    suffixes: list[str | None] = []
    for index, line in enumerate(lines):
        if not _USES_RE.search(line):
            continue
        step_indent = len(line) - len(line.lstrip())
        suffix: str | None = None
        for following in lines[index + 1 :]:
            stripped = following.strip()
            if not stripped:
                continue
            indent = len(following) - len(following.lstrip())
            # A line at or left of the step's dash starts the next step/block.
            if indent <= step_indent:
                break
            match = _CACHE_SUFFIX_RE.search(following)
            if match:
                suffix = match.group(1)
        suffixes.append(suffix)
    return suffixes


def test_no_parallel_setup_uv_cache_save_race():
    workflows_with_multiple = {}
    for workflow in sorted(WORKFLOW_DIR.glob("anonymize-*.yml")):
        suffixes = _setup_uv_cache_suffixes(workflow.read_text(encoding="utf-8"))
        if len(suffixes) <= 1:
            # A single setup-uv step cannot race itself.
            continue
        workflows_with_multiple[workflow.name] = suffixes

    assert workflows_with_multiple, (
        "expected at least one workflow with multiple setup-uv steps"
    )

    for name, suffixes in workflows_with_multiple.items():
        missing = [i for i, suffix in enumerate(suffixes) if not suffix]
        assert not missing, (
            f"{name}: setup-uv steps at positions {missing} lack a cache-suffix; "
            "parallel jobs will race to save the same cache key"
        )
        assert len(suffixes) == len(set(suffixes)), (
            f"{name}: duplicate setup-uv cache-suffix values {suffixes}; "
            "each parallel job needs a unique key to avoid the "
            "'Unable to reserve cache' warning"
        )


def test_ci_workflow_suffixes_are_distinct():
    suffixes = _setup_uv_cache_suffixes(
        (WORKFLOW_DIR / "anonymize-ci.yml").read_text(encoding="utf-8")
    )
    assert suffixes == ["anonymize-ci"]
