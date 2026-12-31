"""Guard against setup-uv cache collisions across jobs.

Anonymize CI shares one setup step across parallel checks and uses a
dedicated cache suffix to avoid collisions with release workflows.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
CI_WORKFLOW = REPO_ROOT / ".github/workflows/anonymize-ci.yml"

# A step is `- uses: ...` at six-space indent; its attributes and any
# trailing comments are the following lines indented at least eight spaces.
# Capture that body so we can look for `cache-suffix` on this step only.
_SETUP_UV_STEP_RE = re.compile(
    r"^ {6}- uses: astral-sh/setup-uv@[^\n]*\n(?P<body>(?: {8,}[^\n]*\n)*)",
    re.MULTILINE,
)
_CACHE_SUFFIX_RE = re.compile(r"^ {8,}cache-suffix:[ \t]*(\S.*?)[ \t]*$", re.MULTILINE)


def _setup_uv_cache_suffixes() -> list[str | None]:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    suffixes: list[str | None] = []
    for match in _SETUP_UV_STEP_RE.finditer(text):
        found = _CACHE_SUFFIX_RE.findall(match.group("body"))
        assert len(found) <= 1, (
            f"a single setup-uv step declared cache-suffix more than once: {found!r}"
        )
        suffixes.append(found[0] if found else None)
    return suffixes


def test_every_setup_uv_step_has_a_unique_cache_suffix():
    suffixes = _setup_uv_cache_suffixes()
    assert suffixes == ["anonymize-ci"]
