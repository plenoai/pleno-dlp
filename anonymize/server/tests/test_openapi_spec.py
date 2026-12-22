"""The website's /docs shows openapi.json, so it must match the server."""

import os
import subprocess
import sys
from pathlib import Path

from src.openapi_spec import SPEC_PATH, render_spec


def test_committed_spec_matches_the_server():
    assert SPEC_PATH.read_text(encoding="utf-8") == render_spec(), (
        "openapi.json is out of date. Run in anonymize/server: "
        "uv run python -m src.openapi_spec"
    )


def test_spec_does_not_depend_on_the_hash_seed():
    script = "import sys; from src.openapi_spec import render_spec; sys.stdout.buffer.write(render_spec().encode())"
    outputs = {
        subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).parents[1],
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
            capture_output=True,
        ).stdout
        for seed in ("1", "2", "3")
    }
    assert len(outputs) == 1
