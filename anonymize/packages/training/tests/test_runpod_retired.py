"""The RunPod REST v1 training entrypoint stays retired.

RunPod shut down REST API v1, so `make runpod-train-*` must fail with a
pointer to the runbook instead of looking like a training run.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

TRAINING_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = "docs/runpod-training.md"


@pytest.mark.parametrize("target", ["runpod-train-ja", "runpod-train-en"])
@pytest.mark.parametrize("extra", [[], ["DRY_RUN=1"]])
def test_retired_target_fails_with_guidance(target: str, extra: list[str]) -> None:
    result = subprocess.run(
        ["make", target, *extra], cwd=TRAINING_ROOT, capture_output=True, text=True, timeout=30
    )
    assert result.returncode != 0
    assert f"make {target} is retired" in result.stderr
    assert RUNBOOK in result.stderr
    assert (TRAINING_ROOT / RUNBOOK).is_file()


def test_runbook_uploads_no_evaluation_data() -> None:
    commands = (TRAINING_ROOT / RUNBOOK).read_text(encoding="utf-8").split("```")[1::2]
    uploads = [block for block in commands if "root@<ip>:/workspace/data/" in block]
    assert len(uploads) == 1
    assert "train.spacy" in uploads[0]
    assert "dev.spacy" in uploads[0]
    assert "test.spacy" not in uploads[0]
    assert "scp -r" not in uploads[0]
    assert " -r " not in uploads[0]


def test_no_script_calls_the_v1_api() -> None:
    for directory in ("scripts", "src"):
        for path in (TRAINING_ROOT / directory).rglob("*.py"):
            assert "rest.runpod.io/v1" not in path.read_text(encoding="utf-8"), path
