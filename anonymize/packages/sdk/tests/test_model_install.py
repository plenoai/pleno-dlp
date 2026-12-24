"""Model wheels reach the installer only after their digest is checked."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pleno_anonymize import _models


@pytest.fixture
def fake_wheel(tmp_path, monkeypatch):
    source = tmp_path / "pleno_anonymize_ja-9.9.9-py3-none-any.whl"
    source.write_bytes(b"synthetic wheel")
    installed: list[bytes] = []

    def run(command, check):
        assert check
        path = Path(command[-1])
        assert path.name == source.name
        installed.append(path.read_bytes())

    monkeypatch.setattr(_models, "_install_command", lambda path, quiet: ["pip", path])
    monkeypatch.setattr(_models.subprocess, "run", run)
    return source, installed


def test_verified_wheel_is_installed_from_a_local_file(fake_wheel, monkeypatch) -> None:
    source, installed = fake_wheel
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    monkeypatch.setitem(
        _models.MODEL_WHEELS,
        "pleno_anonymize_ja",
        _models.ModelWheel(source.as_uri(), digest),
    )
    _models.install("pleno_anonymize_ja")
    assert installed == [source.read_bytes()]


def test_mismatched_wheel_is_never_installed(fake_wheel, monkeypatch) -> None:
    source, installed = fake_wheel
    monkeypatch.setitem(
        _models.MODEL_WHEELS,
        "pleno_anonymize_ja",
        _models.ModelWheel(source.as_uri(), "0" * 64),
    )
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        _models.install("pleno_anonymize_ja")
    assert installed == []
