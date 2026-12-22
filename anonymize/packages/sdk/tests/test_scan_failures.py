"""Scan failure semantics: exit codes, categories and output stay deterministic.

The engine is stubbed, so no spaCy model or network is involved.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pleno_anonymize import Finding, PlenoAnonymizeError, _cli, scan_file, scan_paths

SECRET = "synthetic-secret-in-exception"


class _StubEngine:
    """Fails on "boom", reports one finding on "pii", else finds nothing."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error or RuntimeError(f"{SECRET}: boom")

    def analyze(self, text, *, language="ja", entities=None):
        if "boom" in text:
            raise self.error
        if "pii" in text:
            start = text.index("pii")
            return [Finding("PERSON", start, start + 3, 1.0, "pii")]
        return []


FILES = {
    "fail.txt": b"boom",
    "positive.txt": b"pii",
    "clean.txt": b"nothing",
    "binary.txt": b"\x00pii",
}


@pytest.fixture
def scan(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(_cli, "_make_engine", lambda _args: _StubEngine())

    def _run(names: list[str], *flags: str):
        for name in names:
            (tmp_path / name).write_bytes(FILES[name])
        rc = _cli.main(["--no-color", "scan", *flags, str(tmp_path)])
        captured = capsys.readouterr()
        return rc, captured.out, captured.err

    return _run


# names, (exit with --fail-on-findings, exit without),
# (scanned, skipped, failed, findings)
CASES = [
    pytest.param(["fail.txt"], (1, 1), (0, 1, 1, 0), id="all-failed"),
    pytest.param(
        ["fail.txt", "positive.txt"], (1, 1), (1, 1, 1, 1), id="error-and-positive"
    ),
    pytest.param(["fail.txt", "clean.txt"], (1, 1), (1, 1, 1, 0), id="error-and-clean"),
    pytest.param(["binary.txt"], (0, 0), (0, 1, 0, 0), id="binary-only"),
    pytest.param(
        ["binary.txt", "positive.txt"], (2, 0), (1, 1, 0, 1), id="binary-and-positive"
    ),
    pytest.param(["clean.txt"], (0, 0), (1, 0, 0, 0), id="clean"),
    pytest.param(["positive.txt"], (2, 0), (1, 0, 0, 1), id="positive"),
]


@pytest.mark.parametrize(("names", "exits", "counts"), CASES)
def test_json_output_and_exit_code(scan, names, exits, counts) -> None:
    rc, out, err = scan(names, "--json", "--fail-on-findings")
    data = json.loads(out)
    assert rc == exits[0]
    assert (
        data["scannedFiles"],
        data["skippedFiles"],
        data["failedFiles"],
        data["totalFindings"],
    ) == counts
    assert data["byEntity"] == ({"PERSON": counts[3]} if counts[3] else {})
    assert ("scan incomplete" in err) == (counts[2] > 0)
    assert SECRET not in out + err
    for file in data["files"]:
        name = Path(file["path"]).name
        expected = {
            "fail.txt": ("inference-error", "engine-failed"),
            "binary.txt": ("binary", None),
        }.get(name, (None, None))
        assert (file["skipped"], file["error"]) == expected

    rc, _, _ = scan(names, "--json")
    assert rc == exits[1]


@pytest.mark.parametrize(("names", "exits", "counts"), CASES)
def test_human_output_and_exit_code(scan, names, exits, counts) -> None:
    rc, out, err = scan(names, "--fail-on-findings")
    scanned, skipped, failed, findings = counts
    assert rc == exits[0]
    assert f"scanned {scanned} file(s), {findings} finding(s)" in out
    assert (f"skipped {skipped} file(s)" in out) == (skipped > 0)
    assert (f", {failed} failed" in out) == (failed > 0)
    assert ("PERSON" in out) == (findings > 0)
    assert ("fail.txt: inference-error: engine-failed (" in err) == (failed > 0)
    assert "binary.txt" not in out + err
    assert SECRET not in out + err


def test_missing_path_is_a_read_error(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(_cli, "_make_engine", lambda _args: _StubEngine())
    (tmp_path / "positive.txt").write_text("pii", encoding="utf-8")
    missing = tmp_path / "missing"

    rc = _cli.main(
        ["scan", "--json", "--fail-on-findings", str(tmp_path), str(missing)]
    )

    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["totalFindings"] == 1
    failed = [f for f in data["files"] if f["skipped"]]
    assert [(f["skipped"], f["error"]) for f in failed] == [("read-error", "not-found")]


def test_unlistable_directory_is_a_read_error(tmp_path: Path, monkeypatch) -> None:
    """Simulated so the test also holds when it runs as root."""
    locked = tmp_path / "locked"
    locked.mkdir()

    def _walk(root, *, onerror, followlinks):
        onerror(PermissionError(13, "denied", str(locked)))
        return iter(())

    monkeypatch.setattr("pleno_anonymize._scanner.os.walk", _walk)
    summary = scan_paths(_StubEngine(), [tmp_path])

    assert summary.failed_files == 1
    assert Path(summary.files[0].path).name == "locked"
    assert summary.files[0].skipped == "read-error"


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (FileNotFoundError(2, SECRET), "not-found"),
        (PermissionError(13, SECRET), "permission-denied"),
        (OSError(5, SECRET), "read-failed"),
    ],
)
def test_read_error_categories(tmp_path, monkeypatch, error, category) -> None:
    target = tmp_path / "a.txt"
    target.write_text("pii", encoding="utf-8")

    def _open(self, *args, **kwargs):
        raise error

    monkeypatch.setattr(Path, "open", _open)
    result = scan_file(_StubEngine(), target)
    assert (result.skipped, result.error) == ("read-error", category)
    assert result.failed


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (PlenoAnonymizeError(SECRET, status=401), "remote-auth-failed"),
        (PlenoAnonymizeError(SECRET, status=403), "remote-auth-failed"),
        (PlenoAnonymizeError(SECRET, status=429), "remote-rate-limited"),
        (PlenoAnonymizeError(SECRET, status=500, body=SECRET), "remote-failed"),
        (PlenoAnonymizeError(SECRET), "remote-failed"),
        (TimeoutError(SECRET), "remote-failed"),
        (ImportError(SECRET), "dependency-missing"),
        # An OSError from the engine is not a problem with the scanned file.
        (OSError(SECRET), "engine-failed"),
        (ValueError(SECRET), "engine-failed"),
    ],
)
def test_inference_error_categories(tmp_path, error, category) -> None:
    target = tmp_path / "a.txt"
    target.write_text("boom", encoding="utf-8")
    result = scan_file(_StubEngine(error), target)
    assert (result.skipped, result.error) == ("inference-error", category)
    assert result.failed
    assert SECRET not in json.dumps(result.to_dict())
    assert category in _cli._ERROR_HINTS
