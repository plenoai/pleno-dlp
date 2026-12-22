"""The website's /docs shows openapi.json, so it must match the server."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.app as app_module
from src.openapi_spec import SPEC_PATH, render_spec

client = TestClient(app_module.app)
SPEC = json.loads(render_spec())


def _assert_declared(response, method: str, path: str) -> None:
    """The body has exactly the string fields of the declared schema."""
    declared = SPEC["paths"][path][method]["responses"][str(response.status_code)]
    ref = declared["content"]["application/json"]["schema"]["$ref"]
    schema = SPEC["components"]["schemas"][ref.split("/")[-1]]
    assert response.json().keys() == schema["properties"].keys()
    assert all(isinstance(value, str) for value in response.json().values())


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


def test_server_serves_the_committed_spec():
    assert client.get("/openapi.json").json() == SPEC


def test_operation_ids_are_unique_and_name_their_method():
    operations = [
        (method, operation["operationId"])
        for item in SPEC["paths"].values()
        for method, operation in item.items()
    ]
    assert len({operation_id for _, operation_id in operations}) == len(operations)
    for method, operation_id in operations:
        assert operation_id.endswith(f"_{method}")


def test_no_mojibake():
    assert "\ufffd" not in render_spec()


def test_ready_declares_its_503(monkeypatch):
    def fail():
        raise RuntimeError("no model")

    monkeypatch.setattr(app_module, "_init_presidio", fail)
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    _assert_declared(response, "get", "/ready")


@pytest.mark.parametrize("body", [{}, {"image": "!!!"}, {"image": "AAAA"}])
def test_redact_declares_its_400(body):
    response = client.post("/api/redact", json=body)
    assert response.status_code == 400
    _assert_declared(response, "post", "/api/redact")


def test_fill_color_schema_matches_the_validator():
    field = SPEC["components"]["schemas"]["RedactRequest"]["properties"]["fill_color"]
    array = next(option for option in field["anyOf"] if option["type"] == "array")
    low, high = array["items"]["minimum"], array["items"]["maximum"]
    size = array["minItems"]
    assert size == array["maxItems"]

    def status(fill_color):
        # Without text or image, a body that passes validation gets a 400.
        response = client.post("/api/redact", json={"fill_color": fill_color})
        return response.status_code

    for accepted in ([low] * size, [high] * size, None):
        assert status(accepted) == 400
    for rejected in ([low - 1] * size, [high + 1] * size, [low] * (size - 1)):
        assert status(rejected) == 422
    assert status([low] * (size + 1)) == 422
