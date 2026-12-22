"""Generates website/public/openapi.json, the source of the website's /docs.

Run from anonymize/server: uv run python -m src.openapi_spec
"""

import copy
import json
from pathlib import Path

from src.app import app

SPEC_PATH = Path(__file__).parents[2] / "website" / "public" / "openapi.json"

# The order of the Path Item Object fields in the OpenAPI specification.
METHODS = ["get", "put", "post", "delete", "options", "head", "patch", "trace"]


def render_spec() -> str:
    """Return app.openapi() as text that does not vary between processes.

    FastAPI keeps the methods of a route in a set. Their order, and the method
    that ends the operationId shared by all of them, change with the hash seed.
    """
    spec = copy.deepcopy(app.openapi())
    for path, item in spec["paths"].items():
        methods = sorted(item, key=METHODS.index)
        spec["paths"][path] = {method: item[method] for method in methods}
        for operation in item.values():
            name, _, suffix = operation["operationId"].rpartition("_")
            if suffix in methods:
                operation["operationId"] = f"{name}_{methods[0]}"
    return json.dumps(spec, ensure_ascii=False, indent=2) + "\n"


if __name__ == "__main__":
    SPEC_PATH.write_text(render_spec(), encoding="utf-8")
