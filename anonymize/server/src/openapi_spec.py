"""Generates website/public/openapi.json, the source of the website's /docs.

Run from anonymize/server: uv run python -m src.openapi_spec
"""

import json
from pathlib import Path

from src.app import app

SPEC_PATH = Path(__file__).parents[2] / "website" / "public" / "openapi.json"


def render_spec() -> str:
    return json.dumps(app.openapi(), ensure_ascii=False, indent=2) + "\n"


if __name__ == "__main__":
    SPEC_PATH.write_text(render_spec(), encoding="utf-8")
