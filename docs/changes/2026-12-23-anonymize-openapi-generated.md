Owners: architect, qa

Generate `anonymize/website/public/openapi.json` from the server's `app.openapi()` with `uv run python -m src.openapi_spec`, and fail the server tests when the committed file differs. `/docs` now shows string length limits, patterns, the `engine` option, `/health`, and `/ready`, and no longer claims bearer authentication that the server does not implement (#1198). `/benchmark` no longer scrolls horizontally at 375 px (#1199).
