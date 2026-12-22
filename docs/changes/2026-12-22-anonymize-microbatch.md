Owners: architect, qa

Add opt-in micro-batching for concurrent default-engine `/api/analyze` requests (`ANALYZE_BATCH_ENABLED=1`), bounded by documents, bytes, pending requests and a deadline. It stays off by default because the HTTP benchmark shows no clear gain on one CPU; see `anonymize/docs/microbatching.md`. Serialize Japanese tokenizer calls, which made concurrent requests fail with HTTP 500 (`Already borrowed`).
