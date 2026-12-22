# Micro-batching `/api/analyze`

`server/src/microbatch.py` lets concurrent default-engine requests share one
spaCy `nlp.pipe` call. It is **off by default**: the measurements below show a
gain for short documents on several CPUs, but not on the one-CPU machine in
`fly.toml`, where p95 latency got worse for some loads.

## Behaviour

Only the NLP step is shared. Recognizers, entity filters, context enhancement
and overlap handling run per request through
`AnalyzerEngine.analyze(..., nlp_artifacts=...)`.

- There is no batching window. A request that finds the worker idle starts at
  once; a batch forms from requests that arrived while the previous one ran.
- A batch holds one language. Entity filters may differ within it.
- Text above `MAX_DOC_BYTES`, requests that arrive before the models are
  loaded, `/api/redact`, the LLM proxies and the other engines keep the
  unbatched path.
- If a batch fails, each document is retried alone, so only the bad one fails.
  The log records the error type and document count, never the message or text.
- A full queue or a shutdown returns 503, a missed deadline 504. Neither is
  ever reported as an empty finding list.
- A cancelled or expired request leaves the queue immediately. A batch that is
  already running finishes, because a spaCy call cannot be interrupted.
  Finished results go to the same 256-entry cache as unbatched ones.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ANALYZE_BATCH_ENABLED` | `0` | `1` enables batching |
| `ANALYZE_BATCH_MAX_DOCS` | `8` | Documents per batch |
| `ANALYZE_BATCH_MAX_BYTES` | `16384` | UTF-8 bytes per batch |
| `ANALYZE_BATCH_MAX_DOC_BYTES` | `4096` | Longer documents are not batched |
| `ANALYZE_BATCH_MAX_PENDING` | `64` | Queued and running requests before 503 |
| `ANALYZE_BATCH_DEADLINE_MS` | `10000` | Queue plus processing time before 504 |

An invalid value stops the server at startup.

## Measurements

`server/scripts/bench_microbatch.py` over HTTP, 2026-12-22, JA model 0.2.0 from
this repository, unique synthetic documents, 4 rounds with alternating mode
order. "short" averages about 160 bytes and "long" about 9 KB; "mixed" is
1 long document in 20. Throughput is the median of the rounds, latency is
pooled over them. The host was shared, so treat small differences as noise.

All 7,920 compared response pairs (status and body) were identical.

### 1 CPU

| load | clients | mode | docs/s | p50 ms | p95 ms |
|---|---|---|---|---|---|
| short | 1 | unbatched | 50.7 | 17.9 | 98.9 |
| short | 1 | batched | 51.7 | 17.9 | 51.5 |
| short | 8 | unbatched | 60.0 | 115.2 | 214.9 |
| short | 8 | batched | 64.1 | 104.3 | 227.5 |
| short | 32 | unbatched | 65.1 | 393.3 | 854.6 |
| short | 32 | batched | 69.4 | 396.5 | 726.0 |
| long | 1 | unbatched | 2.0 | 494.1 | 1360.1 |
| long | 1 | batched | 1.8 | 488.4 | 1077.8 |
| long | 8 | unbatched | 2.5 | 3032.8 | 4220.0 |
| long | 8 | batched | 2.0 | 3951.6 | 7662.7 |
| long | 32 | unbatched | 2.1 | 8684.0 | 15596.8 |
| long | 32 | batched | 2.1 | 9859.0 | 18331.4 |
| mixed | 1 | unbatched | 22.3 | 17.7 | 302.1 |
| mixed | 1 | batched | 22.2 | 17.5 | 326.6 |
| mixed | 8 | unbatched | 26.1 | 169.7 | 788.6 |
| mixed | 8 | batched | 27.5 | 185.7 | 908.2 |
| mixed | 32 | unbatched | 23.3 | 958.5 | 2728.0 |
| mixed | 32 | batched | 24.7 | 931.4 | 3175.9 |

- Peak RSS, unbatched: 1853 MB
- Peak RSS, batched: 1787 MB

### 8 CPUs

| load | clients | mode | docs/s | p50 ms | p95 ms |
|---|---|---|---|---|---|
| short | 1 | unbatched | 51.7 | 17.9 | 37.2 |
| short | 1 | batched | 56.4 | 16.8 | 28.0 |
| short | 8 | unbatched | 62.4 | 119.3 | 198.1 |
| short | 8 | batched | 90.3 | 83.0 | 162.1 |
| short | 32 | unbatched | 54.7 | 484.9 | 970.7 |
| short | 32 | batched | 102.8 | 300.5 | 397.0 |
| long | 1 | unbatched | 2.2 | 440.7 | 642.3 |
| long | 1 | batched | 2.6 | 391.5 | 568.9 |
| long | 8 | unbatched | 3.8 | 1870.2 | 2868.9 |
| long | 8 | batched | 4.1 | 1769.2 | 2625.7 |
| long | 32 | unbatched | 3.3 | 6604.7 | 9761.8 |
| long | 32 | batched | 3.1 | 7602.4 | 11609.9 |
| mixed | 1 | unbatched | 26.0 | 16.6 | 290.3 |
| mixed | 1 | batched | 22.2 | 19.0 | 328.4 |
| mixed | 8 | unbatched | 42.6 | 109.7 | 601.0 |
| mixed | 8 | batched | 37.9 | 130.1 | 543.8 |
| mixed | 32 | unbatched | 32.7 | 568.8 | 2142.0 |
| mixed | 32 | batched | 39.5 | 566.5 | 1726.9 |

- Peak RSS, unbatched: 1885 MB
- Peak RSS, batched: 1821 MB

On one core, `nlp.pipe` cut the NLP step for short documents from 12.9 to
6.4 ms per document, but the per-request recognizers cost another 6.7 ms that
batching does not touch. For long documents the NLP step barely changed (331 to
322 ms). Long documents are unbatched in both modes, so their differences here
do not come from sharing a batch.

The EN model was not measured over HTTP: its 0.3.0 wheel could not be
downloaded in the environment used. Before enabling batching anywhere, run the
benchmark there with the deployed models:

```bash
cd anonymize/server
uv run --no-sync python scripts/bench_microbatch.py --languages ja en --cpus 1
```

## Related fix

The benchmark exposed a bug in the unbatched path: concurrent Japanese requests
failed with HTTP 500, because SudachiPy raises `Already borrowed` when threads
share a tokenizer. Tokenizer calls are now serialized in both modes.
