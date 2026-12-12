# Use Pleno DLP with Presidio

Add secret detection to a Presidio pipeline. Presidio's own recognizers
look for PII, while the Pleno DLP recognizer runs the CLI to find potential
credentials. Presidio can then apply context, score thresholds, and allow
lists to the combined results. This is distinct from
[enabling a PII engine in the CLI](../../docs/pii-detection.md).

## Install

```sh
uv pip install .            # from this directory (requires presidio-analyzer)
```

Put `pleno-dlp` on `PATH` or pass `binary="/path/to/pleno-dlp"`.

## Usage

```python
from pleno_dlp_presidio import build_analyzer

analyzer = build_analyzer()  # pleno-dlp + Presidio's predefined PII recognizers

results = analyzer.analyze(
    text="contact me at john@example.com, AWS key AKIAIOSFODNN7EXAMPLE",
    language="en",
    score_threshold=0.4,          # FP reduction: drop low-confidence spans
    allow_list=["john@example.com"],  # FP reduction: known-safe literals
)
```

Each Pleno DLP finding with usable offsets becomes a `RecognizerResult` with:

- `entity_type` — mapped from the detector name (`AWS` →
  `AWS_ACCESS_KEY`, `OpenAI` → `OPENAI_API_KEY`, unmapped →
  `GENERIC_SECRET`); extend the mapping with
  `PlenoDLPRecognizer(entity_map={...})`.
- `start`/`end` — character offsets converted from the CLI's UTF-8 byte
  offsets. The input text goes to the local subprocess. Its JSON report
  uses redacted values, so extract spans from the original input.
- `score` — derived from the detector's verification verdict:
  `verified` → 1.0, `indeterminate` → 0.5, `unverified` → 0.3.

### False-positive reduction

Presidio's default `LemmaContextAwareEnhancer` can increase scores near
words such as `token`, `key`, and `password`. Use `score_threshold` to
filter low-scoring results and `allow_list` to exclude reviewed examples.
The score is not a severity rating or proof that a provider accepted a
credential. See [verification assurance](../../docs/output-and-gating.md#verification-verdicts).

### Verification

By default, the CLI can send candidate credentials to their providers for
verification. Only enable these checks for credentials you have permission
to verify. To skip provider checks:

```python
build_analyzer(verify=False)  # appends --no-verify; scores become 0.3 (unverified)
```

## Notes

- The recognizer pipes text to one `pleno-dlp scan stdin` subprocess per
  `analyze()` call.
- pleno-dlp exits `1` when findings meet `--fail-on`; the recognizer still
  reads the JSON findings from stdout. The scan summary goes to stderr.
- Requires pleno-dlp ≥ the version that emits `start`/`end` in JSON
  output; older binaries silently yield no results.

## Tests

```sh
python -m unittest discover -s tests   # stdlib only, fake binary
```
