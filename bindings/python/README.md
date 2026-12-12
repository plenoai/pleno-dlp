# Pleno DLP for Python

Scan buffers and files for secrets with [Pleno DLP](https://github.com/plenoai/pleno-dlp).
Use each finding's severity and verdict to prioritize review. The bindings
do not start a PII engine. For combined scans, use the
[CLI with PII detection enabled](https://github.com/plenoai/pleno-dlp/blob/main/docs/pii-detection.md).

```python
import pleno_dlp

for f in pleno_dlp.scan_bytes(open("config.env", "rb").read()):
    print(f.detector, f.redacted, f.verdict)
```

Scans are offline and findings are redacted by default. `verify=True`
allows supported detectors to contact credential providers. Only
`include_raw=True` adds plaintext values to findings. For supported
credentials, `revoke()` requires exactly one of `confirm=True` or
`dry_run=True`.

See the [library documentation](https://github.com/plenoai/pleno-dlp/blob/main/docs/library.md)
for the full API, supported platforms, and stability policy.
