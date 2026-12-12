# Pleno DLP for Node.js

Scan buffers and files for secrets with [Pleno DLP](https://github.com/plenoai/pleno-dlp).
Use each finding's severity and verdict to prioritize review. The bindings
do not start a PII engine. For combined scans, use the
[CLI with PII detection enabled](https://github.com/plenoai/pleno-dlp/blob/main/docs/pii-detection.md).

```js
import { scanPaths } from 'pleno-dlp';

for (const f of scanPaths('src')) {
  console.log(f.detector, f.path, f.line, f.redacted);
}
```

Scans are offline and findings are redacted by default. `{ verify: true }`
allows supported detectors to contact credential providers. Only
`{ includeRaw: true }` adds plaintext values to findings. For supported
credentials, `revoke()` requires exactly one of `{ confirm: true }` or
`{ dryRun: true }`.

See the [library documentation](https://github.com/plenoai/pleno-dlp/blob/main/docs/library.md)
for the full API, supported platforms, and stability policy.
