# GitHub Actions integration

Scan pull requests and pushes to `main`, then upload SARIF to GitHub code
scanning. This example checks files in the checkout, not earlier commits.
Pair it with [scheduled history scans](github-history-scan.md#incremental-rescans)
to investigate exposures that have since been removed. For a signed release
with built-in checksum verification, see the [composite action](../output-and-gating.md#github-action).

```yaml
# .github/workflows/secret-scan.yml
name: secret-scan
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # required to upload SARIF to Code Scanning

jobs:
  scan:
    runs-on: ubuntu-24.04-arm   # pleno-dlp publishes arm64 archives only
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # the diff example below needs the merge base

      - name: Install pleno-dlp
        run: |
          curl -sSL https://github.com/plenoai/pleno-dlp/releases/latest/download/pleno-dlp_linux_arm64.tar.gz \
            | tar xz -C /usr/local/bin pleno-dlp

      - name: Scan filesystem
        run: |
          pleno-dlp scan filesystem . \
            --format sarif \
            --fail-on critical \
            > findings.sarif

      - name: Upload SARIF to Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: findings.sarif
```

## Scan only added lines on pull requests

To check only new lines, run the filesystem step only on pushes and insert
this step before the upload. The full checkout above supplies both revisions.
`--diff` preserves file paths and line numbers and ignores removed lines.

```yaml
- name: Scan diff
  if: github.event_name == 'pull_request'
  env:
    BASE_SHA: ${{ github.event.pull_request.base.sha }}
    HEAD_SHA: ${{ github.event.pull_request.head.sha }}
  run: |
    git diff "$BASE_SHA"..."$HEAD_SHA" | pleno-dlp scan stdin --diff \
      --format sarif > findings.sarif
```

## Gate merges with --fail-on

`--fail-on` controls the exit code, not the contents of the report. The
filesystem example fails on Critical findings. The diff example uses the
default, High. Require the job to pass before merging if you want the
threshold to block merges.

| `--fail-on`  | Exit 1 when … |
|--------------|---------------|
| `any`        | any unsuppressed finding |
| `info`       | severity ≥ Info |
| `low`        | severity ≥ Low |
| `medium`     | severity ≥ Medium, including isolated PII if enabled |
| `high`       | severity ≥ High, including some clusters of PII — **default** |
| `critical`   | severity ≥ Critical |

Both examples check for secrets by default. For PII, choose a
[compatible engine and build](../pii-detection.md) on the runner, then add
`--pii-engine` with that engine's name. Review [severity defaults](../output-and-gating.md#severity-defaults)
before [tightening the threshold](staged-rollout.md).

## Limit verification requests

Verification against many candidate keys can trigger upstream rate limits.

```sh
pleno-dlp scan filesystem . --verify-rps 30
pleno-dlp scan filesystem . --verify-rps 0    # no limiter
```
