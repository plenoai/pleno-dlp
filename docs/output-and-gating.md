# Output and gating

Use severity to decide which findings should fail a build. Use the
verification verdict and assurance level to understand the evidence for a
credential finding. A scan can also fail because of a coverage gap, even
if no finding reaches your threshold.

For repeated scans, keep the report, revision, and scan scope for each run.
Compare `fingerprint` values across equivalent scans. A missing fingerprint
in a diff or incremental report does not mean that an earlier exposure was
resolved: the affected file may not have been scanned again.

## Output formats

```sh
pleno-dlp scan filesystem ./repo --format table
pleno-dlp scan filesystem ./repo --format json
pleno-dlp scan filesystem ./repo --format sarif
pleno-dlp scan filesystem ./repo --format jsonl   # one JSON object per line
pleno-dlp scan filesystem ./repo --format html > report.html
pleno-dlp scan filesystem ./repo --format audit-html > audit.html
pleno-dlp scan filesystem ./repo --format bson > findings.bson
pleno-dlp scan filesystem ./repo --format toon    # compact, for LLM agents
```

JSON output includes `secret_hash`, the SHA-256 digest of the matched
bytes. For a credential with a second component, a detector can also
provide `secret_hash_v2`. Reports use redacted values, but paths, hashes,
and other metadata may still be sensitive. Restrict access to reports.

JSON, JSONL, SARIF, and Go SDK findings omit a detector `ExtraData` entry
if its key or value contains the complete, nonempty `Raw` or `RawV2` value.
This filter does not cover partial matches or source metadata such as paths.
The SDK's `IncludeRaw` option applies only to the dedicated raw fields.

Each JSON record also carries `fingerprint` and `path`. `fingerprint`
is the stable, secret-free key used by `pleno-dlp baseline` and
`--baseline`; SARIF exposes the same value as
`partialFingerprints["baseline/v1"]`. See [baseline.md](baseline.md).

`jsonl` emits the same record as `json`, one compact object per line, so a
truncated stream stays parseable. `html` buffers redacted findings and
writes one page with inline CSS/JS and no network references (a
restrictive CSP blocks any fetch); duplicate findings are merged.

`audit-html` records the run ID, timing, source, verification policy,
coverage gaps, and flag names alongside redacted findings. It documents
one scan. The [revocation audit trail](audit-trail-schema.md) is a separate
JSON Lines record of actions taken on credentials.

`bson` writes a sequence of BSON documents, one per finding, with the same
fields as `json`. `toon` writes a `pleno-dlp.toon.v1` header and one tabular
`findings[N]{detector,severity,verdict,redacted,location,fingerprint}`
array. Cells that contain delimiters or resemble literals use JSON quoting.

### Local report viewer

`pleno-dlp view` imports one or more reports, deduplicates findings across
them, and serves the merged HTML page on loopback:

```sh
pleno-dlp view findings.json gitleaks.json trufflehog.jsonl results.sarif
pleno-dlp view findings.json --addr 127.0.0.1:8080
pleno-dlp view findings.json gitleaks.json -o merged.html
```

Inputs are auto-detected: pleno-dlp `json`/`jsonl`, SARIF 2.1.0 (any
producer), gitleaks JSON, and trufflehog JSON/JSONL. The viewer groups findings by
`secret_hash` (gitleaks `Secret` and trufflehog `Raw` are hashed the same
way) plus repository, commit, file, and line; without a hash, detector and
redacted display are used. Raw secrets from third-party reports are
hashed and redacted at import and never served; raw-bearing fields
(gitleaks `Match`/`Line`, SARIF `region.snippet`, trufflehog `ExtraData`)
are not read. SARIF `message.text` passes through an offline
`engine.ScanBytes` pass (no verification, no network) and every detected
secret is replaced by its Raw-safe display; if that scan fails the
message is withheld. Secrets no built-in detector recognizes remain
visible. `--addr` must be a loopback
address, and requests with non-loopback `Host` headers are refused to
block DNS rebinding.

SARIF output is GitHub Code Scanning compatible:

```yaml
- run: pleno-dlp scan filesystem . --format sarif > findings.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()   # upload even when --fail-on failed the scan step
  with:
    sarif_file: findings.sarif
```

## GitHub Action

The [Pleno DLP action](../action.yml) downloads a signed release for an
Arm64 runner, scans the checked-out files, and writes SARIF. A separate
step uploads the report. The action does not scan Git history or enable
PII detection by default.

```yaml
name: pleno-dlp
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required by upload-sarif

jobs:
  scan:
    runs-on: ubuntu-24.04-arm
    steps:
      - uses: actions/checkout@v7

      - uses: plenoai/pleno-dlp@v0.62.0
        id: scan
        with:
          target: .              # default: "."
          sarif-file: results.sarif
          fail-on: high           # default: high

      - uses: github/codeql-action/upload-sarif@v3
        if: always()             # upload even when --fail-on failed the step
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

What the action does before running a scan:

1. Resolves the pleno-dlp version to install — the `version` input if set,
   otherwise the action's own tag ref (`github.action_ref`).
2. Downloads that release's archive for the runner's OS/arch, plus
   `checksums.txt` and `checksums.txt.sigstore.json`.
3. Uses `cosign verify-blob` to check the signature on `checksums.txt`
   against the release workflow's identity, then checks the archive's
   SHA-256 digest against that file.
4. Extracts the verified binary and runs
   `pleno-dlp scan filesystem <target> --format sarif --fail-on <fail-on>`.

Inputs: `target` (default `.`), `version` (default: this action's tag),
`args` (extra space-separated flags), `sarif-file` (default
`pleno-dlp-results.sarif`), `fail-on` (default `high`). Output:
`sarif-file`, the path written.

See the [GitHub Actions recipe](recipes/github-actions.md) for diff scans.

## Detection and suppression

The native JWT detector checks offline that the decoded header and payload
are JSON objects. This syntax check does not authenticate the signature or
establish that the token is active.

Built-in inline allowances require a distinct marker, not a substring of a
longer word. Custom `--inline-allow-token` values still match substrings.
The native GitHub and JWT detectors track each occurrence separately, so
allowing one occurrence does not automatically allow another on a different
line. Go callers that need one result per distinct token value can call the
JWT detector's `FromData`; `FromDataWithPositions` returns every occurrence
with its byte range, which is what the engine uses. Reporting deduplication
still merges repeats on the same line unless you pass `--no-dedup`.
Placeholder checks also distinguish placeholder text from similar text
embedded in a credential.

## Verification verdicts

The CLI attempts verification by default for [supported credentials](verify-coverage.md).
This can send candidate credentials to a provider. Only check credentials
you have permission to verify. Read `verdict` rather than the older
`verified` boolean to distinguish three outcomes:

- `verified`: the detector's check passed. Look at assurance before
  concluding that the provider authenticated the credential.
- `unverified`: the check did not confirm the credential, or no check ran.
  This includes PII and scans with `--no-verify`.
- `indeterminate`: the detector reported an error, such as a timeout or
  rate limit. The credential could still be active.

Verification assurance is a separate, ordered signal describing how
strongly the provider response supports a `verified` verdict:

| Assurance | Meaning |
|---|---|
| `unknown` | The detector has not had its verification semantics audited. This is the backward-compatible default. |
| `heuristic` | Verification relied on a shape check or generic transport success. |
| `response-confirmed` | A provider-specific response was observed, but it did not prove authenticated identity or capability. |
| `provider-confirmed` | The provider authenticated the credential or demonstrated an authenticated capability. |

Assurance does not silently change the legacy verdict. Existing detectors
continue to produce their previous `verified` result with `unknown`
assurance until their verifier is audited. Strict consumers can therefore
fail closed without changing default scan behavior.

| Surface | Field |
|---|---|
| `--format json` | `verdict` (`"verified"` \| `"unverified"` \| `"indeterminate"`), `verification_assurance`, `severity`, plus legacy `verified` bool and `verification_error` |
| `--format jsonl` | same fields as `json`, one object per line |
| `--format html` | Verdict column and filter |
| `--format sarif` | `properties.verdict`, `properties.verification_assurance`, `properties.severity`, plus legacy `properties.verified` |
| `--format table` | `VERDICT` column: `✓` verified, `✗` unverified, `?` indeterminate |

## Severity defaults

| Finding | Severity |
|---|---|
| Verified secret | Critical |
| Indeterminate secret (verification attempt failed) | Critical |
| Unverified credential from a named provider | High |
| Unverified high-entropy string, JWT, or PEM key | Medium |
| Isolated PII finding | Medium |

These are defaults, not a measure of confidence. Some detectors override
them. The CLI can raise [clusters of PII findings](pii-detection.md#interpret-pii-findings)
to High or Critical before it evaluates the exit threshold.

## Exit-code gating

`--fail-on` controls the exit code:

```sh
pleno-dlp scan filesystem ./repo --fail-on critical
pleno-dlp scan filesystem ./repo --fail-on high
pleno-dlp scan filesystem ./repo --fail-on any
```

`--fail-on` applies to every source kind, including `scan stdin`:

```sh
git diff | pleno-dlp scan stdin --diff --fail-on high
```

`--diff` scans only added lines and preserves their file paths and line
numbers. Without it, `scan stdin` treats the entire diff as text, including
removed lines and context.

<a id="diff-offsets"></a>

With `--diff`, the JSON and JSONL `start` and `end` fields are zero-based byte
offsets, with an exclusive end, into the **patch as piped to stdin**. Headers,
context, removed lines, and the `+` markers all count, so `patch[start:end]`
selects the matched bytes in your copy of the patch.

- They are not offsets into the new file. A patch does not contain enough of
  the file to compute those; use `source.metadata.path` and `line` instead.
- A match that spans several added lines, such as a PEM key, covers everything
  from its first byte to its last, including the `+` markers and any removed
  lines in between.
- A finding with `extra_data.decoded_from` covers its encoded text.
- A finding with `extra_data.archive_path` keeps offsets into the archive entry.

`protect` runs `git diff` itself, so there is no caller-supplied patch: its
offsets index an internal buffer of added lines. Use the path and line there.

On a completed scan, exit code `1` means at least one unsuppressed finding
reached the threshold; `0` means none did. The default, `high`, includes
High and Critical findings. Use `medium` to include isolated PII or `any`
to fail on every unsuppressed finding. [Engine coverage failures](#coverage-gating)
take precedence. See [staged rollout](recipes/staged-rollout.md) for an
example policy.

Findings below the gate still print and count; the summary notes them:

```
scanned 12 chunk(s), 4096 byte(s), 3 finding(s) in 42ms
exit gate: --fail-on=high (2 low/medium finding(s) did not affect exit code; use --fail-on=any to block on all)
```

To preserve existing verified-only pipelines, use `--only-verified`.
Verification runs by default, and this backward-compatible flag filters
output, finding counts, exit-code gating, and `--revoke-on-verified`
dispatch using the detector's legacy verdict. It does not require an
audited assurance level, so `verified` findings with `unknown` assurance
still pass.

`--only-verified` keeps `indeterminate` findings by default. A stderr
line reports how many were kept:

```
only-verified: kept 3 indeterminate finding(s) — verification attempt failed ...
```

Pass `--drop-indeterminate` to restore the strict pre-#246 behaviour and
exclude indeterminate findings too (the same stderr line then reports how
many were dropped instead). `--revoke-on-verified` and `--revoke-spool`
never act on an indeterminate finding regardless of this flag.

```sh
pleno-dlp scan github --org acme --include-comments --only-verified --format json
```

For alerting or other side effects where false positives are more costly,
use `--only-provider-confirmed`. This strict flag passes only findings
whose verdict is `verified` and whose audited assurance is
`provider-confirmed`; legacy `unknown`, `heuristic`,
`response-confirmed`, unverified, and indeterminate findings are all
dropped before counting, revocation, or spool dispatch. Verification
requests are also skipped for detectors that cannot reach
`provider-confirmed`, avoiding unaudited network side effects and the cost
of requests whose findings would be dropped.

```sh
pleno-dlp scan github --org acme --include-comments \
  --only-provider-confirmed --format json
```

`--only-provider-confirmed` is mutually exclusive with `--only-verified`
and `--no-verify`.

To retain the complete candidate inventory for audit while applying the same
safe execution boundary, use `--verify-min-assurance provider-confirmed`
without `--only-provider-confirmed`. Detectors below that audited level still
run their local matcher and emit `unverified` candidates, but their remote
verification requests are skipped. This provides broad coverage and
provider-confirmed enrichment in one pass without executing unaudited,
write-capable, or metered probes.

```sh
pleno-dlp scan github --org acme --include-comments \
  --verify-min-assurance provider-confirmed --format json
```

A non-`unknown` `--verify-min-assurance` is mutually exclusive with
`--no-verify`.

`--no-verify` skips credential verification and marks findings `unverified`.
It does not disable network access for remote sources, model downloads,
or webhooks. This is the setting used by the [offline hooks](hooks.md).
It is mutually exclusive with `--only-verified`.

```sh
pleno-dlp scan stdin --diff --no-verify --quiet --format json < diff.txt
```

GitHub scans accept either a PAT / installation token through `--token`
or GitHub App credentials. App credentials are exchanged for short-lived
installation tokens and refreshed before expiry during long scans.

```sh
pleno-dlp scan github --org acme \
  --app-id "$GITHUB_APP_ID" \
  --app-installation-id "$GITHUB_APP_INSTALLATION_ID" \
  --app-private-key-file ./github-app.pem
```

The same fields can be provided through `GITHUB_APP_ID`,
`GITHUB_APP_INSTALLATION_ID`, and `GITHUB_APP_PRIVATE_KEY_FILE`. Use
`GITHUB_APP_PRIVATE_KEY` only when the environment can safely carry
multi-line PEM secrets.

## Coverage gating

When the scan engine reports incomplete coverage, stderr carries a
machine-readable status line followed by one `coverage: entry` line per
retained failure (at most 10 per severity; the remainder is reported as
`coverage: entries-omitted=<n> severity=<severity>`):

```text
coverage: status=ok failures=1 skipped_by_policy=1 gaps=0 source=0 archive=1 detector=0
coverage: entry severity=policy-skip kind=archive source="broken.zip" error="archive expansion failed"
```

Each failure has a severity:

- `policy-skip`: an archive was corrupt, contained unsupported entries
  (symlinks, special files, unsafe paths), or exceeded an expansion budget,
  so its contents were deliberately not expanded. The archive bytes
  themselves were still scanned.
- `gap`: everything else — source, repository, or detector failures and
  unexpected archive read errors. These are real coverage gaps.

`status=ok` means every failure was a policy skip; otherwise the status is
`degraded` with a `reason=` list (`source-failure`, `archive-failure`,
`detector-failure`).

`--fail-on-coverage` controls the coverage exit code:

| Value | Exits non-zero (2) when |
|---|---|
| `gap` (default) | at least one coverage gap occurred |
| `any` | any coverage failure occurred, including policy skips |

Engine coverage failures that trigger exit 2 take precedence over the
finding-severity exit gate.

`scan stdin` scans the prefix up to `--max-bytes` (64 MiB by default).
If the input exceeds that limit, it reports findings from the prefix and
warns on stderr even with `--quiet`. Truncation changes an otherwise
successful exit to `2`. If a finding reaches `--fail-on` and truncation is
the only coverage issue, the exit code remains `1`.

## Incremental source scans

Reuse the same state file across scheduled runs. It tracks what the source
has already scanned, not which findings you have accepted. Use a
[baseline](baseline.md) for accepted findings and keep reports separately.

`scan github --incremental --incremental-state <file>` stores the overall
resource fingerprint plus namespaced state for repository history, wikis,
gist history/comments, and collaboration entities. A repository whose
`pushed_at` and history-policy fingerprint are unchanged receives a lightweight
smart-Git comparison of its checkpointed GitHub PR head/merge refs. An
identical snapshot keeps its prior main-history state without another clone;
an added, updated, or deleted PR ref forces the scan even if `pushed_at` is
unchanged. Otherwise, the connector clones it and walks every commit reachable
from every safe advertised history ref, stopping at the previously recorded
ref heads so already-scanned history is not emitted again. Pseudo refs such as
notes and replace refs are excluded from the freshness snapshot.

With `--include-comments`, new or updated issue comments and pull request
review comments are fetched and scanned independently. Comment changes do not
advance `pushed_at`, so the comment pass still runs when repository history is
skipped. Wiki and gist checkpoints
advance independently from main repository history.

See [GitHub full-history scanning](recipes/github-history-scan.md) for the
coverage model, API cost, and race-safe resume behavior.

`scan s3 --incremental --incremental-state <file>` also stores a
per-object baseline (object key → ETag, size, last-modified). The S3
source still lists object metadata to recompute the baseline, but
unchanged object bodies are not fetched or scanned. Objects are
considered unchanged when their key, ETag, size, and last-modified
timestamp match the previous successful baseline.

## Detector scoping

Detector scoping is case-insensitive; unknown names are an error:

```sh
pleno-dlp scan filesystem ./repo --exclude-detectors GenericHighEntropy
pleno-dlp scan filesystem ./repo --include-detectors AWS,GitHub,Stripe
```

## Related docs

- [`docs/recipes/README.md`](recipes/README.md)
- [`docs/recipes/github-actions.md`](recipes/github-actions.md)
- [`docs/recipes/gitlab-ci.md`](recipes/gitlab-ci.md)
- [`docs/recipes/pre-commit.md`](recipes/pre-commit.md)
