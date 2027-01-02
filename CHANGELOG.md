# Changelog

User-visible changes for **pleno-dlp**, one line per change. Rationale,
benchmarks, and implementation notes belong in the PR or under `docs/`.

A merged change of `VERSION` tags `vX.Y.Z`, which runs GoReleaser trusted
publishing, archives, SLSA provenance, and SBOM generation.

## [Unreleased]

### Added

- Library API: `dlp.Redact` and `dlp.RedactJSON` replace detected secrets, and optionally PII, in text and JSON documents. See `docs/library.md#redact`.
- WebAssembly package `pleno-dlp-wasm`, attached to each release: offline `redact` and `redactJSON` for Node.js, browsers, and edge runtimes without a native library.
- `scan --pii-engine=builtin`: check Japanese and English together with offline rules in the standard Go binary, without a model download or separate runtime. Also available for `feedback` redaction.
- `builtin` PII engine: detect common Japanese surnames in first-person introductions such as `私は江頭です`.
- Embeddable library API: stable Go package `pkg/dlp` (scan bytes/paths, verify, revoke, list detectors), a C ABI, and a Python binding (`pip install pleno-dlp`) published on tag push. See `docs/library.md`.
- `feedback --pii-engine` (default `auto`): redact names, non-ASCII identifiers and other free-text PII with the anonymize or openai-pf-native engine when one is available.
- `scan --fail-on-coverage=gap|any` (default `gap`): corrupt or over-budget archives are reported as `skipped_by_policy` with `coverage: status=ok` and no longer fail the scan; real gaps report `status=degraded` with a `reason=` list and per-failure `coverage: entry` lines. Pass `any` for the previous strict behavior.
- `IPStack` detector: ipstack access keys, verified provider-confirmed via `api.ipstack.com/check`.
- `OpenWeather` detector: OpenWeather API keys, verified provider-confirmed via `api.openweathermap.org`.
- `GitHub` detector: OAuth (`gho_`) and user-to-server (`ghu_`) tokens, and pre-2021 40-hex tokens assigned to a GitHub-named key, verified via `/user`.

### Changed

- `scan stdin --diff`: JSON and JSONL `start`/`end` index the patch as supplied on stdin instead of an internal buffer of added lines and headers. See `docs/output-and-gating.md`.
- With crash reports enabled, pleno-dlp no longer runs the CLI in a re-executed child behind a stderr-teeing supervisor; it runs in-process and a separate crash monitor receives the Go runtime's crash output, reporting each crash exactly once.

### Removed

- Node.js binding (npm package `pleno-dlp`) and its `koffi` dependency; published versions get no further updates. Use the Go API, the Python binding, or the C ABI (`docs/library.md`).

### Fixed

- `scan github --publish-partial-repository-state`: one unreadable commit no longer stops the rest of its repository. Only that commit is skipped, reported as a gap, and scanned again on every run until it succeeds.
- `scan github --publish-partial-repository-state`: the checkpoint is saved when failed repositories and accepted archive skips occur in the same run. Such a run now exits 0, or 1 with findings, instead of 2; read `coverage: status=degraded` to detect gaps.
- `builtin` PII engine: detect a name that another field label or a department follows, keep one-word Latin names, and stop reporting department and duty labels as names.
- `JWT` detector: an inline allowance on one line no longer hides the same token on other lines.
- `scan --pii-engine=anonymize`: the default `pii-server` source starts again; it now runs `anonymize/` from this repository at a fixed commit.
- `--verify-min-assurance provider-confirmed` now verifies AWS, Datadog,
  DocuSign, GCP service account, HubSpot, OpenAI, SendGrid, Slack bot token,
  Slack webhook, Square, and Twilio findings; previously only Apollo was
  eligible and every other finding was reported unverified.
- `protect`, the `git` and `cursor` agent hooks now resolve each diff
  finding to its real file path and line, so `.pleno-allow.json` `path`
  entries match and output no longer shows the `git-diff-staged` label;
  the `claude-code` hook labels its scan with the edited file path (#513).

### Added

- `scan stdin --diff` parses a unified diff, scans only added lines, and
  reports each finding at the file and line it came from.
- Published the `pleno-dlp.crash/v1` crash-report schema as
  [`pkg/telemetry/crash/schema/pleno-dlp.crash.v1.json`](pkg/telemetry/crash/schema/pleno-dlp.crash.v1.json).
  The Go `crash.Report` struct and the `plenoai.com` crash relay are both
  asserted against it, so a field added to either side without the schema
  fails CI on that side (`pkg/telemetry/crash/report_test.go`,
  `workers/crash-relay/crash-relay.test.js`).
- `engine.ScanBytes(ctx, data, Options)` exposes an offline, in-memory
  scan that returns detector results without a filter chain, so crash
  telemetry and git-hook callers no longer re-implement the keyword
  prefilter and detector registry iteration.
- `pleno-dlp feedback [message]` (or `--stdin`) sends a redacted message to
  the maintainers. Every sent report is written to the local spool first, so
  there is always a local copy of what left the machine. The confirmation
  prompt reads `/dev/tty`, so `--stdin` can be piped and still confirmed
  interactively without `--yes`.
- `--crash-report <path>` writes a local, secret-free JSON crash report
  (command path, flag names, version, stack) to the named path when a
  command panics. Flag values are never recorded and nothing is sent, so an
  offline or scripted crash can be captured without enabling `telemetry`.
- `pleno-dlp feedback` sends a short, redacted message to the feedback relay
  regardless of the crash opt-in; `telemetry status` reports this separately.
  Feedback also reads stdin when no message is given and accepts `-y` for
  `--yes`. Crash settings cannot block feedback or erase its relay endpoint.
- Client-side upload throttling in the spool layer: automatic crash reports
  are sent at most once per fingerprint per hour and feedback at most five
  times per hour, independent of the relay's per-address limit.

### Changed

- `scan stdin` now honours `--fail-on` (default `high`), exiting 1 for
  findings at or above the threshold instead of always exiting 0; output
  is still emitted before exiting. Scripts consuming stdin scan output
  must handle this findings status.
- Claude Code and Cursor hooks now scan in-process through the shared
  offline pipeline, avoiding a second pleno-dlp process.

- Dogfooding installs the signed release binary from the Homebrew tap
  (`brew upgrade pleno-dlp`); the ad-hoc `mise` `go:` pin that drifted
  ~20 minors behind is dropped. See
  [`docs/dogfooding.md`](docs/dogfooding.md).

### Fixed

- Native git hunk parsing no longer shifts finding line numbers by the
  leading unified-context lines; the chunk base line now points at the
  first byte of the emitted scan window, matching the go-git path.
- `--crash-report` now writes the shared telemetry report schema (redacted
  with the same pipeline, `kind: crash`) instead of a parallel schema, so the
  file is byte-identical to `pleno-dlp telemetry show-last`. Flag values are
  still never recorded and nothing is sent.
- Crash-report invocation descriptions record flags given *before* the
  subcommand (`pleno-dlp --crash-report out scan ...`), not just those after
  it (#516).
- The git-hook end-to-end test builds the pleno-dlp binary once per test
  package in `TestMain` instead of once per test (#516).

### Security

- Scan contiguous-file (`tar` type `7`) entries like regular files, and
  report other non-regular entries that carry a body as `special-file`
  coverage gaps instead of dropping them silently.

## [v0.67.1] - 2026-10-18

### Fixed

- Binaries built with `go install module@vX.Y.Z` (mise, pre-commit) report the module
  version and VCS revision instead of `dev (none)`, so `--version` and crash reports
  identify the build.

## [v0.67.0] - 2026-10-18

### Added

- Opt-in anonymized crash reports: `pleno-dlp telemetry enable|disable|status|show-last|send`.
  Off by default; reports hold version, platform, subcommand path, flag names and a
  redacted module-relative stack, are always spooled locally, and are sent credential-less
  to crash.plenoai.com only after opt-in (`docs/telemetry.md`).
- Native git pre-commit target: `pleno-dlp hooks install|uninstall|print git`, with
  `hooks run git` delegating to `protect` and adding `--fail-on` gating, `path:line`
  attribution and fail-open plumbing (`docs/hooks.md`, `docs/recipes/pre-commit.md`).

### Changed

- `protect`, the git hook and the cursor hook share one staged-diff transform that scans
  added lines only and passes `--no-color --no-ext-diff --diff-filter=ACMR`.

## [v0.65.0] - 2026-09-21

### Added

- GitHub scans can bound each repository history walk with
  `--repo-walk-timeout`; every scan command can write a `--cpu-profile`.

### Removed

- Alibaba Cloud (`aliyun`), Tencent Cloud (`tencentcloud`), DashScope, and
  ModelScope detectors: their only verify endpoints are China-hosted
  (`ecs.aliyuncs.com`, `sts.tencentcloudapi.com`, `dashscope.aliyuncs.com`,
  `api-inference.modelscope.cn`), so verification could send suspected
  secrets to China. Removed to leave no live egress path to those hosts.
  Detector-type ordinals stay pinned for wire compatibility.

### Changed

- Reduced keyword dispatch, decoder, binary-input and archive memory overhead;
  added reproducible five-workload performance gates against Gitleaks and TruffleHog.
- Default Git history scans stream bounded native Git patches instead of
  repeatedly decoding and diffing trees through go-git.
- GitHub history scans use complete, self-contained mirror clones so an
  offline walk cannot fail on a blob omitted by partial clone. Histories with
  blobs over 50 MiB can use more clone bandwidth and disk than v0.63.0; bounded
  transfer without authenticated lazy fetch is tracked in #378.
- Degraded incremental scans retain completed unit checkpoints without
  promoting the whole-resource fingerprint, so failed units are retried.

## [v0.62.0] - 2026-07-12

### Fixed

- **Security:** claude-code PreToolUse hook scans `Edit`/`MultiEdit`
  tool calls, not only `Write` (#357).
- **Security:** `revoke` uses a real TTY check; redirected stdin no
  longer bypasses `PLENO_DLP_ALLOW_REVOKE=1` (#359).
- Slack connector no longer doubles the API path to `/api/api/...` (#358).
- Finding line numbers reflect the secret's actual line instead of
  always 1, across all output formats (#360).
- `--pii-engine=openai-pf` bootstraps again; upstream dependency is
  declared under its real distribution name `opf` (#362).
- Documented GitHub Action pin updated to an existing tag (#361).
- `action-test` smoke scans a dedicated secret-free fixture
  (`.github/action-smoke/`) instead of `docs/` and asserts zero findings.

## [v0.61.0] - 2026-07-10

### Added

- GitHub scans can opt into wikis, gists and gist comments, issue/PR
  titles and bodies, commit metadata, Git notes, and bounded
  Git-history archive/binary content.
- Repository-level concurrency, scope controls, deterministic
  source-unit output, and v3 incremental-state retention for large
  organization scans.

### Changed

- Large Git modifications and new blobs stream in bounded chunks.
- Partial source/detector/archive failures return structured
  degraded-coverage errors after preserving findings and checkpoints.
- Test and tag-release workflows share the same gates.

### Security

- Hardened archive limits, decompression cancellation, GitHub
  redirect/TLS/token-refresh boundaries, and cross-worker backpressure.

## [v0.60.0] - 2026-07-10

### Changed

- **BREAKING:** `--fail-on` defaults to `high` instead of `any` for
  `scan` and `protect`. Named-detector and verified/critical findings
  still gate; add `--fail-on any` to restore the old behavior. See
  [`docs/recipes/staged-rollout.md`](docs/recipes/staged-rollout.md). (#250)
- GitHub history scans skip repos with no pushes since the last run (#252),
  log per-repo progress and a 60s heartbeat, and log/cap rate-limit waits.
- GitHub incremental fingerprint digests repo-list metadata only; with
  `--include-comments` the whole-org skip fast-path is disabled.
- `--format json` streams findings instead of buffering the full array.
- Per-repo scan failures keep previous incremental state; state flushes
  stream per repo and are throttled to one per 30s, so a crash resumes
  from the last flushed repo.

### Added

- `pleno-dlp hooks install claude-code|cursor` wires the scanner into
  editor/agent hooks; idempotent, reversible via `hooks uninstall`. See
  [`docs/hooks.md`](docs/hooks.md). (#303)
- `--no-verify` scan flag skips all network verification for fast
  offline scans (#303).
- Official cosign-verified GitHub Action `uses: plenoai/pleno-dlp@vX.Y.Z`
  with a `sarif-file` output (#301).
- Homebrew tap: `brew install plenoai/tap/pleno-dlp` (#302).
- Versioned audit trail (schema v1) for every revoke attempt via
  `--audit-trail`; records carry a sha256 hash, never the raw secret. See
  [`docs/audit-trail-schema.md`](docs/audit-trail-schema.md). (#304)
- `scan --revoke-spool` / `revoke --revoke-from-spool` decouple detection
  from revocation. See `docs/revoke-support.md`.
- Expanded the OSS scanner comparison with real-world evaluation against
  trufflehog 3.95.5 and gitleaks 8.30.1.

### Fixed

- GitHub REST client retries transient GET 5xx and body-read errors.
- Incremental GitHub fingerprint: per-repo failures and empty repos no
  longer abort the whole org scan.

## [0.53.0] - 2026-06-10

### Added

- Added the OSS scanner comparison: measured recall, false-positive, and
  capability comparison against trufflehog and gitleaks.

### Fixed

- Fixed `--pii-engine=anonymize` readiness failure from renamed
  upstream NER model wheels.
- Fixed warm-start PII engine breakage: NER wheels are reinstalled
  unconditionally after `uv sync` prunes them.

## [0.52.0] - 2026-06-09

### Added

- Added GitHub App authentication with automatic installation token
  refresh for long-running scans.

## [0.51.0] - 2026-06-09

### Added

- Made verification the default scan behavior.
- Added incremental scanning for changed source objects.

## [0.50.0] - 2026-06-08

### Added

- Added incremental scanning for changed S3 objects.

## [0.49.0] - 2026-06-08

### Added

- Added incremental scanning for changed GitHub resources.

## [0.48.0] - 2026-06-08

### Fixed

- Emitted GitHub source links in JSON output.

## [0.47.0] - 2026-06-08

### Added

- Added migration-friendly verified scans, including verified-only scan
  output and GitHub scan fingerprinting.
- Added GitHub PAT revocation support.
- Added S3 and SQL dump source connectors.
- Added SIEM connectors for Datadog, Splunk, BigQuery, and Redash.
- Added PIIDB cross-finding candidate detection and severity escalation.
- Added context-extraction verification to 10 Shai-Hulud-targeted detectors.

### Changed

- Enabled required status checks and build-provenance attestation.

## [0.46.0] - 2026-06-07

### Fixed

- Dedup and path allowlists now use connector-specific location keys for
  GitLab, Confluence, Jira, Notion, and Bitbucket findings.
- Notion connector recreates the request body on 429 retries.
- SARIF `semanticVersion` reflects the actual binary version.
- Incremental scan fingerprint includes `tool_version`, so tool upgrades
  invalidate stale results.

## [0.45.0] - 2026-05-31

### Added

- Added the `openai/privacy-filter` PII engine via
  `--pii-engine=openai-pf` and the `pleno-dlp openai-pf-server`
  supervisor.
- Added `--pii-engine-device` for `openai-pf` device selection.
- Added SARIF per-result `security-severity=9.5` for findings tagged
  with blast-radius metadata.

### Changed

- `--pii-engine-ready-timeout` and `--pii-engine-cmd` now default to
  engine-defined values.
- Verify coverage is now `a=540 / b=59 / c=1`; query live builds with
  `pleno-dlp detectors list --verify-status`.

## [0.44.0] - 2026-05-12

- Added the Aho-Corasick keyword prefilter for detector dispatch.

## [0.43.0] - 2026-05-12

### Added

- Added JWT claim-aware severity and metadata enrichment.
- Added blast-radius metadata for high-impact verified credentials
  across cloud, SaaS, and payment providers.
- Added `pleno-dlp scan --blast-radius-only`.

## [0.42.0] - 2026-05-12

### Changed

- Tightened filesystem defaults for common lockfiles, minified bundles,
  source maps, and generated dependency noise.
- Promoted `PrivateKeyPEM` to a verifiable detector by deriving the
  public key fingerprint locally and checking Certificate Transparency.

## [0.41.0] - 2026-05-10

### Changed

- Replaced legacy regex PII detectors with the opt-in
  `PIIAnonymize` engine path.

### Added

- Added `pleno-dlp pii-server` to supervise the pleno-anonymize HTTP
  server through `uv`.

## [0.40.0] - 2026-05-10

### Added

- Added provider-side revocation through `pleno-dlp revoke`.
- Added `scan --revoke-on-verified` and `--revoke-dry-run`.
- Added `detectors list --revoke-support`.

## [0.39.0] - 2026-05-10

### Added

- Added `detectors list --verify-status` and CI drift checks for the
  verify-coverage classification.

## [0.38.0] - 2026-05-10

### Changed

- Migrated SaaS connectors to native Go source adapters.
- Removed the Python package/release path; pleno-dlp ships as a single
  Go binary.

## [0.37.0] - 2026-05-08

- Added the final detector expansion batch that brought the registry to
  600 detector types.

## Earlier Detector Expansion Releases

Versions `0.7.0` through `0.36.0` were rapid detector-expansion
releases. Their durable references are:

- `docs/verify-coverage.md` for verification status.
- Detector key-format research and false-positive hardening notes.
- GitHub Releases for tag-specific generated notes.

## [0.6.0] - 2026-05-08

### Added

- Added pre-commit distribution metadata.
- Added stdin label support to the dedup key.

## [0.5.0] - 2026-05-08

### Added

- Added detector introspection and shell completions.

## [0.4.0] - 2026-05-08

### Added

- Added per-host verify rate limiting via `--verify-rps`.

## [0.3.0] - 2026-05-08

### Added

- Added local git history scanning.
- Added stdin scanning.
- Added custom rule files.

## [0.2.0] - 2026-05-08

### Added

- Added SARIF, table output, severity-based `--fail-on`, filesystem
  include/exclude flags, decoding, archive scanning, and the
  GoReleaser pipeline.

### Changed

- Renamed `pleno-secret-scanner` to `pleno-dlp`.

## [0.1.0] - 2026-05-06

### Added

- Initial CLI with filesystem scanning, core secret detectors, and JSON
  output.

[Unreleased]: https://github.com/plenoai/pleno-dlp/compare/v0.62.0...HEAD
[v0.62.0]: https://github.com/plenoai/pleno-dlp/compare/v0.61.0...v0.62.0
[v0.61.0]: https://github.com/plenoai/pleno-dlp/compare/v0.60.0...v0.61.0
[v0.60.0]: https://github.com/plenoai/pleno-dlp/compare/v0.53.0...v0.60.0
[0.53.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.53.0
[0.52.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.52.0
[0.51.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.51.0
[0.50.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.50.0
[0.49.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.49.0
[0.48.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.48.0
[0.47.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.47.0
[0.46.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.46.0
[0.45.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.45.0
[0.44.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.44.0
[0.43.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.43.0
[0.42.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.42.0
[0.41.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.41.0
[0.40.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.40.0
[0.39.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.39.0
[0.38.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.38.0
[0.37.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.37.0
[0.6.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.6.0
[0.5.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.5.0
[0.4.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.4.0
[0.3.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.3.0
[0.2.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.2.0
[0.1.0]: https://github.com/plenoai/pleno-dlp/releases/tag/v0.1.0
