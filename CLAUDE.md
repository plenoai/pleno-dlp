# pleno-dlp

Unified DLP scanner — secrets and PII. Single Go binary

## Harness: pleno-dlp

**Goal:** maintain and evolve the unified DLP scanner — single Go binary
covering 600+ secret detectors + PII detectors (using pleno-anonymize or
openai/privacy-filter, selected via `--pii-engine`) over filesystem, git,
stdin, and SaaS sources.

**Coordination:** the `secret-scanner-orchestrator` skill helps when one
request spans several of these areas:
- adding or modifying detectors or sources
- engine, CLI, output-format, or CI changes
- detector / source interface changes (high blast radius)
- SaaS connector ports

A change within one area, a single-file grep or a question does not need it.

## Workflow rules

- All Go packages live in a single Go module rooted at this repo. New
  packages go under `pkg/<area>/<name>/` without their own `go.mod`
  (single-module configuration).
- `anonymize/` is the Python uv workspace for the `anonymize` PII engine
  (HTTP server, `pleno-anonymize` SDK, `pleno-presidio-extras`,
  NER training), imported from the archived `plenoai/pleno-anonymize`.
  It has no Go code. Its workflows are `.github/workflows/anonymize-*.yml`
  (path-filtered to `anonymize/**`); its releases use the tag prefixes
  `anonymize-sdk/v*` and `anonymize-presidio-extras/v*` (PyPI via
  OIDC), never the bare `v*` that triggers `release.yml`.
  Repo-level agent notes for it live in `anonymize/AGENTS.md`.
  No workflow may use GitHub secrets or token authentication, so there is
  no CD for the Fly server or Hugging Face model uploads.
- Commit the candidate changes, then run `bash .github/scripts/local-run.sh run`
  from the repository. It checks the committed tree in an isolated checkout.
  After it succeeds, stage `.github/local-runs/quality` and amend the commit
  with `git commit --amend -S --no-edit`. Check the resulting commit with
  `bash .github/scripts/local-run.sh verify HEAD`. Repeat after a rebase or
  merge that changes the checked inputs. Sign commits with a GitHub-verified
  key or merge using GitHub's signed merge.
  Without a receipt, the required `quality-gate` check runs the same suite on
  Actions (`docs/treewitness.md`); never write a receipt by hand.
- The local quality run invokes the pinned sisakulint scanner over all workflows.
  Findings are advisory. Installation and scan failures block the record.
  The weekly scheduled scan checks for advisories published after the commit.
- A main push runs `quality-gate` (Treewitness or the full suite). Tag releases
  and manual `test.yml` runs call `verify-quality.sh` to check first-parent
  signatures and either a matching local receipt or a successful main-push
  `quality-gate` for that commit. Release artifacts are built and checked
  after verification.
- Releases start from a merged change of `VERSION` (`X.Y.Z`):
  `tag-release.yml` tags the main commit after its `quality-gate` passes and
  starts `release.yml` on the `vX.Y.Z` tag. A tag pushed by hand still works.
- Because this tool handles secret material, every new secret detector
  must either implement `Verify()` or be explicitly marked
  unverified-only. PII detectors must set
  `ExtraData["finding_class"]="pii"` so downstream callers can route by
  class.
- The local quality suite enforces the verify-coverage classification. Any new
  non-Verifier detector requires three coordinated edits:
  (1) register under `pkg/detectors/<provider>/`,
  (2) add a row to `docs/verify-coverage.md` (machine block + prose
  table) as `class=b` (unverified-by-design, with rationale) or
  `class=c` (verifiable but not yet implemented, with the upstream
  verify path),
  (3) mirror the entry in `pkg/detectors/verifycoverage/Classes`.
  `pkg/detectors/verifycoverage_test.go` rejects (1) ↔ (2) drift and
  `pkg/detectors/verifycoverage/verifycoverage_sync_test.go` rejects
  (2) ↔ (3) drift. Verifier-implementing detectors stay out of the
  doc — class (a) is the open-set complement.
  Operators query the classification at runtime via
  `pleno-dlp detectors list --verify-status`.

## Change history

New entries go in `docs/changes/` as one file per change (see
`docs/changes/README.md`); never append to the table below, which is
frozen as of 2026-11-23.

| Date | Owners | Change |
|---|---|---|
| 2026-11-23 | detector-engineer, core-engineer, qa | Add Revokers for Anthropic, OpenAI, Resend, Notion OAuth (env admin context), GCP service-account keys (self-delete), Hugging Face, and Vercel via the shared `pkg/detectors/revokehttp` helper; `revoke --detector` and spool replay resolve any registered Revoker by type name (#809). |
| 2026-11-23 | core-engineer, qa | Add `pleno-dlp baseline create|update`, `--baseline` fingerprint suppression, inline `pleno-dlp:allow` / `pleno-dlp:allow-next-line` pragmas (`--no-inline-allow` to audit), and `--skip-regex/--skip-word`, all folded into the single `engine.Allowlist` policy with per-reason counts and `--show-suppressed` audit (#812). |
| 2026-11-23 | architect, core-engineer, qa | Add the stable embeddable API `pkg/dlp` (JSON shape frozen by `TestJSONContractFrozen`), the c-shared C ABI `cmd/libpleno-dlp`, and Python/Node bindings under `bindings/`; release.yml builds Linux arm64/amd64 libraries and publishes PyPI/npm via OIDC after `finalize` (ADR 0001, #816). |
| 2026-11-23 | connector-engineer, core-engineer, qa | Add `--since-commit` (exclusive `rev..tip`) and `--branch-root-commit` (inclusive) to `scan git` and `scan github`; boundaries feed the existing stop-set (full ancestry on the go-git path), unresolvable revisions fail, ranged runs never advance git checkpoints, and the GitHub history policy includes the range so the next unranged run rescans fully (#815). |
| 2026-11-23 | core-engineer, connector-engineer, qa | Add `detectors.AccessMapper` and the `pleno-dlp.access-map/v1` schema; `scan --blast-radius` attaches identity/permission/resource maps to verified AWS, GCP service-account, GitHub, GitLab, and Slack findings, and `pleno-dlp blast-radius <provider>` maps one credential (#808). |
| 2026-11-23 | connector-engineer, qa | Add the shared `pkg/connectors/remote_git.go` clone-and-walk helper (ForgeMeta provenance, per-repo git checkpoints in `forgeIncrementalState.Repos`) and `--history`/`--clone-url` for Gitea-family forges; tokens reach HTTP(S) remotes only (#811). |
| 2026-11-23 | connector-engineer, qa | Add `pkg/sources/git.CloneRemote` (HTTPS-only credentials, no URL userinfo, token-redacted errors) and `scan git --git-url` so remote repositories are scanned with the full local git walker (#811). |
| 2026-11-23 | architect | Drop pull-request CI and the required `test`/`detector-unit` checks; test locally with `scripts/race-affected.sh` (changed packages + reverse deps), and narrow the main-push race run to packages affected since the previous main tip while tag releases keep the full suite. |
| 2026-11-23 | detector-engineer, qa | Custom rules gain offline `checksum` (luhn, iban, crc32 base62/hex/dec) and templated HTTPS `validation` with SSRF guards (literal host, post-DNS non-public IP refusal, no redirects, no proxy); documented in `docs/custom-rules.md` (#815). |
| 2026-11-23 | core-engineer, qa | Expand xz (`ulikunitz/xz`, BSD-3) and zstd (`klauspost/compress`, window capped at 64 MiB) streams in `pkg/archive` through the shared bzip2 stream path so entry/expanded budgets and corrupt-archive coverage gaps apply; ZIP-family containers (jar/docx/xlsx/epub) already expand as zip (#810). |
| 2026-11-23 | core-engineer, qa | Add `--alert-webhook` (repeatable; Slack/Teams/generic inferred from host), `--alert-min-severity`, and `--alert-dry-run` via `pkg/alerts`; payloads carry only redacted findings, URLs are redacted in logs, redirects are refused, and failures never change the exit code (#814). |
| 2026-11-19 | core-engineer, qa | Separate policy-limited archive skips from real coverage gaps: per-failure `coverage: entry` lines, `skipped_by_policy` counts, and `--fail-on-coverage=gap|any` (default gap); e2e 03 covers both modes (supersedes #744). |
| 2026-11-17 | architect | Raise the minimum Go version to 1.26.11 for the net/http fix GO-2026-6859; no new govulncheck exception. |
| 2026-11-17 | detector-engineer, qa | Declare provider-confirmed assurance for 11 authenticated verifiers and fail CI when a new Verifier omits `MaxVerificationAssurance` (existing ones frozen in `pkg/detectors/all/assurance_allowlist_test.go`). |
| 2026-11-07 | architect | Upgrade the indirect `github.com/klauspost/compress` (via go-containerregistry, used by `pkg/sources/dockerimage` layer decompression) to v1.20.2 to fix GO-2026-6865 in its zstd decoder; govulncheck stays fail-closed with no new exception. |
| 2026-11-01 | architect | Split `test.yml` static gates (gofmt, staticcheck, vet, govulncheck, build) into a parallel hikae-flash `lint` job so the hikae-long `test` job carries only the race and boundary tests (plenoai/pleno-dlp run 41201387996, 607s critical path). |
| 2026-10-31 | architect | Move the bounded `test.yml` opf-native job to hikae-flash so it no longer serializes behind `test` on the hikae-long pool; the release native job stays on hikae-long (#722). |
| 2026-10-31 | connector-engineer, qa | Exercise cross-origin redirects alongside same-origin ones in the native Git authenticated redirect test so neither target receives Authorization (#458). |
| 2026-10-31 | architect | Bound opf_native vet, staticcheck, and race tests to native packages and their tested CLI/registry/engine reverse dependencies (HikaruEgashira/hikaevi#6). |
| 2026-10-31 | connector-engineer, core-engineer, qa | Verify authenticated local GitHub App/GHE clone followed by credential-free offline history walking, plus filtered/full all-branch and incremental metadata parity (#378). |
| 2026-10-30 | architect, core-engineer, qa | Probe an executable temporary directory for the composite action, reject multiline paths, and validate cleanup targets (iac-aws #701). |
| 2026-10-30 | core-engineer, connector-engineer, qa | Move the diff reducer into `pkg/sources/stdin` and thread its per-line path:line map into `StdinMeta.Locations` (protect, git/cursor hooks, `scan stdin --diff`) so allowlist `path` entries match diff findings; preserve each occurrence across files to prevent cross-file suppression (#502). |
| 2026-10-30 | detector-engineer, core-engineer, qa | Enforce shared Raw/RawV2-safe displays at built-in detector returns and output boundaries; check every detector fixture through a common redaction assertion (#503). |
| 2026-10-30 | connector-engineer, qa | Scope native Git Authorization headers to the validated clone URL and reject redirects for authenticated clone/ref probes; exercise same-origin path redirects with real Git (#458). |
| 2026-10-27 | core-engineer, qa | Reconcile #611 with the dedicated feedback relay and spool: keep crash opt-in independent, preserve the feedback endpoint on telemetry toggles, support implicit stdin and `-y`, and verify local throttling and explicit send behavior. |
| 2026-10-21 | architect | Raise the module's minimum Go version to 1.26.10 so `go-version-file` CI uses the crypto/x509 fix for GO-2026-6809; leave the existing GO-2026-5932 exception unchanged (#454). |
| 2026-10-20 | qa, core-engineer | Remove backticks from CLI flag usage that Cobra treats as value placeholders; retain the recursive regression guard (#491). |
| 2026-10-20 | architect | Align tag-release checks with main, route measured race/native jobs to hikae-long, and provision Git, CMake, and Ruby in their consuming jobs (#650, #565). |
| 2026-10-20 | architect | Record clean flash capacity before the portable release build and serialize GoReleaser target builds to prevent peak disk exhaustion (#661). |
| 2026-10-18 | architect, qa | Drop the ad-hoc mise `go:` dogfooding pin that drifted ~20 minors behind; dogfood the signed release via the Homebrew tap, guarded by `docs/dogfooding.md` and `tests/ci/dogfooding_test.go`. |
| 2026-10-18 | qa, core-engineer | Parse `protect` unified diffs by hunk state so added content beginning with `++` (rendered `+++...`) is scanned; `+++ b/<path>` counts as a file header only outside a hunk (before the first `@@`), with regression tests pinning double-plus content, removed `---` lines, the `\ No newline` marker, and multi-file hunks through `stagedDiffForScan`. |
| 2026-10-18 | architect, core-engineer, connector-engineer, qa | Publish the `pleno-dlp.crash/v1` crash-report schema; assert the Go `crash.Report` struct and the vendored `plenoai.com` relay `validate()` against it so field drift fails CI on either side. |
| 2026-10-18 | connector-engineer, core-engineer, qa | Attribute git findings to `Data[0]`: the go-git fallback emits one segment per added hunk with the leading-context line, native `beginAddedLine`/`nativeAddedHunks` follow the same rule, and the `Line`-means-`Data[0]` contract is documented on the line-bearing metadata structs with a shared engine contract test. |
| 2026-10-18 | core-engineer | Fold local `--crash-report` into the shared `pkg/telemetry/crash` report schema and redactor (`kind: crash`, canonical `Encode`); the file is byte-identical to `telemetry show-last` and the private struct is gone (#559, #586). |
| 2026-10-18 | core-engineer, qa | Add local-only `--crash-report <path>`; record flags given before the subcommand in crash invocation descriptions (#516); build the git-hook end-to-end test binary once per package in `TestMain`. |
| 2026-10-18 | Claude, core-engineer | Add opt-in anonymized crash telemetry (`pleno-dlp telemetry`, supervisor re-exec, relay at crash.plenoai.com) and a native git pre-commit target (`hooks install|print|run git`) that delegates to `protect`; protect, the git hook, and the cursor hook now share one staged-diff transform. |
| 2026-09-22 | Codex, core-engineer, qa | Reuse decoder scan scratch across sequential passes; allocate decode buffers and compile line-detector regexps only after eligible content is found. |
| 2026-09-22 | connector-engineer, qa | Read filesystem inputs larger than 512 KiB on demand to avoid retaining medium file bodies in queued chunks. |
| 2026-09-22 | Codex, connector-engineer, qa | Preserve ordered GitHub sink errors across cancellation branches while retaining caller cancellation and deadline errors. |
| 2026-09-22 | architect, core-engineer, detector-engineer, connector-engineer | Build compact keyword DFA tables without temporary trie maps, borrow buffered archive roots, preallocate bounded gzip bodies, and reject impossible detector candidates while preserving match alignment. |
| 2026-09-22 | architect, core-engineer, detector-engineer, connector-engineer, qa | Stream large bodies, batch finding-span searches, reduce archive buffers, and preserve source errors and checkpoints; source consumers must handle optional `Chunk.Open` payloads. |
| 2026-09-22 | Codex, architect | Moved benchmark tooling and research to the private pleno-dlp-reports repository; product builds and tests remain here. |
| 2026-09-22 | Devin, Codex, core-engineer, qa | Resolve streamed Raw positions with bounded indexes built for dense groups and lazy prefix observation; preserve earliest spans, line numbers, cancellation, and read errors. |
| 2026-09-22 | Devin, connector-engineer, qa | Open worktreeConfig repositories and linked worktrees without modifying repository config; continue rejecting unknown extensions. |
| 2026-09-22 | Devin, connector-engineer, Codex, qa | Stream retained content and merge resolutions in existing partial clones; keep incomplete coverage from advancing checkpoints. GitHub mirrors remain complete while #378 transfer and scale acceptance is pending. |
| 2026-10-18 | core-engineer, qa | Add `engine.ScanBytes`/`ScanBytesWithDetectors`, an offline in-memory scan that returns detector results through the standard engine pipeline with `NoVerify` forced, so crash telemetry and git hooks no longer re-implement the keyword prefilter and detector iteration. |
| 2026-10-20 | core-engineer, qa | Keep SARIF source locations valid when object-store bucket metadata is malformed; valid buckets remain authorities, malformed buckets remain escaped path data (#483). |
