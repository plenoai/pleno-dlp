<p align="center">
  <img src="docs/assets/banner.png" alt="Pleno DLP">
</p>

<h1 align="center">Pleno DLP</h1>

<p align="center">
  <strong>Risk-Based Detection of PII and Secrets for Continuous Forensics</strong>
</p>

<p align="center">
  <a href="https://github.com/plenoai/pleno-dlp/releases">
    <img alt="release" src="https://img.shields.io/github/v/release/plenoai/pleno-dlp">
  </a>
  <a href="https://github.com/plenoai/pleno-dlp/blob/main/LICENSE">
    <img alt="license" src="https://img.shields.io/github/license/plenoai/pleno-dlp">
  </a>
  <a href="https://github.com/plenoai/pleno-dlp/blob/main/go.mod">
    <img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/plenoai/pleno-dlp?logo=go&amp;logoColor=white">
  </a>
  <a href="https://speakerdeck.com/hikaruegashira/policy-driven-pii-control-for-your-company" title="View the OASec 2026 presentation slides on Speaker Deck">
    <img alt="Presented at OASec 2026: Policy-Driven PII Control for Your Company (slides)" src="https://img.shields.io/badge/Presented%20at-OASec%202026-16845B">
  </a>
</p>

Pleno DLP helps you trace an exposure back to a commit, assess its impact,
and spot new findings on later scans. The CLI scans for secrets by default.
Enable a [PII engine](#pii-detection) to look for personally identifiable
information (PII) in the same scan.

## Quick start

Install the CLI with Go, or use the [signed release](#install-with-aqua).
Run these commands from a Git repository:

```sh
go install github.com/plenoai/pleno-dlp/cmd/pleno-dlp@latest
pleno-dlp scan filesystem . --no-verify
pleno-dlp scan git --repo . --max-depth 200 --no-verify
git diff --cached | pleno-dlp scan stdin --diff --no-verify
```

These examples skip provider checks. Without `--no-verify`, supported
detectors can send candidate credentials to their providers. Only run
verification on credentials you have permission to check.

## Investigate an exposure

Suppose a pull request removes an API key. A scan of the current files may
miss it, but the key can still be present in earlier commits. Scan Git
history to trace the key, then check new changes in CI.

```sh
pleno-dlp scan git --repo . --format json > ../history.json
git diff origin/main...HEAD | pleno-dlp scan stdin --diff --format sarif > ../changes.sarif
```

- **Trace the exposure.** Use the commit and file location in the history
  report. The diff scan checks only added lines, not the lines being removed.
- **Prioritize the response.** Check the key's verification verdict and
  assurance level. For supported credentials, [map access](docs/blast-radius.md)
  to identify affected resources. Rotate compromised credentials even if the
  pull request has already removed them.
- **Track changes.** Schedule [incremental rescans](docs/recipes/github-history-scan.md#incremental-rescans)
  in CI. Keep reports for each run separately from the scan checkpoint.
  Compare JSON fingerprints across scans of the same scope, or use a reviewed
  [baseline](docs/baseline.md) to suppress accepted findings.

By default, the CLI reports findings at all severities and exits with code
`1` for High or Critical findings. Check stderr for coverage gaps and PII
engine startup warnings before treating a clean report as evidence. See
[output and gating](docs/output-and-gating.md) for exit codes and audit reports.

## Install with aqua

[aqua](https://aquaproj.github.io/) verifies the signature on `checksums.txt`
and the GitHub artifact attestation. Use the
[plenoai registry](https://github.com/plenoai/aqua-registry), not the
standard registry:

```yaml
# aqua.yaml
checksum:
  enabled: true
  require_checksum: true
registries:
  - name: plenoai
    type: github_content
    repo_owner: plenoai
    repo_name: aqua-registry
    ref: <commit SHA> # pin for reproducibility
    path: registry.yaml
packages:
  - name: plenoai/pleno-dlp@<version>
    registry: plenoai
```

Replace the placeholders with a registry commit and a release tag. Approve
the [registry policy](aqua/aqua-policy.yaml) with
`aqua policy allow aqua/aqua-policy.yaml`, then run `aqua i`. This repository
[pins its own release](docs/dogfooding.md) in [`aqua/aqua.yaml`](aqua/aqua.yaml).

## Sources

Scan files, Git history, standard input, cloud storage, and services such
as GitHub, GitLab, Bitbucket, Slack, Notion, Confluence, and Jira. Limit
Git scans by branch, depth, date, or commit range.

```sh
pleno-dlp scan git --repo ./repo --branch main --max-depth 500
pleno-dlp scan git --repo . --branch HEAD --since-commit origin/main   # PR range only
pleno-dlp scan git --repo . --branch HEAD --branch-root-commit "$FORK_POINT"  # inclusive
git diff | pleno-dlp scan stdin --diff --label git-diff
pleno-dlp scan github --org acme
pleno-dlp sources list
```

## Detectors

Pleno DLP registers [723 built-in detector types](docs/counts.md), including
the optional PII detectors. Add [custom rules](docs/custom-rules.md),
review [allowlists and inline exceptions](docs/baseline.md), and reuse
[scan settings](docs/config.md) across runs.

```sh
pleno-dlp detectors list
pleno-dlp scan filesystem ./repo --format sarif > findings.sarif
```

## Verification

The CLI attempts verification by default for [supported credentials](docs/verify-coverage.md).
`verified` means the detector's check passed. `unverified` includes credentials
that were never checked. `indeterminate` means the check could not finish.
Use [verification assurance](docs/output-and-gating.md#verification-verdicts)
to distinguish provider confirmation from weaker evidence. These checks do
not verify identities in PII findings.

```sh
pleno-dlp detectors list --verify-status
```

## Revocation

Revocation is optional and irreversible. Check [provider support and
authorization requirements](docs/revoke-support.md) before acting. The
standalone command does not verify the supplied credential first. Preview
the operation with `--dry-run` and keep the [JSON Lines audit trail](docs/audit-trail-schema.md)
with `--audit-trail <path>` (default: stderr).

```sh
pleno-dlp detectors list --revoke-support
printf '%s\n' "$LEAKED_TOKEN" | pleno-dlp revoke --detector github --secret - --dry-run
```

## PII detection

PII detection is off by default. To check for PII in process, use the
`opf_native` build and select `openai-pf-native`. The standard `go install`
and aqua builds do not include this engine. The [PII setup guide](docs/pii-detection.md)
covers the dedicated Linux Arm64 release, model downloads, and the alternative
`anonymize` engine, which runs as a [separate local server](anonymize/).

```sh
pleno-dlp scan filesystem ./src --pii-engine=openai-pf-native --format json
```

An isolated email address starts at Medium severity. Five PII findings in
one CSV file raise the severity to Critical. Check who can access the file
and restrict access to exposed records.

## Library (Go, Python, Node.js)

Embed the secret scanner with the [Go API or Python and Node.js bindings](docs/library.md).
Library scans are offline by default and do not start a PII engine. To add
secret detection to a Presidio pipeline, use the [Presidio integration](integrations/presidio/README.md).

## GitHub Action

On an Arm64 runner, the [GitHub Action](docs/output-and-gating.md#github-action)
verifies the release checksums and scans the checked-out files. Upload the
SARIF report in a separate step, even if the scan fails the severity check.

```yaml
- uses: actions/checkout@v7
- uses: plenoai/pleno-dlp@v0.62.0
  with:
    sarif-file: results.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif
```

See the [CI recipes](docs/recipes/README.md) for pull requests and scheduled scans.

## Git and agent hooks

Use `pleno-dlp protect` to check staged additions, or install an
[offline hook](docs/hooks.md) for Git, Claude Code, or Cursor. The hooks
check for potential secrets without contacting providers.

```sh
pleno-dlp hooks install git
pleno-dlp hooks install claude-code
pleno-dlp hooks install cursor
```

## Crash reports (opt-in)

The CLI stores redacted crash reports locally. Uploads are off unless you
run `pleno-dlp telemetry enable`. See [crash reports](docs/telemetry.md)
to inspect a report or configure your own relay.

## Feedback

`pleno-dlp feedback [message]` (or `--stdin`) sends a redacted message to the
maintainers independently of crash reporting. The CLI saves a local copy
and asks for confirmation unless you pass `--yes`. See [feedback](docs/feedback.md).

## License

[AGPL-3.0](LICENSE)
