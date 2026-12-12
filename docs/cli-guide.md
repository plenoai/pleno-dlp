# Pleno DLP CLI guide

For a first scan, see the quick start in [English](../README.md) or
[日本語](../README.ja.md). The CLI scans for secrets by default. Add
`--pii-engine builtin` to check for personal data in English and Japanese
in the same scan. See [PII detection](pii-detection.md) for other engines.

## Install with aqua

[aqua](https://aquaproj.github.io/) verifies the signature on `checksums.txt`
and the GitHub artifact attestation. Use the
[plenoai registry](https://github.com/plenoai/aqua-registry), not the
standard registry. In `aqua.yaml`, pin a registry commit and a release tag:

```yaml
checksum:
  enabled: true
  require_checksum: true
registries:
  - name: plenoai
    type: github_content
    repo_owner: plenoai
    repo_name: aqua-registry
    ref: <commit SHA>
    path: registry.yaml
packages:
  - name: plenoai/pleno-dlp@<version>
    registry: plenoai
```

Save the [registry policy](../aqua/aqua-policy.yaml) as `aqua/aqua-policy.yaml`,
review it, then run:

```sh
aqua policy allow aqua/aqua-policy.yaml
aqua i
```

This repository [pins its own release](dogfooding.md) in
[`aqua/aqua.yaml`](../aqua/aqua.yaml).

## Scan a repository

Start with a local scan. `--no-verify` prevents detectors from sending
candidate credentials to providers. Only enable verification for credentials
you have permission to check.

```sh
pleno-dlp scan filesystem . --pii-engine builtin --no-verify
git diff --cached | pleno-dlp scan stdin --diff --no-verify
```

The diff scan checks added lines only. To self-scan the Pleno DLP repository,
run these commands at its root. Detector tests contain synthetic credentials,
so findings are expected. The repository's [allowlist](../.pleno-allow.json)
excludes specific fixtures. Add `--show-suppressed` to audit those exceptions.

By default, High or Critical findings cause exit code `1`. Check stderr for
coverage gaps and PII engine warnings before interpreting a clean report.
See [output and gating](output-and-gating.md) for report formats and exit codes.

## Investigate an exposure

Removing a key from a file does not remove it from earlier commits. Scan the
history to find the commit and file, then check what a pull request adds:

```sh
pleno-dlp scan git --repo . --no-verify --format json > ../history.json
git diff origin/main...HEAD | pleno-dlp scan stdin --diff --no-verify --format sarif > ../changes.sarif
```

On a checked-out feature branch, use `--since-commit` to exclude the boundary
commit or `--branch-root-commit` to include it:

```sh
BRANCH=$(git branch --show-current)
FORK_POINT=$(git merge-base HEAD origin/main)
pleno-dlp scan git --repo . --branch "$BRANCH" --since-commit origin/main --no-verify
pleno-dlp scan git --repo . --branch "$BRANCH" --branch-root-commit "$FORK_POINT" --no-verify
```

Review the [verification verdict and assurance](output-and-gating.md#verification-verdicts).
An unverified finding may simply mean that no check ran. For supported
credentials, [map access](blast-radius.md) to identify affected resources.
Rotate compromised credentials even if a later commit removed them.

Schedule [incremental rescans](recipes/github-history-scan.md#incremental-rescans)
and keep each report separate from the checkpoint. Compare fingerprints across
scans of the same scope, or use a reviewed [baseline](baseline.md) to suppress
accepted findings.

## Choose sources and detectors

```sh
pleno-dlp sources list
pleno-dlp scan github --org acme --no-verify
pleno-dlp detectors list --verify-status
pleno-dlp detectors list --revoke-support
```

See [source and detector coverage](counts.md), [custom rules](custom-rules.md),
[scan settings](config.md), and [verification coverage](verify-coverage.md).
Verification checks credentials, not the identities in PII findings.

Revocation is irreversible. The standalone command does not verify the
credential first. Check [provider requirements](revoke-support.md), preview
the operation with `--dry-run`, and retain the [audit trail](audit-trail-schema.md)
with `--audit-trail <path>` (default: stderr).

```sh
printf '%s\n' "$LEAKED_TOKEN" | pleno-dlp revoke --detector github --secret - --dry-run
```

## Integrate scans

- Check staged additions with `pleno-dlp protect` or install an
  [offline hook](hooks.md) for Git, Claude Code, or Cursor.
- Use the [GitHub Action](output-and-gating.md#github-action) on an Arm64
  runner or follow the [CI recipes](recipes/README.md) for scheduled checks.
- Embed the scanner with the [Go API or Python and Node.js bindings](library.md),
  or use the [Presidio integration](../integrations/presidio/README.md).

## Crash reports and feedback

The CLI stores redacted crash reports locally. Automatic uploads are off
by default. Inspect a report with `pleno-dlp telemetry show-last` or opt in
with `pleno-dlp telemetry enable`. See [crash reports](telemetry.md) to
configure your own relay.

`pleno-dlp feedback [message]` (or `--stdin`) sends a redacted message to
the maintainers independently of crash reporting. The CLI saves a local copy
and asks for confirmation unless you pass `--yes`. See [feedback](feedback.md).
