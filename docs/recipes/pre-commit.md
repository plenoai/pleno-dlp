# Pre-commit hook

The [pre-commit framework](https://pre-commit.com/) installs Pleno DLP
with `go install`. It scans staged files, not just the lines you changed.
For an offline check of added lines only, use the
[native Git hook](#without-the-pre-commit-framework) instead.
Add the framework hook to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/plenoai/pleno-dlp
    rev: v0.53.0     # pin to a released tag
    hooks:
      - id: pleno-dlp
```

The framework runs `pleno-dlp scan filesystem` with `--fail-on high` and
`--no-default-excludes` on the selected text files. Supported detectors
can contact providers by default. PII detection is off unless you configure
an [engine](../pii-detection.md). See [staged rollout](staged-rollout.md)
before changing the threshold.

## Without the pre-commit framework

```sh
pleno-dlp hooks install git            # writes <git-dir>/hooks/pre-commit
pleno-dlp hooks print git > hook.sh    # for core.hooksPath, home-manager, lefthook
```

The native Git hook checks staged additions for secrets offline. It
reports masked values with file paths and line numbers. By default it
blocks commits with High or Critical findings but allows commits if the
hook itself fails. For formatted output or provider verification, run
`pleno-dlp protect` directly. See [native Git hook behavior](../hooks.md#git-native-pre-commit).

### Migrating from gitleaks

| gitleaks | pleno-dlp |
|---|---|
| `gitleaks git --staged --redact` (pre-commit) | `pleno-dlp hooks run git` (installed by `hooks install git`) |
| `gitleaks git --staged` (scripted or CI) | `pleno-dlp protect` (`--format json\|sarif`, `--fail-on`) |
| `gitleaks git --pre-commit` (unstaged) | `pleno-dlp protect --no-staged` |
| `.gitleaksignore` / `[allowlist]` | `.pleno-allow.json` (below) |
| `--no-verify` bypass | `git commit --no-verify` (unchanged) |

`--redact` has no pleno-dlp equivalent because the hook always masks.
The JSON output includes a safe `redacted` rendering and a SHA-256
`secret_hash`; table and hook output show only the safe rendering. Output
boundaries check the rendering against both `Raw` and `RawV2` and replace
it with a common mask when it contains either full value. The hook limits
that safe rendering to its first six characters without adding a suffix.

Remove the gitleaks hook before installing, because `hooks install git`
refuses to overwrite a `pre-commit` file that pleno-dlp did not write.

## Bypass for an emergency

```sh
git commit --no-verify -m "fix prod"
```

Bypassing must always be exceptional — log a follow-up issue to
either rotate the leaked secret or add it to `.pleno-allow.json` if
it's a known-noise pattern.

## Deeper local scan

Neither hook checks the entire repository history. Periodically scan the
working tree and recent commits:

```sh
pleno-dlp scan filesystem .
pleno-dlp scan git --repo . --max-depth 1000
```

## Allowlist for known fixtures

Place `.pleno-allow.json` at the repo root:

```json
{
  "entries": [
    {"path": "fixtures/sample.env", "detector": "AWS",
     "raw": "AKIAIOSFODNN7EXAMPLE",
     "reason": "AWS documentation example used in a test fixture"}
  ]
}
```

The native hook preserves the paths of staged additions. Combine `path`
with a detector and a known fixture value to avoid suppressing unrelated
findings. Review [allowlist patterns](allowlist-patterns.md) before adding
exceptions.
