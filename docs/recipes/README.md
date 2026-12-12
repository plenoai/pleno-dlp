# Pleno DLP recipes

Use short checks on each change and scheduled scans to investigate earlier
exposures. The CLI scans for secrets by default. To check for personal data
as well, [configure a PII engine](../pii-detection.md) on the runner.

## Check new changes

- [Pre-commit hooks](pre-commit.md): compare a staged-file scan with an
  offline scan of added lines.
- [GitHub Actions](github-actions.md): scan a checkout or pull request diff,
  set a severity threshold, and upload SARIF to GitHub code scanning.
- [GitLab CI](gitlab-ci.md): check merge request changes and retain reports.

## Investigate and monitor exposures

- [GitHub history](github-history-scan.md): trace a finding to a commit,
  include comments and issues, and resume from a checkpoint on later runs.
- [Staged rollout](staged-rollout.md): review the first scan before deciding
  which findings should block a merge.
- [Allowlist patterns](allowlist-patterns.md): document narrow exceptions
  and audit suppressed findings.

Keep [scan reports](../output-and-gating.md) for each run. An incremental
checkpoint tracks scan progress; a [baseline](../baseline.md) records
accepted findings. Neither replaces the reports.
