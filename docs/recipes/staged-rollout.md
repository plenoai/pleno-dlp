# Staged rollout

Start with a report, review the existing findings, and decide which new
exposures should block a merge. The default threshold is High. Lowering
the threshold makes the policy stricter, not more permissive. If you
need PII coverage, [enable an engine](../pii-detection.md) from the first
scan and keep the same settings as you change the threshold.

## Stage 1 — audit (report-only)

Scan the checkout and upload the results without blocking merges. Run a
separate [history scan](github-history-scan.md) to find earlier exposures.

```yaml
# .github/workflows/secret-scan.yml
- name: Scan filesystem (audit)
  run: |
    pleno-dlp scan filesystem . \
      --format sarif \
      --fail-on any \
      > findings.sarif
  continue-on-error: true   # never block merges in this stage

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: findings.sarif
```

`continue-on-error: true` also lets the workflow continue after operational
failures. Review the scan logs for coverage gaps and startup warnings.
Changing `--fail-on` does not change which findings appear in the report.

- **Exposed credential:** check the verdict and assurance. Rotate the
  credential and remove it from the working tree. Removing it from a file
  does not invalidate it or erase earlier commits.
- **Exposed personal data:** review the affected records and who could
  access them. Restrict access and remove unnecessary copies.
- **Accepted finding or false positive:** document the reason and use a
  [narrow allowlist entry](allowlist-patterns.md) or a reviewed
  [baseline](../baseline.md). Revisit these exceptions periodically.

## Stage 2 — gate on the default (critical + high)

After reviewing the backlog, require the scan job to pass before merging.
Remove `continue-on-error` and keep the report upload under `if: always()`.
The example assumes you have created `.pleno-allow.json`.

```yaml
- name: Scan filesystem (gated)
  run: |
    pleno-dlp scan filesystem . \
      --format sarif \
      --allowlist .pleno-allow.json \
      > findings.sarif
```

To start with a less restrictive gate, block only on Critical findings:

```yaml
- run: pleno-dlp scan filesystem . --allowlist .pleno-allow.json --fail-on critical
```

## Stage 3 — tighten the threshold

Use `--fail-on medium` to include isolated PII findings when detection is
enabled. Clusters of PII can already reach High or Critical. Use `any`
when the team is ready to review every unsuppressed finding:

```yaml
- run: pleno-dlp scan filesystem . --allowlist .pleno-allow.json --fail-on any
```

## Keep verification filters separate from severity

```sh
pleno-dlp scan filesystem . --only-verified
```

`--only-verified` changes which findings are reported. It omits PII and
unverified secrets, but retains indeterminate checks by default. For an
audit, keep the full report and review [verification assurance](../output-and-gating.md#verification-verdicts)
separately.

## Summary

| Stage | `--fail-on` | Blocks merges? | When to move on |
|---|---|---|---|
| 1. Audit | `any` + `continue-on-error: true` | No | Existing findings reviewed |
| 2. Default | `high` | High and Critical | Reviewers can handle additional findings |
| 3. Stricter checks | `medium` or `any` | Medium and above, or all unsuppressed findings | Review exceptions and coverage regularly |
