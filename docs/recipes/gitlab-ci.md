# GitLab CI integration

Run Pleno DLP on each push and keep the SARIF report even when a finding
fails the job. This example uses a Linux Arm64 release and assumes
`sarif-converter` is available in the job environment. For PII scans,
[configure an engine](../pii-detection.md) before adding `--pii-engine`.

```yaml
# .gitlab-ci.yml
secret-scan:
  image: golang:1.25-alpine
  stage: test
  before_script:
    - apk add --no-cache curl tar
    - curl -fsSL https://github.com/plenoai/pleno-dlp/releases/latest/download/pleno-dlp_linux_arm64.tar.gz | tar xz -C /usr/local/bin pleno-dlp
  script:
    - pleno-dlp scan filesystem . --format sarif --fail-on high > findings.sarif
  after_script:
    - sarif-converter --type sast findings.sarif gl-sast-report.json
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.json
    paths:
      - findings.sarif
```

`reports.sast` expects GitLab's security report JSON schema. The conversion
runs separately so the scan's exit code controls the job. If you only need a
downloadable artifact, omit the conversion and `reports.sast` and keep
`findings.sarif` under `artifacts.paths`.

## Restrict to merge-request changes

For a merge request job, make Git and Pleno DLP available on the runner
and fetch enough history to find the merge base. `--diff` checks only
added lines. Periodically scan the full history as well: an earlier
commit can contain a secret that the merge request removes.

```yaml
secret-scan-mr:
  image: golang:1.25-alpine
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - BASE=$(git merge-base HEAD "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME")
    - git diff "$BASE"...HEAD | pleno-dlp scan stdin --diff --format sarif > findings.sarif
```

## Verification rate limiting

Verification requests can count against provider limits. Set the maximum
requests per second per host for scans on the default branch:

```yaml
verify:
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - pleno-dlp scan filesystem . --verify-rps 20 --fail-on critical
```
