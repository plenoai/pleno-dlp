# Provenance

A release can be traced back to a signed commit and the checks that passed on it.

| Stage | Record | Signed by |
| --- | --- | --- |
| Commit | Every first-parent commit on main | A key registered on GitHub, or GitHub for merges |
| CI | `ci-attestation.json`: the commit and the result of each check | `quality-gate.yml` on main (Sigstore keyless) |
| Release | Archives, packages and `checksums.txt` | `release.yml` on the version tag (Sigstore keyless, GitHub build provenance) |

No record of a local run is committed, so rebases never invalidate anything.

## quality-gate

`quality-gate` is the required status check on main. It runs
`.github/scripts/quality.sh`. Pull request runs hold a read-only token and sign
nothing. The job has no `if` condition because GitHub treats a skipped required
check as passed. `dogfooding-bump` dispatches the workflow on its branch because
`GITHUB_TOKEN` pushes fire no `pull_request` event.

On a push to main, `reuse-pr-gate.sh` skips the suite when all of these hold:
the push is the merge of one pull request from this repository; merging its head
into the previous main commit gives the pushed tree; its `pull_request` run
started at least a minute after main reached that previous commit; and that run
executed the suite successfully. The run then used this commit's workflow on this
commit's content. If main moved while the pull request was open, the suite runs
again.

## CI attestation

<a id="ci-verification-v1"></a>

After the suite, the `attest` job runs `provenance.sh attest` on main pushes. It
asks GitHub whether the signature of every first-parent commit since the trust
base is verified. The trust base is the newest main commit whose run passed this
check, so a failed push is checked again by the next one. The job then writes an
in-toto Statement v1:

- `subject` is the Git commit.
- `predicate.checks` lists `commit-signatures` and `quality-suite` with `PASSED`
  or `FAILED`; `predicate.passed` is true only when both passed.
- `predicate.trustBase`, `workflow` and `run` say what was compared and where.

The statement is signed with the workflow's GitHub OIDC identity and kept as the
`ci-attestation` artifact of the run. A failure is signed too, and fails the run.

## Release

`release.yml` runs `provenance.sh verify` before it builds anything. The tagged
commit must be on main, and its attestation must be a pass signed by
`quality-gate.yml@refs/heads/main` for a push of that commit. The attestation is
then published with the release. If a release fails because the main run has not
finished, rerun it after the run succeeds. To check a published attestation:

```sh
cosign verify-blob ci-attestation.json \
  --bundle ci-attestation.json.sigstore.json \
  --certificate-identity 'https://github.com/plenoai/pleno-dlp/.github/workflows/quality-gate.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
