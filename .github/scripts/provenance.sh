#!/usr/bin/env bash
# Signed record of what CI verified for a main commit (docs/provenance.md).
#
#   attest DIR  Check that GitHub verified the signature of every first-parent
#               commit since the last attested one, then write DIR/ci-attestation.json,
#               an in-toto statement about this commit, and sign it with Sigstore
#               keyless. A failed check is recorded and signed too, and exits 1.
#               QUALITY is the result of the quality-gate job.
#   verify DIR  Check that the commit is on main and that the main push run of
#               quality-gate.yml signed a passing statement about it. Leaves the
#               statement and its bundle in DIR.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
repo=${GITHUB_REPOSITORY:?}
out=${2:?usage: provenance.sh attest|verify <dir>}
sha=$(git rev-parse --verify "${GITHUB_SHA:?}^{commit}")
[[ $(git rev-parse HEAD) == "$sha" ]] || { echo 'unexpected checkout' >&2; exit 1; }
runs=repos/$repo/actions/workflows/quality-gate.yml/runs
statement=$out/ci-attestation.json
bundle=$statement.sigstore.json
type=https://github.com/plenoai/pleno-dlp/blob/main/docs/provenance.md#ci-verification-v1

# The newest successful main run on this commit's first-parent path. Runs before
# this script existed did not check signatures, so they do not count; the
# fallback is the v0.78.0 commit, whose release checked the history before it.
trust_base() {
  local chain heads head
  chain=$(git rev-list --first-parent "$sha")
  heads=$(gh api "$runs?branch=main&event=push&status=success&per_page=50" --jq '.workflow_runs[].head_sha')
  for head in $heads e28603aeadb544f96990140730c4a2ca41974196; do
    grep -Fxq "$head" <<<"$chain" || continue
    if [[ $head == e28603aeadb544f96990140730c4a2ca41974196 ]] ||
      git cat-file -e "$head:.github/scripts/provenance.sh" 2>/dev/null; then
      echo "$head"
      return
    fi
  done
  echo 'commit outside trusted history' >&2
  return 1
}

signatures() { # base
  local commits commit verified
  commits=$(git rev-list --first-parent "$1..$sha") || return 1
  for commit in ${commits:-$sha}; do
    verified=$(gh api "repos/$repo/commits/$commit" --jq '.commit.verification.verified') || return 1
    [[ $verified == true ]] || { echo "::error::unverified commit: $commit" >&2; return 1; }
  done
}

case $1 in
  attest)
    base=$(trust_base)
    signed=FAILED
    if signatures "$base"; then signed=PASSED; fi
    suite=FAILED
    if [[ ${QUALITY:?} == success ]]; then suite=PASSED; fi
    mkdir -p "$out"
    jq -n --arg sha "$sha" --arg repo "$repo" --arg base "$base" --arg type "$type" \
      --arg signed "$signed" --arg suite "$suite" --arg workflow "${GITHUB_WORKFLOW_REF:?}" \
      --arg run "${GITHUB_SERVER_URL:?}/$repo/actions/runs/${GITHUB_RUN_ID:?}/attempts/${GITHUB_RUN_ATTEMPT:?}" '{
        _type: "https://in-toto.io/Statement/v1",
        subject: [{name: "git+https://github.com/\($repo)", digest: {gitCommit: $sha}}],
        predicateType: $type,
        predicate: {
          commit: $sha, trustBase: $base,
          checks: [{name: "commit-signatures", result: $signed}, {name: "quality-suite", result: $suite}],
          passed: ($signed == "PASSED" and $suite == "PASSED"),
          workflow: $workflow, run: $run
        }
      }' >"$statement"
    cosign sign-blob --yes --bundle "$bundle" "$statement" >/dev/null
    jq -c .predicate.checks "$statement"
    jq -e .predicate.passed "$statement" >/dev/null
    ;;
  verify)
    git merge-base --is-ancestor "$sha" refs/remotes/origin/main || { echo "$sha is not on main" >&2; exit 1; }
    run=$(gh api "$runs?branch=main&event=push&status=success&head_sha=$sha&per_page=1" --jq '.workflow_runs[0].id // empty')
    [[ $run =~ ^[0-9]+$ ]] || { echo "no successful quality-gate run on main for $sha" >&2; exit 1; }
    gh run download "$run" --repo "$repo" --name ci-attestation --dir "$out"
    # The certificate, not the artifact store, proves which workflow and commit signed.
    cosign verify-blob --bundle "$bundle" \
      --certificate-identity "https://github.com/$repo/.github/workflows/quality-gate.yml@refs/heads/main" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --certificate-github-workflow-sha "$sha" \
      --certificate-github-workflow-trigger push \
      "$statement"
    jq -e --arg sha "$sha" --arg type "$type" '
      .predicateType == $type and .subject[0].digest.gitCommit == $sha and .predicate.passed == true
    ' "$statement" >/dev/null || { echo "the attestation is not a pass of $sha" >&2; exit 1; }
    echo "CI attested $sha"
    ;;
  *) echo 'usage: provenance.sh attest|verify <dir>' >&2; exit 2 ;;
esac
