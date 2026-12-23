#!/usr/bin/env bash
# GitHub verifies commit signatures, and the commit tree covers the local record.
set -euo pipefail
sha=$(git rev-parse --verify "${GITHUB_SHA:?}^{commit}")
[[ $(git rev-parse HEAD) == "$sha" ]] || { echo 'unexpected checkout' >&2; exit 1; }
if [[ ${GITHUB_REF:?} == refs/tags/* ]]; then
  tagged=$(git rev-parse --verify "$GITHUB_REF^{commit}")
  [[ $tagged == "$sha" ]]
  git merge-base --is-ancestor "$tagged" refs/remotes/origin/main
fi
# Accept either proof: the local receipt in the tree, or a successful
# quality-gate run for the push of this commit to main. Pull request runs do not
# count here, because the pull request controls their workflow file; the push run
# reuses one only after reuse-pr-gate.sh proved that it ran this commit's tree.
if ! bash .github/scripts/local-run.sh verify "$sha"; then
  passed=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/quality-gate.yml/runs?branch=main&event=push&status=success&head_sha=$sha&per_page=1" --jq '.total_count')
  [[ $passed =~ ^[1-9][0-9]*$ ]] || { echo "no local receipt and no successful quality-gate run on main for $sha" >&2; exit 1; }
fi

# The last main commit before adoption is the initial trust boundary. A tag or
# rerun may be older than the latest successful push, so use it only if it is
# on the first-parent path to this checkout.
base=2f4ad53f9cd372b9763da05e8d0c7c3e0f8f0395
chain=$(git rev-list --first-parent "$sha")
grep -Fxq "$base" <<<"$chain" || { echo 'commit outside trusted history' >&2; exit 1; }
[[ $sha != "$base" ]] || { echo 'commit predates local quality records' >&2; exit 1; }
run=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/test.yml/runs?branch=main&event=push&status=success&per_page=1" --jq '.workflow_runs[0] | select(.) | [.id, .head_sha] | @tsv')
read -r run_id previous <<<"$run"
since_adoption=$(git rev-list --first-parent "$base..$sha")
if [[ -n "$previous" ]] && grep -Fxq "$previous" <<<"$since_adoption"; then
  # Successful runs from the previous workflow ran the tests directly. Only
  # advance the boundary for a run whose local-provenance step succeeded.
  checked=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id/jobs" --jq '
    any(.jobs[]; .name == "verify" and .conclusion == "success" and
      any(.steps[]; .name == "Verify commit signatures and local quality record" and .conclusion == "success"))')
  if [[ $checked == true ]]; then
    base=$previous
  fi
fi
commits=$(git rev-list --first-parent "$base..$sha")
for commit in ${commits:-$sha}; do
  verified=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit" --jq '.commit.verification.verified')
  [[ $verified == true ]] || { echo "unverified commit: $commit" >&2; exit 1; }
done
printf 'Verified local quality record for %s\n' "$sha"
