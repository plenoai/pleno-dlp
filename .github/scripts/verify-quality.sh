#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_REF:?} == refs/tags/* ]]
sha=$(git rev-parse --verify "${GITHUB_SHA:?}^{commit}")
[[ $(git rev-parse HEAD) == "$sha" && $(git rev-parse --verify "$GITHUB_REF^{commit}") == "$sha" ]]
repo="repos/${GITHUB_REPOSITORY:?}"
# Bind membership and protection to the same observed main tip.
main=$(gh api "$repo/branches/main" | jq -er 'select(.protected == true) | .commit.sha')
git merge-base --is-ancestor "$sha" "$main"

gh api --paginate "$repo/commits/$sha/check-runs?app_id=6070083&check_name=Treewitness%20%2F%20local-quality&filter=all&per_page=100" |
  jq -se --arg sha "$sha" -f .github/scripts/treewitness-check.jq
