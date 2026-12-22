#!/usr/bin/env bash
# Commit the quality receipt for HEAD_SHA on BRANCH through the Git Data API.
# Run from the default-branch checkout. The pull request commit is fetched as
# objects only; no file from it is checked out or executed.
set -euo pipefail
: "${GITHUB_REPOSITORY:?}" "${HEAD_SHA:?}" "${BRANCH:?}"
[[ $HEAD_SHA =~ ^[0-9a-f]{40}$ ]]
git fetch --quiet --no-tags --depth=1 origin "$HEAD_SHA"
receipt=$(bash .github/scripts/local-run.sh digest "$HEAD_SHA")
repo=repos/$GITHUB_REPOSITORY
branch_path=$(jq -rn --arg b "$BRANCH" '$b|@uri')
current=$(gh api "$repo/git/ref/heads/$branch_path" --jq .object.sha)
if [[ $current != "$HEAD_SHA" ]]; then
  echo "branch moved to $current; skipping stale receipt" >&2
  exit 0
fi
base_tree=$(git rev-parse "$HEAD_SHA^{tree}")
tree=$(jq -n --arg base "$base_tree" --arg content "$receipt"$'\n' \
  '{base_tree: $base, tree: [{path: ".github/local-runs/quality", mode: "100644", type: "blob", content: $content}]}' |
  gh api "$repo/git/trees" --input - --jq .sha)
commit=$(jq -n --arg tree "$tree" --arg parent "$HEAD_SHA" \
  '{message: "chore: record quality receipt", tree: $tree, parents: [$parent]}' |
  gh api "$repo/git/commits" --input - --jq .sha)
gh api -X PATCH "$repo/git/refs/heads/$branch_path" -f sha="$commit" -F force=false --jq .object.sha
printf 'Recorded %s on %s as %s\n' "$receipt" "$BRANCH" "$commit"
