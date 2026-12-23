#!/usr/bin/env bash
# Exit 0 only when the quality suite already passed on exactly the tree of this
# main commit, in the pull_request run of quality-gate for the merged pull request.
# Any doubt or API error exits 1, and the caller runs the suite.
#
# A pull_request run checks out the merge of the head into main and takes its
# workflow file from that merge. If main stood at this commit's parent when the
# run was created, and merging the head into that parent yields this tree, the
# run executed this commit's workflow on this commit's content. Only git objects
# and GitHub's own run records are used, never output of the pull request's run.
set -euo pipefail
sha=${1:?usage: reuse-pr-gate.sh <main-sha> <previous-main-sha>}
before=${2:?usage: reuse-pr-gate.sh <main-sha> <previous-main-sha>}
repo=repos/${GITHUB_REPOSITORY:?}
runs=$repo/actions/workflows/quality-gate.yml/runs
no() { echo "cannot reuse a pull request result: $1" >&2; exit 1; }

[[ $sha =~ ^[0-9a-f]{40}$ && $before =~ ^[0-9a-f]{40}$ ]] || no 'invalid commit'
parent=$(git rev-parse --verify "$sha^1^{commit}") || no 'no parent'
[[ $parent == "$before" ]] || no 'the push holds more than one commit'

pull=$(gh api "$repo/commits/$sha/pulls" | jq -r --arg sha "$sha" --arg repo "$GITHUB_REPOSITORY" '
  [.[] | select(.merged_at != null and .merge_commit_sha == $sha and .base.ref == "main" and
    .head.repo.full_name == $repo)] | select(length == 1) | .[0] | "\(.number) \(.head.sha)"') || no 'pull request lookup failed'
read -r number head <<<"$pull" || true
[[ ${number:-} =~ ^[1-9][0-9]*$ && ${head:-} =~ ^[0-9a-f]{40}$ ]] || no 'not the merge of one pull request from this repository'

git cat-file -e "$head^{commit}" 2>/dev/null ||
  git fetch --quiet --no-tags origin "refs/pull/$number/head" || no 'head fetch failed'
merged=$(git merge-tree --write-tree "$parent" "$head") || no 'the head does not merge cleanly'
[[ $merged == "$(git rev-parse "$sha^{tree}")" ]] || no 'main differs from the tested merge'

# Main moved to the parent when its push run was created. The minute of margin
# covers the delay before GitHub refreshes the pull request's merge commit.
moved=$(gh api "$runs?head_sha=$parent&branch=main&event=push&per_page=100" |
  jq -r '[.workflow_runs[].created_at | fromdateiso8601] | min // empty') || no 'main run lookup failed'
[[ $moved =~ ^[0-9]+$ ]] || no 'no push run for the previous main commit'
run=$(gh api "$runs?head_sha=$head&event=pull_request&status=success&per_page=100" |
  jq -r --arg head "$head" --argjson after "$((moved + 60))" '
    [.workflow_runs[] | select(.head_sha == $head and .event == "pull_request" and .conclusion == "success" and
      (.created_at | fromdateiso8601) >= $after)] | max_by(.id) | .id // empty') || no 'pull request run lookup failed'
[[ $run =~ ^[0-9]+$ ]] || no 'no successful run against the previous main commit'

# A run that passed on Treewitness proved the head, not its merge into main.
gh api "$repo/actions/runs/$run/jobs" | jq -e '
  any(.jobs[]; .name == "quality-gate" and .conclusion == "success" and
    any(.steps[]; .name == "Run quality suite" and .conclusion == "success"))' >/dev/null || no 'that run did not execute the suite'
echo "Pull request #$number passed the suite on this tree in run $run"
