#!/usr/bin/env bash
# Exit 0 only when the official `Treewitness / local-quality` check succeeded on the commit.
# A failure, an API error, or no completed check within the wait exits 1, and
# the caller runs the suite instead.
set -euo pipefail
sha=${1:?usage: treewitness-status.sh <sha>}
[[ $sha =~ ^[0-9a-f]{40}$ ]]
interval=${TREEWITNESS_INTERVAL:-10}
for ((attempt = 1; attempt <= ${TREEWITNESS_ATTEMPTS:-12}; attempt++)); do
  conclusion=$(gh api "repos/${GITHUB_REPOSITORY:?}/commits/$sha/check-runs?app_id=6070083&check_name=Treewitness%20%2F%20local-quality&filter=latest&per_page=100" |
    jq -r --arg sha "$sha" '
      [.check_runs[] | select(.name == "Treewitness / local-quality" and .app.id == 6070083 and .head_sha == $sha)]
      | max_by(.id) | select(.status == "completed") | .conclusion') || conclusion=
  case $conclusion in
    success) echo "Treewitness passed on $sha"; exit 0 ;;
    '') sleep "$interval" ;;
    *) echo "Treewitness concluded $conclusion on $sha" >&2; exit 1 ;;
  esac
done
echo "Treewitness did not report on $sha" >&2
exit 1
