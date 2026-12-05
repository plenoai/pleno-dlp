#!/usr/bin/env bash
set -euo pipefail
release=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$GITHUB_REF_NAME")
jq -e --arg tag "$GITHUB_REF_NAME" '.immutable and (.draft | not) and .tag_name == $tag' <<<"$release" >/dev/null
mkdir dist
gh release download "$GITHUB_REF_NAME" --dir dist --pattern '*.whl' --pattern '*.tgz'
manifest=$(python3 .github/scripts/release-packages.py manifest dist "${GITHUB_REF_NAME#v}")
jq -e --argjson expected "$manifest" '
  (.assets | map(select(.name | test("\\.(whl|tgz)$")) | {key: .name, value: .digest}) | from_entries) == $expected
' <<<"$release" >/dev/null
