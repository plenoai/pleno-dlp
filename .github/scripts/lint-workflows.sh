#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
GOBIN="$bin" go install github.com/sisaku-security/sisakulint/cmd/sisakulint@v0.3.8

# Ephemeral runners share no job state. Preserve advisory findings in the log;
# an invocation or scanner failure must still fail the quality run.
status=0
"$bin/sisakulint" -ignore self-hosted-runner || status=$?
case $status in
  0) ;;
  1) printf '%s\n' 'sisakulint completed with advisory findings.' >&2
     if [[ ${GITHUB_ACTIONS:-} == true ]]; then
       echo '::warning title=sisakulint::Workflow findings are listed in the scan log.'
     fi ;;
  *) exit "$status" ;;
esac
