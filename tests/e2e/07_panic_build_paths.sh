#!/usr/bin/env bash
set -euo pipefail

# The Go runtime prints other-goroutine panics itself, so only -trimpath (set
# by run.sh and the release build) keeps the checkout location out of them.
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
spool="$PLENO_DLP_E2E_ROOT/panic-spool"

for flag in "" --goroutine; do
  code=0
  output=$(PLENO_DLP_TELEMETRY_DIR="$spool" PLENO_DLP_CRASH_REPORTS=0 \
    "$PLENO_DLP_E2E_BIN" telemetry crash-test $flag 2>&1) || code=$?
  test "$code" -eq 2
  grep -q '^panic: pleno-dlp telemetry crash-test' <<<"$output"
  grep -q 'github.com/plenoai/pleno-dlp/cmd/pleno-dlp/cmd/telemetry.go:' <<<"$output"
  if grep -qF "$repo_root" <<<"$output"; then
    echo "panic output contains the checkout path" >&2
    exit 1
  fi
done
