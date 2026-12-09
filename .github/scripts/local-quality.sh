#!/usr/bin/env bash
# Run from an isolated checkout with native Go, Git, cmake, Node.js, Python, and uv.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
target="$(go env GOHOSTOS)-$(go env GOHOSTARCH)"
case "$target" in
  linux-arm64) lib=libpleno_dlp.so; plat=manylinux-auto-aarch64 ;;
  linux-amd64) lib=libpleno_dlp.so; plat=manylinux-auto-x86_64 ;;
  darwin-amd64) lib=libpleno_dlp.dylib; plat=macosx_11_0_x86_64 ;;
  darwin-arm64) lib=libpleno_dlp.dylib; plat=macosx_11_0_arm64 ;;
  *) echo "Unsupported local quality platform: $target" >&2; exit 1 ;;
esac
export GITHUB_WORKSPACE=$PWD
RUNNER_TEMP=$(mktemp -d)
export RUNNER_TEMP
trap 'rm -rf "$RUNNER_TEMP"' EXIT
unset RACE_BASE

# test
bash tests/ci/full-race.sh
go test ./pkg/connectors -run '^TestSourceFixtureDetectorKeywordMatrix$' -race -count=1
bash tests/e2e/run.sh
go test ./pkg/telemetry/crash -count=1
node --test workers/crash-relay/crash-relay.test.js

# lint
bash .github/scripts/lint-workflows.sh
unformatted=$(git ls-files -z -- '*.go' | xargs -0 gofmt -l)
if [ -n "$unformatted" ]; then echo "Unformatted files:"; echo "$unformatted"; exit 1; fi
go run honnef.co/go/tools/cmd/staticcheck@2025.1.1 ./...
go vet ./...
report="$RUNNER_TEMP/vulnerabilities.json"
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 -json ./... > "$report"
# ponytail: GO-2026-5932 has no fixed version and only a module-level
# trace; remove this exception when x/crypto or go-git ships a fix.
unexpected="$(
  jq -r 'select(.finding and .finding.osv != "GO-2026-5932") | .finding.osv' "$report" |
    sort -u
)"
if [ -n "$unexpected" ]; then
  printf 'Unexpected govulncheck findings:\n%s\n' "$unexpected"
  exit 1
fi
go build ./...

# detector-unit
go test -tags=detector_unit ./pkg/detectors/... -race -count=1 -timeout 15m

# opf-native
cmake --version
make opf-native-test

# anonymize (Python uv workspace; its CI jobs skip pushes, so this record
# is what gates the main-push Fly deploy in anonymize-ci.yml)
(
  cd anonymize
  uv lock --check
  uvx ruff check server/src/
  uvx ruff format --check server/src/
  (cd server && uv sync --locked --extra image && uv run pytest tests/ -q)
  uv sync --locked
  for package in sdk presidio-extras; do
    uvx ruff check "packages/$package/src" "packages/$package/tests"
    uvx ruff format --check "packages/$package/src" "packages/$package/tests"
    (cd "packages/$package" && uv run pytest -q)
  done
  (cd packages/training && uv run --locked --with datasets --with transformers pytest -q)
)

# bindings
scripts/bindings.sh lib "$RUNNER_TEMP/lib"
python3 -m venv "$RUNNER_TEMP/venv"
export PATH="$RUNNER_TEMP/venv/bin:$PATH"
python -m pip install --disable-pip-version-check setuptools==80.9.0 wheel==0.45.1
scripts/bindings.sh wheel "$RUNNER_TEMP/lib/$lib" "$plat" "$RUNNER_TEMP/dist"
scripts/bindings.sh smoke "$RUNNER_TEMP/dist" "$RUNNER_TEMP/lib" "$target"
(cd bindings/node && npm pack --dry-run --offline --allow-directory=all --ignore-scripts .)
