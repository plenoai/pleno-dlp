#!/usr/bin/env bash
# Build and package the pleno-dlp language bindings (docs/library.md).
#
#   scripts/bindings.sh lib <out-dir>            build libpleno_dlp for $GOOS/$GOARCH
#                                                (ZIG_TARGET=<triple> cross-links with zig cc)
#   scripts/bindings.sh darwin-stubs <dylib>     regenerate scripts/darwin-stubs from a native build
#   scripts/bindings.sh wheel <lib> <plat> <dist> build a py3-none-<plat> wheel
#                                                (plat manylinux-auto-<arch> derives the glibc floor)
#   scripts/bindings.sh version <tag>            stamp the Python package with a release version
#   scripts/bindings.sh smoke <wheel-dir>        install the wheel on the target host and
#                                                run the Python binding test suite
#   scripts/bindings.sh wasm <version> <dist>    pack bindings/wasm as an npm tarball
#   scripts/bindings.sh wasm-smoke <tarball>     install the tarball and run its test suite
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)

libname() {
  case "$(cd "$root" && go env GOOS)" in
    darwin) echo libpleno_dlp.dylib ;;
    windows) echo pleno_dlp.dll ;;
    *) echo libpleno_dlp.so ;;
  esac
}

stubs="$root/scripts/darwin-stubs"

# tbd <out> <install-name> [symbol...]: write a text-based dylib stub that
# exports only the named symbols. The stubs let zig link darwin c-shared
# libraries on Linux without the macOS SDK; a symbol a future Go release adds
# fails the link instead of producing a broken library.
tbd() {
  local out=$1 name=$2
  shift 2
  mkdir -p "$(dirname "$out")"
  {
    printf -- '--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\n'
    printf "install-name: '%s'\n" "$name"
    if [ $# -gt 0 ]; then
      printf 'exports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ %s ]\n' "$(printf '%s\n' "$@" | sort | paste -sd, - | sed 's/,/, /g')"
    fi
    echo '...'
  } >"$out"
}

case "${1:-}" in
  lib)
    out=${2:?out dir}
    mkdir -p "$out"
    if [ -n "${ZIG_TARGET:-}" ]; then
      CC="zig cc -target $ZIG_TARGET"
      [[ "$ZIG_TARGET" == *macos* ]] && CC="$CC -F$stubs/System/Library/Frameworks -L$stubs/usr/lib"
      export CC
    fi
    (cd "$root" && CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags='-s -w' \
      -buildmode=c-shared -o "$out/$(libname)" ./cmd/libpleno-dlp)
    rm -f "$out"/*.h "$out"/*.lib "$out"/*.a
    ;;
  darwin-stubs)
    lib=${2:?dylib built natively on macOS}
    fw=/System/Library/Frameworks
    undef() { nm -m -u "$lib" | sed -n "s/.* external \\(_[A-Za-z0-9_]*\\) (from $1)$/\\1/p"; }
    # shellcheck disable=SC2046
    tbd "$stubs$fw/CoreFoundation.framework/CoreFoundation.tbd" "$fw/CoreFoundation.framework/Versions/A/CoreFoundation" $(undef CoreFoundation)
    # shellcheck disable=SC2046
    tbd "$stubs$fw/Security.framework/Security.tbd" "$fw/Security.framework/Versions/A/Security" $(undef Security)
    # shellcheck disable=SC2046
    tbd "$stubs/usr/lib/libresolv.tbd" /usr/lib/libresolv.9.dylib $(undef libresolv)
    ;;
  wheel)
    lib=${2:?lib path} plat=${3:?platform tag} dist=${4:?dist dir}
    if [[ "$plat" == manylinux-auto-* ]]; then
      # Tag with the newest glibc symbol version the library actually needs,
      # so pip never installs it on a system whose glibc is too old.
      glibc=$("${OBJDUMP:-objdump}" -T "$lib" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -1)
      plat="manylinux_${glibc/./_}_${plat#manylinux-auto-}"
    fi
    pkg="$root/bindings/python"
    rm -rf "$pkg/pleno_dlp/lib" "$pkg/build"
    mkdir -p "$pkg/pleno_dlp/lib" "$dist"
    cp "$lib" "$pkg/pleno_dlp/lib/"
    tmp=$(mktemp -d)
    python -m pip wheel --no-deps --no-build-isolation -w "$tmp" "$pkg"
    python -m wheel tags --remove --python-tag py3 --abi-tag none --platform-tag "$plat" "$tmp"/*.whl
    mv "$tmp"/*.whl "$dist/"
    rm -rf "$tmp" "$pkg/pleno_dlp/lib" "$pkg/build"
    ;;
  version)
    tag=${2:?tag}
    v=${tag#v}
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "unsupported release tag: $tag" >&2; exit 1; }
    printf '# Rewritten from the release tag by .github/workflows/release.yml.\n__version__ = "%s"\n' "$v" \
      >"$root/bindings/python/pleno_dlp/_version.py"
    ;;
  smoke)
    # Runs on the target OS (release.yml bindings-smoke-windows-*): proves a
    # cross-linked library loads and scans in a real host process before any
    # registry publish (#879).
    wheels=${2:?wheel dir}
    python -m pip install --disable-pip-version-check pytest==8.4.2 "$wheels"/*.whl
    (cd "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" && python -m pytest -q "$root/bindings/python/tests")
    ;;
  wasm)
    v=${2:?version} dist=${3:?dist dir}
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "unsupported version: $v" >&2; exit 1; }
    mkdir -p "$dist"
    dist=$(cd "$dist" && pwd)
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    cp "$root"/bindings/wasm/{index.js,index.d.ts,pleno-dlp.wasm.d.ts,README.md} "$root/LICENSE" "$stage/"
    sed "s/\"version\": \"0.0.0\"/\"version\": \"$v\"/" "$root/bindings/wasm/package.json" >"$stage/package.json"
    cp "$(cd "$root" && go env GOROOT)/lib/wasm/wasm_exec.js" "$stage/"
    (cd "$root" && GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags='-s -w' \
      -o "$stage/pleno-dlp.wasm" ./cmd/pleno-dlp-wasm)
    chmod 644 "$stage"/*
    (cd "$stage" && npm pack --ignore-scripts --pack-destination "$dist" >/dev/null)
    test -f "$dist/pleno-dlp-wasm-$v.tgz"
    ;;
  wasm-smoke)
    tarball=$(cd "$(dirname "${2:?tarball}")" && pwd)/$(basename "$2")
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    cp "$root"/bindings/wasm/test/*.test.js "$stage/"
    echo '{"private":true,"type":"module"}' >"$stage/package.json"
    (cd "$stage" && npm install --ignore-scripts --no-audit --no-fund "$tarball" && node --test)
    ;;
  *)
    sed -n '2,14p' "$0" >&2
    exit 2
    ;;
esac
