# Embed Pleno DLP in an application

Use [`pkg/dlp`](../pkg/dlp/dlp.go) to scan buffers and files for secrets
from Go, or to redact text before you store or show it. The Python binding
shares the scan contract, and a [WebAssembly package](#webassembly) redacts
in Node.js, browsers, and edge runtimes. Use a
finding's severity to prioritize review and its verdict and assurance to
assess the evidence. For repeated scans, record the source revision with
the redacted findings so you can trace changes later.

Scans do not start a PII engine; redaction can apply the built-in offline
rules. Use the [CLI](pii-detection.md)
to scan for PII alongside secrets, or add the [Pleno DLP recognizer](../integrations/presidio/README.md)
to an existing Presidio pipeline.

## Stability

`pkg/dlp` is the only package with a compatibility promise. Every other
package under `pkg/` is internal and may change in any release.

| Surface | Promise |
|---|---|
| Exported identifiers in `pkg/dlp` | Not removed or changed incompatibly within a major `APIVersion` |
| JSON field names of `Finding`, `ScanOptions`, `VerifyResult`, `RevokeOptions`, `RevokeResult`, `Detector`, `RedactOptions`, `RedactResult`, `Redaction` | Frozen by `TestJSONContractFrozen`; new optional fields may be added |
| C ABI symbols in `cmd/libpleno-dlp` | Same as `pkg/dlp` |
| Error codes | `unknown_detector`, `not_supported`, `not_confirmed`, `invalid_argument`, `internal` |
| Detector names and their findings | Not frozen; detectors are added and tuned in minor releases |

`dlp.APIVersion` (currently `1.2.0`) is versioned separately from the CLI.
Its major component changes only on a breaking change to the surfaces above.

## Operations

| Operation | Go | Python | Network |
|---|---|---|---|
| Scan a buffer | `dlp.ScanBytes` | `scan_bytes` | Only with `Verify` |
| Scan files and directories | `dlp.ScanPaths` | `scan_paths` | Only with `Verify` |
| Verify one secret | `dlp.Verify` | `verify` | Always |
| Revoke one secret | `dlp.Revoke` | `revoke` | With `Confirm` |
| Redact text or JSON | `dlp.Redact`, `dlp.RedactJSON` | — | Never |
| List detectors | `dlp.Detectors` | `detectors` | Never |

## Safety defaults

Library scans differ from CLI scans in one important respect: verification
is **off** by default in the library.

- **Scans are offline by default.** Setting `Verify` allows supported
  detectors to send candidate credentials to providers. This does not enable
  raw output.
- **Findings are redacted.** `Finding.Raw` and `Finding.RawV2` stay empty
  unless the caller sets `IncludeRaw`. `Finding.Redacted` never contains the
  complete secret.
- **Revoke requires intent.** `Revoke` returns `ErrNotConfirmed`
  (`not_confirmed`) unless exactly one of `Confirm` or `DryRun` is set.
  `DryRun` checks the detector name and capability without a provider call.
  The library does not read `PLENO_DLP_ALLOW_REVOKE`; that gate belongs to
  the CLI (see [revocation requirements](revoke-support.md)). Applications
  must enforce their own authorization policy and keep their own audit log.

## Go

```go
import "github.com/plenoai/pleno-dlp/pkg/dlp"

findings, err := dlp.ScanBytes(ctx, data, dlp.ScanOptions{})
for _, f := range findings {
	fmt.Println(f.Detector, f.Redacted, f.Verdict)
}
```

A `Finding` carries no byte offsets, and `ScanBytes` treats a unified diff as
plain text. To scan only added lines and get offsets into the patch, run the
CLI with [`scan stdin --diff`](output-and-gating.md#diff-offsets).

Importing `pkg/dlp` registers the built-in detectors. Use `dlp.Detectors()`
to check `CanVerify` and `CanRevoke` before requesting those operations.

## Redact

`dlp.Redact` returns text with each detected value replaced by
`[REDACTED:<label>]`, for logs, tickets, or prompts that leave a trust
boundary:

```go
result, err := dlp.Redact(ctx, line, dlp.RedactOptions{PIITypes: []string{"*"}})
if err != nil {
	return err // result is empty; never fall back to line
}
fmt.Println(result.Text, result.Redactions)
```

- Every occurrence is replaced, both halves of a credential pair included. A
  value found inside base64 or hex costs the whole encoded run, and a match
  that stops inside a longer word costs the whole word.
- Scanning repeats until a pass finds nothing new. An incomplete pass returns
  an error matching `ErrRedact` and no text. The error does not quote the
  input.
- A finding that cannot be traced to exact bytes costs its line, or the whole
  text without a line, under the label `Unlocated`.
- Inline allow pragmas in the text are ignored: whoever wrote the text is not
  necessarily the caller.
- `PIITypes` selects [built-in entity types](pii-detection.md#builtin); `"*"`
  selects all. Without it only secrets are replaced.

`dlp.RedactJSON` does the same for a JSON document. It scans unescaped keys,
strings, and numbers together with their keys as context, and returns valid
JSON of the same shape. A redacted number becomes a string.

Detection is heuristic. Redaction lowers exposure; it does not prove that the
result is free of secrets or personal data.

## Python

```sh
pip install pleno-dlp
```

```python
import pleno_dlp

for f in pleno_dlp.scan_paths("src/"):
    print(f.detector, f.path, f.line, f.redacted)

pleno_dlp.revoke("GitHub", token, dry_run=True)
```

Errors raise `pleno_dlp.PlenoDLPError` with a `code` attribute.

Calls are synchronous: they block the calling thread until the scan
finishes. Run large scans in a thread pool.

The Node.js binding was withdrawn; earlier `pleno-dlp` npm releases are no
longer updated. Node.js callers can redact with the WebAssembly package or
load the C ABI below directly.

## WebAssembly

Each release attaches `pleno-dlp-wasm-X.Y.Z.tgz`, an npm-format package with
`redact` and `redactJSON`. It has no native library, install script, or
dependency, and it never uses the network. See its
[README](../bindings/wasm/README.md) for Node.js and edge runtime examples.
It is not published to the npm registry.

## Platforms

Published packages bundle the shared library for:

| OS | Architecture | Python wheel tag |
|---|---|---|
| Linux (glibc) | arm64 | `manylinux_2_X_aarch64` |
| Linux (glibc) | x86-64 | `manylinux_2_X_x86_64` |
| macOS 11+ | arm64 | `macosx_11_0_arm64` |
| macOS 11+ | x86-64 | `macosx_11_0_x86_64` |
| Windows | x86-64 | `win_amd64` |
| Windows | arm64 | `win_arm64` |

`X` is the newest glibc symbol version the library needs, measured at
build time. macOS and Windows libraries are cross-linked with `zig cc` on
Linux; darwin links against the symbol stubs in `scripts/darwin-stubs`
(regenerate them with `scripts/bindings.sh darwin-stubs <native dylib>`
when a Go upgrade breaks the link). On other platforms (musl, 32-bit), build the library yourself and point the
binding at it:

```sh
scripts/bindings.sh lib ./out          # needs Go and a C compiler
export PLENO_DLP_LIBRARY=$PWD/out/libpleno_dlp.dylib
```

[ADR 0001](adr/0001-language-bindings.md) explains the binding design.

## C ABI

Build with `scripts/bindings.sh lib <dir>`. Each function takes
NUL-terminated UTF-8 strings and returns a JSON envelope, either
`{"ok": <value>}` or `{"error": {"code": "...", "message": "..."}}`. Release
every returned pointer with `pleno_dlp_free`.

| Symbol | Arguments |
|---|---|
| `pleno_dlp_version()` | — |
| `pleno_dlp_detectors()` | — |
| `pleno_dlp_scan_bytes(data, len, opts_json)` | buffer, byte length, `ScanOptions` JSON |
| `pleno_dlp_scan_paths(paths_json, opts_json)` | JSON array of paths, `ScanOptions` JSON |
| `pleno_dlp_verify(detector, secret)` | — |
| `pleno_dlp_revoke(detector, secret, opts_json)` | `RevokeOptions` JSON |
| `pleno_dlp_free(ptr)` | pointer returned by any function above |

## Releases

Merging a change of `VERSION` tags that commit as `vX.Y.Z` once its
`quality-gate` run on main passes, and starts `.github/workflows/release.yml`
on the tag (`tag-release.yml`). After the GitHub
release is published, the `pypi` job publishes the Python binding with
the same version through OIDC trusted publishing. The repository stores no
registry tokens. One-time registry setup:

- **PyPI:** add a trusted publisher for project `pleno-dlp`: owner
  `plenoai`, repository `pleno-dlp`, workflow `release.yml`, environment
  `pypi`.

Each release checks the tag commit against main before building. The immutable
GitHub release contains the six Python wheels. The publish job downloads those
assets and checks their SHA-256 digests. The verify-registries job fetches the
public package bytes and compares them with the same release.
