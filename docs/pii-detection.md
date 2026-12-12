# PII detection

PII scanning is opt-in. `pleno-dlp` can spawn a loopback-local engine for
the duration of a scan and label the resulting findings as PII.

## Quick start

Enable PII detection during a scan:

```sh
pleno-dlp scan filesystem ./src --pii-engine=anonymize
```

PII findings are emitted alongside secret findings and use the same output
formats (`table`, `json`, `sarif`) and
[gating controls](output-and-gating.md).

## Engine choices

### `anonymize`

This is the recommended default.

- Japanese-first NER plus regex-based detection
- Faster cold start than the privacy-filter path

```sh
pleno-dlp scan filesystem ./src --pii-engine=anonymize
pleno-dlp scan filesystem ./src --pii-engine=anonymize --pii-engine-language=ja
```

### `openai-pf-native`

The same privacy-filter model, run in-process through a statically linked
GGML runtime. Only present in `opf_native` builds (release assets named
`pleno-dlp-opf-native_<os>_<arch>`); selecting it in a default build exits
with instructions for obtaining a native binary.

- Select with `--pii-engine=openai-pf-native`
- No Python, `uv`, or subprocess involved
- Downloads the sha256-pinned GGUF weights on first use
  (override with `--pii-model-path`)
- Findings carry `extra_data.engine="openai-pf-native"`

```sh
pleno-dlp scan filesystem ./src --pii-engine=openai-pf-native
pleno-dlp scan stdin --pii-engine=openai-pf-native --pii-model-path ./privacy-filter-f16.gguf
```

To build the native binary from source, install Go, CMake, and a C/C++ toolchain,
then run the following from the repository root. On macOS, install Xcode Command
Line Tools (`xcode-select --install`). The build downloads checksum-pinned C sources.

```sh
make opf-native-build
./bin/pleno-dlp-opf scan filesystem ./src --pii-engine=openai-pf-native
```

For `openai-pf-native`, `extra_data.start`/`extra_data.end` are UTF-8 byte
offsets relative to the scanned chunk. `anonymize` does not emit offsets.

## Repeated inputs

Each CLI scan keeps up to 4,096 SHA-256 digests of inputs that returned no
findings. A match on the exact text and effective language skips the HTTP
request for `anonymize` or classification for `openai-pf-native`. A slot
collision can cause another inference, never a match on a partial digest.
The Go cache retains no text or findings and does not reuse errors or
canceled calls. Positive inputs are analyzed at every location.

Unique inputs pay the hashing cost. To measure the Go client with a mock
HTTP transport (no network or model time), run:

```sh
go test ./pkg/piiengine/anonymize -run '^$' -bench '^BenchmarkAnalyzeNegativeCache$' -benchmem -cpu=1 -count=5
```

## Runtime requirements

The `anonymize` engine requires:

- `uv`
- Python 3.12+
- `git` when the engine source is a `git+...` checkout

`openai-pf-native` requires none of these.

The scan continues without PII detection if the engine fails to become ready
within the configured timeout.

## Shared scan flags

These flags live on `pleno-dlp scan`:

| Flag | Default | Meaning |
|---|---|---|
| `--pii-engine` | `off` | `off`, `anonymize`, or `openai-pf-native` |
| `--pii-engine-cmd` | engine-specific | command template used to spawn `anonymize` |
| `--pii-engine-port` | `0` | auto-allocate a loopback port |
| `--pii-engine-ready-timeout` | `0` | 60s for `anonymize` |
| `--pii-engine-request-timeout` | `10s` | per `/api/analyze` request timeout |

Engine-specific flags:

| Flag | Applies to | Meaning |
|---|---|---|
| `--pii-engine-language` | `anonymize` | `ja`, `en`, or `auto` |
| `--pii-engine-device` | `openai-pf-native` | `auto`, `cpu`, `cuda`, or `mps` |
| `--pii-model` | `openai-pf-native` | GGUF variant: `q8` (default) or `f16` |
| `--pii-model-path` | `openai-pf-native` | local GGUF path, skips download and checksum pin |

The CLI itself lists the current flags:

- `pleno-dlp scan --help`
- `pleno-dlp scan filesystem --help`

## Direct server commands

The anonymize server can be started directly for local debugging.

### `pii-server`

```sh
pleno-dlp pii-server --port 8080
pleno-dlp pii-server --git-ref v0.1.0
pleno-dlp pii-server --no-fetch
```

Useful flags:

- `--source /path/to/checkout` to use an existing local checkout
- `--cache-dir ...` to control the cached clone / virtualenv location
- `--host ...` for loopback / private-network binds only

## Safety model

- Engine processes bind only to loopback / private-network addresses
- Public bind targets such as `0.0.0.0` are refused

## Trust chain (server bootstrap)

`pii-server` materializes a Python component on first use. Fetched artifacts
are pinned and verified as follows:

| Artifact | Pin | Verification | Failure mode |
|---|---|---|---|
| `pleno-anonymize` checkout (`pii-server --source`, default `git+https://github.com/plenoai/pleno-anonymize.git`; the source now lives in this repository under `anonymize/` and is selectable with `git+https://github.com/plenoai/pleno-dlp.git#subdirectory=anonymize` plus a pleno-dlp tag) | `--git-ref` defaults to a release tag baked into the binary (`defaultPIIServerGitRef` in `cmd/pleno-dlp/cmd/pii_server.go`) | None beyond HTTPS transport integrity | Checking out the wrong ref surfaces as a `uv sync`/import failure |
| NER model wheels (spaCy `en_core_web_sm`, `pleno_anonymize_ja`, `pleno_anonymize_en`) | URL is a specific, versioned filename per wheel (`nerWheels` in `cmd/pleno-dlp/cmd/pii_server.go`) | pleno-dlp downloads each wheel itself (uv never fetches it directly), computes its sha256, and compares against a hash baked into the binary | A hash mismatch aborts `pii-server` setup before installation |

What this does **not** cover:

- The pinned tags' *own* supply chain (their dependencies, their CI).
The `pleno_anonymize_ja`/`pleno_anonymize_en` wheels are hosted on the
org-controlled Hugging Face organization (`huggingface.co/plenoai/...`).
