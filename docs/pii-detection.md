# PII detection

Pleno DLP scans for secrets by default. To include personally identifiable
information (PII), select one engine for the scan. The CLI does not verify
PII with credential providers, and it does not modify the source data.

## Quick start

For in-process detection, use the `pleno-dlp` executable from the
`pleno-dlp-opf-native` release archive for Linux Arm64 or a
[native build from source](#openai-pf-native). The standard Go build does
not include this engine. The first run downloads model weights unless you
provide a local model.

```sh
pleno-dlp scan filesystem ./src --pii-engine=openai-pf-native --format json
```

With the standard build, use the [separate local server](#anonymize)
instead. Check stderr for startup warnings: if an engine fails to start,
the CLI can continue scanning for secrets **without PII detection**.
An empty report alone does not establish PII coverage.

## Interpret PII findings

JSON reports include both secrets and PII. Look for
`extra_data.finding_class` set to `pii`. `extra_data.pii_kind` identifies
the entity type, and `extra_data.score` records the engine's score. A
score describes a match, not the impact of an exposure.

The CLI starts PII findings at Medium severity. It looks for clusters in
the same file, object, or parent location before applying `--fail-on`.
For example, two PII findings in a CSV file raise severity to High and
five raise it to Critical. A cluster suggests a dataset, not a confirmed
breach. Check `extra_data.pii_db_reason` for the reason, then review who
can access the data and whether it belongs there.

Use `--fail-on medium` to include isolated PII findings in a CI gate.
Do not use `--only-verified` or `--only-provider-confirmed` for a PII
audit: both filters exclude PII. See [output and gating](output-and-gating.md).

## Engine choices

### `openai-pf-native`

This engine runs the privacy-filter model in process through a statically
linked GGML runtime. It requires the `opf_native` build tag. Selecting it
in a standard build stops the scan and prints instructions for obtaining
a compatible binary.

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

For `openai-pf-native`, `extra_data.start` and `extra_data.end` are UTF-8
byte offsets relative to the scanned chunk. The `anonymize` engine does
not set those two metadata fields.

### `anonymize`

The CLI starts the [pleno-anonymize server](anonymize-engine.md) as a
separate process, sends text chunks to its local HTTP endpoint, and stops
the server after the scan. The engine combines named entity recognition
with pattern matching. It supports English and Japanese.

```sh
pleno-dlp scan filesystem ./src --pii-engine=anonymize
pleno-dlp scan filesystem ./src --pii-engine=anonymize --pii-engine-language=ja
```

## Runtime requirements

The `anonymize` engine requires:

- `uv`
- Python 3.12+
- `git` when the engine source is a `git+...` checkout

`openai-pf-native` requires none of these.

`--no-verify` disables credential checks. It does not prevent model or
dependency downloads, requests to remote sources, or calls to the local
PII server.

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

The scan supervisor requires a loopback address. A standalone `pii-server`
also accepts private or link-local addresses but rejects public addresses
and `0.0.0.0`.

## Trust chain (server bootstrap)

`pii-server` prepares the server environment on first use. The following
checks apply to downloaded artifacts:

| Artifact | Pin | Verification | Failure mode |
|---|---|---|---|
| `pleno-anonymize` checkout (`pii-server --source`, default `git+https://github.com/plenoai/pleno-anonymize.git`; the source now lives in this repository under `anonymize/` and is selectable with `git+https://github.com/plenoai/pleno-dlp.git#subdirectory=anonymize` plus a pleno-dlp tag) | `--git-ref` defaults to a release tag baked into the binary (`defaultPIIServerGitRef` in `cmd/pleno-dlp/cmd/pii_server.go`) | None beyond HTTPS transport integrity | Checking out the wrong ref surfaces as a `uv sync`/import failure |
| NER model wheels (spaCy `en_core_web_sm`, `pleno_anonymize_ja`, `pleno_anonymize_en`) | URL is a specific, versioned filename per wheel (`nerWheels` in `cmd/pleno-dlp/cmd/pii_server.go`) | pleno-dlp downloads each wheel itself (uv never fetches it directly), computes its sha256, and compares against a hash baked into the binary | A hash mismatch aborts `pii-server` setup before installation |

These checks do not audit the dependencies or CI pipelines behind the
pinned releases. Pleno hosts the `pleno_anonymize_ja` and `pleno_anonymize_en`
wheels under `huggingface.co/plenoai`.
