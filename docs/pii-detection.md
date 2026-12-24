# PII detection

Pleno DLP scans for secrets by default. To include personally identifiable
information (PII), select one engine for the scan. The CLI does not verify
PII with credential providers, and it does not modify the source data.

## Quick start

The standard Go binary includes `builtin`. Use it to scan Japanese and
English together without a model download, a server, or a separate runtime.
These examples also disable online credential verification:

```sh
pleno-dlp scan filesystem ./src --no-verify --pii-engine=builtin
printf '%s\n' '氏名: 山田 花子; Name: Alice Smith; alice@example.org' | \
  pleno-dlp scan stdin --no-verify --pii-engine=builtin --format=json --fail-on critical
```

The example finds two names and an email address. The rules rely on context
for names and addresses. For open-ended prose, see the model-based
[native build](#openai-pf-native) or the [local server](#anonymize).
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

### `builtin`

This engine processes mixed Japanese and English in one scan. It needs no
separate runtime, downloads, subprocess, server, or network connection.
The engine does not select a language or use `--pii-engine-language`.
The rest of the CLI is unchanged: remote sources, credential verification,
and configured alert destinations can still use the network.

The built-in rules recognize:

| `pii_kind` | Scope |
|---|---|
| `EMAIL_ADDRESS` | ASCII local parts and dotted domains, including plus tags and some quoted local parts. |
| `PHONE_NUMBER` | Common Japanese and North American formats, including `+81`, `+1`, and full-width digits. Compact numbers generally require a phone label, except for some Japanese mobile, IP, and service numbers. |
| `US_SSN` | Hyphenated SSNs or labeled compact/space-separated forms, excluding invalid area, group, and serial ranges. |
| `JP_MY_NUMBER` | Twelve digits with a check digit, grouped in fours or introduced by a label such as `個人番号`. |
| `CREDIT_CARD` | Common issuer prefixes and lengths, with a Luhn check. |
| `PERSON` | Japanese and capitalized Latin-script names with cues such as `氏名:`, `Name:`, `My name is`, honorifics, or recognized actions in prose. First-person introductions such as `私は江頭です` require a surname from a built-in list. |
| `ADDRESS` | Contextual patterns such as `住所は`, `Address:`, `I live at`, and a Japanese postal mark followed by an address. |

The Japanese and English name rules distinguish personal names from
recognized company, department, and shared contact labels. An organization
name can still resemble a person's name, and the rules can miss a name
that resembles an excluded term. A name field ends where another field label
or a department follows it, as in `氏名: 桐島葉月 共有先: 総務部`.

These are heuristics. They can miss unlabelled prose, uncommon names or
numbering formats, and address details such as building names. A valid check
digit does not prove that a number was issued. The scores are rule weights,
not measured probabilities. A clean scan does not prove that a file is free
of personal information. Raw UTF-8 text is scanned directly. Encoded data
is analyzed only when a decoder emits a variant. The percent decoder keeps
its readability threshold. Its separate Unicode text check requires the
entire decoded value to be valid UTF-8 and every character to belong to
Unicode category `L`, `M`, `N`, `P`, `S`, or `Zs`, or to be HT, CR, or LF.

The scanner uses the existing `PIIAnonymize` detector ID. To scan only for
these findings, combine `--pii-engine=builtin` with
`--include-detectors=PIIAnonymize`. JSON `extra_data` and SARIF `properties`
include `engine=builtin`, `finding_class=pii`, and `pii_kind`. The display
value is fully masked. `extra_data.start` and `extra_data.end` are zero-based
UTF-8 byte offsets in the analyzed variant, with an exclusive end. For a
decoded variant, the top-level JSON offsets point to the **encoded** source
bytes when available. With `scan stdin --diff`, the analyzed variant is the
extracted added lines, while the top-level offsets
[index the patch](output-and-gating.md#diff-offsets). Ordinary deduplication
and suppression policies apply.

Go callers can use `builtin.New().Analyze(ctx, text, "")` or
`AnalyzeReader(ctx, readerAt, size)` from `pkg/piiengine/builtin`. Both
return `[]piiengine.Finding` with the original matched `Text`; treat it as
sensitive. The reader uses bounded overlapping windows, retaining the
matches rather than the entire source. The result list grows with the
number of matches.

Crash reports and explicit `pleno-dlp feedback --pii-engine=builtin` use
stricter rules for [diagnostic redaction](telemetry.md#redaction-pipeline).
An order or account ID label alone does not prevent masking a card number,
a hyphenated US SSN, or a grouped Japanese individual number. Format and
checksum checks still apply. This does not change `feedback`'s `auto`
selection or make the submission of a feedback report offline.

#### Lower-impact scans on macOS

For a scheduled scan where responsiveness matters more than completion
time, run the same checks at background priority and collect garbage more
frequently. This example is for a 30-core Mac Studio, not a universal default:

```sh
GOMAXPROCS=16 GOGC=35 taskpolicy -b pleno-dlp scan filesystem ./src \
  --concurrency=16 --pii-engine=builtin --no-verify --format json \
  --fail-on critical --fail-on-coverage any
```

To compare, omit `GOMAXPROCS=16 GOGC=35 taskpolicy -b` and `--concurrency=16`.
Keep the input and exit thresholds identical. `--fail-on critical` changes
the exit threshold, not which findings appear.

| Input | Findings | Peak RSS (MiB) | Mean power (W) | Energy (mJ/file) | Elapsed (ms) |
|---|---:|---:|---:|---:|---:|
| 384 files, 32 MiB | 576 | 108.8 → 75.4 | 24.87 → 4.59 | 6.68 → 3.46 | 92 → 282 |
| 1,536 files, 128 MiB | 2,304 | 265.0 → 110.8 | 30.38 → 7.63 | 6.44 → 3.18 | 314 → 648 |

These are default → background results for the **same** Go binary on an
M5 Ultra, not a comparison with an external model. Each workload contained
equal numbers of Japanese, English and mixed-language synthetic files.
Half contained a labeled name, a phone number and an email address. A
separate audit matched the complete sets of JSON findings, positions and
bytes scanned against the expected workload. After two warm-ups per profile,
12 runs per profile alternated execution order. RSS and elapsed time are
medians. Power is the macOS energy attributed to the scanner process
(`ri_energy_nj`) divided by elapsed time, not whole-machine power. RSS
comes from `wait4`. The smaller scan did **not** halve peak memory.

### `openai-pf-native`

This engine runs the privacy-filter model in process through a statically
linked GGML runtime. Use the `pleno-dlp-opf-native` Linux Arm64 release
archive or build with the `opf_native` tag. Selecting it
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

Neither `builtin` nor `openai-pf-native` requires these tools. If the
`anonymize` server does not become ready in time, the CLI warns on stderr
and continues scanning for secrets **without PII detection**. It does not
fall back to another engine.

`--no-verify` disables credential checks. It does not prevent model or
dependency downloads, requests to remote sources, or calls to the local
PII server.

## Shared scan flags

These flags live on `pleno-dlp scan`:

| Flag | Default | Meaning |
|---|---|---|
| `--pii-engine` | `off` | `off`, `builtin`, `anonymize`, or `openai-pf-native` |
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
