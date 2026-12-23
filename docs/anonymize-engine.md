# How Pleno DLP runs the anonymize engine

When you select `--pii-engine=anonymize`, `pkg/piiengine/anonymize`
manages a local server and `pkg/detectors/anonymize` converts its results
into findings. See [PII detection](pii-detection.md) for setup and how
to interpret severity.

The Python server, SDK, Presidio extensions, and training pipeline live in
this repository under `anonymize/` (a uv workspace imported from the
archived `plenoai/pleno-anonymize` repository with its history).
`pleno-dlp pii-server --source` accepts a `git+<URL>#subdirectory=<dir>`
source and runs the uv workspace from that subdirectory of the checkout;
a local `--source` that points at a pleno-dlp checkout resolves to its
`anonymize/` directory. The shipped default still pins the
`plenoai/pleno-anonymize` release tag (`defaultPIIServerGitRef`), which
stays clonable after the archive; moving the default to a pleno-dlp tag
requires bumping the `nerWheels` hashes in lockstep with the server it
selects.

## Supervisor lifecycle (`pkg/piiengine/anonymize`)

To avoid loading models for every chunk, the supervisor starts one server
per scan, sends text to `POST /api/analyze`, and stops the server when
the scan ends. The caller supplies `Config.Cmd`; the supervisor replaces
`{PORT}` with the selected port. The CLI defaults to
`pleno-dlp pii-server --port {PORT}`. That command prepares the workspace
with `uv sync` and runs the server with `uv run`.

Invariants enforced by this package:

- Bind address defaults to 127.0.0.1; supplying a public interface
  is rejected at `New()` time. A DLP tool must never relay scanned
  text to a public listener.
- `Start` waits for `/ready`, which loads the NER models. The `/health`
  endpoint reports only whether the server is running.
- `Analyze` is safe for concurrent goroutines. Lifecycle state is guarded
  by a mutex so Stop-during-Analyze cannot race the http.Client
  shutdown.
- At most `Config.MaxInFlight` requests are in flight; the default is 1.
  See [Concurrent requests](#concurrent-requests).
- `Stop` is idempotent and tolerates being called from a `defer`
  even when `Start` failed. Spawn failures return typed errors so
  callers can downgrade gracefully (warn + skip PII, continue
  secret scan).

## Concurrent requests

Released Japanese pipelines share one tokenizer between request threads.
When two `/api/analyze` requests overlap, the second fails with HTTP 500
`Already borrowed`; the reproduction reported against the 0.3.0 packages
lost 4 of 12 requests this way. The server in `anonymize/` serializes the
tokenizer itself, but
`pleno-dlp pii-server` pins an older release by default and operators can
point `--pii-engine-cmd` at any released server, so the Go side does not
rely on that fix.

- **Mitigation.** The supervisor sends one request at a time
  (`DefaultMaxInFlight`). Scan workers above the limit wait for the slot;
  no chunk is skipped and no request is retried. The wait is not counted
  against `--pii-engine-request-timeout`, and a cancelled scan ends it
  with the context error.
- **Fail closed.** A non-2xx response is always an error, never an empty
  finding list. The engine records it as a `detector` coverage failure, so
  the scan reports `coverage: status=degraded` and `--fail-on-coverage`
  applies. An `Already borrowed` response also matches
  `ErrEngineConcurrency`.
- **No text in logs.** Error messages carry the status code and the size
  of the response body, not the body. A legacy server can echo the request
  text in an error body, and coverage entries are printed to stderr.

`pkg/piiengine/anonymize/concurrency_test.go` is the regression client. It
runs 12 synthetic Japanese texts through a fake legacy server with 1 and
with 4 concurrent callers and requires identical entities and offsets, 12
requests and no overlap. With the limit raised to 4 it requires every
rejected request to surface as an error without scanned text.

This changes no published package. The legacy Python packages and the
`pii-server` pin stay available until a supported migration to the native
scanner exists.

## Detector (`pkg/detectors/anonymize`)

The detector implements `detectors.Detector`, not `detectors.Verifier`.
It classifies text; it does not authenticate people or check credentials.

The CLI registers the running supervisor with `SetDefault`. The detector
retrieves it through `Default`, calls `Analyzer.Analyze` for each text
chunk, and maps each finding to a `detectors.Result` with:

- `DetectorType` = `detectors.PIIAnonymize`
- `Raw` = the matched substring (bytes)
- `Redacted` = kind-aware safe rendering (email keeps domain;
  generic kinds keep first/last char only)
- `ExtraData` = `{finding_class:"pii", pii_kind:<entity_type>,
  score:"0.NN"}`

When the engine is off (`--pii-engine=off`, the default), no Analyzer
is registered and `FromData` returns `(nil, nil)` — silent skip. This is
intentional: the CLI flag is the user's stated intent. We do not
fall back to regex-only detection because that would resurrect the
false-positive shape this whole feature was built to retire.

The `Analyzer` interface and `Finding` type are defined in the detector
package rather than imported from `pkg/piiengine/anonymize` so the
detector and the supervisor can be tested independently without an
import cycle and so future PII engines can be substituted by the engine
wiring layer without touching the detector package.

`WantsFullChunk` requests the complete text chunk, even when it contains
none of the registered keywords. `FromData` skips empty input and chunks
with a NUL byte in the first 512 bytes before contacting the server.
