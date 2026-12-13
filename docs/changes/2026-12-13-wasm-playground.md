Owners: architect, core-engineer, qa

Add a browser playground at `website/playground/` (EN and JA). `cmd/pleno-dlp-wasm`
compiles the scanner to js/wasm over the new `pkg/dlp/playground` package, which
runs the full secret detector set and the built-in PII engine offline, never
verifies, and returns redacted findings with UTF-16 spans for highlighting.
`website.yml` builds the binary and copies the toolchain's `wasm_exec.js` at
deploy time, and now also runs on scanner changes; neither file is committed.
The page CSP limits scripts, workers, and connections to its own origin.
