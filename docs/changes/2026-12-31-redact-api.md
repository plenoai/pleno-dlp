Owners: core-engineer, architect, qa

Add `dlp.Redact` and `dlp.RedactJSON`, which replace every detected secret and,
on request, built-in PII entity types, rescan until nothing new is found, and
return an error without text when a pass is incomplete. Package the js/wasm
build with a small loader as `bindings/wasm`, for runtimes that cannot load the
c-shared library, and attach it to releases as `pleno-dlp-wasm-X.Y.Z.tgz`
(ADR 0001). `scripts/bindings.sh wasm` and `wasm-smoke` build and test it.
