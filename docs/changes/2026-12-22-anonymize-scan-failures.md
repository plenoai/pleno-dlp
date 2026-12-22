Owners: core-engineer, qa

`pleno-anonymize scan` exits 1 when any file cannot be read or analyzed, ahead of exit 2 for findings; previously an engine failure on every file exited 0. Engine failures are reported as `inference-error` instead of `read-error`, `error` holds a fixed category instead of exception text, JSON summaries gain `failedFiles`, and missing paths and unlistable directories count as read errors.
