# Feedback

`pleno-dlp feedback` sends a short, redacted message to the maintainers. It
is user-initiated and never runs on its own: nothing leaves the machine until
you confirm at the terminal, or pass `--yes` in a script you control.
Feedback ignores the crash opt-in and is locally limited to five upload
attempts per hour, shared across invocations. A throttled report is still
saved locally. See [Local throttling](telemetry.md#local-throttling).

```sh
pleno-dlp feedback "scan of a 2 GB monorepo OOMs"
echo "docs typo in verify-coverage.md" | pleno-dlp feedback --stdin
echo "please add a Jira label filter" | pleno-dlp feedback --yes
```

## Local record

Every report is written to the spool before it is sent, so there is always a
local copy of exactly what left the machine — whether the upload succeeds or
not. Reports live under `<telemetry root>/feedback/`:

- `<root>/feedback/last.json` — the most recent report.
- `<root>/feedback/<fingerprint>-<unix>.json` — one per report.

The directory is `0700`, files are `0600`, and at most 20 per-report files
are kept (oldest pruned). `<root>` is the same directory crash reports use
(`PLENO_DLP_TELEMETRY_DIR`, else `os.UserConfigDir()/pleno-dlp`).

## Confirmation

Unless `--yes` is given, the message is previewed and you are asked to
approve the send:

```
<message>

Send this feedback report to https://feedback.plenoai.com/v1/pleno-dlp? [y/N]
```

The question is read from `/dev/tty`, not stdin. That is what lets you pipe
the message in with `--stdin` and still answer the prompt on the terminal:

```sh
printf 'the docs example is wrong' | pleno-dlp feedback --stdin
```

When there is no controlling terminal (CI, cron), the prompt falls back to an
interactive stdin; if neither is a terminal the command refuses and tells you
to pass `--yes`. This keeps a non-interactive run from sending anything by
accident.

| Flag | Meaning |
|---|---|
| `--stdin` | read the message from stdin instead of arguments |
| `--yes` | skip the confirmation prompt and send immediately |

With no message argument, the command reads stdin automatically; `--stdin`
also requests this explicitly. `-y` is an alias for `--yes`.

Declining does not delete the spooled copy; it prints the path so you can
review, edit, or retry later.

## What is sent

Before saving the local copy or showing the confirmation prompt, feedback
applies the crash report patterns and secret detectors. `--pii-engine`
controls the additional PII pass:

| `--pii-engine` | Behaviour |
|---|---|
| `auto` (default) | `openai-pf-native` in an `opf_native` build, else `anonymize` when `uv` is on `PATH`, else no engine pass; a start failure is a warning |
| `builtin` | use the [crash redaction pipeline](telemetry.md#redaction-pipeline) locally, including Japanese and English PII rules and extra protection for numbers in identifier fields |
| `anonymize`, `openai-pf-native` | that engine; a start failure aborts before anything is saved or sent |
| `off` | patterns and detectors only |

With `builtin`, detected PII is replaced with `[PII:<TYPE>]`. If that PII
pass fails or times out, `[PII:UNAVAILABLE]` replaces the entire message.
For the other engines, the engine settings (`--pii-engine-cmd`, `--pii-model`,
timeouts) use the `scan` defaults. The engine pass is capped at 10 s and the
detector pass at 2 s; on timeout or engine error the text keeps the redaction
done so far.

The report also carries minimal build context:

| Field | Content |
|---|---|
| `schema` | `pleno-dlp.feedback/v1` |
| `fingerprint` | 16 hex chars of SHA-256 over the digit-normalized message and command |
| `version`, `commit` | build metadata |
| `goos`, `goarch`, `go_version` | platform and toolchain |
| `command` | `feedback` |
| `flags` | names of the flags you passed; never values |
| `message` | the redacted message |
| `created_at` | UTC, truncated to the minute |

Hostname, username, working directory, environment variables, positional
arguments other than the message, flag values, and scanned content are never
collected.

## Configuration

| Setting | Where | Default |
|---|---|---|
| Endpoint | `feedback_endpoint` in `<config>/pleno-dlp/telemetry.json`, or `PLENO_DLP_FEEDBACK_ENDPOINT` (wins) | `https://feedback.plenoai.com/v1/pleno-dlp` |
| Spool root | `PLENO_DLP_TELEMETRY_DIR` | `os.UserConfigDir()/pleno-dlp` |

The endpoint must be `https`; plain `http` is accepted only for loopback
hosts. Point it at your own relay to keep feedback inside your organization.
The default endpoint files the report in a private repository; see
[What the default endpoint does](telemetry.md#what-the-default-endpoint-does).
Feedback does not require `pleno-dlp telemetry enable`: enabling crash
telemetry is consent for crashes, not for feedback.
