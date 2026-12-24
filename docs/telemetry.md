# Crash reports (opt-in)

pleno-dlp can send an anonymized report when it crashes. Sending is
**disabled by default** and is never enabled implicitly: no prompt, no CI
detection, no first-run banner. Captured reports are redacted before they
are written to the local spool, even when sending is disabled.

## Enable, disable, inspect

```sh
pleno-dlp telemetry status       # crash opt-in + that feedback ignores it, source, endpoint, spool dir
pleno-dlp telemetry enable       # writes {"crash_reports": true} to telemetry.json
pleno-dlp telemetry disable      # writes {"crash_reports": false}; spool is kept
pleno-dlp telemetry show-last    # pretty-prints the most recent spooled report
pleno-dlp telemetry send <file>  # uploads one reviewed spool file as-is
```

`telemetry status` prints the crash opt-in and, separately, that
explicit feedback sends ignore that opt-in.

`telemetry send` works even when sending is disabled: it is an explicit,
per-file action. It accepts only files that match the report schema exactly
(unknown fields are rejected), so it cannot be used to upload other files.

## Feedback

`pleno-dlp feedback` sends a short message to its dedicated feedback relay.
Confirmation is independent of the crash opt-in.

```sh
pleno-dlp feedback "the --format sarif flag saved my afternoon"
echo "please add a Jira label filter" | pleno-dlp feedback --stdin --yes
```

The message is read from the arguments, or from stdin with `--stdin`.
Feedback applies the crash report patterns and secret detectors. The
[feedback engine](feedback.md#what-is-sent) controls the additional PII
pass. The redacted message is saved locally before confirmation, even if
you decline. A non-interactive invocation must pass `--yes` to send.
Feedback is also subject to the local throttle below.

## Local-only reports (`--crash-report`)

For an offline or scripted run, `--crash-report <path>` writes a local,
redacted report to the path you name when a command panics, without
sending anything:

```sh
pleno-dlp --crash-report /tmp/pleno-crash.json scan github --repo .
```

The file uses the same report fields, redaction, and canonical encoding as
the spool. Its local-only `kind: crash` is outside the [relay schema](crash-telemetry-schema.md).
The file is byte-identical to what `pleno-dlp telemetry show-last` prints for
the same report. It is written
`0600` (parent directories `0700`) and records the command path, recognised
flag names (never values), version, platform, and the redacted stack. Unlike
a telemetry report it is never sent. With `--crash-report` set the panic is
contained and the process exits non-zero; without it, crash behaviour is
unchanged (the telemetry path above still applies).

## Configuration

| Setting | Where | Default |
|---|---|---|
| Opt-in | `crash_reports` in `<config>/pleno-dlp/telemetry.json` | `false` |
| Opt-in override | `PLENO_DLP_CRASH_REPORTS=0` or `=1` (wins over the file) | unset |
| Endpoint | `endpoint` in `telemetry.json`, or `PLENO_DLP_CRASH_ENDPOINT` (wins) | `https://crash.plenoai.com/v1/pleno-dlp` |
| Config/spool root | `PLENO_DLP_TELEMETRY_DIR` | `os.UserConfigDir()/pleno-dlp` |

`<config>` is `os.UserConfigDir()`: `~/.config` (or `$XDG_CONFIG_HOME`) on
Linux, `~/Library/Application Support` on macOS, `%AppData%` on Windows.
The endpoint must be `https`; plain `http` is accepted only for loopback
hosts, for running a relay locally.

The default endpoint is the maintainers' intake, described in
[What the default endpoint does](#what-the-default-endpoint-does). Point
`endpoint` at your own relay to keep reports inside your organization.

## What the default endpoint does

`crash.plenoai.com` and `feedback.plenoai.com` are one AWS service (API
Gateway, Lambda, SQS) in the maintainers' account. Its source is not public;
the [report contract](crash-telemetry-schema.md) it enforces is.

- It checks a report against the closed field list, scrubs it a second time,
  and files it as an Issue in a private repository
  of the maintainers. Reports with the same crash fingerprint share
  one open Issue.
- It necessarily sees the client IP of the HTTPS connection. It does not log
  or store the IP, the `User-Agent`, or the report. Its access log holds the
  time, the hostname, the route, and the status.
- A report waits in an encrypted queue for at most one day, or four days if
  filing it failed.
- It accepts one request per second from all clients together. A refused
  report (`429`) stays in the local spool.

## What a report contains

Every field is listed here; there are no others. The machine-readable
contract shared with the relay is
[`pleno-dlp.crash/v1`](crash-telemetry-schema.md).

| Field | Content |
|---|---|
| `schema` | `pleno-dlp.crash/v1` |
| `fingerprint` | 16 hex chars of SHA-256 over the digit-normalized message and the top five in-module function names; stable across versions and line moves |
| `version`, `commit` | build metadata |
| `goos`, `goarch`, `go_version` | platform and toolchain |
| `command` | subcommand words only, e.g. `scan filesystem` |
| `flags` | names of recognised flags only, e.g. `["format"]`; never values |
| `kind` | `panic` / `fatal` (seen by the crash monitor), `recovered` (caught in-process), or `crash` (written by `--crash-report`) |
| `message` | the redacted panic or fatal-error line |
| `stack` | the redacted goroutine dump |
| `created_at` | UTC, truncated to the minute |

Example (produced by `pleno-dlp telemetry crash-test --goroutine`):

```json
{
  "schema": "pleno-dlp.crash/v1",
  "fingerprint": "527f8de5bcffdad9",
  "version": "1.4.0",
  "commit": "3f2c1ab",
  "goos": "darwin",
  "goarch": "arm64",
  "go_version": "go1.26.9",
  "command": "telemetry crash-test",
  "flags": ["goroutine"],
  "kind": "panic",
  "message": "panic: pleno-dlp telemetry crash-test (goroutine)",
  "stack": "goroutine [running]:\ngithub.com/plenoai/pleno-dlp/cmd/pleno-dlp/cmd.init.func7.1()\n\tgithub.com/plenoai/pleno-dlp/cmd/pleno-dlp/cmd/telemetry.go:147\ncreated by github.com/plenoai/pleno-dlp/cmd/pleno-dlp/cmd.init.func7 in goroutine N\n\tgithub.com/plenoai/pleno-dlp/cmd/pleno-dlp/cmd/telemetry.go:147\n",
  "created_at": "2026-10-18T11:41:00Z"
}
```

### Never collected

Hostname, username, working directory, environment variables, positional
arguments (paths, URLs, repository names), flag values, scanned content,
findings, IP addresses, and machine identifiers. For what the default
endpoint sees and keeps, see
[What the default endpoint does](#what-the-default-endpoint-does).

### Redaction pipeline

Crash reports apply these steps to `message`, `stack`, and `command` by
default before writing to the spool or `--crash-report` path. Explicit
`feedback --pii-engine=builtin` applies them to the message before saving it:

1. Drop `+0x…` PC offsets, replace hex addresses and arguments with `0x?`,
   rewrite `goroutine 17 [running]:` to `goroutine [running]:`.
2. Replace URLs with `[URL]`, except `github.com/plenoai/...`, which keeps
   only `https://github.com/plenoai`.
3. Rewrite stack frames of this module, versioned modules, and the standard
   library to package-relative sources (`github.com/plenoai/pleno-dlp/…`,
   `$GOMODCACHE/…`, `$GOROOT/src/…`). Any other path below a known directory
   keeps only the placeholder, for example `$HOME/[PATH]`: the rest can name
   a project or a file. In `message`, frame-shaped lines get no exemption.
4. Replace emails (`[EMAIL]`), IPv4/IPv6 addresses (`[IP]`), remaining
   absolute or `../`-style paths (`[PATH]`), and long hex or high-entropy
   alphanumeric runs of 20+ characters (`[TOKEN]`).
5. Run every built-in secret detector offline (never verified) over the
   result and replace each match with `[REDACTED:<Detector>]`.
6. Apply the [built-in PII rules](pii-detection.md#builtin) locally to
   mask detected PII as `[PII:<TYPE>]`, including supported numbers in
   identifier fields. If this pass fails, is cancelled, or times out,
   replace the entire affected field with `[PII:UNAVAILABLE]`.

#### Field boundaries

Only the report's own field names, registered subcommand words, and registered
flag names are trusted labels. They are kept apart from user-controlled values
until the report is encoded. `message` and `stack` are untrusted free text, and
a label inside them gets no exemption. For example, ` /contact: ` may be
punctuation before a label or a valid absolute path, so it becomes
` [PATH]: `. This can hide a harmless label.

No current caller has separate labels and values for the text inside `message`
or `stack`:

| Source | What the caller has |
|---|---|
| Recovered panic, `--crash-report` | the constant `panic: ` and one opaque panic value |
| Crash monitor | runtime output as text |
| Stack | runtime output as text |
| `feedback` | the operator's message as text |

There is therefore no API for marking part of a string as trusted. A future
caller that does hold separate values must redact each value before joining it
with constant labels, not recover the labels by parsing the joined text.

#### Path boundaries

POSIX, drive-letter, UNC, `~/`, and `$VAR/` paths are masked through their last
component. An unquoted path with spaces has no certain end, so the redactor
extends it to a closing quote, to the `: <error>` of an operating-system error,
or over following words that contain a separator or a file extension. This can
hide a few harmless words. It does not recognize:

- a last component with spaces but no quote, extension, or error text after it
  (`using /srv/My Files` leaves `Files`);
- a bare file name or a relative path without `./` or `../`;
- a path attached to a preceding letter or digit (`-I/srv/include`);
- a file name that contains a line break, or `: ` in an unquoted error.

The marshalled report is capped at 32 KiB; the stack tail is truncated with
a `...[truncated]` marker.

## How crashes are captured

- **Sending enabled.** pleno-dlp starts a crash monitor: it re-executes
  itself with the same arguments and `PLENO_DLP_CRASH_CHILD=monitor`, and
  points the Go runtime's crash output (`debug.SetCrashOutput`) at a private
  pipe to the monitor's stdin. The CLI keeps running in the original
  process, so stdin, stdout, stderr, signals, and exit codes are its own. A
  panic on the main goroutine is recovered in-process and reported as
  `recovered`; a panic in any other goroutine or a runtime fatal error such
  as `concurrent map writes` reaches the monitor, which builds, redacts,
  spools, and sends exactly one report and exits when the pipe closes. The
  runtime does not copy a fatal error's header line to that pipe, so such
  reports carry `fatal error: (message not captured)` and the stack. If
  the monitor cannot start, pleno-dlp runs without it.
- **Sending disabled (default).** No monitor process is started. A panic on
  the main goroutine is recovered, spooled, and re-printed, and the process
  exits 2. Panics in other goroutines and runtime fatal errors are not
  captured in this mode.

### Panic output on stderr

| Output | Written by | Paths |
|---|---|---|
| Panic on the main goroutine | pleno-dlp | the redacted `message` and `stack` of the report |
| `internal error: …` with `--crash-report` | pleno-dlp | the redacted `message` |
| Write notice | pleno-dlp | the save destination, shown on purpose |
| Panic in another goroutine, runtime fatal error | Go runtime | not redacted |

pleno-dlp cannot rewrite what the Go runtime prints: the panic value appears
as is, and source paths are the ones compiled into the binary. Release
binaries and `make build` use `-trimpath`, which removes the build machine's
directories from those frames. A plain `go build` or `go install` keeps them,
so review stderr before sharing it. `-trimpath` does not affect the panic
value, and redaction does not depend on it.

## Spool

Reports are written to `<root>/crash/last.json` and
`<root>/crash/<fingerprint>-<unix>.json`. The directory is `0700`, files are
`0600`, and at most 20 per-crash files are kept (oldest pruned).

## Local throttling

The client keeps its own best-effort limit in `<root>/throttle.json` so a
crash loop or a scripted `pleno-dlp feedback --yes` cannot lean entirely on
the relay's global limit:

- an automatic crash upload is sent at most once per fingerprint per hour;
- at most 5 feedback uploads are sent per hour.

Explicit `telemetry send <file>` is a per-file action and is not throttled.
The state file is best-effort: an unreadable or corrupt file is ignored, and
a throttle that cannot be written fails open so it never blocks a report.

## Crash notice

With sending enabled:

```
pleno-dlp crashed; anonymized crash report <fingerprint> saved to <path> and sent. Inspect: pleno-dlp telemetry show-last. Opt out: pleno-dlp telemetry disable.
```

(" and sent" is omitted when the upload fails; a second line then prints the
error and the `telemetry send` command to retry.)

With sending disabled:

```
pleno-dlp crashed; report saved to <path>. Opt in to anonymous crash reports with: pleno-dlp telemetry enable
```
