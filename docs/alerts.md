# Alert webhooks

Use webhooks to notify the response team after a scheduled scan. The alert
threshold is independent of `--fail-on`: by default, a Medium finding can
trigger an alert without failing the build. For example, to alert on High
or Critical findings and link to the full report:

```sh
pleno-dlp scan filesystem . --alert-webhook "$WEBHOOK_URL" \
  --alert-min-severity high --alert-report-url "$REPORT_URL"
```

By default, the CLI posts only when findings pass the filters. Use
`--alert-on always` for a notification even on a clean run. Keep the
report behind access controls; redacted findings can still reveal paths
and other sensitive metadata.

| Flag | Default | Notes |
|---|---|---|
| `--alert-webhook URL` | none, repeatable | HTTPS only (plain HTTP is allowed for loopback). |
| `--alert-min-severity` | `medium` | `info`, `low`, `medium`, `high`, `critical`. |
| `--alert-on` | `findings` | `findings` or `always`. |
| `--alert-report-url` | `PLENO_DLP_ALERT_REPORT_URL` | HTTP or HTTPS link to the scan report. |
| `--alert-detail` | `auto` | `summary`, `detail`, or `auto` (summary above 25 findings). |
| `--alert-dry-run` | off | Print each payload to stderr instead of POSTing it. |
| `--alert-format` | `auto` | Force one shape for every webhook: `slack`, `teams`, `discord`, `mattermost`, `googlechat`, `generic`. Mattermost has no fixed host, so it needs this flag. |

With `--alert-format auto`, the payload shape follows the host:

| Host | Payload |
|---|---|
| `slack.com`, `*.slack.com` | Slack `{"text": …}` |
| `*.office.com`, `webhook.office.*`, `*.logic.azure.com` | Teams Adaptive Card message |
| `discord.com`, `discordapp.com` | Discord `embeds` with a severity color |
| `chat.googleapis.com` | Google Chat `cardsV2` card |
| anything else | generic JSON (`tool`, `version`, `source`, `min_severity`, `total`, `by_severity`, `findings[]`) |

Security properties:

- Payloads carry the detector's display-safe redaction, location, severity,
  and verdict. Raw secrets are never sent.
- Logs and errors print only the webhook scheme and host, because Slack and
  Teams embed the credential in the URL path.
- Redirects are not followed.
- Delivery retries twice with exponential backoff on network errors, 429,
  and 5xx. Other 4xx responses are not retried.
- Delivery is best-effort. A failure prints a warning and does not change the
  scan exit code.
- Chat payloads list at most 25 findings. Totals count all of them.
