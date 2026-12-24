# Reference crash relay

A minimal relay that accepts the `pleno-dlp.crash/v1` contract. It tests the
client <-> relay contract in this repo's CI and is a starting point for your
own relay. It is not the deployed service behind `crash.plenoai.com`, which
[docs/telemetry.md](../../docs/telemetry.md#what-the-default-endpoint-does)
describes.

The single source of truth is
[`pkg/telemetry/crash/schema/pleno-dlp.crash.v1.json`](../../pkg/telemetry/crash/schema/pleno-dlp.crash.v1.json).
Two tests keep it honest:

| Side | Test | Fails when |
|---|---|---|
| Go client | `pkg/telemetry/crash/report_test.go` | the `Report` struct and the schema allowlist/required set drift |
| Relay (here) | `crash-relay.test.js` | the relay's `ALLOWED_FIELDS` / `REQUIRED_FIELDS` and the schema drift |

Run the relay test:

```sh
node --test workers/crash-relay/crash-relay.test.js
```

## Changing the contract

Update `crash-relay.js` here in the same PR that updates
`schema/pleno-dlp.crash.v1.json`, then run the test above. The deployed
service rejects unknown fields, so extend it before a release sends a new one.
