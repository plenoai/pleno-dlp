---
name: source-connector-pattern
description: Author or revise Go source connectors (filesystem, git, github, gitlab, s3, gcs, slack, jira, and others) that emit Chunks for the secret scanner engine. Use when adding a source, changing authentication models, revising pagination, or revising concurrency.
---

# source-connector-pattern

## Purpose

Implement source connectors that follow trufflehog's `Source` interface semantics, with code written fresh. Detectors only consume `Chunk`s, so source–detector coupling stays at zero.

## Interface

Use `Source`, `Chunk`, and `Metadata` from [`pkg/sources/sources.go`](../../../pkg/sources/sources.go). A chunk carries either inline `Data` or a lazy `Open` callback. The engine closes the reader returned by `Open` after scanning.

`Metadata` is a discriminated union — exactly one of `Filesystem`, `Git`, `GitHub`, `S3`, `GCS`, `Slack`, etc. is non-nil. Output formatters dispatch on the non-nil field to render "where the secret was found".

## Adding a new source

For a direct `sources.Source` implementation, add `pkg/sources/<name>/<name>.go`. Follow the [filesystem source](../../../pkg/sources/filesystem/filesystem.go) for the interface guard, cancellation, metadata, and lazy reads.

For a SaaS handler, follow [GitHub](../../../pkg/connectors/github.go) in `pkg/connectors/<name>.go`. The [adapter](../../../pkg/connectors/connectors.go) supplies `sources.Source`. Pass bytes and metadata to `emit` in `Scan` and propagate errors, including cancellation.

## Core rules

1. **Always `select` when sending to `ch`.** A bare `ch <- chunk` will block forever on cancellation.
2. **Pick the right concurrency model per source.** Filesystem: a single walker (OS readdir is fast). GitHub: per-repo worker pool. S3: parallel per-prefix on top of `ListObjectsV2` pagination.
3. **Partial failures must not block the chunk stream.** A 404 on one repository: log and continue. `Chunks` returns an error only for whole-source failure (auth, fatal config).
4. **Cap chunk size** (default 10 MB). Loading a giant binary or lock file whole risks OOM; skip and log.
5. **Auth precedence:**
   - explicit CLI flag (`--token` for `scan github`)
   - well-known env var (`GITHUB_TOKEN`, `AWS_ACCESS_KEY_ID`, `GOOGLE_APPLICATION_CREDENTIALS`)
   - friendly Init error
   No silent disk auto-discovery.
6. **Rate limits.** Read `X-RateLimit-Remaining` / `Retry-After`; back off exponentially. 429 must never panic.
7. **Pagination.** Prefer cursor / `since` over offset (offset misses items under concurrent writes).

## Priority source matrix

| Source | Auth | Pagination | Concurrency |
|---|---|---|---|
| filesystem | none | n/a | single walker |
| git | none / SSH key / HTTPS PAT | commit graph walk | single (go-git iter) |
| github | PAT / GitHub App | per_page=100, since (REST) / cursor (GraphQL) | `--repo-concurrency` (default 1) |
| gitlab | PAT / OAuth | per_page=100 + Link header | per-project worker pool |
| s3 | IAM (env / IRSA / SSO) | ContinuationToken | per-prefix parallel |
| gcs | ADC (env / Workload Identity) | NextPageToken | per-prefix parallel |
| slack | Bot token (xoxb-) | cursor (`next_cursor`) | per-channel worker pool |
| jira | Basic / OAuth | startAt + maxResults | per-project worker pool |
| confluence | API token | start + limit | per-space worker pool |
| azure-blob | ConnString / SAS / DefaultAzureCredential | NextMarker | per-container worker pool |

## Registration

- Direct source: register the factory with `sources.Register` in the source package's `init` and add a blank import in [`pkg/sources/all/all.go`](../../../pkg/sources/all/all.go).
- SaaS handler: call `Register(name, Connector{...})` in `init` inside package `connectors`. This registry is separate from `sources.Register`.

## Tests

Place fixtures under `testdata/<source>/<scenario>/`. `<source>_test.go` should cover:
- Normal chunk emission with metadata
- Immediate exit on `ctx` cancellation (race-detector clean)
- Partial failure (one item 404) does not stop the rest
- Missing auth produces a friendly Init error

## Metadata design

`SourceMetadata` is what users see in output (especially SARIF) when asking "where did this come from?".
- `filesystem`: `path`, `line` (if known)
- `git`: `repository`, `commit`, `file`, `line`, `email` (blame)
- `github`: `repository`, `link`, `commit`, `file`, `line`, `visibility`
- `s3`: `bucket`, `key`, `version_id`, `etag`
- `slack`: `channel`, `timestamp`, `permalink`

When adding a source, update SARIF mappings in `pkg/output/` together with core-engineer.
