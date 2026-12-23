# GitHub full-history scanning

Use the GitHub connector to investigate a key or customer record that no
longer appears in the working tree. The first scan walks the reachable Git
history of each selected repository. Schedule [incremental rescans](#incremental-rescans)
to check later commits without repeating the entire walk. Enable a
[PII engine](../pii-detection.md) to include personal data.

## How it works

For each new or changed repository, the connector creates a complete mirror
clone over Git smart HTTP. It walks commits reachable from branches, tags,
and GitHub pull request head and merge refs locally. Incremental scans use
a lightweight ref check for unchanged repositories.
Pseudo refs such as replace, notes, stash, and bisect refs are not history
roots. The mirror is self-contained: clone
credentials are not persisted and the subsequent walk performs no lazy network
fetch. The text scan compares each commit with its first parent and scans
added text by file and commit. It splits large additions into overlapping
chunks of up to 1 MiB. A Go implementation is available when native Git is
absent and for optional metadata or artifact scans.

Complete clones preserve offline coverage. Large text blobs remain scannable;
the binary artifact ceiling is not a text-size limit. Histories containing large
blobs can therefore consume substantial clone bandwidth and temporary disk.
Each clone attempt logs its elapsed time and `clone_dir_file_bytes_on_disk`,
the sum of file lengths in the temporary mirror. This is a local disk-size
measurement, not an exact count of bytes transferred over the network; its
separate `size_scan` duration shows the measurement overhead. If the directory
cannot be measured completely, the byte value is reported as unavailable.
`--repo-clone-timeout` bounds clone time independently and defaults to `0`
(unbounded); clone time is not covered by `--repo-walk-timeout`. Automatic
partial cloning remains deferred in
[#378](https://github.com/plenoai/pleno-dlp/issues/378) until its coverage,
transfer-budget, and large-history checks pass.

For an existing partial clone, `pleno-dlp scan git --repo ./repo` uses the native
offline walker when supported. It scans locally retained content without fetching
missing blobs. A missing blob whose content may be in scope reports degraded
coverage and retains the previous checkpoint; only excluded paths and deletions
can be skipped safely. Use a complete clone when that missing content must be
scanned.

```sh
pleno-dlp scan github --repo acme/widget
pleno-dlp scan github --org acme
```

The connector uses REST to enumerate repositories and retrieve optional
content such as comments and issues. It reads commit history from the clone,
not through a REST request for each commit.

Coverage: HEAD plus `refs/heads/`, `refs/remotes/`, commit-targeting
`refs/tags/`, and numeric `refs/pull/<number>/{head,merge}` refs. Tags that peel
to a blob or tree are not history roots. Commit hashes and their reachable
histories are deduplicated across refs.

## Comments

`--include-comments` scans issue comments and pull-request review comments.
Comments are always fetched over REST. `--comments-timeframe-days N` adds a
GitHub `since` bound to both comment surfaces; `0` (the default) scans all
comments. A timeframe reduces REST and scan cost but excludes
older comments, including on the first run.

## Issues and pull requests

Issue and pull-request descriptions are explicit, independent surfaces:

- `--include-issues` scans each issue title and body.
- `--include-pull-requests` scans each pull-request title and body.
- `--include-comments` continues to mean comments only; it enables neither
  title/body surface.
- `--collaboration-timeframe-days N` limits issue/PR entities by `updated_at`;
  `0` (default) performs the full backfill.

Title and body are emitted as separate chunks with metadata fields `entity`
(`issue` or `pull_request`), `number`, and `part` (`title` or `body`). Their
incremental cursors retain each entity's `updated_at`, so an unchanged body is
not re-emitted. Issue pagination uses GitHub's server-side `since` filter; the
pull-request REST API has no equivalent, so its timeframe is enforced against
each returned `updated_at`. All requests use the connector's shared
rate-limit/retry client.

## Wikis

`--include-wikis` is opt-in. For each enumerated repository it schedules a
separate `repository-wiki:<owner>/<repo>` source unit and clones
`<repo>.wiki.git` with the same PAT or concurrency-safe GitHub App token used
for the main repository. Public and Enterprise clone hosts follow the same
`--api-base` derivation rules.

Wiki ref heads and policy are stored under the independent `repository-wiki`
incremental-state namespace. Findings retain the parent `owner/repo`, carry
`entity=wiki` and `part=page`, and link to the repository's clickable `/wiki/`
page. Repositories reporting `has_wiki=false`, and enabled wikis whose Git
repository is still absent, are nonfatal `wiki-disabled` / `wiki-missing`
skips. Authentication, network, and walk failures remain structured degraded
coverage. Wiki and main-history units share the bounded `--repo-concurrency`
window.

## Gists

Gists are off by default and never inherit organisation membership. The initial
privacy boundary has only two explicit scopes:

- repeatable `--gist <URL-or-ID>` for selected gists;
- `--include-authenticated-gists` for gists visible from `GET /gists` to the
  authenticated identity.

`--include-gist-comments` is a separate opt-in because comments add API cost
and PII-heavy user content. A classic PAT needs the `gist` scope for secret gists; fine-grained
tokens and GitHub App installations can only return resources granted to that
identity, and insufficient access is degraded coverage rather than “missing.”

Gist Git content and comments use independent `gist-history:<id>` and
`gist-comments:<id>` units/state namespaces under the same bounded
`--repo-concurrency` lifecycle. Public GitHub clones derive as
`https://gist.github.com/<id>.git`; Enterprise scans prefer the API-provided
`git_pull_url`, with `<enterprise>/gist/<id>.git` as the deterministic fallback.
Explicitly missing gists, authentication failures, and network failures remain
distinguishable through structured source degradation.

## Container packages and releases

`--include-packages` scans every version of the container packages owned by the
selected `--org`, `--user`, or `--repo`: all platforms, build attestations,
BuildKit cache blobs, image configs with their build history, and every layer.
A layer shared by versions or packages is downloaded and scanned once, and its
findings list every reference in `source.metadata.images`. Files that look
binary are skipped unless `--include-package-binaries` is set.

`--include-releases` scans release notes and every uploaded asset; archives are
expanded by the engine. An asset above `--release-asset-max-bytes` (default
500 MiB) is reported as a coverage gap instead of being downloaded.

`--skip-history` scans only the other selected surfaces, without cloning:

```sh
GITHUB_TOKEN=... pleno-dlp scan github --org example-org \
  --include-packages --include-releases --skip-history --incremental
```

- The Packages API and `ghcr.io` need a classic PAT with `read:packages`,
  authorized for SSO where the organization enforces it. Fine-grained tokens
  and GitHub App tokens are usually refused; the refusal is degraded coverage.
- `--repo` and the repository filters apply to the repository a package is
  linked to. An unlinked package is scanned only by `--org` or `--user` without
  include filters.
- With `--incremental`, completed layers and unchanged assets are skipped on
  the next run, including after an interrupted one.
- GitHub Enterprise registries derive as `containers.<host>`.

## Repository scope

Organization scans include forks and archived repositories by default, but
not repositories owned by individual members. Use repeatable owner/name
globs to refine the scope:

```sh
pleno-dlp scan github --org acme \
  --include-repo 'acme/*' --exclude-repo '*/legacy-*' \
  --include-forks=false --include-archived=false \
  --expand-members --repo-concurrency 4
```

Include globs form an allowlist (no include glob means all); exclude globs win.
Member expansion enumerates each visible organization member's owned
repositories and deduplicates repositories already returned by the org. Fork,
archived, glob, and duplicate exclusions are reported separately in completion
statistics. Filtering happens before source units are scheduled, so excluded
repositories consume no clone worker and do not disturb retained incremental
state for repositories that remain in scope.

## Commit metadata and notes

`--include-commit-metadata` adds one `commit:metadata` unit per commit with
the full commit message, author and committer identities, and git notes. It is
off by default because identity email addresses are expected PII and would be
noisy when `--pii-engine` is enabled. The same explicit flag and default apply
to `scan git` and `scan github`. GitHub clones mirror `refs/notes/*`, and
metadata findings link to the commit (there is no synthetic blob path).
Native git is required to enumerate notes; on git-less hosts commit messages
and identities still scan, while notes are unavailable. Large modification
streaming also requires native git and fails visibly if it is unavailable.

## Binary and archive history

Binary history remains excluded by default. `--include-git-archives` expands
ZIP, TAR, gzip, bzip2, xz, and zstd blobs; `--include-git-binaries` scans other binary
bytes. Both are opt-in. Defaults are 10 MiB compressed/raw and per entry,
50 MiB total expanded, 1,000 leaf files, depth 3, and 5 seconds per archive.
Override them with the `--git-artifact-max-bytes`,
`--git-archive-max-expanded-bytes`, `--git-archive-max-files`,
`--git-archive-max-depth`, and `--git-archive-timeout` flags. Budget breaches
are reported as incomplete scans. Compressed/raw and total-expanded byte
limits each accept an explicit value up to 2 GiB. Values above 1 MiB are
spooled to `0600` temporary files and removed on every return path. Nested
intermediate expansion counts toward the total-expanded limit. Before standard
archive parsing, ZIP and physical TAR headers are capped at 10,000, ZIP central
directories at 16 MiB, and TAR PAX/GNU metadata at 1 MiB. Archive work remains
serialized process-wide to bound decompression CPU and temporary-disk pressure.
Large ceilings therefore require matching temporary disk capacity even though
they no longer require blob-sized heap allocations; see ADR 0004 for the exact
residual bounds.

## Bounding and profiling long walks

`--repo-walk-timeout` places an independent deadline on each repository's Git
history walk. `0` is unbounded. Clone time is excluded, so a slow network clone
does not consume the walk budget. A timed-out repository is reported as
degraded coverage, retains its previous checkpoint, and does not prevent the
organization scan from continuing with the next repository.

```sh
pleno-dlp scan github --org acme \
  --repo-walk-timeout 45m \
  --incremental --incremental-state /var/lib/pleno-dlp/github.json
```

Every scan command also accepts `--cpu-profile <file>`. The profile covers
source enumeration, history walking, detection, and output, and is created with
mode `0600`; it does not require a special build tag or a listening HTTP port.

```sh
pleno-dlp scan --cpu-profile /tmp/pleno-github.cpu.pprof \
  github --org acme --repo-walk-timeout 45m
go tool pprof -top /path/to/pleno-dlp /tmp/pleno-github.cpu.pprof
```

Treat profiles as internal diagnostics because executable and repository paths
can appear in symbol and stack metadata.

## Authentication

`--token` (or `GITHUB_TOKEN`), or GitHub App credentials. The token is used
for REST (`Authorization: Bearer <token>`) and for clones (HTTP Basic
`x-access-token:<token>`, which works for both PATs and App installation
tokens). Native Git scopes the clone credential to the validated repository
URL and rejects redirects on authenticated requests. A repository rename or
redirected Enterprise URL therefore fails closed; use its canonical clone URL.

## GitHub Enterprise / clone-URL derivation

The clone host is derived from `--api-base`:

| `api_base`                        | clone URL                                |
| --------------------------------- | ---------------------------------------- |
| `https://api.github.com` (default)| `https://github.com/<owner>/<repo>.git`  |
| `https://ghe.example/api/v3`      | `https://ghe.example/<owner>/<repo>.git` |
| `https://git.example`             | `https://git.example/<owner>/<repo>.git` |

The `/api/v3` REST suffix is stripped; the remaining prefix is used as the web
host for both clones and blob deep-links
(`https://<host>/<owner>/<repo>/blob/<commit>/<path>#L<line>`).

An advanced/test-only `clone_url_template` config key overrides the derivation
entirely (placeholders `{owner}`/`{repo}`; a value without a scheme is treated
as a local filesystem path, which the clone supports directly).

## API-call accounting

| Surface | Default | Cost |
| --- | --- | --- |
| Repository enumeration | on | 1 repo request or paginated org requests |
| Main Git history | on | 1 clone/repo, 0 REST calls |
| Forks / archived repos | included | clone cost when selected |
| Member expansion | off | member pages plus each member's repo pages |
| Comments | off | issue-comment and review-comment REST pagination |
| Issue title/body | off | issue REST pagination |
| Pull-request title/body | off | pull REST pagination; ordered timeframe early-stop |
| Wiki history | off | at most 1 additional clone/repo, 0 REST content calls |
| Explicit/authenticated gists | off | gist REST lookup/list plus 1 clone/gist |
| Gist comments | off | REST pagination per selected gist |
| Commit metadata / notes | off | no REST; notes travel in the mirror clone |
| Git archives / binaries | off | no REST; bounded local expansion/scanning |

## Incremental rescans

Run this command on a schedule with the same state file and a unique report
path for each run. In CI, persist the state file between jobs and store the
reports separately. Set `RUN_ID` to the job's unique identifier.

```sh
pleno-dlp scan github --repo acme/widget --include-comments \
  --incremental --incremental-state widget-state.json \
  --format json > "widget-$RUN_ID.json"
```

A key absent from a later incremental report may simply be in an unchanged
commit. Check the original finding and the provider's response before
closing an investigation. A [baseline](../baseline.md) suppresses accepted
findings; it does not control which commits the connector reads.

With `--incremental`, the connector stores the head SHA for each ref in
`--incremental-state` (default `.pleno-dlp-incremental.json`). On the next
run, the walk stops at those heads and skips previously reachable commits,
even across branches. The first scan with legacy tree-mode state performs a
full rescan and replaces the old state.

The state also records the repo's `pushed_at` and the exact advertised
`refs/pull/<number>/{head,merge}` snapshot observed by the completed clone.
When an `--incremental` rerun reports the same `pushed_at` **and the persisted
history-policy fingerprint still matches**, the connector performs one
smart-Git ref advertisement restricted to those pull-request patterns. An
identical snapshot skips the main clone and walk; an added, updated, or deleted
pull ref forces the incremental clone and walk even when `pushed_at` did not
move. Notes, replace refs, and other pseudo refs are excluded from both the
comparison and its checkpoint.

This freshness check uses zero additional REST calls and one small smart-Git
request only for otherwise-unchanged repositories. It runs inside the existing
bounded repository-worker pool. GitHub opts out of the outer metadata-only
resource fingerprint so a daily run always reaches this check. If the ref
advertisement fails, the connector does not trust the old snapshot: it falls
back to the regular clone, and retains the prior completed history checkpoint
if that scan also fails. Enabling metadata/artifact surfaces or changing their
budgets changes the history-policy fingerprint and forces the required rescan.
The `--include-comments` pass still runs for clone-skipped repos because
comments also move without touching `pushed_at`.

State is namespaced by surface: `repository-history`, `repository-wiki`,
`gist-history`, and `gist-comments`. Main repositories, wikis, and gists keep
independent ref heads and policy fingerprints.

## Partial coverage and exit policy

A clone, history walk, or comment failure for one repository does not discard
findings from repositories that completed. The connector commits successful
unit state in stable owner/name order; a failed code unit retains its previous
valid checkpoint (or has no checkpoint on its first failure), while a failed
comment pass retains the new code heads and the previous comment cursors. The
mixed state is atomically flushed before exit and is safe to resume.

Partial coverage exits non-zero with a structured `engine.DegradedError`
(`FailureSource`, source identity `repository-history:<owner>/<repo>`). The CLI
still flushes JSON/SARIF/table findings, then writes a machine-readable stderr
line such as:

```text
coverage: status=degraded failures=1 skipped_by_policy=0 gaps=1 source=1 archive=0 detector=0 reason=source-failure
coverage: entry severity=gap kind=source source="repository-history:<owner>/<repo>" error="..."
```

See [Coverage gating](../output-and-gating.md#coverage-gating) for
`--fail-on-coverage` and policy-limited archive skips.

Coverage failure takes precedence over the finding-severity exit gate.
