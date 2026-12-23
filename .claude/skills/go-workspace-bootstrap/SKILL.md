---
name: go-workspace-bootstrap
description: Set up or revise the Go workspace (go.work / go.mod) and the GoReleaser-driven tag-push trusted-publishing pipeline. Use for the initial bootstrap, adding a sub-module, bumping the Go toolchain version, authoring or pinning GitHub Actions workflows, or revising dependency policy.
---

# go-workspace-bootstrap

## Purpose

Keep the build and release system at the repository root coherent. Single Go module, GoReleaser, tag-push trusted publishing.

## Module policy

**Current stage: single module.**

- One `go.mod` at the root: `module github.com/plenoai/pleno-dlp`.
- `go.work` is not introduced yet (unnecessary with one module).
- Once detector and source counts push build time past ~30 seconds, evaluate a sub-module split.

**Go toolchain:** the version in `go.mod` (no explicit `toolchain` line; respect the developer's environment).

## Directory skeleton

```
pleno-dlp/
  cmd/pleno-dlp/
    main.go
    cmd/                      # cobra subcommands
      scan.go                 # root, scan, filesystem, git, stdin
      github_cmd.go
      saas.go
  pkg/
    detectors/
      detectors.go            # interface + Result + DetectorType
      registry.go             # holds registered implementations
      all/all.go              # imports self-registering detectors
      http.go                 # shared verifier HTTP client
      <provider>/<provider>.go
    sources/
      sources.go              # interface + Chunk + SourceType + Metadata
      registry.go
      all/all.go              # imports self-registering sources
      <source>/<source>.go
    connectors/
      connectors.go           # SaaS registry and Source adapter
      github.go
    engine/
      engine.go               # scan loop
      dedup.go
      allowlist.go
    output/
      json.go
      sarif.go
      table.go
  .github/workflows/
    quality-gate.yml          # required check on pull requests, also runs on main pushes
    test.yml                  # manual dispatch only
    release.yml
  .goreleaser.yaml
  CHANGELOG.md
  go.mod
```

## Initial go.mod

```
module github.com/plenoai/pleno-dlp

go <version in go.mod>

require (
    github.com/spf13/cobra v1.8.1
    github.com/google/uuid v1.6.0
)
```

Other dependencies are introduced per-PR alongside the detector or source that needs them. **Use `slog` from the standard library**; no third-party logging.

## CI workflows

`quality-gate.yml` is the only required check on pull requests. It accepts a
Treewitness success and runs the full suite only when Treewitness does not pass
(`docs/treewitness.md`). `test.yml` runs only on manual dispatch. Do not add a
workflow that runs the full race suite on every pull request (owner, 2026-11-23
and 2026-12-22); test locally with `scripts/race-affected.sh`.

**Rules:**
- plenoai uses Blacksmith runners (owner, 2026-11-22). Use the labels that
  `tests/ci/self_hosted_runner_test.go` pins: `blacksmith-2vcpu-ubuntu-2404-arm`
  by default and `blacksmith-4vcpu-ubuntu-2404-arm` for `quality-gate.yml` and
  the `native` release job. The anonymize PyPI publish jobs use the x86-64
  `blacksmith-2vcpu-ubuntu-2404`. The test also lists the current GitHub-hosted
  exceptions.
- Pin every action to a full commit SHA (Dependabot keeps them current).
- Keep `permissions: contents: read` minimal; widen per job only when required.
- `pull_request_target` is forbidden.

## Release workflow (release.yml)

```yaml
name: release
on:
  push:
    tags: ['v*']
permissions:
  contents: write       # for the release
  id-token: write       # OIDC trusted publishing
jobs:
  goreleaser:
    runs-on: blacksmith-2vcpu-ubuntu-2404-arm
    steps:
      - uses: actions/checkout@<full-sha>
        with: { fetch-depth: 0 }
      - uses: actions/setup-go@<full-sha>
        with: { go-version-file: go.mod }
      - uses: goreleaser/goreleaser-action@<full-sha>
        with: { args: release --clean }
        env: { GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }} }
```

## .goreleaser.yaml starter

```yaml
version: 2
project_name: pleno-dlp
builds:
  - id: pleno-dlp
    main: ./cmd/pleno-dlp
    binary: pleno-dlp
    env: [CGO_ENABLED=0]
    goos: [linux, darwin, windows]
    goarch: [arm64]
    ldflags:
      - -s -w -X main.version={{.Version}} -X main.commit={{.Commit}}
archives:
  - name_template: "{{.ProjectName}}_{{.Os}}_{{.Arch}}"
    formats: [tar.gz]
    format_overrides:
      - goos: windows
        formats: [zip]
checksum:
  name_template: 'checksums.txt'
release:
  prerelease: auto
changelog:
  use: github
```

## Dependency policy

- **Standard library first.** slog, errors, encoding/json. Lightweight libraries (cobra, uuid) are direct dependencies only when justified.
- **Provider SDKs** (aws-sdk-go-v2, google-cloud-go, github.com/google/go-github) are imported only by the detector or source that needs them. Do not leak them transitively into other packages.

## Tag release procedure

1. Update `CHANGELOG.md` (Keep a Changelog format).
2. Merge to main and push.
3. `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`. Tags are signed with the key Git is configured to use; existing release tags use SSH signatures.
4. release.yml runs GoReleaser automatically.
5. Confirm artefacts on the GitHub Release page.

(SemVer: detector or source addition → minor; breaking output schema → major; fixes → patch.)
