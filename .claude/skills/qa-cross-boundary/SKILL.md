---
name: qa-cross-boundary
description: Validate correctness across detector, source, engine, and output boundaries — interface compatibility, chunk metadata propagation, race-detector cleanliness, and end-to-end CLI scenarios. Use immediately after a detector or source integrates, after interface changes, or when a regression is suspected.
---

# qa-cross-boundary

## Purpose

Move past "does it exist" and verify the seams: each module compiles in isolation, but the bugs live where modules meet. This skill targets those seams.

## Validation matrix

| ID | Boundary | Method | Cadence |
|---|---|---|---|
| B1 | Detector interface | every detector satisfies `Detector` via a `var _ detectors.Detector = (*Scanner)(nil)` compile-time guard | on detector add/edit |
| B2 | Source interface | every source satisfies `Source` analogously | on source add/edit |
| B3 | Chunk → detector prefilter | for each source's representative fixture, at least one detector's keywords match (otherwise the source is emitting "meaningless" data, or the fixture is wrong) | on source add |
| B4 | Result → output | JSON, SARIF, and table output honor their documented fields and redaction contracts | on detector or output change |
| B5 | Metadata propagation | source-populated metadata reaches output (especially SARIF locations) | on source or output change |
| B6 | Race | `scripts/race-affected.sh` is clean for the changed packages and their reverse dependencies; `quality-gate` covers every package | on integration |
| B7 | e2e CLI | `bash tests/e2e/run.sh` passes | every PR |
| B8 | Verify fallback | each detector's Verify behaves correctly under mocked 200/401/429/timeout | on Verify change |

## Procedures

### 1. Interface conformance (B1, B2)

```bash
go build ./...
go vet ./...
```

Use `rg -l` to list Go files with interface guards. When reviewing a new or
changed implementation, confirm the guard exists in its package.

```bash
rg -l -g '*.go' 'var _ (detectors\.Detector|sources\.Source) = ' pkg/detectors pkg/sources
```

### 2. Keyword prefilter (B3)

Walk each source's fixture chunks and count keyword hits per detector. Any source whose fixtures hit zero keywords means the fixture is not a real signal — fix the fixture.

```go
// tests/integration/prefilter_test.go
for _, src := range sourceFixtures {
    chunks := src.collectChunks(t)
    for _, det := range registry.All() {
        hits := countKeywordHits(chunks, det.Keywords())
        if hits == 0 && expected[src.Type()][det.Type()] {
            t.Errorf("%s/%s: expected keyword hits, got 0", src.Type(), det.Type())
        }
    }
}
```

### 3. Result / metadata propagation (B4, B5)

Use synthetic findings with distinct `Raw` and `RawV2` values and known
source metadata. Check the contract in [output and gating](../../../docs/output-and-gating.md)
and [redaction](../../../docs/redaction.md):

- JSON, SARIF, and table output show safe redacted values and omit the complete fixture secrets.
- JSON emits `secret_hash` and, when applicable, `secret_hash_v2` for the fixture values.
- JSON and SARIF omit detector `ExtraData` entries whose key or value contains
  either complete secret. Include an innocuous entry as a positive control.
- SARIF `locations[0].physicalLocation` reflects the fixture's source metadata.

### 4. Race (B6)

```bash
scripts/race-affected.sh
```

### 5. e2e CLI (B7)

From the repository root, run the same CLI suite used by the local quality gate:

```bash
bash tests/e2e/run.sh
```

### 6. Verify mocks (B8)

Use Go's `httptest` with fixture credentials. Cover the verifier's expected
success, authentication failure, rate-limit, and timeout behavior.

## Regression report format

```markdown
## Regression: <one-line summary>

- Scenario: <input/condition>
- Expected: <expected outcome>
- Actual: <what happened, with snippet>
- Affected modules: pkg/...
- Reproducer: `go test ./pkg/.../  -run Test...` or `./bin/pleno-dlp ...`
- Suspected root cause: <interface mismatch / metadata loss / race / other>
- Owner: @<agent>
```

## Operating principles

1. **Flaky tests.** Report intermittent failures and their reproducers.
2. **No real API calls.** Verify always runs against the mock server. Real tokens are forbidden.
3. **Incremental.** Validate as soon as a module integrates. Sweeping at the end balloons the cost of attribution.
