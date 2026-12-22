---
name: trufflehog-detector-port
description: Author or revise Go detectors that conform to trufflehog's Detector interface (Keywords, FromData, Type, Verify). Use when adding detectors for providers like AWS, GitHub PAT, Slack, or OpenAI; or when tightening regexes, keywords, or Verify functions for an existing detector.
---

# trufflehog-detector-port

## Purpose

Adapt trufflehog detectors to the local `detectors.Detector` interface, including its `detectors.DetectorType` return type.

## Interface

Use the interfaces and result type in [`pkg/detectors/detectors.go`](../../../pkg/detectors/detectors.go).

## Adding a new detector

Place `pkg/detectors/<provider>/<provider>.go` and add a compile-time `detectors.Detector` guard. Follow the [GitHub detector](../../../pkg/detectors/github/github.go) for result construction and verification, and [the display contract](../../../docs/redaction.md) for redaction.

## Core rules

1. **Never leave `Keywords()` empty.** The engine skips chunks containing none of the returned keywords; emptiness defeats the prefilter and tanks performance.
2. **Anchor regexes** with `\b` where the token alphabet permits it. Go's `regexp` does not support lookahead. For explicit left-edge checks, see `detectors.FindAllLeftWordBoundary` and the GitHub detector's trailing `\b`.
3. **Verify must honour timeouts and context cancellation.** Use `detectors.NewVerifyHTTPClient` with an explicit timeout for an HTTP verifier.
4. **Preserve rate-limit errors.** Return `false` and an error on HTTP 429 without retrying. `Verified=false` with a non-nil `VerificationErr` yields `VerdictIndeterminate`.
5. **Fixtures are realistically shaped fake tokens only.** Real tokens never get committed. Add `<provider>_test.go` for shape regression coverage.
6. **Paired-secret detectors** (e.g. AWS key id + secret access key) populate `RawV2`.

## Registration

Register the scanner with `detectors.Register` in its package's `init` and add a blank import in [`pkg/detectors/all/all.go`](../../../pkg/detectors/all/all.go).

## Tests

Use `httptest` and synthetic credentials for HTTP verifier tests. Cover these cases in `<provider>_test.go`:
- Match success (one or two realistic token shapes)
- Match failure (similar-but-different keys)
- For providers where 200 confirms a credential, verify 200 → `Verified=true`
- For a definitive rejection, e.g. a provider-specific 401, expect `Verified=false`, no error
- Verify timeout → `Verified=false`, error set
- Keyword prefilter rejects keyword-free chunks

## Priority detector matrix

| Provider | Token shape | Verify endpoint |
|---|---|---|
| AWS | `AKIA[0-9A-Z]{16}` + 40-char secret | STS GetCallerIdentity |
| GCP_ServiceAccount | JSON key with `private_key` | OAuth2 token endpoint |
| Azure_StorageKey | base64 88-char | List containers (GET `/?comp=list`) |
| GitHub_PAT | `ghp_` (36) / `github_pat_` (82) | GET /user |
| GitLab_PAT | `glpat-[A-Za-z0-9_]{20}` | GET /user |
| Slack_BotToken | `xoxb-` | auth.test |
| Slack_Webhook | `https://hooks.slack.com/services/T...` | POST empty body. HTTP 400 with `invalid_payload` or `no_text` confirms validity. See `slack/webhook.go` for rejection and ambiguous responses. |
| OpenAI_APIKey | `sk-proj-...` / `sk-...` | GET /v1/models |
| Anthropic_APIKey | `sk-ant-` | GET /v1/models |
| Stripe_SecretKey | `sk_live_` / `sk_test_` | GET /v1/account |
| JWT | three base64url segments | local: decode + alg/iss check, no network |
| PrivateKey_PEM | `-----BEGIN ... PRIVATE KEY-----` | Certificate Transparency lookup for supported key fingerprints |

## False-positive guards

- Keep an entropy threshold (≥4.0 bits/char) inside the detector and skip well-known examples (`AKIAIOSFODNN7EXAMPLE`, official docs samples).
- Maintain a `RedactedExamples` list for canonical noise (AWS docs example keys, GitHub README placeholders).
