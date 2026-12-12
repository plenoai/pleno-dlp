# Allowlist patterns

Pleno DLP looks for `.pleno-allow.json` in the repository. Use these
examples as a starting point, not as a policy to copy wholesale. Limit
exceptions to reviewed fixtures: a test key or sample file can still
expose real credentials or personal data.

```json
{
  "entries": [
    {"detector": "AWS",         "raw": "AKIAIOSFODNN7EXAMPLE",
     "reason": "trufflehog test fixture"},
    {"detector": "GenericHighEntropy", "raw_regex": "^sha256:[a-f0-9]{64}$",
     "reason": "image digest, not a credential"},
    {"detector": "GenericHighEntropy", "path": "go.sum",
     "reason": "module hashes"},
    {"detector": "GenericHighEntropy", "path": "package-lock.json",
     "reason": "npm lockfile hashes"},

    {"path": "docs/**",
     "detector": "PIIAnonymize",
     "raw_regex": "@example\\.com$",
     "reason": "Fictional email addresses in documentation"},

    {"detector": "JWT", "path": "internal/testdata/**",
     "reason": "JWT samples for unit tests"}
  ]
}
```

## Operating advice

Give every entry a `reason`. Without one, future maintainers can't
tell if the entry is still valid; the loader accepts an empty
`reason`, so make code review the point where it gets rejected.

Pleno DLP reports a suppression count on stderr. Audit exceptions with
`--show-suppressed --format json` and inspect `suppressed_by`, `path`, and
`detector`. The sample rule uses `PIIAnonymize`, the detector ID shared by
`builtin` and `anonymize`. The `openai-pf-native` engine uses `PIIOpenAIPF`.

Suppressed findings do not count toward `--fail-on`, even at Critical
severity. Use a [fingerprint](../baseline.md#fingerprint) for a specific
finding rather than allowing an entire path or token prefix.
