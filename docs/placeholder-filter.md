# Placeholder filter (`IsPlaceholder`)

The placeholder filter suppresses documented example credentials and template
values in secret findings. Findings classified as PII by the detector pass
through to the configured suppression policy, including explicit inline
pragmas and allowlist entries.

Template markers must match the complete value after trimming surrounding
whitespace. The filter recognizes these forms.

- Bare credential markers such as `<TOKEN>` or `YOUR_KEY_HERE`, including
  when preceded by `Bearer `. Variable substitutions such as `${YOUR_KEY}`
  and `{{ YOUR_TOKEN }}` are also recognized.
- The words `example`, `placeholder`, and `redacted` on their own, enclosed
  in angle or square brackets, or followed by a credential label as in
  `EXAMPLE_KEY` or `PLACEHOLDER_TOKEN`.
- An uppercase `YOUR_…_HERE` marker preceded by lowercase letter groups
  separated by underscores, as in `sk_live_YOUR_SECRET_HERE`.

The first two forms are case-insensitive. A value such as `Ferry<token>!42`
or `PLACEHOLDER!7` remains reportable because its complete shape falls
outside these forms.

The filter also matches exact literals case-insensitively, including `dummy`,
`test`, `foo`, `bar`, `password`, `changeme`, and the canonical AWS SDK
example credential pair. It recognizes runs of eight or more `X` characters
(case-insensitive) or ten or more zeroes within secret values.
