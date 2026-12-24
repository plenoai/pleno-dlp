Owners: architect, core-engineer, qa

`pii-server` runs the server in this repository's `anonymize/` directory by
default instead of the archived `pleno-anonymize` v0.1.0, at a commit
fixed in the binary, with the 0.3.0 model wheels (#1071, #1085, #1086). The archived default no longer started: that tag has no
`pleno-anonymize-server` package, so scans continued without PII detection. PII
findings also skip the code-token filter, which dropped one-word names such as
Alice.
