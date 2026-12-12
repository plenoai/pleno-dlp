Owners: core-engineer, qa

Share the SDK and server spaCy loader and skip serialized vocabulary only for the vector-free `pleno_anonymize_ja` 0.2.0 and 0.3.0 wheels. English, custom, unknown-version and unversioned models retain the default load. Across 604 distinct benchmark texts, both Japanese wheels produced identical entity spans and labels with and without the vocabulary. Median warm-cache model load time over eight trials fell from 37.17 to 25.99 ms (0.2.0) and from 65.62 to 26.41 ms (0.3.0) on macOS arm64, Python 3.13 and spaCy 3.8.16; these are not end-to-end scan timings.
