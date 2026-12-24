Owners: architect, qa

The `pleno-anonymize` SDK and `anonymize/Dockerfile` install model wheels from a
fixed Hugging Face commit and only after their SHA-256 matches; the image runs
as an unprivileged user (#1158). Remove `verify-treewitness-release.sh` and its
filter, which no workflow called; releases use `verify-quality.sh`.
