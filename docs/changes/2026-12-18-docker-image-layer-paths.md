Owners: connector-engineer, core-engineer, qa

`scan docker-image` now emits one `(layer paths)` chunk per layer listing every
tar entry name (directories and empty files included), so credentials embedded
in paths are scanned. For example, bundler names its compact_index cache
directories after the gem source URL, including any userinfo credential. JSON
output now carries `source.metadata.image`, `digest`, `layer`, and `file` for
docker-image findings.
