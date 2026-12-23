Owners: connector-engineer, core-engineer, qa

`scan docker-image` accepts several images (repeatable `--image`, or
`--image-file`), resolves manifests and scans layers concurrently, and fetches a
layer shared by several images once; findings list every image that contains it.
`--all-platforms` covers multi-arch indexes, build attestations and BuildKit
cache blobs, `--include-binary` covers executables, and build history and link
targets are now scanned by default. The same credential in different layers or
files is no longer collapsed into one finding. Layers above 500 MiB uncompressed
are read to the end instead of being cut there. `scan github` gains
`--include-packages` (container packages on ghcr.io), `--include-releases`
(release notes and assets), and `--skip-history` to scan only those surfaces.
