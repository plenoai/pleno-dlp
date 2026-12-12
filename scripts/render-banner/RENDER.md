# Render the Pleno DLP banner

Use the Go toolchain pinned in the repository's `go.mod`. The CPU renderer
uses only the standard library and reads no images, fonts, or scene files.
Run from the repository root with the toolchain already installed:

```sh
GOPROXY=off go run ./scripts/render-banner -preview /tmp/pleno-proof.png -samples 2
GOPROXY=off go run ./scripts/render-banner
cmp docs/assets/banner.png website/banner.png
```

The second command traces 8 × 8 samples per pixel and writes the same
2172 × 724 PNG to both locations. `-preview` writes only the supplied path.
Edit the solids, lighting and floor in `glass.go`, the filaments and wave
meshes in `transport.go`, and the lettering in `wordmark.go`. `main.go`
sets the camera, composites the depth-sorted rays and applies lens bloom.
