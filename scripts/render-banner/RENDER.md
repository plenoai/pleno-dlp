# Render the Pleno DLP banner

Use the Go toolchain pinned in the repository's `go.mod`. The PNG renderer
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

## Regenerate the looping GIF

```sh
GOPROXY=off go run ./scripts/render-banner -gif
cmp docs/assets/banner.gif website/banner.gif
GOPROXY=off go test ./scripts/render-banner
```

`-gif` reads the finished `docs/assets/banner.png` instead of tracing the
scene again. Run it after changing the PNG to refresh the README and website
in one pass. For a single preview, use `-gif -preview /tmp/pleno-proof.gif`.
The 1440 × 480 loop has 76 frames at 20 fps (3.8 seconds). `animation.go`
area-averages the still and dithers it once into a shared 128-entry palette.
Light follows the projected filaments and wave crests. Inside the glass,
local contrast isolates the packet edges. The first frame covers the canvas;
subsequent frames store only the changed rectangle, with transparent pixels
where the previous frame should show through. The test composites the full
loop, including the transition back to the first frame, and checks the
stationary wordmark and 350 KiB size limit.
