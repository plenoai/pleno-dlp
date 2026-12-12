package main

import (
	"bytes"
	"image"
	"image/draw"
	"image/gif"
	"os"
	"testing"
)

func TestSharedBanners(test *testing.T) {
	for _, name := range []string{"banner.png", "banner.gif"} {
		readme, err := os.ReadFile("../../docs/assets/" + name)
		if err != nil {
			test.Fatal(err)
		}
		website, err := os.ReadFile("../../website/" + name)
		if err != nil {
			test.Fatal(err)
		}
		if !bytes.Equal(readme, website) {
			test.Errorf("README and website differ: %s", name)
		}
	}
}

func TestBannerLoop(test *testing.T) {
	data, err := os.ReadFile("../../docs/assets/banner.gif")
	if err != nil {
		test.Fatal(err)
	}
	if len(data) > 350*1024 {
		test.Fatalf("banner exceeds 350 KiB: %d bytes", len(data))
	}
	sequence, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		test.Fatal(err)
	}
	if sequence.LoopCount != 0 || len(sequence.Image) != frameCount || sequence.Config.Width != gifWidth || sequence.Config.Height != gifHeight {
		test.Fatalf("unexpected loop: %dx%d, %d frames, loop count %d", sequence.Config.Width, sequence.Config.Height, len(sequence.Image), sequence.LoopCount)
	}
	canvas := image.NewRGBA(image.Rect(0, 0, gifWidth, gifHeight))
	first := sequence.Image[0]
	draw.Draw(canvas, first.Bounds(), first, first.Bounds().Min, draw.Src)
	if !canvas.Opaque() {
		test.Fatal("incomplete first frame")
	}
	header := (150 * gifWidth / sceneWidth) * canvas.Stride
	previous := make([]byte, len(canvas.Pix))
	var firstStep int
	for step := 1; step <= frameCount; step++ {
		frame := step % frameCount
		delta := sequence.Image[frame]
		if sequence.Disposal[frame] != gif.DisposalNone || sequence.Delay[frame] != frameDelay {
			test.Fatalf("frame %d: unexpected disposal or delay", frame)
		}
		copy(previous, canvas.Pix)
		draw.Draw(canvas, delta.Bounds(), delta, delta.Bounds().Min, draw.Over)
		if !bytes.Equal(previous[:header], canvas.Pix[:header]) {
			test.Fatalf("frame %d: wordmark region changed", frame)
		}
		if bytes.Equal(previous, canvas.Pix) {
			test.Fatalf("frame %d: animation stalled", frame)
		}
		if step != 1 && step != frameCount {
			continue
		}
		changed := 0
		for offset := range previous {
			if previous[offset] != canvas.Pix[offset] {
				changed++
			}
		}
		if step == 1 {
			firstStep = changed
		} else if changed > 2*firstStep || 2*changed < firstStep {
			test.Fatalf("discontinuous loop: %d changed channels at wrap vs %d on the next frame", changed, firstStep)
		}
	}
}
