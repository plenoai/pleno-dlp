package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"math"
	"os"
)

const (
	gifWidth    = 1440
	gifHeight   = gifWidth / 3
	sceneWidth  = 2048
	paletteSize = 128
	frameCount  = 76
	frameDelay  = 5
	levels      = 20
)

func average(source image.Image, column, row int) color.RGBA {
	left, top := column*width, row*width
	var total vec
	for vertical := top / gifWidth; vertical*gifWidth < top+width; vertical++ {
		rows := min(top+width, (vertical+1)*gifWidth) - max(top, vertical*gifWidth)
		for horizontal := left / gifWidth; horizontal*gifWidth < left+width; horizontal++ {
			columns := min(left+width, (horizontal+1)*gifWidth) - max(left, horizontal*gifWidth)
			red, green, blue, _ := source.At(horizontal, vertical).RGBA()
			total = total.add(vec{float64(red), float64(green), float64(blue)}.scale(float64(rows * columns)))
		}
	}
	mean := total.scale(1.0 / (257 * width * width))
	if mean.y > 2 && mean.y < 220 {
		offset := [4]float64{-0.375, 0.125, 0.375, -0.125}[row%2*2+column%2]
		mean = mean.scale(1 + offset*min(9, 3+mean.y*0.08)/mean.y)
	}
	mean = mean.add(gray(0.5))
	return color.RGBA{uint8(mean.x), uint8(mean.y), uint8(mean.z), 255}
}

type tone struct {
	pixel           color.RGBA
	count, distance float64
	index           uint8
}

func (entry tone) rgb() vec {
	return vec{float64(entry.pixel.R), float64(entry.pixel.G), float64(entry.pixel.B)}
}

func poster(source image.Image) *image.Paletted {
	var tones []tone
	lookup := make(map[color.RGBA]int)
	pixels := make([]int, gifWidth*gifHeight)
	for index := range pixels {
		pixel := average(source, index%gifWidth, index/gifWidth)
		position, found := lookup[pixel]
		if !found {
			position = len(tones)
			lookup[pixel] = position
			tones = append(tones, tone{pixel: pixel, distance: math.Inf(1)})
		}
		tones[position].count++
		pixels[index] = position
	}
	palette := quantize(tones)
	base := image.NewPaletted(image.Rect(0, 0, gifWidth, gifHeight), palette)
	for index, position := range pixels {
		base.Pix[index] = tones[position].index
	}
	return base
}

func quantize(tones []tone) color.Palette {
	chosen := 0
	for slot := 1; slot < paletteSize; slot++ {
		seed := tones[chosen].rgb()
		var highest float64
		for index := range tones {
			entry := &tones[index]
			delta := entry.rgb().sub(seed)
			if distance := delta.dot(delta); distance < entry.distance {
				entry.distance, entry.index = distance, uint8(slot)
			}
			if score := square(entry.distance) * entry.count; score > highest {
				highest, chosen = score, index
			}
		}
	}
	var totals [paletteSize]vec
	var counts [paletteSize]float64
	for _, entry := range tones {
		totals[entry.index] = totals[entry.index].add(entry.rgb().scale(entry.count))
		counts[entry.index] += entry.count
	}
	palette := color.Palette{color.Transparent}
	for index, total := range totals {
		if counts[index] > 0 {
			mean := total.scale(1 / counts[index]).add(gray(0.5))
			palette = append(palette, color.RGBA{uint8(mean.x), uint8(mean.y), uint8(mean.z), 255})
		}
	}
	for index := range tones {
		tones[index].index = uint8(palette.Index(tones[index].pixel))
	}
	return palette
}

type gleam struct {
	pixel         int
	phase, energy float64
}

func lightPaths(base *image.Paletted) []gleam {
	var lights []gleam
	step := float64(sceneWidth) / gifWidth
	for _, path := range []struct {
		delay float64
		rail  []knot
	}{
		{0, []knot{{0, 167}, {138, 185}, {284, 237}, {482, 293}, {685, 350}, {746, 354}, {904, 309}, {1169, 287}, {1302, 297}, {1465, 297}, {1528, 318}, {1644, 403}, {1780, 350}, {1944, 367}, {2130, 315}}},
		{81, []knot{{0, 292}, {191, 311}, {369, 327}, {518, 337}, {737, 354}, {1178, 337}, {1313, 341}, {1380, 344}, {1528, 432}, {1690, 419}, {1860, 400}, {2130, 394}}},
		{-57, []knot{{0, 466}, {295, 449}, {479, 397}, {662, 369}, {735, 354}, {918, 390}, {1185, 397}, {1319, 394}, {1360, 390}, {1490, 503}, {1570, 493}, {1650, 459}, {1780, 437}, {1930, 451}, {2130, 434}}},
	} {
		for column := range gifWidth {
			horizontal := (float64(column) + 0.5) * step
			vertical := profile(path.rail, horizontal)
			through := clamp((horizontal-730)/80) * clamp((1180-horizontal)/90)
			fade := clamp(horizontal/123) * clamp((sceneWidth-horizontal)/196) * (1 - through)
			center := int(vertical / step)
			for row := center - 7; row <= center+7; row++ {
				distance := (float64(row)+0.5)*step - vertical
				energy := fade * (0.89*bell(distance, 1.65) + 0.45*bell(distance, 3.9) + 0.12*bell(distance, 7))
				if energy > 0.05 {
					lights = append(lights, gleam{row*gifWidth + column, horizontal + path.delay, energy})
				}
			}
		}
	}
	for row := int(207 / step); row < int(493/step); row++ {
		for column := int(740 / step); column < int(1210/step); column++ {
			horizontal := (float64(column) + 0.5) * step
			vertical := (float64(row) + 0.5) * step
			_, green, _, _ := base.At(column, row).RGBA()
			_, above, _, _ := base.At(column, row-4).RGBA()
			_, below, _, _ := base.At(column, row+4).RGBA()
			contrast := (float64(green) - float64(above+below)/2) / 257
			if contrast > 27 {
				energy := clamp((contrast-20)/70) * clamp((1195-horizontal)/220)
				lights = append(lights, gleam{row*gifWidth + column, horizontal + math.Abs(vertical-354)*0.38, energy})
			}
		}
	}
	return lights
}

func highlights(palette color.Palette) [paletteSize][levels + 1]uint8 {
	var shine [paletteSize][levels + 1]uint8
	for index, pixel := range palette {
		red, green, blue, _ := pixel.RGBA()
		for level := range shine[index] {
			power := float64(level) / levels
			channel := func(value uint32, gain float64) uint8 {
				return uint8(255 * clamp(float64(value)/65535+power*gain))
			}
			light := color.RGBA{channel(red, 0.27+0.58*power), channel(green, 1.33), channel(blue, 1.09), 255}
			shine[index][level] = uint8(palette.Index(light))
		}
	}
	return shine
}

func deltaFrame(palette color.Palette, current, previous []uint8) *image.Paletted {
	area := image.Rectangle{}
	for index, pixel := range current {
		if pixel != previous[index] {
			column, row := index%gifWidth, index/gifWidth
			area = area.Union(image.Rect(column, row, column+1, row+1))
		}
	}
	delta := image.NewPaletted(area, palette)
	for row := area.Min.Y; row < area.Max.Y; row++ {
		for column := area.Min.X; column < area.Max.X; column++ {
			index := row*gifWidth + column
			if current[index] != previous[index] {
				delta.SetColorIndex(column, row, current[index])
			}
		}
	}
	return delta
}

func animate(base *image.Paletted) *gif.GIF {
	sequence := &gif.GIF{Config: image.Config{ColorModel: base.Palette, Width: gifWidth, Height: gifHeight}, LoopCount: 0}
	shine := highlights(base.Palette)
	lights := lightPaths(base)
	current, previous := make([]uint8, len(base.Pix)), make([]uint8, len(base.Pix))
	for frame := range frameCount {
		copy(current, base.Pix)
		front := 425 + sceneWidth*float64(frame)/frameCount
		for _, light := range lights {
			offset := math.Remainder(light.phase-front, sceneWidth)
			if offset < -168 || offset > 58 {
				continue
			}
			power := light.energy * (0.91*bell(offset, 26) + 0.35*bell(offset+36, 52))
			if level := int(clamp(power)*levels + 0.3); level > 0 {
				current[light.pixel] = shine[current[light.pixel]][level]
			}
		}
		sequence.Image = append(sequence.Image, deltaFrame(base.Palette, current, previous))
		sequence.Delay = append(sequence.Delay, frameDelay)
		sequence.Disposal = append(sequence.Disposal, gif.DisposalNone)
		current, previous = previous, current
	}
	return sequence
}

func writeGIF(preview string) error {
	encoded, err := os.ReadFile("docs/assets/banner.png")
	if err != nil {
		return err
	}
	source, err := png.Decode(bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	if source.Bounds() != image.Rect(0, 0, width, height) {
		return fmt.Errorf("unexpected banner dimensions: %v", source.Bounds())
	}
	var output bytes.Buffer
	if err := gif.EncodeAll(&output, animate(poster(source))); err != nil {
		return err
	}
	return writeBanner("banner.gif", preview, output.Bytes())
}
