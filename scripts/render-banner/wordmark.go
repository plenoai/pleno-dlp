package main

type glyph struct {
	light    vec
	contours [][]knot
}

func (letter glyph) contains(horizontal, vertical float64) bool {
	inside := false
	for _, path := range letter.contours {
		previous := path[len(path)-1]
		for _, point := range path {
			if (point.vertical > vertical) != (previous.vertical > vertical) {
				ratio := (vertical - point.vertical) / (previous.vertical - point.vertical)
				if horizontal < point.horizontal+ratio*(previous.horizontal-point.horizontal) {
					inside = !inside
				}
			}
			previous = point
		}
	}
	return inside
}

type outline [][]float64

func letter(light vec, contours ...outline) glyph {
	result := glyph{light: light}
	for _, drawing := range contours {
		var path []knot
		for _, curve := range drawing {
			if len(curve) == 2 {
				path = append(path, knot{curve[0], curve[1]})
				continue
			}
			start := path[len(path)-1]
			for step := 1; step <= 28; step++ {
				phase := float64(step) / 28
				complement := 1 - phase
				bezier := func(origin, first, second, end float64) float64 {
					return square(complement)*(complement*origin+3*phase*first) + square(phase)*(3*complement*second+phase*end)
				}
				path = append(path, knot{bezier(start.horizontal, curve[0], curve[2], curve[4]), bezier(start.vertical, curve[1], curve[3], curve[5])})
			}
		}
		result.contours = append(result.contours, path)
	}
	return result
}

func wordmark() []glyph {
	snow, emerald := gray(0.88), vec{0, 0.617, 0.284}
	initial := func(offset float64, light vec) glyph {
		return letter(light,
			outline{{offset, 143.5}, {offset, 82.5}, {offset + 34, 82.5}, {offset + 63, 82.5, offset + 64, 121, offset + 34, 121}, {offset + 8, 121}, {offset + 8, 143.5}},
			outline{{offset + 8, 89}, {offset + 8, 114.5}, {offset + 33, 114.5}, {offset + 53, 114.5, offset + 53, 89, offset + 33, 89}})
	}
	return []glyph{
		initial(79, snow),
		letter(snow, outline{{144, 81}, {151.5, 81}, {151.5, 143.5}, {144, 143.5}}),
		letter(snow,
			outline{{213.5, 123.5}, {169.5, 123.5}, {170.5, 141, 199, 144, 205.5, 130.5}, {213.5, 130.5},
				{206, 152.5, 161.5, 149.5, 161.5, 121.5}, {161.5, 90, 215, 90, 213.5, 123.5}},
			outline{{169.5, 118}, {205.5, 118}, {203.5, 100, 172, 99, 169.5, 118}}),
		letter(snow, outline{{223, 99.5}, {230.5, 99.5}, {230.5, 107}, {240, 92, 270, 95, 270, 117},
			{270, 143.5}, {262.5, 143.5}, {262.5, 118}, {262.5, 99, 232, 100, 230.5, 119}, {230.5, 143.5}, {223, 143.5}}),
		letter(snow,
			outline{{279, 121.5}, {279, 90, 332.5, 90, 332.5, 121.5}, {332.5, 152.5, 279, 152.5, 279, 121.5}},
			outline{{286.5, 121.5}, {286.5, 144.5, 325, 144.5, 325, 121.5}, {325, 98.5, 286.5, 98.5, 286.5, 121.5}}),
		letter(emerald,
			outline{{365, 82.5}, {395, 82.5}, {441, 82.5, 441, 143.5, 395, 143.5}, {365, 143.5}},
			outline{{373, 89}, {373, 137}, {395, 137}, {430, 137, 430, 89, 395, 89}}),
		letter(emerald, outline{{441.5, 82.5}, {449.5, 82.5}, {449.5, 137}, {493, 137}, {493, 143.5}, {441.5, 143.5}}),
		initial(503, emerald),
	}
}
