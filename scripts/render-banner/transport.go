package main

import (
	"math"
	"math/rand/v2"
)

type filament struct {
	start, axis, light vec
	radius             float64
}

type scatter struct{ center, radii, light vec }

func (volume scatter) box() bounds {
	span := volume.radii.scale(2.8)
	return bounds{volume.center.sub(span), volume.center.add(span)}
}

func (volume scatter) intersect(beam ray) hit {
	stretch := vec{1 / volume.radii.x, 1 / volume.radii.y, 1 / volume.radii.z}
	direction := beam.direction.mul(stretch)
	delta := volume.center.sub(beam.origin).mul(stretch)
	distance := delta.dot(direction) / direction.dot(direction)
	closest := delta.sub(direction.scale(distance))
	return hit{distance, volume.light.scale(math.Exp(-closest.dot(closest))), white}
}

func glow() []shape {
	return []shape{
		scatter{project(718, 356, 1620), vec{121, 20, 60}, mint.scale(0.39)},
		scatter{project(923, 298, 1510), vec{8, 105, 20}, mint.scale(0.064)},
		scatter{project(835, 347, 1630), vec{96, 91, 65}, jade.scale(0.063)},
		scatter{project(828, 248, 1590), vec{73, 12, 56}, mint.scale(0.083)},
		scatter{project(814, 113, 1450), vec{24, 5.2, 22}, mint.scale(0.34)},
		scatter{project(805, 535, 1470), vec{121, 31, 52}, jade.scale(0.145)},
		scatter{project(782, 538, 1465), vec{66, 9, 29}, mint.scale(0.14)},
		scatter{project(1490, 324, 1820), vec{132, 73, 170}, jade.scale(0.097)},
		scatter{project(1376, 297, 1540), vec{97, 81, 83}, jade.scale(0.081)},
		scatter{project(1556, 385, 1700), vec{74, 52, 110}, jade.scale(0.073)},
		scatter{project(1401, 378, 1760), vec{75, 32, 69}, jade.scale(0.061)},
		scatter{project(1740, 365, 1900), vec{265, 87, 149}, mint.scale(0.009)},
	}
}

func (strand filament) box() bounds {
	span := bounds{strand.start, strand.start}.include(strand.start.add(strand.axis))
	return bounds{span.low.sub(gray(strand.radius)), span.high.add(gray(strand.radius))}
}

func (strand filament) intersect(beam ray) hit {
	relative := strand.start.sub(beam.origin)
	spot := strand.axis == (vec{})
	if !spot {
		perpendicular := strand.axis.sub(beam.direction.scale(strand.axis.dot(beam.direction)))
		phase := -relative.dot(perpendicular) / perpendicular.dot(perpendicular)
		if phase < 0 || phase >= 1 {
			return hit{}
		}
		relative = relative.add(strand.axis.scale(phase))
	}
	distance := relative.dot(beam.direction)
	gap := relative.sub(beam.direction.scale(distance))
	depth := square(strand.radius) - gap.dot(gap)
	if depth < 0 {
		return hit{}
	}
	chord := math.Sqrt(depth)
	facing := chord / strand.radius
	light := strand.light.scale(facing)
	if spot {
		glint := math.Pow(facing, 9)
		light = strand.light.scale(0.43 + 0.78*glint).add(white.scale(glint * strand.light.y * 0.15))
	}
	return hit{distance - chord, light, gray(0.86)}
}

func signals(rng *rand.Rand) []shape {
	var objects []shape
	spark := func(point vec, size float64, radiance vec) {
		objects = append(objects, filament{start: point, radius: size, light: radiance})
	}
	connect := func(prev, point vec, radius float64, radiance vec) {
		objects = append(objects, filament{prev, point.sub(prev), radiance, radius})
	}
	for strand := range 46 {
		source := 107 + float64(strand)*4.5 + rng.Float64()*13
		if strand >= 27 {
			source = 240 + rng.Float64()*242
		}
		depth := 1370 + rng.Float64()*440
		bend := rng.Float64()*65 - 34
		power := square(0.16 + rng.Float64()*1.19)
		span := 786 + rng.Float64()*84
		radius := (0.22 + rng.Float64()*0.42) * depth / focal
		var previous vec
		for step := range 89 {
			phase := float64(step) / 88
			horizontal := -50 + phase*span
			ease := square(math.Sin(phase * math.Pi / 2))
			vertical := source + (354-source)*ease + bend*math.Sin(phase*math.Pi) + 0.3*bend*math.Sin(phase*math.Pi*2)
			point := project(horizontal, vertical, depth+(1760-depth)*phase)
			if step > 0 {
				connect(previous, point, radius, mint.scale(power*(0.017+0.73*square(phase*phase))))
			}
			if rng.Float64() < 0.06 {
				spark(point, 0.81+rng.Float64()*2.4, mint.scale(0.063+2.5*math.Pow(rng.Float64(), 5)))
			}
			previous = point
		}
	}
	for strand := -8.0; strand <= 8; strand++ {
		depth := 1660 + rng.Float64()*310
		var previous vec
		for step := range 31 {
			phase := float64(step) / 30
			point := project(593+533*phase, 355+strand*(12+6*phase), depth)
			if step > 0 {
				connect(previous, point, 0.6+rng.Float64()*1.05, mint.scale(0.133*bell(phase-0.45, 0.218)))
			}
			previous = point
		}
	}
	for strand := -7.0; strand <= 7; strand++ {
		start := 354 + strand*17.5
		end := 1270 + rng.Float64()*185
		depth := 1410 + rng.Float64()*320
		radius := 0.45 + rng.Float64()*0.36
		var previous vec
		for step := range 25 {
			phase := float64(step) / 24
			point := project(1035+(end-1035)*phase, start-strand*5.2*phase, depth)
			if step > 0 {
				connect(previous, point, radius, mint.scale(0.012+math.Sin(phase*math.Pi)*0.54))
			}
			if step == 23 || (step > 16 && rng.Float64() < 0.08) {
				spark(point, 1.3+rng.Float64()*2.1, ice.scale(1+rng.Float64()*3))
			}
			previous = point
		}
	}
	for strand := range 14 {
		start := 285 + rng.Float64()*64
		slope := -0.048 - rng.Float64()*0.084
		if strand > 8 {
			start += 45
			slope = 0.075 + rng.Float64()*0.091
		}
		depth := 1860 + rng.Float64()*512
		span := 780 + rng.Float64()*615
		strength := 0.011 + 0.052*rng.Float64()
		var previous vec
		for step := range 25 {
			phase := float64(step) / 24
			point := project(465+phase*span, start+phase*span*slope, depth)
			if step > 0 {
				connect(previous, point, 3.3, mint.scale(strength*square(math.Sin(math.Pi*phase))))
			}
			previous = point
		}
	}
	for strand := range 12 {
		depth := 1480 + 34*float64(strand)
		start := 369 + 82*rng.Float64()
		if strand < 5 {
			start = 215 + rng.Float64()*42
		}
		var previous vec
		for step := range 52 {
			phase := float64(step) / 51
			point := project(210+560*phase, start+(352-start)*phase+17*math.Sin(phase*math.Pi), depth)
			if step > 0 {
				connect(previous, point, 0.63, mint.scale(square(phase)*0.44))
			}
			if rng.Float64() < 0.095*phase {
				spark(point, 1+1.5*rng.Float64(), mint.scale(rng.Float64()*1.33))
			}
			previous = point
		}
	}
	for _, track := range []struct{ start, end, depth, level float64 }{
		{256, 199, 1960, 0.073}, {276, 235, 1820, 0.086}, {292, 257, 1970, 0.072}, {305, 282, 1790, 0.09},
		{312, 318, 1790, 0.083}, {334, 355, 1850, 0.076}, {354, 375, 1720, 0.067}, {376, 412, 1780, 0.070},
		{445, 536, 2110, 0.042}, {464, 554, 1790, 0.06}, {488, 568, 1970, 0.024},
	} {
		var previous vec
		for step := range 49 {
			phase := float64(step) / 48
			point := project(1050+860*phase, track.start+(track.end-track.start)*phase, track.depth)
			if step > 0 {
				connect(previous, point, 2.3, mint.scale(0.56*track.level*square(math.Sin(phase*math.Pi))))
			}
			previous = point
		}
	}
	for _, glint := range []struct{ horizontal, vertical, radius, energy float64 }{
		{369, 327, 2.7, 1.8}, {379, 314, 3.2, 1.1}, {430, 340, 3, 2.5}, {482, 293, 2.1, 1.6},
		{404, 402, 3.4, 1.8}, {479, 397, 4.6, 3.1}, {523, 391, 3.2, 1.9}, {563, 385, 2.4, 1.5},
		{284, 237, 6, 1.2}, {518, 337, 3, 3.2}, {662, 369, 5.4, 5}, {725, 356, 3.6, 6},
		{831, 254, 2.6, 5}, {960, 230, 2.7, 8}, {893, 452, 2.5, 6}, {815, 112, 2.1, 10},
		{794, 540, 2.5, 6}, {1720, 375, 3.3, 4}, {1806, 285, 4.8, 3}, {1882, 279, 2.7, 2},
	} {
		spark(project(glint.horizontal, glint.vertical, 1430), glint.radius, ice.scale(glint.energy))
	}
	for _, spot := range []knot{{445, 564}, {780, 635}, {1181, 626}, {1043, 600}} {
		depth := focal * floorY / (horizon - spot.vertical)
		center := project(spot.horizontal, spot.vertical, depth-8)
		objects = append(objects, scatter{center, vec{9, 3, 13}, jade.scale(0.135)}, scatter{center, vec{2.8, 1.2, 5}, mint.scale(1.85)})
	}
	for range 96 {
		point := vec{rng.Float64()*1367 - 716, -256, 1210 + rng.Float64()*600}
		spark(point, 0.4+rng.Float64()*1.4, mint.scale(square(square(rng.Float64()))))
	}
	return objects
}

type vertex struct{ position, radiance vec }
type triangle struct{ first, second, third vertex }

func (face triangle) box() bounds {
	return bounds{face.first.position, face.first.position}.include(face.second.position).include(face.third.position)
}

func (face triangle) intersect(beam ray) hit {
	across := face.second.position.sub(face.first.position)
	along := face.third.position.sub(face.first.position)
	cross := beam.direction.cross(along)
	determinant := across.dot(cross)
	if math.Abs(determinant) < 1e-9 {
		return hit{}
	}
	delta := beam.origin.sub(face.first.position)
	weight := delta.dot(cross) / determinant
	if weight < 0 || weight > 1 {
		return hit{}
	}
	offset := delta.cross(across)
	next := beam.direction.dot(offset) / determinant
	if next < 0 || weight+next > 1 {
		return hit{}
	}
	radiance := face.first.radiance.scale(1 - weight - next).add(face.second.radiance.scale(weight)).add(face.third.radiance.scale(next))
	return hit{along.dot(offset) / determinant, radiance, vec{0.91, 0.967, 0.95}}
}

type knot struct{ horizontal, vertical float64 }

func profile(keys []knot, horizontal float64) float64 {
	right := 1
	for horizontal > keys[right].horizontal {
		right++
	}
	first, second := keys[right-1], keys[right]
	before, after := keys[max(0, right-2)], keys[min(len(keys)-1, right+1)]
	span := second.horizontal - first.horizontal
	phase := (horizontal - first.horizontal) / span
	start := (second.vertical - before.vertical) * span / (second.horizontal - before.horizontal)
	end := (after.vertical - first.vertical) * span / (after.horizontal - first.horizontal)
	return first.vertical + (second.vertical-first.vertical)*(3-2*phase)*square(phase) + phase*(1-phase)*((1-phase)*start-phase*end)
}

func wavefront() []shape {
	rails := [][]knot{
		{{1050, 199}, {1280, 168}, {1360, 133}, {1490, 114}, {1595, 218}, {1688, 238}, {1810, 287}, {1945, 275}, {2130, 304}},
		{{1050, 222}, {1270, 164}, {1428, 164}, {1530, 270}, {1596, 279}, {1702, 355}, {1870, 298}, {2010, 311}, {2130, 291}},
		{{1050, 219}, {1245, 203}, {1358, 180}, {1465, 297}, {1528, 318}, {1644, 403}, {1780, 350}, {1944, 367}, {2130, 315}},
		{{1050, 171}, {1130, 171}, {1195, 191}, {1258, 203}, {1380, 344}, {1528, 432}, {1690, 419}, {1860, 400}, {2130, 394}},
		{{1050, 306}, {1240, 302}, {1360, 390}, {1490, 503}, {1570, 493}, {1650, 459}, {1780, 437}, {1930, 451}, {2130, 434}},
		{{1050, 205}, {1220, 236}, {1360, 295}, {1500, 289}, {1630, 350}, {1755, 328}, {1910, 302}, {2130, 254}},
	}
	var objects []shape
	for index, silk := range []struct {
		near, far                int
		peak, spread, power, rim float64
	}{
		{0, 2, 1660, 255, 0.045, 0.18}, {1, 3, 1515, 232, 0.067, 0.49},
		{2, 5, 1570, 225, 0.087, 0.54}, {3, 1, 1460, 207, 0.107, 0.55},
		{4, 5, 1510, 220, 0.030, 0.22}, {5, 0, 1580, 175, 0.048, 0.32},
	} {
		var previous, current [37]vertex
		for step := range 217 {
			horizontal := 1050 + float64(step)*5
			start, end := profile(rails[silk.near], horizontal), profile(rails[silk.far], horizontal)
			envelope := bell(horizontal-silk.peak, silk.spread) + 0.095*bell(horizontal-1880, 252)
			phase := (horizontal-silk.peak)/119 + float64(index)*1.7
			for strip := range current {
				distance := math.Pow(float64(strip)/36, 1.65)
				bow := math.Sin(distance * math.Pi)
				depth := 1640 + float64(index)*41 + 295*distance + 93*math.Cos(phase)*bow
				vertical := start + (end-start)*distance + 28*math.Sin(phase)*bow
				edge := bell(distance*max(27, math.Abs(end-start+28*math.Pi*math.Sin(phase))), 2.7) * math.Exp(-distance*8)
				falloff := (0.42 + 0.58*square(math.Cos(phase+distance*2))) * math.Pow(1-distance, 1.3)
				drape := 0.28 + 0.72*square(math.Cos(phase*1.47+distance*2.1))
				body := jade.scale(silk.power * (0.37*falloff + 1.7*math.Exp(-distance*12)*drape))
				key := bell(horizontal-1520, 67) + bell(horizontal-1376, 77) + bell(horizontal-1645, 46)
				specular := ice.scale(silk.rim * edge * (0.42 + 1.47*key + 0.46*square(math.Sin(phase))))
				if index == 0 {
					body = body.scale(0.18)
					specular = specular.mix(white.scale(specular.y*0.59), 0.8)
				}
				fold := bell(horizontal-1733+float64(index)*76, 45) * bell(distance-0.049, 0.05)
				if index < 3 {
					body = body.add(ice.scale(fold * 0.77))
				}
				if index == 3 || index == 4 {
					body = body.add(mint.scale(0.54 * bell(horizontal-1517, 55) * bell(distance, 0.078)))
				}
				if index == 4 {
					specular = specular.scale(0.5)
					body = body.scale(0.45)
				}
				current[strip] = vertex{project(horizontal, vertical, depth), body.add(specular).scale(envelope)}
				if step > 0 && strip > 0 {
					objects = append(objects, triangle{previous[strip-1], current[strip-1], current[strip]},
						triangle{previous[strip-1], current[strip], previous[strip]})
				}
			}
			previous = current
		}
	}
	return objects
}

func buildScene() scene {
	rng := rand.New(rand.NewPCG(4871, 613))
	panels := filters()
	objects := append(packets(rng), panels...)
	objects = append(objects, signals(rng)...)
	objects = append(objects, glow()...)
	objects = append(objects, wavefront()...)
	return scene{objects: partition(objects), mirrors: partition(panels), mark: wordmark()}
}
