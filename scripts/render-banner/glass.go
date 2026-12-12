package main

import (
	"math"
	"math/rand/v2"
)

var (
	white   = gray(1)
	jade    = vec{0.012, 1, 0.42}
	mint    = vec{0.016, 1, 0.62}
	ice     = vec{0.15, 1, 0.87}
	up      = vec{0, 1, 0}
	across  = vec{302, 0, -352}.unit()
	forward = across.cross(up)
)

func noise(horizontal, vertical float64) float64 {
	value := math.Sin(horizontal*12.9898+vertical*78.233) * 43758.5453
	return value - math.Floor(value)
}

type solid struct {
	center, right, top, front, half vec
	corner, bevel, intensity, edge  float64
	packet                          bool
}

func (body solid) box() bounds {
	span := body.right.abs().scale(body.half.x).add(body.top.abs().scale(body.half.y)).add(body.front.abs().scale(body.half.z))
	return bounds{body.center.sub(span), body.center.add(span)}
}

func (body solid) local(point vec) vec {
	return vec{body.right.dot(point), body.top.dot(point), body.front.dot(point)}
}

func cornerDistance(first, second float64) float64 {
	if first <= 0 || second <= 0 {
		return max(first, second)
	}
	return math.Sqrt(first*first + second*second)
}

func (body solid) outline(point vec) float64 {
	return cornerDistance(math.Abs(point.x)-body.half.x+body.corner, math.Abs(point.y)-body.half.y+body.corner) - body.corner
}

func (body solid) distance(point vec) float64 {
	return cornerDistance(body.outline(point)+body.bevel, math.Abs(point.z)-body.half.z+body.bevel) - body.bevel
}

func (body solid) normal(point vec) vec {
	derivative := func(axis vec) float64 {
		offset := axis.scale(0.012)
		return body.distance(point.add(offset)) - body.distance(point.sub(offset))
	}
	return body.right.scale(derivative(vec{1, 0, 0})).add(body.top.scale(derivative(up))).add(body.front.scale(derivative(vec{0, 0, 1}))).unit()
}

func (body solid) march(local ray, start, end, direction float64) float64 {
	current := start
	for range 36 {
		step := body.distance(local.at(current))
		if step < 0.003 {
			return current
		}
		current += direction * step
		if (current-end)*direction > 0 {
			break
		}
	}
	return -1
}

func (body solid) intersect(beam ray) hit {
	local := cast(body.local(beam.origin.sub(body.center)), body.local(beam.direction))
	start, end := (bounds{body.half.scale(-1), body.half}).interval(local)
	if start > end {
		return hit{}
	}
	entry := body.march(local, start, end, 1)
	if entry < 0 {
		return hit{}
	}
	exit := body.march(local, end, entry, -1)
	if exit < entry {
		exit = entry
	}
	surface, back := local.at(entry), local.at(exit)
	normal := body.normal(surface)
	reflected := beam.direction.reflect(normal)
	fresnel := 0.04 + 0.96*math.Pow(1-clamp(math.Abs(normal.dot(beam.direction))), 5)
	if body.packet {
		return body.crystal(entry, exit, surface, back, normal, reflected, fresnel)
	}
	near := clamp(0.5 + surface.x/(2*body.half.x))
	top := math.Exp((surface.y - body.half.y) / 26)
	base := math.Exp((-surface.y - body.half.y) / 29)
	grit := noise(math.Floor(surface.x*0.68+surface.z), math.Floor(surface.y))
	side := clamp((surface.z + body.half.z) / (2 * body.half.z))
	face := 0.006 + 0.137*square(near*near) + 0.14*near*top + 0.085*base
	light := jade.scale(face).add(ice.scale(0.022*top + 0.006*near*near))
	light = light.scale(body.intensity * (0.84 + 0.27*grit + 1.27*math.Pow(grit, 65)))
	etch := math.Pow(noise(math.Floor(surface.x+0.76*surface.z), math.Floor(surface.y-0.13*surface.x)), 103)
	light = light.add(ice.scale(body.intensity * etch * near * near * (0.18 + 0.33*top)))
	light = light.scale(1 - 0.43*clamp(normal.dot(body.right))*(1-side))
	light = light.add(mint.scale(body.edge * near * near * side * (0.092 + 0.035*math.Sin(surface.y*0.039) + 0.2*top)))
	bead := func(position vec) float64 {
		return bell(body.outline(position)+body.bevel*0.32, 0.79) * bell(math.Abs(position.z)-body.half.z, body.bevel*0.91)
	}
	polish := (0.31+0.6*base+0.58*top)*bead(surface) + (1.86-1.7*base-1.5*top)*bead(back)
	ridge := 0.001 + 0.31*math.Pow(near, 6) + 0.57*top*near*near + 0.82*base*bell(near-0.56, 0.23)
	key := math.Pow(max(0, reflected.dot(vec{0.79, 0.58, -0.2}.unit())), 44)
	strip := math.Pow(max(0, reflected.dot(vec{0.64, 0.74, 0.21}.unit())), 58)
	shine := mint.mix(white, top*0.78+base*0.28).scale(ridge * (polish + 0.35*fresnel))
	shine = shine.add(white.scale(bell(surface.y-body.half.y+8, 10) * near * near * near * 0.12))
	glint := bell(surface.y-body.half.y+16, 4.1) * math.Pow(near, 12) * clamp((surface.z+body.half.z)/3)
	shine = shine.add(white.scale(0.31*key + 0.72*strip + 1.43*glint))
	trim := bell(surface.z-body.half.z+body.bevel*1.16, 0.87) * math.Pow(near, 12)
	shine = shine.add(ice.scale(trim * (0.38 + 0.79*top + 0.16*math.Sin(surface.y*0.017))))
	shine = shine.add(mint.scale(bell(body.outline(surface)+1.5, 0.6) * bell(surface.z+body.half.z, 1.5) * near * 0.26))
	shine = shine.add(mint.scale(bell(surface.y+body.half.y-2.6, 1.4) * bell(near-0.61, 0.21) * 1.17))
	shine = shine.add(ice.scale(bell(surface.y-body.half.y+2.6, 1.25) * bell(near-0.62, 0.19) * 0.34))
	light = light.add(shine.scale(body.edge))
	light = light.add(mint.scale(0.5 * body.edge * side * bell(surface.y+body.half.y-21, 4)))
	travel := (exit - entry) / (2 * body.half.z)
	transmission := vec{0.84, 0.96, 0.92}.scale((1 - 0.7*fresnel) * math.Exp(-0.06*travel))
	return hit{entry, light, transmission}
}

func (body solid) crystal(entry, exit float64, surface, back, normal, reflected vec, fresnel float64) hit {
	key := math.Pow(max(0, reflected.dot(vec{-0.4, 0.84, -0.34}.unit())), 12)
	strip := math.Pow(max(0, reflected.dot(vec{0.74, 0.38, -0.56}.unit())), 14)
	bevel := func(point vec) float64 {
		margin := max(body.half.z-math.Abs(point.z), -body.outline(point))
		return bell(margin, body.bevel*0.68)
	}
	vertical := surface.y / body.half.y
	pane := 0.007 + 0.049*max(0, normal.x) + 0.115*max(0, normal.y) + 0.014*vertical
	sheen := square(max(0, normal.x)) * (0.36*bell(vertical+0.68, 0.38) + 0.062*bell(vertical-0.42, 0.33))
	light := mint.scale(max(0.005, pane) + 0.82*fresnel + 0.24*bevel(surface) + 0.15*bevel(back))
	light = light.add(ice.scale(0.41 * bell(vertical+0.68, 0.22) * clamp(normal.x)))
	light = light.add(ice.scale(sheen)).add(white.scale(1.55*key + 1.3*strip)).scale(body.intensity)
	pearl := clamp((body.intensity - 0.9) * 1.3)
	light = light.add(ice.mix(white, 0.6).scale(0.61 * pearl * clamp(normal.x+0.33) * bell(vertical-0.28, 0.67)))
	travel := (exit - entry) / (2 * body.half.z)
	return hit{entry, light, vec{0.38, 0.71, 0.67}.scale((1 - fresnel) * math.Exp(-0.56*travel))}
}

func filters() []shape {
	var objects []shape
	for index, layer := range []struct{ offset, size, thickness, intensity, edge float64 }{
		{0, 232, 30, 1, 1.2}, {103, 230, 14, 0.13, 0.57},
		{187, 226, 7, 0.046, 0.29}, {255, 222, 6, 0.047, 0.35},
	} {
		origin := project(902, 328, focal).add(forward.scale(layer.offset + layer.thickness/2)).sub(up.scale(float64(index) * 2))
		objects = append(objects, solid{
			center: origin.sub(across.scale(layer.size)), right: across, top: up, front: forward,
			half: vec{layer.size, layer.size * 1.027, layer.thickness / 2}, corner: 50, bevel: min(3.1, layer.thickness/3),
			intensity: layer.intensity, edge: layer.edge,
		})
	}
	for _, position := range []vec{project(467, 349, 1940), project(575, 349, 1850), project(656, 349, 2020)} {
		objects = append(objects, solid{
			center: position.sub(across.scale(220)), right: across, top: up, front: forward,
			half: vec{220, 220, 5}, corner: 44, bevel: 3, intensity: 0.008, edge: 0.012,
		})
	}
	return objects
}

func packets(rng *rand.Rand) []shape {
	var objects []shape
	packet := func(horizontal, vertical, depth, size, strength float64) {
		yaw := 0.35 + rng.Float64()*0.33
		pitch := rng.Float64()*0.34 - 0.16
		right := vec{math.Cos(yaw), 0, -math.Sin(yaw)}
		top := up.scale(math.Cos(pitch)).add(right.cross(up).scale(math.Sin(pitch)))
		span := size * depth / focal
		objects = append(objects, solid{
			center: project(horizontal, vertical, depth), right: right, top: top, front: right.cross(top), half: gray(span / 2),
			corner: span * 0.15, bevel: span * 0.15, packet: true, intensity: strength,
		})
	}
	for column := range 37 {
		progress := float64(column) / 36
		horizontal := 742 + 372*(0.58*progress+0.42*square(progress))
		for row := -7.0; row <= 7; row++ {
			if math.Abs(row) > 2.4+progress*17 || rng.Float64() < 0.038 {
				continue
			}
			vertical := 353 + row*(4+15*math.Sqrt(progress)) - 6*progress
			depth := 1830 - 340*progress + row*3.5
			size := (2.65 + square(progress)*8.2) * (0.72 + rng.Float64()*0.36)
			packet(horizontal, vertical, depth, size, 0.17+1.18*math.Pow(rng.Float64(), 9)+1.34*bell(progress-0.31, 0.21))
		}
	}
	for _, outer := range []struct{ horizontal, vertical, size, strength float64 }{
		{1121, 181, 12, 0.36}, {1122, 206, 15, 0.44}, {1137, 242, 26, 0.93},
		{1111, 262, 13, 1.6}, {1169, 287, 21, 1.9}, {1178, 337, 24, 1.1},
		{1119, 389, 23, 0.83}, {1185, 397, 23, 0.86}, {1134, 439, 25, 1.7}, {1121, 474, 17, 0.53},
	} {
		packet(outer.horizontal, outer.vertical, 1450+rng.Float64()*105, outer.size, outer.strength)
	}
	return objects
}

func (studio scene) ground(beam ray, distance, grain float64, scratch []hit) vec {
	point := beam.at(distance)
	if point.z > 3500 {
		return vec{0, 0.0001, 0.00046}
	}
	pool := bell(point.x+205, 460) * bell(point.z-1600, 462)
	caustic := bell(point.x+248, 185) * bell(point.z-1650, 256)
	caustic += 0.33 * bell(point.x+219, 153) * bell(point.z-1320, 390)
	polish := 0.85 + 0.1*math.Sin(point.x*0.047+point.z*0.043) + 0.05*math.Sin(point.z*0.17)
	light := jade.scale(pool*(0.013+0.01*grain) + caustic*polish*(0.066+0.035*grain)).add(vec{0, 0.0001, 0.00046})
	fade := bell(point.x+100, 584) * bell(point.z-1520, 344)
	for _, axis := range []vec{across, forward} {
		coordinate := point.sub(vec{-150, 0, 1550}).dot(axis)
		gap := math.Remainder(coordinate, 109)
		light = light.add(mint.scale(0.045 * fade * bell(gap, 1.6) * polish * bell(point.x+160, 635)))
		if axis == forward {
			striations := bell(math.Remainder(coordinate, 36), 1.7) * bell(point.x-186, 238)
			light = light.add(jade.scale(0.041 * striations * fade * polish))
		}
	}
	if point.z < 2350 && point.x < 145 && point.x > -830 {
		normal := vec{(grain - 0.5) * 0.064, 1, (noise(point.x, point.z) - 0.5) * 0.015}.unit()
		reflected := cast(point, beam.direction.reflect(normal))
		reflection := composite(vec{}, studio.mirrors.trace(reflected, math.Inf(1), scratch[:0]))
		light = light.add(reflection.mul(vec{0.13, 0.59, 0.389}).scale(0.63 + 0.37*grain))
	}
	return light
}
