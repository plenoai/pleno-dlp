package main

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	width   = 2172
	height  = width / 3
	focal   = 1550
	horizon = 312
	floorY  = -258
)

type vec struct{ x, y, z float64 }

func (left vec) add(right vec) vec     { return vec{left.x + right.x, left.y + right.y, left.z + right.z} }
func (left vec) sub(right vec) vec     { return vec{left.x - right.x, left.y - right.y, left.z - right.z} }
func (left vec) mul(right vec) vec     { return vec{left.x * right.x, left.y * right.y, left.z * right.z} }
func (left vec) dot(right vec) float64 { return left.x*right.x + left.y*right.y + left.z*right.z }
func (left vec) cross(right vec) vec {
	return vec{left.y*right.z - left.z*right.y, left.z*right.x - left.x*right.z, left.x*right.y - left.y*right.x}
}
func (value vec) scale(amount float64) vec {
	return vec{value.x * amount, value.y * amount, value.z * amount}
}
func (value vec) unit() vec                         { return value.scale(1 / math.Sqrt(value.dot(value))) }
func (value vec) abs() vec                          { return vec{math.Abs(value.x), math.Abs(value.y), math.Abs(value.z)} }
func (value vec) mix(other vec, amount float64) vec { return value.add(other.sub(value).scale(amount)) }
func (value vec) reflect(normal vec) vec            { return value.sub(normal.scale(2 * normal.dot(value))) }
func gray(level float64) vec                        { return vec{level, level, level} }
func square(value float64) float64                  { return value * value }
func bell(distance, spread float64) float64         { return math.Exp(-square(distance / spread)) }
func clamp(value float64) float64                   { return max(0, min(1, value)) }

func project(horizontal, vertical, depth float64) vec {
	return vec{horizontal - 1024, horizon - vertical, focal}.scale(depth / focal)
}

type ray struct{ origin, direction, inverse vec }

func cast(origin, direction vec) ray {
	return ray{origin, direction, vec{1 / direction.x, 1 / direction.y, 1 / direction.z}}
}

func (beam ray) at(distance float64) vec { return beam.origin.add(beam.direction.scale(distance)) }

type bounds struct{ low, high vec }

func (box bounds) include(point vec) bounds {
	return bounds{
		vec{min(point.x, box.low.x), min(point.y, box.low.y), min(point.z, box.low.z)},
		vec{max(point.x, box.high.x), max(point.y, box.high.y), max(point.z, box.high.z)},
	}
}

func (box bounds) interval(beam ray) (float64, float64) {
	start := box.low.sub(beam.origin).mul(beam.inverse)
	end := box.high.sub(beam.origin).mul(beam.inverse)
	return max(0, min(start.x, end.x), min(start.y, end.y), min(start.z, end.z)),
		min(max(start.x, end.x), max(start.y, end.y), max(start.z, end.z))
}

type hit struct {
	distance            float64
	light, transmission vec
}

type shape interface {
	box() bounds
	intersect(ray) hit
}

type hierarchy struct {
	box         bounds
	left, right *hierarchy
	shapes      []shape
}

func partition(objects []shape) *hierarchy {
	node := &hierarchy{box: objects[0].box()}
	for _, object := range objects[1:] {
		span := object.box()
		node.box = node.box.include(span.low).include(span.high)
	}
	if len(objects) <= 5 {
		node.shapes = objects
		return node
	}
	size := node.box.high.sub(node.box.low)
	axis := vec{1, 0, 0}
	if size.y > size.x && size.y > size.z {
		axis = vec{0, 1, 0}
	} else if size.z > size.x {
		axis = vec{0, 0, 1}
	}
	slices.SortFunc(objects, func(first, second shape) int {
		one, two := first.box(), second.box()
		return cmp.Compare(one.low.add(one.high).dot(axis), two.low.add(two.high).dot(axis))
	})
	middle := len(objects) / 2
	node.left, node.right = partition(objects[:middle]), partition(objects[middle:])
	return node
}

func (node *hierarchy) trace(beam ray, limit float64, hits []hit) []hit {
	start, end := node.box.interval(beam)
	if start > end || start > limit {
		return hits
	}
	if node.left != nil {
		hits = node.left.trace(beam, limit, hits)
		return node.right.trace(beam, limit, hits)
	}
	for _, object := range node.shapes {
		fragment := object.intersect(beam)
		if fragment.distance > 0 && fragment.distance < limit {
			hits = append(hits, fragment)
		}
	}
	return hits
}

func composite(background vec, layers []hit) vec {
	slices.SortFunc(layers, func(first, second hit) int { return cmp.Compare(second.distance, first.distance) })
	for _, layer := range layers {
		background = layer.light.add(layer.transmission.mul(background))
	}
	return background
}

type scene struct {
	objects, mirrors *hierarchy
	mark             []glyph
}

func (studio scene) sample(horizontal, vertical, grain float64, lens vec, scratch []hit) vec {
	if horizontal < 570 && vertical > 75 && vertical < 150 {
		for _, letter := range studio.mark {
			if letter.contains(horizontal, vertical) {
				return letter.light
			}
		}
	}
	beam := cast(lens, project(horizontal, vertical, focal).sub(lens).unit())
	limit := math.Inf(1)
	haze := bell(horizontal-814, 208) * bell(vertical-122, 164)
	background := vec{0, 0.00004, 0.00042}.add(vec{0.005, 0.014, 0.012}.scale(haze))
	if beam.direction.y < 0 {
		limit = (floorY - beam.origin.y) / beam.direction.y
		background = studio.ground(beam, limit, grain, scratch)
	}
	return composite(background, studio.objects.trace(beam, limit, scratch[:0]))
}

func render(studio scene, samples int) []vec {
	frame := make([]vec, width*height)
	var next atomic.Int64
	var workers sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		workers.Go(func() {
			scratch := make([]hit, 0, 64)
			for {
				row := int(next.Add(1)) - 1
				if row >= height {
					return
				}
				for column := range width {
					var light vec
					for subrow := range samples {
						for subcolumn := range samples {
							horizontal := (float64(column) + (float64(subcolumn)+0.5)/float64(samples)) * 2048 / width
							vertical := (float64(row) + (float64(subrow)+0.5)/float64(samples)) * 2048 / width
							grain := noise(horizontal*12.37, vertical*46.67)
							radius := 7.5 * math.Sqrt((float64(subrow*samples+subcolumn)+0.5)/float64(samples*samples))
							angle := 2.39996*float64(subrow*samples+subcolumn) + 2*math.Pi*noise(float64(column), float64(row))
							lens := vec{radius * math.Cos(angle), radius * math.Sin(angle), 0}
							light = light.add(studio.sample(horizontal, vertical, grain, lens, scratch))
						}
					}
					frame[row*width+column] = light.scale(1 / float64(samples*samples))
				}
			}
		})
	}
	workers.Wait()
	return frame
}

func blur(source, target []vec, radius, stride, length, count int) {
	for line := range count {
		start := line
		if stride == 1 {
			start *= length
		}
		index := func(position int) int { return start + min(length-1, max(position, 0))*stride }
		var total vec
		for offset := -radius; offset <= radius; offset++ {
			total = total.add(source[index(offset)])
		}
		for position := range length {
			target[index(position)] = total.scale(1 / float64(2*radius+1))
			total = total.add(source[index(position+radius+1)]).sub(source[index(position-radius)])
		}
	}
}

func bloom(frame []vec) {
	pass, temporary := make([]vec, len(frame)), make([]vec, len(frame))
	for index, pixel := range frame {
		pass[index] = pixel.scale(clamp((pixel.y-0.06)/0.75) * clamp(0.16+0.63*(pixel.y-pixel.x)+max(0, pixel.y-1)))
	}
	for _, lens := range []struct {
		radius   int
		strength float64
	}{{2, 0.28}, {7, 0.28}, {19, 0.14}, {48, 0.08}} {
		for range 3 {
			blur(pass, temporary, lens.radius, 1, width, height)
			blur(temporary, pass, lens.radius, width, height, width)
		}
		for index := range frame {
			frame[index] = frame[index].add(pass[index].scale(lens.strength))
		}
	}
}

func srgb(linear float64) uint8 {
	if linear < 0.0031308 {
		return uint8(255*12.92*max(linear, 0) + 0.5)
	}
	return uint8(255*clamp(1.055*math.Pow(linear, 1/2.4)-0.055) + 0.5)
}

func main() {
	preview := flag.String("preview", "", "write a single proof file instead of updating both banners")
	animation := flag.Bool("gif", false, "animate docs/assets/banner.png instead of tracing the scene")
	samples := flag.Int("samples", 8, "supersampling per axis (1 to 8)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Offline from the repository root: GOPROXY=off go run ./scripts/render-banner")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *samples < 1 || *samples > 8 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *animation {
		if err := writeGIF(*preview); err != nil {
			log.Fatal(err)
		}
		return
	}
	frame := render(buildScene(), *samples)
	bloom(frame)
	output := image.NewRGBA(image.Rect(0, 0, width, height))
	for index, pixel := range frame {
		output.SetRGBA(index%width, index/width, color.RGBA{srgb(pixel.x), srgb(pixel.y), srgb(pixel.z), 255})
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, output); err != nil {
		log.Fatal(err)
	}
	if err := writeBanner("banner.png", *preview, encoded.Bytes()); err != nil {
		log.Fatal(err)
	}
}

func writeBanner(name, preview string, data []byte) error {
	if preview != "" {
		return os.WriteFile(preview, data, 0644)
	}
	for _, directory := range []string{"docs/assets/", "website/"} {
		if err := os.WriteFile(directory+name, data, 0644); err != nil {
			return err
		}
	}
	return nil
}
