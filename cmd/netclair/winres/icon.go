//go:build ignore

// This program draws the logo: go run icon.go, or "make icon".
package main

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

type point struct{ x, y float64 }

// segment is the distance from p to the line between a and b.
func segment(p, a, b point) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	t := math.Max(0, math.Min(1, ((p.x-a.x)*dx+(p.y-a.y)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(p.x-a.x-t*dx, p.y-a.y-t*dy)
}

// at returns the color of a point of the logo, which is 256 wide.
func at(p point, small bool) color.NRGBA {
	const half, corner = 124, 56
	qx, qy := math.Abs(p.x-128)-half+corner, math.Abs(p.y-128)-half+corner
	if math.Hypot(math.Max(qx, 0), math.Max(qy, 0))+math.Min(math.Max(qx, qy), 0) > corner {
		return color.NRGBA{}
	}
	center, radius, line, handle := point{112, 112}, 58.0, 10.0, 13.0
	if small { // the check mark would be unreadable
		line, handle = 15, 17
	}
	white := math.Abs(math.Hypot(p.x-center.x, p.y-center.y)-radius) < line ||
		segment(p, point{160, 160}, point{200, 200}) < handle
	if !small {
		white = white || segment(p, point{88, 114}, point{105, 131}) < 9 || segment(p, point{105, 131}, point{137, 95}) < 9
	}
	if white {
		return color.NRGBA{255, 255, 255, 255}
	}
	t := p.y / 256
	mix := func(a, b float64) uint8 { return uint8(a + (b-a)*t) }
	return color.NRGBA{mix(20, 8), mix(143, 90), mix(124, 78), 255}
}

func main() {
	const n = 8 // samples per side of a pixel
	for _, size := range []int{16, 20, 24, 32, 40, 48, 64, 128, 256} {
		img := image.NewNRGBA(image.Rect(0, 0, size, size))
		for y := range size {
			for x := range size {
				var r, g, b, a int
				for i := range n * n {
					scale := 256 / float64(size)
					c := at(point{(float64(x) + (float64(i%n)+.5)/n) * scale, (float64(y) + (float64(i/n)+.5)/n) * scale}, size < 32)
					if c.A > 0 {
						r, g, b, a = r+int(c.R), g+int(c.G), b+int(c.B), a+1
					}
				}
				if a > 0 {
					img.SetNRGBA(x, y, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(a * 255 / (n * n))})
				}
			}
		}
		f, err := os.Create(fmt.Sprintf("icon-%d.png", size))
		if err == nil {
			err = png.Encode(f, img)
			f.Close()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
