// Command genicons draws the UserSSHD app icons: a green terminal prompt
// ">_" on a dark rounded square. It writes the three GIFs QTS expects:
//
//	go run ./tools/genicons <outdir>   # UserSSHD.gif, UserSSHD_80.gif, UserSSHD_gray.gif
package main

import (
	"image"
	"image/color"
	"image/gif"
	"log"
	"math"
	"os"
	"path/filepath"
)

const ss = 4 // supersampling factor

type rgb struct{ r, g, b float64 }

var (
	bgColor = rgb{0x1e, 0x29, 0x3b}
	fgColor = rgb{0x4a, 0xde, 0x80}
)

// distSeg is the distance from p to segment ab.
func distSeg(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := ((px-ax)*dx + (py-ay)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	cx, cy := ax+t*dx, ay+t*dy
	return math.Hypot(px-cx, py-cy)
}

// coverage returns, per output pixel, the fraction covered by the rounded
// square (bg) and by the prompt strokes (fg), in [0,1].
func coverage(size int) (bg, fg [][]float64) {
	n := float64(size * ss)
	r := n * 0.22
	half := n * 0.045 // stroke half-width
	segs := [][4]float64{
		{0.25, 0.32, 0.47, 0.50}, // chevron upper arm
		{0.47, 0.50, 0.25, 0.68}, // chevron lower arm
		{0.54, 0.70, 0.77, 0.70}, // underscore
	}
	inRound := func(x, y float64) bool {
		cx := math.Max(r, math.Min(n-r, x))
		cy := math.Max(r, math.Min(n-r, y))
		return math.Hypot(x-cx, y-cy) <= r
	}
	bg = make([][]float64, size)
	fg = make([][]float64, size)
	for y := 0; y < size; y++ {
		bg[y] = make([]float64, size)
		fg[y] = make([]float64, size)
		for x := 0; x < size; x++ {
			var nb, nf int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x*ss+sx) + 0.5
					py := float64(y*ss+sy) + 0.5
					if !inRound(px, py) {
						continue
					}
					nb++
					for _, s := range segs {
						if distSeg(px, py, s[0]*n, s[1]*n, s[2]*n, s[3]*n) <= half {
							nf++
							break
						}
					}
				}
			}
			bg[y][x] = float64(nb) / (ss * ss)
			fg[y][x] = float64(nf) / (ss * ss)
		}
	}
	return bg, fg
}

func gray(c rgb, lift float64) rgb {
	l := 0.299*c.r + 0.587*c.g + 0.114*c.b
	l = l + (255-l)*lift
	return rgb{l, l, l}
}

// render builds a paletted image: index 0 is transparent, indices 1..levels
// blend from the background to the foreground colour.
func render(size int, bgc, fgc rgb) *image.Paletted {
	const levels = 64
	pal := color.Palette{color.RGBA{0, 0, 0, 0}}
	for i := 0; i < levels; i++ {
		t := float64(i) / (levels - 1)
		pal = append(pal, color.RGBA{
			uint8(math.Round(bgc.r + (fgc.r-bgc.r)*t)),
			uint8(math.Round(bgc.g + (fgc.g-bgc.g)*t)),
			uint8(math.Round(bgc.b + (fgc.b-bgc.b)*t)),
			255,
		})
	}
	img := image.NewPaletted(image.Rect(0, 0, size, size), pal)
	bg, fg := coverage(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if bg[y][x] < 0.5 {
				img.SetColorIndex(x, y, 0)
				continue
			}
			t := fg[y][x] / bg[y][x]
			img.SetColorIndex(x, y, uint8(1+int(math.Round(t*(levels-1)))))
		}
	}
	return img
}

func write(path string, img *image.Paletted) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if err := gif.Encode(f, img, &gif.Options{NumColors: len(img.Palette)}); err != nil {
		log.Fatal(err)
	}
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: genicons <outdir>")
	}
	dir := os.Args[1]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	write(filepath.Join(dir, "UserSSHD.gif"), render(64, bgColor, fgColor))
	write(filepath.Join(dir, "UserSSHD_80.gif"), render(80, bgColor, fgColor))
	write(filepath.Join(dir, "UserSSHD_gray.gif"), render(64, gray(bgColor, 0.45), gray(fgColor, 0.35)))
}
