// Command genicon renders the OverTop logo procedurally (no external tools) and writes:
//   - internal/gui/assets/logo.svg, favicon.png
//   - packaging/icons/overtop-<size>.png
//   - packaging/icons/overtop.ico  (PNG-compressed multi-size, Windows)
//   - packaging/icons/overtop.icns (macOS)
//
// The broken red O and rising T use the same polygon coordinates and
// gradients in the vector wordmark and the desktop icon sizes.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const (
	vb     = 256.0
	corner = 55.0
)

type pt struct{ x, y float64 }
type facet struct {
	from, to uint32
	points   []pt
}

// Facets are ordered from the outer contour to the central monogram.
var mark = []facet{
	{0xff5648, 0xe10828, []pt{{22, 86}, {22, 68}, {128, 13}, {234, 68}, {234, 86}, {200, 102}, {200, 87}, {128, 50}, {56, 87}, {56, 102}}},
	{0xfe2b38, 0xad001e, []pt{{22, 103}, {56, 120}, {56, 166}, {121, 199}, {121, 239}, {22, 187}}},
	{0xff4543, 0xeb0023, []pt{{234, 103}, {200, 120}, {200, 166}, {135, 199}, {135, 239}, {234, 187}}},
	{0xffffff, 0xe6dadd, []pt{{67, 98}, {128, 67}, {189, 98}, {189, 121}, {144, 103}, {144, 168}, {128, 179}, {112, 168}, {112, 103}, {67, 121}}},
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	iconDir := filepath.Join(root, "packaging", "icons")
	must(os.MkdirAll(iconDir, 0o755))
	must(os.MkdirAll(filepath.Join(root, "internal", "gui", "assets"), 0o755))

	sizes := []int{16, 24, 32, 48, 64, 128, 256, 512, 1024}
	pngs := map[int][]byte{}
	for _, s := range sizes {
		img := render(s)
		var buf bytes.Buffer
		must(png.Encode(&buf, img))
		pngs[s] = buf.Bytes()
		must(os.WriteFile(filepath.Join(iconDir, fmt.Sprintf("overtop-%d.png", s)), buf.Bytes(), 0o644))
	}

	must(os.WriteFile(filepath.Join(iconDir, "overtop.ico"), buildICO(pngs, []int{16, 24, 32, 48, 64, 128, 256}), 0o644))
	must(os.WriteFile(filepath.Join(iconDir, "overtop.icns"), buildICNS(pngs), 0o644))
	must(os.WriteFile(filepath.Join(root, "internal", "gui", "assets", "favicon.png"), pngs[64], 0o644))
	must(os.WriteFile(filepath.Join(root, "internal", "gui", "assets", "logo.svg"), []byte(logoSVG()), 0o644))
	fmt.Println("icons written to", iconDir)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ---------- rasterizer (SDF + supersampling) ----------

func render(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	ss := 4
	if size <= 48 {
		ss = 6
	}
	scale := vb / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/float64(ss)) * scale
					y := (float64(py) + (float64(sy)+0.5)/float64(ss)) * scale
					cr, cg, cb, ca := shade(x, y)
					// premultiplied accumulate
					r += cr * ca
					g += cg * ca
					b += cb * ca
					a += ca
				}
			}
			n := float64(ss * ss)
			if a > 0 {
				img.SetNRGBA(px, py, color.NRGBA{
					R: clamp8(r / a * 255),
					G: clamp8(g / a * 255),
					B: clamp8(b / a * 255),
					A: clamp8(a / n * 255),
				})
			}
		}
	}
	return img
}

func shade(x, y float64) (r, g, b, a float64) {
	edge := sdRoundRect(x, y, 128, 128, 128, 128, corner)
	if edge > 0 {
		return
	}
	for _, f := range mark {
		if contains(f.points, x, y) {
			return rgb(f.from, f.to, y/vb)
		}
	}
	if edge >= -2 {
		return rgb(0x7a282b, 0x30141c, y/vb)
	}
	return rgb(0x260d14, 0x070609, (x+y)/(2*vb))
}

func contains(poly []pt, x, y float64) bool {
	inside := false
	a := poly[len(poly)-1]
	for _, b := range poly {
		if (a.y > y) != (b.y > y) && x < (b.x-a.x)*(y-a.y)/(b.y-a.y)+a.x {
			inside = !inside
		}
		a = b
	}
	return inside
}

func rgb(a, b uint32, t float64) (float64, float64, float64, float64) {
	lerp := func(shift uint) float64 { return (float64((a>>shift)&255)*(1-t) + float64((b>>shift)&255)*t) / 255 }
	return lerp(16), lerp(8), lerp(0), 1
}

func sdRoundRect(px, py, cx, cy, hx, hy, r float64) float64 {
	qx := math.Abs(px-cx) - (hx - r)
	qy := math.Abs(py-cy) - (hy - r)
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

func clamp8(v float64) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(v + 0.5)
}

// ---------- container formats ----------

func buildICO(pngs map[int][]byte, sizes []int) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, uint16(0))
	binary.Write(&buf, binary.LittleEndian, uint16(1))
	binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	offset := 6 + 16*len(sizes)
	for _, s := range sizes {
		d := pngs[s]
		w := byte(s)
		if s >= 256 {
			w = 0
		}
		buf.WriteByte(w)
		buf.WriteByte(w)
		buf.WriteByte(0)
		buf.WriteByte(0)
		binary.Write(&buf, binary.LittleEndian, uint16(1))
		binary.Write(&buf, binary.LittleEndian, uint16(32))
		binary.Write(&buf, binary.LittleEndian, uint32(len(d)))
		binary.Write(&buf, binary.LittleEndian, uint32(offset))
		offset += len(d)
	}
	for _, s := range sizes {
		buf.Write(pngs[s])
	}
	return buf.Bytes()
}

func buildICNS(pngs map[int][]byte) []byte {
	type chunk struct {
		tag  string
		size int
	}
	chunks := []chunk{
		{"icp4", 16}, {"icp5", 32}, {"icp6", 64},
		{"ic07", 128}, {"ic08", 256}, {"ic09", 512}, {"ic10", 1024},
	}
	var body bytes.Buffer
	for _, c := range chunks {
		d := pngs[c.size]
		body.WriteString(c.tag)
		binary.Write(&body, binary.BigEndian, uint32(8+len(d)))
		body.Write(d)
	}
	var out bytes.Buffer
	out.WriteString("icns")
	binary.Write(&out, binary.BigEndian, uint32(8+body.Len()))
	out.Write(body.Bytes())
	return out.Bytes()
}

// ---------- vector twin of the raster design ----------

func logoSVG() string {
	var svg bytes.Buffer
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256" role="img" aria-label="OverTop">
  <defs>
    <linearGradient id="tile" x2="1" y2="1"><stop stop-color="#260d14"/><stop offset="1" stop-color="#070609"/></linearGradient>
    <linearGradient id="rim" x2="0" y2="1"><stop stop-color="#7a282b"/><stop offset="1" stop-color="#30141c"/></linearGradient>
  </defs>
  <rect x="1" y="1" width="254" height="254" rx="%g" fill="url(#tile)" stroke="url(#rim)" stroke-width="2"/>
`, corner-1)
	for i, f := range mark {
		fmt.Fprintf(&svg, `  <linearGradient id="f%d" gradientUnits="userSpaceOnUse" x2="0" y2="256"><stop stop-color="#%06x"/><stop offset="1" stop-color="#%06x"/></linearGradient>
  <polygon fill="url(#f%d)" points="`, i, f.from, f.to, i)
		for _, p := range f.points {
			fmt.Fprintf(&svg, "%g,%g ", p.x, p.y)
		}
		svg.WriteString(`"/>
`)
	}
	svg.WriteString("</svg>\n")
	return svg.String()
}
