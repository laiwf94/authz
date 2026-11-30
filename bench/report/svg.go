package report

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// The charts are SVG written here with the standard library: no plotting
// package, no script, no external font. Text and grid lines take their
// colours from a style sheet with a dark variant, so a chart reads on a
// light or a dark page, and the series colours are chosen to stay apart
// on both.

var palette = []string{"#2f6fdb", "#e07b39", "#2e9b5f", "#c2417a", "#7b5cc7", "#8c8a1f", "#1d9aa8", "#a0522d"}

const svgStyle = `<style>
text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;font-size:12px;fill:#1f2328}
.title{font-size:14px;font-weight:600}
.muted{fill:#59636e}
.grid{stroke:#d1d9e0;stroke-width:1}
.axis{stroke:#818b98;stroke-width:1}
@media (prefers-color-scheme:dark){text{fill:#e6edf3}.muted{fill:#9198a1}.grid{stroke:#3d444d}.axis{stroke:#656c76}}
</style>
`

// Series is one set of bars or one line, in the chart's unit.
type Series struct {
	Name   string
	Values []float64 // one per group for a bar chart; NaN draws no bar
	// Missing says why a value is NaN, per group; "not measured" when
	// empty.
	Missing []string
}

// BarChart is a horizontal grouped bar chart: one group per product, one
// bar per series.
type BarChart struct {
	Title  string
	Unit   string
	Groups []string
	Series []Series
}

const (
	chartWidth = 760
	labelWidth = 190
	padRight   = 70
	barHeight  = 14
	barGap     = 3
	groupGap   = 12
)

func esc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// num formats v with about three significant digits.
func num(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 100:
		return fmt.Sprintf("%.0f", v)
	case a >= 10:
		return fmt.Sprintf("%.1f", v)
	case a >= 1:
		return fmt.Sprintf("%.2f", v)
	case v == 0:
		return "0"
	default:
		return fmt.Sprintf("%.3f", v)
	}
}

// plain formats a setting or an axis tick as briefly as it can be
// written: 2, 0.5, 1500.
func plain(v float64) string { return strconv.FormatFloat(v, 'g', 10, 64) }

// niceScale is an axis from 0 to at least max in steps of 1, 2 or 5 times
// a power of ten, with about five steps.
func niceScale(max float64) (top, step float64) {
	if !(max > 0) || math.IsInf(max, 0) {
		return 1, 0.2
	}
	raw := max / 5
	mag := math.Pow(10, math.Floor(math.Log10(raw)))
	for _, m := range []float64{1, 2, 5, 10} {
		step = m * mag
		if step >= raw {
			break
		}
	}
	top = math.Ceil(max/step-1e-9) * step
	return top, step
}

func legend(b *bytes.Buffer, names []string, y float64) {
	x := float64(labelWidth)
	for i, n := range names {
		fmt.Fprintf(b, `<rect x="%.1f" y="%.1f" width="12" height="12" rx="2" fill="%s"/>`+"\n", x, y-10, palette[i%len(palette)])
		fmt.Fprintf(b, `<text x="%.1f" y="%.1f">%s</text>`+"\n", x+16, y, esc(n))
		x += 16 + 7.5*float64(len(n)) + 18
	}
}

// SVG draws the chart.
func (c BarChart) SVG() []byte {
	max := 0.0
	for _, s := range c.Series {
		for _, v := range s.Values {
			if !math.IsNaN(v) && v > max {
				max = v
			}
		}
	}
	top, step := niceScale(max)
	plotW := float64(chartWidth - labelWidth - padRight)
	groupH := float64(len(c.Series)*(barHeight+barGap) - barGap)
	y0 := 58.0
	plotH := float64(len(c.Groups))*(groupH+groupGap) - groupGap
	height := y0 + plotH + 48
	x := func(v float64) float64 { return labelWidth + v/top*plotW }

	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%.0f" viewBox="0 0 %d %.0f" role="img" aria-label="%s">`+"\n",
		chartWidth, height, chartWidth, height, esc(c.Title))
	b.WriteString(svgStyle)
	fmt.Fprintf(&b, `<text class="title" x="10" y="20">%s</text>`+"\n", esc(c.Title))
	names := make([]string, len(c.Series))
	for i, s := range c.Series {
		names[i] = s.Name
	}
	legend(&b, names, 42)
	for i := 0; float64(i)*step <= top+step/2; i++ {
		v := float64(i) * step
		fmt.Fprintf(&b, `<line class="grid" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`+"\n", x(v), y0-4, x(v), y0+plotH+4)
		fmt.Fprintf(&b, `<text class="muted" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`+"\n", x(v), y0+plotH+18, plain(v))
	}
	fmt.Fprintf(&b, `<text class="muted" x="%d" y="%.1f" text-anchor="end">%s</text>`+"\n", chartWidth-padRight, y0+plotH+34, esc(c.Unit))
	for g, name := range c.Groups {
		gy := y0 + float64(g)*(groupH+groupGap)
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" text-anchor="end">%s</text>`+"\n", labelWidth-8, gy+groupH/2+4, esc(name))
		for i, s := range c.Series {
			v := s.Values[g]
			by := gy + float64(i*(barHeight+barGap))
			if math.IsNaN(v) {
				why := "not measured"
				if g < len(s.Missing) && s.Missing[g] != "" {
					why = s.Missing[g]
				}
				fmt.Fprintf(&b, `<text class="muted" x="%d" y="%.1f">%s</text>`+"\n", labelWidth+4, by+barHeight-3, esc(why))
				continue
			}
			fmt.Fprintf(&b, `<rect x="%d" y="%.1f" width="%.1f" height="%d" rx="2" fill="%s"><title>%s %s: %s %s</title></rect>`+"\n",
				labelWidth, by, math.Max(x(v)-labelWidth, 1), barHeight, palette[i%len(palette)], esc(name), esc(s.Name), num(v), esc(c.Unit))
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f">%s</text>`+"\n", math.Max(x(v), labelWidth+1)+4, by+barHeight-3, num(v))
		}
	}
	fmt.Fprintf(&b, `<line class="axis" x1="%d" y1="%.1f" x2="%d" y2="%.1f"/>`+"\n", labelWidth, y0-4, labelWidth, y0+plotH+4)
	b.WriteString("</svg>\n")
	return b.Bytes()
}

// Point is one point of a line.
type Point struct{ X, Y float64 }

// Line is one product's curve.
type Line struct {
	Name   string
	Points []Point
}

// PercentileChart plots latency by percentile, HdrHistogram's way: the x
// axis is 1/(1-q) on a log scale, so 90%, 99%, 99.9% and 99.99% are evenly
// spaced and the tail gets the room it needs.
type PercentileChart struct {
	Title string
	Unit  string
	Lines []Line // X is the quantile in [0, 1)
}

// SVG draws the chart.
func (c PercentileChart) SVG() []byte {
	const (
		left, right, top0, h = 64.0, 24.0, 58.0, 260.0
		decades              = 4.0
	)
	max := 0.0
	for _, l := range c.Lines {
		for _, p := range l.Points {
			max = math.Max(max, p.Y)
		}
	}
	top, step := niceScale(max)
	w := chartWidth - left - right
	x := func(q float64) float64 { return left + math.Min(-math.Log10(1-q), decades)/decades*w }
	y := func(v float64) float64 { return top0 + h - v/top*h }
	height := top0 + h + 40

	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%.0f" viewBox="0 0 %d %.0f" role="img" aria-label="%s">`+"\n",
		chartWidth, height, chartWidth, height, esc(c.Title))
	b.WriteString(svgStyle)
	fmt.Fprintf(&b, `<text class="title" x="10" y="20">%s</text>`+"\n", esc(c.Title))
	names := make([]string, len(c.Lines))
	for i, l := range c.Lines {
		names[i] = l.Name
	}
	legend(&b, names, 42)
	for i := 0; float64(i)*step <= top+step/2; i++ {
		v := float64(i) * step
		fmt.Fprintf(&b, `<line class="grid" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`+"\n", left, y(v), left+w, y(v))
		fmt.Fprintf(&b, `<text class="muted" x="%.1f" y="%.1f" text-anchor="end">%s</text>`+"\n", left-6, y(v)+4, plain(v))
	}
	fmt.Fprintf(&b, `<text class="muted" x="10" y="%.1f">%s</text>`+"\n", top0-8, esc(c.Unit))
	for i, label := range []string{"0%", "90%", "99%", "99.9%", "99.99%"} {
		q := 1 - math.Pow(10, -float64(i))
		fmt.Fprintf(&b, `<line class="grid" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`+"\n", x(q), top0, x(q), top0+h)
		fmt.Fprintf(&b, `<text class="muted" x="%.1f" y="%.1f" text-anchor="middle">%s</text>`+"\n", x(q), top0+h+18, label)
	}
	fmt.Fprintf(&b, `<text class="muted" x="%.1f" y="%.1f" text-anchor="end">percentile</text>`+"\n", left+w, top0+h+34)
	for i, l := range c.Lines {
		pts := make([]string, len(l.Points))
		for j, p := range l.Points {
			pts[j] = fmt.Sprintf("%.1f,%.1f", x(p.X), y(p.Y))
		}
		fmt.Fprintf(&b, `<polyline fill="none" stroke="%s" stroke-width="2" stroke-linejoin="round" points="%s"><title>%s</title></polyline>`+"\n",
			palette[i%len(palette)], strings.Join(pts, " "), esc(l.Name))
	}
	fmt.Fprintf(&b, `<line class="axis" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>`+"\n", left, top0+h, left+w, top0+h)
	b.WriteString("</svg>\n")
	return b.Bytes()
}
