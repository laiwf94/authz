package report

import (
	"bytes"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/laiwf94/authz/bench/collect"
)

// File is one output file.
type File struct {
	Path string
	Body []byte
}

// Render writes the report to mdPath and its charts into chartDir, and
// returns the files without writing them. manifest is the manifest's path
// as the method section should print it.
func (d *Data) Render(mdPath, chartDir, manifest string) ([]File, error) {
	rel, err := filepath.Rel(filepath.Dir(mdPath), chartDir)
	if err != nil {
		return nil, err
	}
	r := &renderer{d: d, chartDir: chartDir, chartLink: filepath.ToSlash(rel), manifest: manifest}
	r.write()
	return append([]File{{Path: mdPath, Body: r.md.Bytes()}}, r.charts...), nil
}

type renderer struct {
	d         *Data
	md        bytes.Buffer
	charts    []File
	chartDir  string
	chartLink string
	manifest  string
}

func (r *renderer) p(format string, a ...any) { fmt.Fprintf(&r.md, format, a...) }

func (r *renderer) chart(name, alt string, svg []byte) {
	r.charts = append(r.charts, File{Path: filepath.Join(r.chartDir, name), Body: svg})
	r.p("![%s](%s/%s)\n\n", alt, r.chartLink, name)
}

func ms(ns int64) string { return num(float64(ns) / 1e6) }

func megabytes(n int64) string { return num(float64(n)/mb) + " MB" }

func (r *renderer) write() {
	run := r.d.Run
	hw := run.Hardware
	r.p("# Benchmarks\n\n")
	r.p("<!-- Written by `go run ./bench/cmd/authzreport` from %s. Change the results, not this file. -->\n\n", r.manifest)
	r.p("%s. Measured on %s at commit `%s` on %s, %d vCPUs (%s), each product limited to %s vCPUs",
		strings.TrimSuffix(run.Title, "."), run.Date, run.Commit, nonEmpty(hw.Machine, "one machine"), hw.VCPUs, hw.CPU, plain(run.Limits.CPUs))
	if run.Limits.Memory != "" {
		r.p(" and %s of memory", run.Limits.Memory)
	}
	r.p(". Every product was loaded with the same seeded dataset: %s.\n\n", r.dataset())
	r.p("Latencies are corrected for coordinated omission: each request is timed from when it was due, not from when it was sent. ")
	r.p("[Method](#method) says how every number was measured and gives the commands to measure it again.\n\n")
	r.targets()
	for _, s := range r.d.Scenarios {
		r.scenario(s)
	}
	r.mcpPath()
	r.pgo()
	r.footprint()
	r.method()
}

func nonEmpty(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}

func (r *renderer) dataset() string {
	ds := r.d.Run.Dataset
	s := fmt.Sprintf("`authzdata -size %s` seed %d", nonEmpty(ds.Size, "?"), ds.Seed)
	if ds.Relationships > 0 {
		s += fmt.Sprintf(", %s relationships", thousands(ds.Relationships))
	}
	if ds.Users > 0 {
		s += fmt.Sprintf(", %s users", thousands(ds.Users))
	}
	return s
}

func thousands(n int64) string {
	s := fmt.Sprint(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func (r *renderer) targets() {
	if len(r.d.Run.Targets) == 0 {
		return
	}
	r.p("## Targets\n\n")
	r.p("The roadmap's goals for authz, checked against this run.\n\n")
	r.p("| Target | Measured | Limit | |\n| --- | ---: | ---: | --- |\n")
	for _, t := range r.d.Run.Targets {
		v, ok, _ := r.d.measure(t) // checked by Read
		unit := metricUnits[t.Metric]
		limit := "at most " + plain(t.Max)
		if t.Min > 0 {
			limit = "at least " + plain(t.Min)
		}
		verdict := "met"
		if !ok {
			verdict = "**not met**"
		}
		measured := num(v) + " " + unit
		if math.IsNaN(v) {
			measured = "did not keep up"
		}
		r.p("| %s | %s | %s %s | %s |\n", cell(t.Name), measured, limit, unit, verdict)
	}
	r.p("\n")
}

func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func (r *renderer) scenario(s *ScenarioData) {
	op := nonEmpty(s.Op, "all")
	r.p("## %s\n\n", s.Title)
	if s.About != "" {
		r.p("%s\n\n", strings.TrimSpace(s.About))
	}
	first := s.Products[0].Load
	r.p("Each product was offered %s requests per second of `%s` for %s after a %s warmup (%s arrivals, %d workers)",
		plain(first.Config.Rate), mixOf(first), first.Config.Duration, first.Config.Warmup, first.Config.Arrival, first.Config.Workers)
	if op == "all" {
		r.p("; the table gives the whole mix.\n\n")
	} else {
		r.p("; the table gives `%s`.\n\n", op)
	}
	hasSweep, hasIdle, hasLoad, hasCold, hasImage := false, false, false, false, false
	for _, p := range s.Products {
		hasSweep = hasSweep || len(p.Sweep) > 0
		hasIdle = hasIdle || p.MemoryIdle != nil
		hasLoad = hasLoad || p.MemoryLoad != nil
		hasCold = hasCold || p.ColdStart != nil
		hasImage = hasImage || p.Image != nil
	}
	head := []string{"Product", "Version", "p50", "p99"}
	align := []string{"---", "---", "---:", "---:"}
	add := func(h string) { head = append(head, h); align = append(align, "---:") }
	if s.Baseline != nil {
		add(fmt.Sprintf("added p50 over %s", s.Baseline.Name))
		add("added p99")
	}
	if hasSweep {
		add("throughput per vCPU")
	}
	if hasIdle {
		add("memory idle")
	}
	if hasLoad {
		add("memory under load")
	}
	if hasCold {
		add("cold start")
	}
	if hasImage {
		add("image")
	}
	r.p("| %s |\n| %s |\n", strings.Join(head, " | "), strings.Join(align, " | "))
	for _, p := range s.Products {
		o := s.headline(p)
		row := []string{cell(p.Name), cell(p.Version), ms(o.Latency.P50) + " ms", ms(o.Latency.P99) + " ms"}
		if !p.Kept() {
			row[2], row[3] = "did not keep up", "did not keep up"
		}
		if s.Baseline != nil {
			if p == s.Baseline || !p.Kept() || !s.Baseline.Kept() {
				row = append(row, "", "")
			} else {
				row = append(row, ms(s.added(p, 0.5))+" ms", ms(s.added(p, 0.99))+" ms")
			}
		}
		if hasSweep {
			th := s.throughput(p)
			switch {
			case th.Run != nil:
				row = append(row, fmt.Sprintf("%s/s", num(th.PerVCPU)))
			case th.Tried > 0 || !p.Kept():
				row = append(row, "none within the SLO")
			default:
				row = append(row, "")
			}
		}
		mem := func(m *collect.MemoryReport, load bool) string {
			if m == nil {
				return ""
			}
			return megabytes(int64(memoryValue(m, load)))
		}
		if hasIdle {
			row = append(row, mem(p.MemoryIdle, false))
		}
		if hasLoad {
			row = append(row, mem(p.MemoryLoad, true))
		}
		if hasCold {
			c := ""
			if p.ColdStart != nil {
				c = ms(int64(p.ColdStart.Median)) + " ms"
			}
			row = append(row, c)
		}
		if hasImage {
			c := ""
			if p.Image != nil {
				c = megabytes(p.Image.CompressedBytes)
			}
			row = append(row, c)
		}
		r.p("| %s |\n", strings.Join(row, " | "))
	}
	r.p("\n")
	for _, p := range s.Products {
		if p.Kept() {
			continue
		}
		l := p.Load
		r.p("%s did not keep up with %s requests per second: it answered %s/s, with %s of %s requests never sent and %s errors, so it has no latency at that rate and was not swept to higher rates. Every operation below gives the requests it did send.\n\n",
			p.Name, plain(l.Config.Rate), num(l.Achieved), thousands(l.Unsent), thousands(l.Scheduled), thousands(l.Total.Errors))
	}
	if hasSweep {
		r.p("Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `%s` p99 within %s ms, divided by its vCPUs.\n\n", op, plain(s.SLO))
	}

	names := make([]string, len(s.Products))
	for i, p := range s.Products {
		names[i] = p.Name
	}
	lat := BarChart{Title: s.Title + ": " + op + " latency", Unit: "ms", Groups: names,
		Series: []Series{{Name: "p50"}, {Name: "p99"}}}
	for _, p := range s.Products {
		o := s.headline(p)
		p50, p99, why := float64(o.Latency.P50)/1e6, float64(o.Latency.P99)/1e6, ""
		if !p.Kept() {
			p50, p99, why = math.NaN(), math.NaN(), "did not keep up"
		}
		for i, v := range []float64{p50, p99} {
			lat.Series[i].Values = append(lat.Series[i].Values, v)
			lat.Series[i].Missing = append(lat.Series[i].Missing, why)
		}
	}
	r.chart(s.Key+"-latency.svg", s.Title+" latency, p50 and p99", lat.SVG())

	pc := PercentileChart{Title: s.Title + ": " + op + " latency by percentile", Unit: "ms"}
	for _, p := range s.Products {
		if !p.Kept() {
			continue
		}
		h := s.headline(p).Latency.Hist
		l := Line{Name: p.Name}
		for _, q := range percentiles(h.Count()) {
			l.Points = append(l.Points, Point{X: q, Y: float64(h.Quantile(q)) / 1e6})
		}
		pc.Lines = append(pc.Lines, l)
	}
	r.chart(s.Key+"-percentiles.svg", s.Title+" latency by percentile", pc.SVG())

	if hasSweep {
		tc := BarChart{Title: s.Title + ": throughput per vCPU within the SLO", Unit: "requests/s per vCPU", Groups: names,
			Series: []Series{{Name: "throughput per vCPU"}}}
		for _, p := range s.Products {
			v, why := math.NaN(), ""
			switch th := s.throughput(p); {
			case th.Run != nil:
				v = th.PerVCPU
			case th.Tried > 0:
				why = "no sweep run within the SLO"
			case !p.Kept():
				why = "did not keep up"
			}
			tc.Series[0].Values = append(tc.Series[0].Values, v)
			tc.Series[0].Missing = append(tc.Series[0].Missing, why)
		}
		r.chart(s.Key+"-throughput.svg", s.Title+" throughput per vCPU", tc.SVG())
	}
	if hasIdle || hasLoad {
		mc := BarChart{Title: s.Title + ": memory", Unit: "MB", Groups: names}
		if hasIdle {
			mc.Series = append(mc.Series, Series{Name: "idle (median)"})
		}
		if hasLoad {
			mc.Series = append(mc.Series, Series{Name: "under load (max)"})
		}
		for _, p := range s.Products {
			i := 0
			for _, m := range []struct {
				has  bool
				rep  *collect.MemoryReport
				load bool
			}{{hasIdle, p.MemoryIdle, false}, {hasLoad, p.MemoryLoad, true}} {
				if !m.has {
					continue
				}
				v := math.NaN()
				if m.rep != nil {
					v = memoryValue(m.rep, m.load) / mb
				}
				mc.Series[i].Values = append(mc.Series[i].Values, v)
				i++
			}
		}
		r.chart(s.Key+"-memory.svg", s.Title+" memory", mc.SVG())
	}

	r.p("<details><summary>Every operation</summary>\n\n")
	r.p("| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |\n")
	r.p("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, p := range s.Products {
		for _, o := range append(append([]OpLoad{}, p.Load.Ops...), p.Load.Total) {
			l := o.Latency
			r.p("| %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s |\n", cell(p.Name), o.Name, thousands(o.OK+o.Errors), o.Errors,
				num(o.Throughput), ms(l.P50), ms(l.P90), ms(l.P99), ms(l.P999), ms(l.Max), ms(o.Service.P99))
		}
	}
	r.p("\n</details>\n\n")
}

// mixOf is the run's -mix argument, or its operations and weights.
func mixOf(l *LoadResult) string {
	if v, ok := flagValue(l.Config.Args, "mix"); ok {
		return v
	}
	parts := make([]string, len(l.Ops))
	for i, o := range l.Ops {
		parts[i] = fmt.Sprintf("%s=%d", o.Name, o.Weight)
	}
	return strings.Join(parts, ",")
}

// flagValue finds -name or --name in args, as -name=v or -name v.
func flagValue(args []string, name string) (string, bool) {
	for i, a := range args {
		a = strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v, true
		}
		if a == name && i+1 < len(args) && args[i] != a {
			return args[i+1], true
		}
	}
	return "", false
}

// footprintProducts is every product once, by name and version, in the
// order they first appear.
func (r *renderer) footprintProducts() []*ProductData {
	seen := map[string]bool{}
	var ps []*ProductData
	for _, s := range r.d.Scenarios {
		for _, p := range s.Products {
			k := p.Name + "\x00" + p.Version
			if !seen[k] && (p.ColdStart != nil || p.Image != nil) {
				seen[k] = true
				ps = append(ps, p)
			}
		}
	}
	return ps
}

func (r *renderer) footprint() {
	ps := r.footprintProducts()
	if len(ps) == 0 {
		return
	}
	r.p("## Footprint\n\n")
	r.p("Cold start is the median time from exec to the first 200; image size is what a pull downloads for linux/amd64.\n\n")
	var cold, img BarChart
	cold = BarChart{Title: "Cold start, exec to first 200 (median)", Unit: "ms", Series: []Series{{Name: "cold start"}}}
	img = BarChart{Title: "Image size, compressed (linux/amd64)", Unit: "MB", Series: []Series{{Name: "image"}}}
	for _, p := range ps {
		label := p.Name + " " + p.Version
		if p.ColdStart != nil {
			cold.Groups = append(cold.Groups, label)
			cold.Series[0].Values = append(cold.Series[0].Values, float64(p.ColdStart.Median)/1e6)
		}
		if p.Image != nil {
			img.Groups = append(img.Groups, label)
			img.Series[0].Values = append(img.Series[0].Values, float64(p.Image.CompressedBytes)/mb)
		}
	}
	if len(cold.Groups) > 0 {
		r.chart("coldstart.svg", "Cold start", cold.SVG())
	}
	if len(img.Groups) > 0 {
		r.chart("images.svg", "Image size", img.SVG())
	}
}

const methodText = `### How the numbers are measured

**Load** comes from ` + "`authzbench`" + `, an open-loop generator. Send times
are fixed before a run from the rate and a seed and do not wait for earlier
answers, so a slow product cannot lower the load it is offered. Latency is
measured from the time a request was due, not from when it was sent: when a
product stalls, every request due during the stall is charged for its wait,
which is the coordinated-omission correction of wrk2 and HdrHistogram.
Service time, from the actual send, is in the table of every operation; the
gap between the two is queueing. Each answer's content is checked, not just
its status. A run that leaves a request unsent or has more errors than
authzbench allows (0.1% by default) does not pass, and a load run that did
not pass is refused by this report.

Latencies are kept in HDR histograms at three significant digits, 1 ns to
one minute, and the result files keep every non-zero bucket, so the
percentile charts are drawn from the histograms themselves.

**Throughput per vCPU** comes from a sweep of runs at rising rates: the
highest rate that passed with the scenario's p99 within its SLO, divided by
the vCPUs the product was given. A product that falls behind is not
credited with the rate it was offered.

**Added latency** is a product's percentile minus the same percentile of
the scenario's baseline, such as the upstream alone: a difference of
percentiles, which is what a caller sees added at that rank.

**Memory** is read from the product's cgroup with ` + "`authzcollect memory`" + `,
so every process of a product counts: ` + "`memory.current`" + ` on cgroup v2,
` + "`memory.usage_in_bytes`" + ` on v1. Idle memory is the median of a run with
no load after the product started and loaded the dataset; memory under load
is the largest reading during the load run.

**Cold start** is ` + "`authzcollect coldstart`" + `: the time from just before
exec to the first 200, polled every millisecond on a new connection, each
start stopped and gone before the next. For a container the command is
` + "`docker run`" + `, so docker's own start is counted too.

**Image size** is ` + "`authzcollect image`" + `: the config and layer sizes in the
registry manifest for linux/amd64, what a pull downloads. Manifests are
checked against their digests.
`

func (r *renderer) method() {
	run := r.d.Run
	hw := run.Hardware
	r.p("## Method\n\n")
	r.p("### Hardware\n\n| | |\n| --- | --- |\n")
	for _, kv := range [][2]string{{"Machine", hw.Machine}, {"CPU", hw.CPU}, {"vCPUs", fmt.Sprint(hw.VCPUs)}, {"Memory", hw.Memory},
		{"OS", hw.OS}, {"Kernel", hw.Kernel}, {"cgroup", hw.Cgroup}, {"Docker", hw.Docker}, {"Go", hw.Go},
		{"Per product", plain(run.Limits.CPUs) + " vCPUs" + prefixed(", ", run.Limits.Memory)}} {
		if kv[1] != "" {
			r.p("| %s | %s |\n", kv[0], cell(kv[1]))
		}
	}
	r.p("\n### Versions\n\n| Product | Version | Image |\n| --- | --- | --- |\n")
	seen := map[string]bool{}
	for _, s := range r.d.Scenarios {
		for _, p := range s.Products {
			k := p.Name + "\x00" + p.Version + "\x00" + p.Product.Image
			if seen[k] {
				continue
			}
			seen[k] = true
			img := ""
			if p.Image != nil {
				img = "`" + p.Image.Reference + "`"
				if p.Image.Digest != "" && !strings.Contains(p.Image.Reference, p.Image.Digest) {
					img += fmt.Sprintf(" (%s manifest `%s`)", p.Image.Platform, p.Image.Digest)
				}
			}
			r.p("| %s | %s | %s |\n", cell(p.Name), cell(p.Version), img)
		}
	}
	r.p("\n%s\n", methodText)
	r.p("### Commands\n\n")
	r.p("From a clean clone at `%s`, the products were set up and loaded with:\n\n```\n", run.Commit)
	for _, c := range run.Setup {
		r.p("%s\n", c)
	}
	r.p("```\n\n")
	for _, s := range r.d.Scenarios {
		r.p("**%s.** The runs, as their result files record them (keys come from the environment and are never recorded):\n\n```\n", s.Title)
		for _, p := range s.Products {
			r.p("# %s\n", p.Name)
			r.p("authzbench %s\n", shellJoin(p.Load.Config.Args))
			for _, sw := range p.Sweep {
				r.p("authzbench %s\n", shellJoin(sw.Config.Args))
			}
			if p.ColdStart != nil {
				r.p("authzcollect coldstart -url %s -runs %d -- %s\n", shellQuote(p.ColdStart.URL), len(p.ColdStart.Runs), shellJoin(p.ColdStart.Command))
			}
			for _, m := range []*collect.MemoryReport{p.MemoryIdle, p.MemoryLoad} {
				if m != nil {
					r.p("authzcollect memory -cgroup %s -interval %s -duration %s\n", shellQuote(m.Cgroup), m.Interval,
						m.Samples[len(m.Samples)-1].At.Round(time.Second))
				}
			}
		}
		r.p("```\n\n")
	}
	r.p("This file and its charts are written from the results by\n\n```\ngo run ./bench/cmd/authzreport -run %s\n```\n\n", r.manifest)
	r.p("and `-check` fails if they differ from what the results give.\n")
}

func prefixed(p, s string) string {
	if s == "" {
		return ""
	}
	return p + s
}

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:=,@%+-]+$`)

func shellQuote(s string) string {
	if plainArg.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}
