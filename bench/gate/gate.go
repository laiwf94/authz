// Package gate is the benchmark regression gate (#86). It measures a list
// of authz numbers, the metrics of bench/thresholds.json, on two source
// trees in turn on one machine (the base a change starts from and the head
// it ends at) and fails when the head is significantly slower or larger
// than the base by more than the metric's noise band.
//
// Each metric is either a Go benchmark's ns/op, B/op or allocs/op, read
// from the package's compiled test binary, or a latency quantile of an
// open-loop authzbench run against `authz serve` built from the tree.
//
// The noise bands come from a baseline: the same tree measured Runs times
// (20 in thresholds.json) on the runner class the gate runs on. Each
// metric's spread is its robust coefficient of variation (CV), 1.4826
// times the median absolute deviation over the median, an estimate of one
// run's relative standard deviation that one wild run does not move. The
// gate compares medians, not single runs: the median of n runs varies by
// about 1.2533 CV / sqrt(n), so the difference of a base median over n1
// runs and a head median over n2 runs varies by
//
//	sigma = 1.2533 * CV * sqrt(1/n1 + 1/n2)
//
// and a metric's band is K sigma, never less than its floor. A head is a
// regression on a metric when both hold:
//
//   - its median is over the base's median times one plus the band, plus
//     the metric's slack (an absolute amount, for allocations that move by
//     whole numbers), and
//   - a one-sided Mann-Whitney U test over the two sides' runs finds the
//     head larger at significance Alpha.
//
// The first keeps a real but negligible change from failing; the second
// keeps one slow run on a busy runner from failing. Base and head runs
// alternate (base, head, head, base, ...), so drift in the machine falls
// on both. A metric may also carry an absolute limit, held against the
// head alone: the median for times, every run for allocations and bytes.
//
// Metrics of source "disk" are limits only. They measure the store on
// disk at a dataset size (10m, 100m) with bench/cmd/authzdisk: check
// latency, resident memory and size on disk after a restart. A load at
// that scale takes too long to repeat for every round of a comparison, so
// Limits runs it once on one tree and holds each number to its limit;
// Compare, Measure and Evaluate leave these metrics out.
package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
)

// File is bench/thresholds.json.
type File struct {
	Note     string   `json:"note,omitempty"`
	Settings Settings `json:"settings"`
	// Recorded says where the baseline was measured; empty until the
	// first baseline run.
	Recorded *Recorded `json:"recorded,omitempty"`
	Metrics  []*Metric `json:"metrics"`
}

// Settings are the gate's statistics and the run lengths.
type Settings struct {
	// Runs is how many times a baseline measures the tree (20).
	Runs int `json:"baseline_runs"`
	// Rounds is how many times a comparison measures each tree (10).
	Rounds int `json:"compare_rounds"`
	// K multiplies a metric's robust coefficient of variation into its band.
	K float64 `json:"band_k"`
	// Alpha is the one-sided Mann-Whitney U test's significance level.
	Alpha float64 `json:"alpha"`
	// BenchTime is go test's -test.benchtime for one run of a benchmark.
	BenchTime string `json:"benchtime"`
	// Serve configures the serve source's run.
	Serve ServeSettings `json:"serve"`
	// Disk configures the disk source's run at each dataset size.
	Disk map[string]DiskSettings `json:"disk,omitempty"`
}

// DiskSettings is the authzdisk run for metrics of source "disk" at one
// dataset size: the dataset loaded into a disk store, which a new process
// opens and asks Checks checks of (after Warmup) on Workers goroutines,
// documents and users drawn Zipf, with serve's check cache.
type DiskSettings struct {
	Checks  int     `json:"checks"`
	Warmup  int     `json:"warmup"`
	Workers int     `json:"workers"`
	Zipf    float64 `json:"zipf,omitempty"`
	Cache   int     `json:"cache"`
}

// ServeSettings is the authzbench run for metrics of source "serve": a
// seeded dataset of Size loaded into an in-memory `authz serve`, then an
// open-loop Mix at Rate.
type ServeSettings struct {
	Size     string `json:"size"`
	Mix      string `json:"mix"`
	Rate     int    `json:"rate"`
	Workers  int    `json:"workers"`
	Warmup   string `json:"warmup"`
	Duration string `json:"duration"`
	Zipf     string `json:"zipf,omitempty"`
}

// Recorded is the provenance of the baseline.
type Recorded struct {
	Command string `json:"command"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	Runner  Runner `json:"runner"`
}

// Runner is the class of machine a baseline was measured on.
type Runner struct {
	Label  string `json:"label,omitempty"`
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
	CPUs   int    `json:"cpus"`
	CPU    string `json:"cpu"`
	Go     string `json:"go"`
}

// Same reports whether two runners are the same class: the same OS,
// architecture, CPU count and CPU model. The label and Go version are
// not part of the class.
func (r Runner) Same(o Runner) bool {
	return r.GOOS == o.GOOS && r.GOARCH == o.GOARCH && r.CPUs == o.CPUs && r.CPU == o.CPU
}

func (r Runner) String() string {
	s := fmt.Sprintf("%s/%s, %d CPUs, %s", r.GOOS, r.GOARCH, r.CPUs, r.CPU)
	if r.Label != "" {
		s = r.Label + ": " + s
	}
	return s
}

// Metric is one gated number.
type Metric struct {
	// Name is unique in the file and says what is measured, for example
	// "check/engine ns/op".
	Name string `json:"name"`
	// Source is "go", "serve" or "disk".
	Source string `json:"source"`
	// Package is a Go source's package directory, relative to the tree
	// ("internal/authz/engine").
	Package string `json:"package,omitempty"`
	// Bench is a Go source's benchmark as go test prints it, without the
	// GOMAXPROCS suffix ("BenchmarkInProcessCheck/engine").
	Bench string `json:"bench,omitempty"`
	// Op is a serve source's operation ("check").
	Op string `json:"op,omitempty"`
	// Size is a disk source's dataset size, a key of settings.disk.
	Size string `json:"size,omitempty"`
	// Stat is "ns/op", "B/op" or "allocs/op" for Go, "p50" or "p99" for
	// serve (nanoseconds, corrected for coordinated omission), and for
	// disk one of DiskStats.
	Stat string `json:"stat"`
	// Floor is the smallest relative band (0.05 is 5%).
	Floor float64 `json:"floor,omitempty"`
	// Slack is added to the threshold in the metric's own unit.
	Slack float64 `json:"slack,omitempty"`
	// Limit, when set, is an absolute bound on the head.
	Limit *float64 `json:"limit,omitempty"`
	// Baseline is filled in by a baseline run.
	Baseline *Baseline `json:"baseline,omitempty"`
}

// Baseline is a metric's runs on the recorded runner and the band
// derived from them.
type Baseline struct {
	Samples  []float64 `json:"samples"`
	Median   float64   `json:"median"`
	MAD      float64   `json:"mad"`
	RobustCV float64   `json:"robust_cv"`
	// Band is the relative band for a comparison of compare_rounds runs
	// on each side, recorded for reading; the gate derives it again from
	// RobustCV for the runs it actually compares.
	Band float64 `json:"band"`
}

// DiskStats are the stats a disk metric can hold to a limit: check
// latency quantiles in nanoseconds, the time to open the store in
// nanoseconds, the serving process's resident memory (VmRSS after the
// checks, VmHWM over its life) and the store's size on disk in bytes.
var DiskStats = []string{"p50", "p90", "p99", "p999", "open", "rss", "peak_rss", "disk_bytes"}

// Gated reports whether a metric takes part in baselines and comparisons:
// every source but disk, whose metrics are limits only.
func (m *Metric) Gated() bool { return m.Source != "disk" }

// Load reads and validates a thresholds file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates a thresholds file.
func Parse(b []byte) (*File, error) {
	var f File
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("thresholds: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("thresholds: %w", err)
	}
	return &f, nil
}

// Validate checks the settings and every metric.
func (f *File) Validate() error {
	s := f.Settings
	switch {
	case s.Runs < 5:
		return errors.New("baseline_runs must be at least 5")
	case s.Rounds < 5:
		return errors.New("compare_rounds must be at least 5")
	case s.K <= 0:
		return errors.New("band_k must be positive")
	case s.Alpha <= 0 || s.Alpha >= 0.5:
		return errors.New("alpha must be in (0, 0.5)")
	case s.BenchTime == "":
		return errors.New("benchtime is required")
	}
	if len(f.Metrics) == 0 {
		return errors.New("no metrics")
	}
	seen := map[string]bool{}
	serve := false
	for _, m := range f.Metrics {
		if m.Name == "" {
			return errors.New("a metric has no name")
		}
		if seen[m.Name] {
			return fmt.Errorf("metric %q appears twice", m.Name)
		}
		seen[m.Name] = true
		if m.Source != "disk" && m.Size != "" {
			return fmt.Errorf("metric %q: only a disk metric has a size", m.Name)
		}
		switch m.Source {
		case "go":
			if m.Package == "" || !strings.HasPrefix(m.Bench, "Benchmark") || m.Op != "" {
				return fmt.Errorf("metric %q: a go metric needs package and bench, and no op", m.Name)
			}
			if !slices.Contains([]string{"ns/op", "B/op", "allocs/op"}, m.Stat) {
				return fmt.Errorf("metric %q: go stat must be ns/op, B/op or allocs/op", m.Name)
			}
		case "serve":
			serve = true
			if m.Op == "" || m.Package != "" || m.Bench != "" {
				return fmt.Errorf("metric %q: a serve metric needs op, and no package or bench", m.Name)
			}
			if !slices.Contains([]string{"p50", "p90", "p99", "p999", "mean"}, m.Stat) {
				return fmt.Errorf("metric %q: serve stat must be p50, p90, p99, p999 or mean", m.Name)
			}
		case "disk":
			if m.Package != "" || m.Bench != "" || m.Op != "" {
				return fmt.Errorf("metric %q: a disk metric has a size, and no package, bench or op", m.Name)
			}
			if _, ok := f.Settings.Disk[m.Size]; !ok {
				return fmt.Errorf("metric %q: size %q has no settings.disk entry", m.Name, m.Size)
			}
			if !slices.Contains(DiskStats, m.Stat) {
				return fmt.Errorf("metric %q: disk stat must be one of %s", m.Name, strings.Join(DiskStats, ", "))
			}
			if m.Limit == nil || *m.Limit <= 0 {
				return fmt.Errorf("metric %q: a disk metric is a limit only and needs a positive limit", m.Name)
			}
			if m.Floor != 0 || m.Slack != 0 || m.Baseline != nil {
				return fmt.Errorf("metric %q: a disk metric is not compared, so it has no floor, slack or baseline", m.Name)
			}
		default:
			return fmt.Errorf("metric %q: unknown source %q", m.Name, m.Source)
		}
		if m.Floor < 0 || m.Slack < 0 || (m.Limit != nil && *m.Limit < 0) {
			return fmt.Errorf("metric %q: floor, slack and limit cannot be negative", m.Name)
		}
		if m.Gated() && m.Floor == 0 && m.Slack == 0 {
			return fmt.Errorf("metric %q: needs a floor or a slack, or any measurable change fails", m.Name)
		}
		if b := m.Baseline; b != nil && len(b.Samples) == 0 {
			return fmt.Errorf("metric %q: baseline without samples", m.Name)
		}
	}
	if serve {
		v := f.Settings.Serve
		if v.Size == "" || v.Mix == "" || v.Rate <= 0 || v.Workers <= 0 || v.Duration == "" {
			return errors.New("serve metrics need settings.serve size, mix, rate, workers and duration")
		}
	}
	for size, d := range f.Settings.Disk {
		if size == "" || d.Checks <= 0 || d.Warmup < 0 || d.Workers < 0 || d.Cache < 0 || (d.Zipf != 0 && d.Zipf <= 1) {
			return fmt.Errorf("settings.disk %q: needs a size, positive checks, no negative warmup, workers or cache, and zipf above 1 or none", size)
		}
	}
	return nil
}

// Save writes the file with two-space indentation and a final newline.
func (f *File) Save(path string) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Samples holds each metric's runs by metric name.
type Samples map[string][]float64

// SetBaseline derives every metric's baseline and band from runs of one
// tree. A metric without runs is an error: the baseline must cover every
// gated number.
func (f *File) SetBaseline(s Samples, rec Recorded) error {
	for _, m := range f.Metrics {
		if !m.Gated() {
			continue
		}
		xs := s[m.Name]
		if len(xs) == 0 {
			return fmt.Errorf("metric %q: no runs", m.Name)
		}
		med := Median(xs)
		mad := MAD(xs)
		cv := 0.0
		if med > 0 {
			cv = 1.4826 * mad / med
		}
		m.Baseline = &Baseline{Samples: slices.Clone(xs), Median: med, MAD: mad, RobustCV: round(cv, 4)}
		m.Baseline.Band = round(f.band(m, f.Settings.Rounds, f.Settings.Rounds), 4)
	}
	f.Recorded = &rec
	return nil
}

// band is the metric's relative band for medians over n1 and n2 runs:
// K times the noise in their difference the baseline's spread predicts,
// at least the floor. Without a baseline it is the floor.
func (f *File) band(m *Metric, n1, n2 int) float64 {
	if m.Baseline == nil || n1 == 0 || n2 == 0 {
		return m.Floor
	}
	sigma := 1.2533 * m.Baseline.RobustCV * math.Sqrt(1/float64(n1)+1/float64(n2))
	return max(m.Floor, f.Settings.K*sigma)
}

func round(x float64, digits int) float64 {
	p := math.Pow(10, float64(digits))
	return math.Round(x*p) / p
}

// Median of xs; xs is not changed. Zero for none.
func Median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// MAD is the median absolute deviation from the median.
func MAD(xs []float64) float64 {
	med := Median(xs)
	d := make([]float64, len(xs))
	for i, x := range xs {
		d[i] = math.Abs(x - med)
	}
	return Median(d)
}

// MannWhitneyGreater is the one-sided p-value of the Mann-Whitney U test
// that values in b tend to be larger than values in a, with midranks for
// ties, the tie-corrected variance and a continuity correction in the
// normal approximation. Equal samples give 1.
func MannWhitneyGreater(a, b []float64) float64 {
	n1, n2 := float64(len(a)), float64(len(b))
	if n1 == 0 || n2 == 0 {
		return 1
	}
	type v struct {
		x float64
		b bool
	}
	all := make([]v, 0, len(a)+len(b))
	for _, x := range a {
		all = append(all, v{x, false})
	}
	for _, x := range b {
		all = append(all, v{x, true})
	}
	slices.SortFunc(all, func(p, q v) int {
		switch {
		case p.x < q.x:
			return -1
		case p.x > q.x:
			return 1
		}
		return 0
	})
	n := n1 + n2
	var rb, ties float64
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].x == all[i].x {
			j++
		}
		rank := float64(i+j+1) / 2 // midrank of positions i+1..j
		t := float64(j - i)
		ties += t*t*t - t
		for k := i; k < j; k++ {
			if all[k].b {
				rb += rank
			}
		}
		i = j
	}
	u := rb - n2*(n2+1)/2 // U of b: pairs where b is larger, ties half
	mean := n1 * n2 / 2
	variance := n1 * n2 / 12 * ((n + 1) - ties/(n*(n-1)))
	if variance <= 0 {
		return 1
	}
	z := (u - mean - 0.5) / math.Sqrt(variance)
	return 0.5 * math.Erfc(z/math.Sqrt2)
}

// Verdict is one metric's outcome.
type Verdict string

// Verdicts.
const (
	Pass       Verdict = "pass"
	Regression Verdict = "regression"
	OverLimit  Verdict = "over_limit"
	Missing    Verdict = "missing" // the head did not produce it
	New        Verdict = "new"     // the base did not produce it; limits still apply
	Improved   Verdict = "improved"
)

// Result is one metric compared.
type Result struct {
	Name       string    `json:"name"`
	Stat       string    `json:"stat"`
	Verdict    Verdict   `json:"verdict"`
	Base       []float64 `json:"base,omitempty"`
	Head       []float64 `json:"head,omitempty"`
	BaseMedian float64   `json:"base_median"`
	HeadMedian float64   `json:"head_median"`
	// Change is head over base median, minus one.
	Change    float64  `json:"change"`
	Band      float64  `json:"band"`
	Threshold float64  `json:"threshold"`
	P         float64  `json:"p"`
	Limit     *float64 `json:"limit,omitempty"`
	Detail    string   `json:"detail,omitempty"`
}

// Failed reports whether the verdict fails the gate.
func (r Result) Failed() bool {
	return r.Verdict == Regression || r.Verdict == OverLimit || r.Verdict == Missing
}

// Evaluate compares the head's runs of every gated metric with the base's.
func (f *File) Evaluate(base, head Samples) []Result {
	var out []Result
	for _, m := range f.Metrics {
		if m.Gated() {
			out = append(out, f.evaluate(m, base[m.Name], head[m.Name]))
		}
	}
	return out
}

// EvaluateLimits holds one run's values of the disk metrics of size to
// their limits.
func (f *File) EvaluateLimits(size string, got map[string]float64) []Result {
	var out []Result
	for _, m := range f.Metrics {
		if m.Source != "disk" || m.Size != size {
			continue
		}
		r := Result{Name: m.Name, Stat: m.Stat, Limit: m.Limit, P: 1, Verdict: Pass}
		v, ok := got[m.Stat]
		switch {
		case !ok:
			r.Verdict = Missing
			r.Detail = "the run did not report " + m.Stat
		case v > *m.Limit:
			r.Head, r.HeadMedian = []float64{v}, v
			r.Verdict = OverLimit
			r.Detail = fmt.Sprintf("%s %s over the limit of %s", num(v), m.Stat, num(*m.Limit))
		default:
			r.Head, r.HeadMedian = []float64{v}, v
		}
		out = append(out, r)
	}
	return out
}

func (f *File) evaluate(m *Metric, base, head []float64) Result {
	r := Result{Name: m.Name, Stat: m.Stat, Base: base, Head: head, Band: f.band(m, len(base), len(head)), Limit: m.Limit,
		BaseMedian: Median(base), HeadMedian: Median(head), P: 1}
	if len(head) == 0 {
		r.Verdict = Missing
		r.Detail = "the head did not produce this metric; a gated benchmark cannot be removed without editing bench/thresholds.json"
		return r
	}
	if m.Limit != nil {
		v, what := r.HeadMedian, "median"
		if m.Stat == "allocs/op" || m.Stat == "B/op" {
			v, what = slices.Max(head), "worst run"
		}
		if v > *m.Limit {
			r.Verdict = OverLimit
			r.Detail = fmt.Sprintf("%s %s %s over the limit of %s", what, num(v), m.Stat, num(*m.Limit))
			return r
		}
	}
	if len(base) == 0 {
		r.Verdict = New
		r.Detail = "the base did not produce this metric"
		return r
	}
	if r.BaseMedian > 0 {
		r.Change = r.HeadMedian/r.BaseMedian - 1
	} else if r.HeadMedian > 0 {
		r.Change = math.Inf(1)
	}
	r.Threshold = r.BaseMedian*(1+r.Band) + m.Slack
	r.P = MannWhitneyGreater(base, head)
	switch {
	case r.HeadMedian > r.Threshold && r.P < f.Settings.Alpha:
		r.Verdict = Regression
		r.Detail = fmt.Sprintf("median %s %s against %s (%+.1f%%), threshold %s, p %.2g",
			num(r.HeadMedian), m.Stat, num(r.BaseMedian), 100*r.Change, num(r.Threshold), r.P)
	case r.HeadMedian < r.BaseMedian*(1-r.Band)-m.Slack && MannWhitneyGreater(head, base) < f.Settings.Alpha:
		r.Verdict = Improved
		r.Detail = fmt.Sprintf("median %s %s against %s (%+.1f%%); record a new baseline to hold it",
			num(r.HeadMedian), m.Stat, num(r.BaseMedian), 100*r.Change)
	default:
		r.Verdict = Pass
	}
	return r
}

func num(x float64) string {
	switch {
	case math.IsInf(x, 0):
		return fmt.Sprint(x)
	case x == math.Trunc(x) && math.Abs(x) < 1e15:
		return fmt.Sprintf("%.0f", x)
	case math.Abs(x) >= 100:
		return fmt.Sprintf("%.0f", x)
	}
	return fmt.Sprintf("%.3g", x)
}
