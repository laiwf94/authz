package report

import (
	"fmt"
	"math"
	"time"

	"github.com/laiwf94/authz/bench/collect"
	"github.com/laiwf94/authz/bench/hdr"
)

// LoadResult is an authzbench result file, the parts the report reads.
type LoadResult struct {
	Label     string    `json:"label"`
	StartedAt time.Time `json:"started_at"`
	Config    struct {
		Args     []string `json:"args"`
		Rate     float64  `json:"rate_per_s"`
		Warmup   string   `json:"warmup"`
		Duration string   `json:"duration"`
		Workers  int      `json:"workers"`
		Arrival  string   `json:"arrival"`
		Seed     uint64   `json:"seed"`
	} `json:"config"`
	Scheduled int64    `json:"scheduled"`
	Sent      int64    `json:"sent"`
	Unsent    int64    `json:"unsent"`
	MaxLag    int64    `json:"max_lag_ns"`
	Elapsed   int64    `json:"elapsed_ns"`
	Achieved  float64  `json:"achieved_per_s"`
	Ops       []OpLoad `json:"ops"`
	Total     OpLoad   `json:"total"`
	Pass      bool     `json:"pass"`
}

// OpLoad is one operation of a load run.
type OpLoad struct {
	Name       string  `json:"name"`
	Weight     int     `json:"weight"`
	OK         int64   `json:"ok"`
	Errors     int64   `json:"errors"`
	Throughput float64 `json:"throughput_per_s"`
	Latency    Latency `json:"latency"`
	Service    Latency `json:"service"`
}

// Latency is a histogram's headline figures in nanoseconds, with the
// histogram.
type Latency struct {
	P50   int64          `json:"p50_ns"`
	P90   int64          `json:"p90_ns"`
	P99   int64          `json:"p99_ns"`
	P999  int64          `json:"p999_ns"`
	Max   int64          `json:"max_ns"`
	Mean  int64          `json:"mean_ns"`
	Count int64          `json:"count"`
	Hist  *hdr.Histogram `json:"histogram"`
}

func readLoad(path string) (*LoadResult, error) {
	var r LoadResult
	if err := readJSON(path, &r); err != nil {
		return nil, err
	}
	if r.Total.Latency.Hist == nil {
		return nil, fmt.Errorf("%s: no histogram; not an authzbench result", path)
	}
	for _, o := range r.Ops {
		if o.Latency.Hist == nil {
			return nil, fmt.Errorf("%s: operation %s has no histogram", path, o.Name)
		}
	}
	return &r, nil
}

// op is the named operation, or the whole mix for "" and "all".
func (r *LoadResult) op(name string) (*OpLoad, error) {
	if name == "" || name == "all" {
		return &r.Total, nil
	}
	for i := range r.Ops {
		if r.Ops[i].Name == name {
			return &r.Ops[i], nil
		}
	}
	return nil, fmt.Errorf("no operation %s in the run", name)
}

// Kept reports whether the product kept up with the scenario's rate in its
// load run, with errors within authzbench's limit. The latencies of a run
// that did not are not published: the requests it never sent, or sent
// late, are not in them as they would be in production.
func (p *ProductData) Kept() bool { return p.Load.Pass }

// headline is the scenario's operation in the product's load run.
func (s *ScenarioData) headline(p *ProductData) *OpLoad {
	o, _ := p.Load.op(s.Op) // checked by Read
	return o
}

// Throughput is a product's best sweep run: the highest achieved rate of
// a run that passed with the scenario's operation's p99 within the SLO.
type Throughput struct {
	Run     *LoadResult // nil when no sweep run qualified
	PerVCPU float64
	Tried   int
}

func (s *ScenarioData) throughput(p *ProductData) Throughput {
	t := Throughput{Tried: len(p.Sweep)}
	slo := int64(s.SLO * float64(time.Millisecond))
	for _, r := range p.Sweep {
		o, _ := r.op(s.Op)
		if !r.Pass || o.Latency.P99 > slo {
			continue
		}
		if t.Run == nil || r.Achieved > t.Run.Achieved {
			t.Run = r
		}
	}
	if t.Run != nil {
		t.PerVCPU = t.Run.Achieved / p.CPUs
	}
	return t
}

// added is p's latency at quantile q over the baseline's, in
// nanoseconds. It is a difference of quantiles, not the quantile of a
// difference: it is what a caller sees added at that rank.
func (s *ScenarioData) added(p *ProductData, q float64) int64 {
	pick := func(o *OpLoad) int64 {
		if q == 0.5 {
			return o.Latency.P50
		}
		return o.Latency.P99
	}
	return pick(s.headline(p)) - pick(s.headline(s.Baseline))
}

const mb = 1e6

// measure is a target's measured value in its unit and whether it is met.
// A latency target of a product that did not keep up, or one added over a
// baseline that did not, is NaN and not met.
func (d *Data) measure(t Target) (float64, bool, error) {
	s := d.scenario(t.Scenario)
	if s == nil {
		return 0, false, fmt.Errorf("no scenario %s", t.Scenario)
	}
	p := s.product(t.Product)
	if p == nil {
		return 0, false, fmt.Errorf("no product %s in scenario %s", t.Product, t.Scenario)
	}
	ms := func(ns int64) float64 { return float64(ns) / 1e6 }
	var v float64
	switch t.Metric {
	case "p50", "p99":
		if !p.Kept() {
			return math.NaN(), false, nil
		}
		v = ms(s.headline(p).Latency.P99)
		if t.Metric == "p50" {
			v = ms(s.headline(p).Latency.P50)
		}
	case "added_p50", "added_p99":
		if s.Baseline == nil || s.Baseline == p {
			return 0, false, fmt.Errorf("%s needs a baseline other than the product in scenario %s", t.Metric, t.Scenario)
		}
		if !p.Kept() || !s.Baseline.Kept() {
			return math.NaN(), false, nil
		}
		q := 0.99
		if t.Metric == "added_p50" {
			q = 0.5
		}
		v = ms(s.added(p, q))
	case "throughput_per_vcpu":
		th := s.throughput(p)
		if th.Run == nil {
			return 0, false, fmt.Errorf("no sweep run of %s qualified", p.Name)
		}
		v = th.PerVCPU
	case "memory_idle", "memory_load":
		m := p.MemoryIdle
		if t.Metric == "memory_load" {
			m = p.MemoryLoad
		}
		if m == nil {
			return 0, false, fmt.Errorf("%s has no %s file", p.Name, t.Metric)
		}
		v = memoryValue(m, t.Metric == "memory_load") / mb
	case "cold_start":
		if p.ColdStart == nil {
			return 0, false, fmt.Errorf("%s has no cold start file", p.Name)
		}
		v = float64(p.ColdStart.Median) / 1e6
	case "image":
		if p.Image == nil {
			return 0, false, fmt.Errorf("%s has no image", p.Name)
		}
		v = float64(p.Image.CompressedBytes) / mb
	}
	if t.Max > 0 {
		return v, v <= t.Max, nil
	}
	return v, v >= t.Min, nil
}

// memoryValue is what the report publishes of a memory run: the median of
// memory.current with no load, the largest under load.
func memoryValue(m *collect.MemoryReport, load bool) float64 {
	if load {
		return float64(m.Current.Max)
	}
	return float64(m.Current.Median)
}

// percentiles are the ranks the percentile chart plots: 1 - 10^(-k/10)
// for k from 0 to 40, 0% to 99.99%, as far as count supports.
func percentiles(count int64) []float64 {
	var qs []float64
	for k := 0; k <= 40; k++ {
		q := 1 - math.Pow(10, -float64(k)/10)
		if k > 0 && (1-q)*float64(count) < 1 {
			break
		}
		qs = append(qs, q)
	}
	return qs
}
