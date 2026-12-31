package pgo

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/laiwf94/authz/bench/report"
)

// stageMetric is the gateway's histogram family of stage timings
// (internal/platform/metrics.StageMetric).
const stageMetric = "authz_stage_duration_seconds"

// stageHist is one stage's ok series of stageMetric as a scrape read it:
// cumulative bucket counts by upper bound in seconds (+Inf last), the sum
// in seconds and the count.
type stageHist struct {
	bounds []float64 // ascending, the last +Inf
	cum    []uint64
	sum    float64
	count  uint64
}

// stageSnapshot is every stage's ok series at one moment.
type stageSnapshot map[string]*stageHist

// scrapeStages reads the gateway's stage timings from its admin API.
func scrapeStages(ctx context.Context, adminURL string) (stageSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, adminURL+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics: status %d", resp.StatusCode)
	}
	return parseStages(io.LimitReader(resp.Body, 16<<20))
}

// parseStages reads the ok series of stageMetric from a Prometheus text
// exposition. Series with the error outcome are left out: a measured run
// that fails is refused before its stages are read.
func parseStages(r io.Reader) (stageSnapshot, error) {
	out := stageSnapshot{}
	get := func(stage string) *stageHist {
		h := out[stage]
		if h == nil {
			h = &stageHist{}
			out[stage] = h
		}
		return h
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		rest, ok := strings.CutPrefix(line, stageMetric+"_")
		if !ok {
			continue
		}
		kind, rest, ok := strings.Cut(rest, "{")
		if !ok {
			return nil, fmt.Errorf("metrics: %q has no labels", line)
		}
		labelText, value, ok := strings.Cut(rest, "} ")
		if !ok {
			return nil, fmt.Errorf("metrics: %q has no value", line)
		}
		labels, err := parseLabels(labelText)
		if err != nil {
			return nil, fmt.Errorf("metrics: %q: %v", line, err)
		}
		stage := labels["stage"]
		if stage == "" {
			return nil, fmt.Errorf("metrics: %q names no stage", line)
		}
		if labels["outcome"] != "ok" {
			continue
		}
		h := get(stage)
		switch kind {
		case "bucket":
			le, err := strconv.ParseFloat(labels["le"], 64)
			if err != nil {
				return nil, fmt.Errorf("metrics: %q: bound %q", line, labels["le"])
			}
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("metrics: %q: count %q", line, value)
			}
			if k := len(h.bounds); k > 0 && (le <= h.bounds[k-1] || n < h.cum[k-1]) {
				return nil, fmt.Errorf("metrics: %q: buckets out of order", line)
			}
			h.bounds, h.cum = append(h.bounds, le), append(h.cum, n)
		case "sum":
			if h.sum, err = strconv.ParseFloat(value, 64); err != nil || h.sum < 0 {
				return nil, fmt.Errorf("metrics: %q: sum %q", line, value)
			}
		case "count":
			if h.count, err = strconv.ParseUint(value, 10, 64); err != nil {
				return nil, fmt.Errorf("metrics: %q: count %q", line, value)
			}
		default:
			return nil, fmt.Errorf("metrics: %q: unknown series", line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	for name, h := range out {
		k := len(h.bounds)
		if k == 0 || !math.IsInf(h.bounds[k-1], 1) || h.cum[k-1] != h.count {
			return nil, fmt.Errorf("metrics: stage %s: buckets must end at +Inf with the count", name)
		}
	}
	return out, nil
}

// parseLabels reads name="value" pairs separated by commas. Stage names,
// outcomes and bounds hold no quotes or commas, so no escapes are read.
func parseLabels(s string) (map[string]string, error) {
	out := map[string]string{}
	for s != "" {
		name, rest, ok := strings.Cut(s, `="`)
		if !ok {
			return nil, fmt.Errorf("label %q", s)
		}
		value, rest, ok := strings.Cut(rest, `"`)
		if !ok {
			return nil, fmt.Errorf("label %s is not closed", name)
		}
		out[name] = value
		s = strings.TrimPrefix(rest, ",")
	}
	return out, nil
}

// stagesBetween is what each stage recorded between two scrapes: its runs,
// mean, and the p50 and p99 estimated from the buckets by interpolating
// within the bucket the rank falls in. Stages that did not run are left
// out. The result is sorted by stage name.
func stagesBetween(before, after stageSnapshot) ([]report.MCPStage, error) {
	var out []report.MCPStage
	for name, a := range after {
		b := before[name]
		if b == nil {
			b = &stageHist{bounds: a.bounds, cum: make([]uint64, len(a.cum))}
		}
		if !slices.Equal(a.bounds, b.bounds) {
			return nil, fmt.Errorf("stage %s: the buckets changed between scrapes", name)
		}
		if a.count < b.count {
			return nil, fmt.Errorf("stage %s: the count went down between scrapes", name)
		}
		n := a.count - b.count
		if n == 0 {
			continue
		}
		cum := make([]uint64, len(a.cum))
		for i := range a.cum {
			if a.cum[i] < b.cum[i] {
				return nil, fmt.Errorf("stage %s: a bucket went down between scrapes", name)
			}
			cum[i] = a.cum[i] - b.cum[i]
		}
		mean := (a.sum - b.sum) / float64(n)
		out = append(out, report.MCPStage{Name: name, Runs: int64(n), Mean: max(1, int64(math.Round(mean*1e9))),
			P50: quantile(a.bounds, cum, 0.50), P99: quantile(a.bounds, cum, 0.99)})
	}
	slices.SortFunc(out, func(x, y report.MCPStage) int { return strings.Compare(x.Name, y.Name) })
	return out, nil
}

// quantile estimates the q-quantile in ns of runs counted in cumulative
// buckets, as Prometheus's histogram_quantile does: linearly within the
// bucket the rank falls in, from the bucket below's bound (0 for the
// first). A rank in the +Inf bucket gives the highest finite bound, and
// no runs give 0.
func quantile(bounds []float64, cum []uint64, q float64) int64 {
	total := cum[len(cum)-1]
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	i, _ := slices.BinarySearchFunc(cum, rank, func(c uint64, r float64) int {
		if float64(c) < r {
			return -1
		}
		return 1
	})
	if i >= len(bounds) {
		i = len(bounds) - 1
	}
	if math.IsInf(bounds[i], 1) {
		if i == 0 {
			return 0
		}
		return int64(math.Round(bounds[i-1] * 1e9))
	}
	lo, below := 0.0, uint64(0)
	if i > 0 {
		lo, below = bounds[i-1], cum[i-1]
	}
	in := cum[i] - below
	v := bounds[i]
	if in > 0 {
		v = lo + (bounds[i]-lo)*(rank-float64(below))/float64(in)
	}
	return int64(math.Round(v * 1e9))
}
