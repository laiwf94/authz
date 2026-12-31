package pgo

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/report"
)

// exposition is two scrapes of the gateway's metrics in the format
// internal/platform/metrics writes, with other families around the stage
// timings, and error series that must be left out.
const scrape1 = `# HELP authz_stage_duration_seconds Time spent in one stage.
# TYPE authz_stage_duration_seconds histogram
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 10
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.0001"} 10
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="+Inf"} 10
authz_stage_duration_seconds_sum{stage="mcp.policy",outcome="ok"} 0.00005
authz_stage_duration_seconds_count{stage="mcp.policy",outcome="ok"} 10
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="error",le="0.00001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="error",le="0.0001"} 3
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="error",le="+Inf"} 3
authz_stage_duration_seconds_sum{stage="mcp.policy",outcome="error"} 0.0002
authz_stage_duration_seconds_count{stage="mcp.policy",outcome="error"} 3
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="0.00001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="0.0001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="+Inf"} 0
authz_stage_duration_seconds_sum{stage="mcp.approval",outcome="ok"} 0
authz_stage_duration_seconds_count{stage="mcp.approval",outcome="ok"} 0
toolgate_tool_calls_total{upstream="fake",tool="echo",outcome="ok"} 10
`

const scrape2 = `authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 110
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.0001"} 210
authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="+Inf"} 211
authz_stage_duration_seconds_sum{stage="mcp.policy",outcome="ok"} 0.00805
authz_stage_duration_seconds_count{stage="mcp.policy",outcome="ok"} 211
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="0.00001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="0.0001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.approval",outcome="ok",le="+Inf"} 0
authz_stage_duration_seconds_sum{stage="mcp.approval",outcome="ok"} 0
authz_stage_duration_seconds_count{stage="mcp.approval",outcome="ok"} 0
authz_stage_duration_seconds_bucket{stage="mcp.upstream",outcome="ok",le="0.00001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.upstream",outcome="ok",le="0.0001"} 0
authz_stage_duration_seconds_bucket{stage="mcp.upstream",outcome="ok",le="+Inf"} 4
authz_stage_duration_seconds_sum{stage="mcp.upstream",outcome="ok"} 0.004
authz_stage_duration_seconds_count{stage="mcp.upstream",outcome="ok"} 4
`

func TestStagesBetween(t *testing.T) {
	a, err := parseStages(strings.NewReader(scrape1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseStages(strings.NewReader(scrape2))
	if err != nil {
		t.Fatal(err)
	}
	got, err := stagesBetween(a, b)
	if err != nil {
		t.Fatal(err)
	}
	// policy: 201 runs between the scrapes, 100 up to 10 µs, 100 from 10
	// to 100 µs and one above: p50 is the 100.5th run, just past the first
	// bucket; p99 (rank 198.99) is near the top of the second. approval
	// did not run. upstream first appears in the second scrape, and every
	// run is above the highest finite bound.
	want := []report.MCPStage{
		{Name: "mcp.policy", Runs: 201, Mean: 39_801, P50: 10_450, P99: 99_091},
		{Name: "mcp.upstream", Runs: 4, Mean: 1_000_000, P50: 100_000, P99: 100_000},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("stage %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// Scrapes that do not follow each other are refused.
	if _, err := stagesBetween(b, a); err == nil {
		t.Error("a count that went down was accepted")
	}
	c, _ := parseStages(strings.NewReader(strings.ReplaceAll(scrape2, `le="0.0001"`, `le="0.0002"`)))
	if _, err := stagesBetween(a, c); err == nil {
		t.Error("buckets that changed were accepted")
	}
	d, _ := parseStages(strings.NewReader(strings.Replace(scrape2,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 110`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 5`, 1)))
	if _, err := stagesBetween(a, d); err == nil {
		t.Error("a bucket that went down was accepted")
	}
}

func TestQuantile(t *testing.T) {
	inf := []float64{0.001, 0.002, math.Inf(1)}
	for _, c := range []struct {
		cum  []uint64
		q    float64
		want int64
	}{
		{[]uint64{100, 100, 100}, 0.5, 500_000},   // halfway through the first bucket, from 0
		{[]uint64{50, 100, 100}, 0.99, 1_980_000}, // within the second
		{[]uint64{50, 100, 100}, 0.5, 1_000_000},  // exactly at a bound
		{[]uint64{0, 0, 10}, 0.5, 2_000_000},      // all above the highest finite bound
		{[]uint64{0, 10, 10}, 0.01, 1_010_000},    // an empty first bucket
		{[]uint64{10, 10, 10}, 0.999, 999_000},    // near the top of the only bucket used
		{[]uint64{1, 1, 1}, 0.99, 990_000},        // one run
		{[]uint64{0, 0, 0}, 0.5, 0},               // nothing: callers skip it
	} {
		if got := quantile(inf, c.cum, c.q); got != c.want {
			t.Errorf("%v q=%v: %d, want %d", c.cum, c.q, got, c.want)
		}
	}
}

func TestParseStagesErrors(t *testing.T) {
	for name, text := range map[string]string{
		"no labels":     "authz_stage_duration_seconds_count 3\n",
		"no value":      `authz_stage_duration_seconds_count{stage="a.b",outcome="ok"}` + "\n",
		"no stage":      `authz_stage_duration_seconds_count{outcome="ok"} 3` + "\n",
		"bad label":     `authz_stage_duration_seconds_count{stage} 3` + "\n",
		"open label":    `authz_stage_duration_seconds_count{stage="a.b} 3` + "\n",
		"bad bound":     `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="x"} 3` + "\n",
		"bad count":     `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="1"} x` + "\n",
		"bad sum":       `authz_stage_duration_seconds_sum{stage="a.b",outcome="ok"} -1` + "\n",
		"bad total":     `authz_stage_duration_seconds_count{stage="a.b",outcome="ok"} -1` + "\n",
		"unknown":       `authz_stage_duration_seconds_max{stage="a.b",outcome="ok"} 1` + "\n",
		"no +Inf":       `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="1"} 1` + "\n" + `authz_stage_duration_seconds_count{stage="a.b",outcome="ok"} 1` + "\n",
		"count differs": `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="+Inf"} 1` + "\n" + `authz_stage_duration_seconds_count{stage="a.b",outcome="ok"} 2` + "\n",
		"out of order":  `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="2"} 1` + "\n" + `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="1"} 1` + "\n",
		"falling":       `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="1"} 2` + "\n" + `authz_stage_duration_seconds_bucket{stage="a.b",outcome="ok",le="2"} 1` + "\n",
	} {
		if _, err := parseStages(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestScrapeStages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" || r.Header.Get("Authorization") != "Bearer "+adminToken {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Write([]byte(scrape2))
	}))
	defer srv.Close()
	snap, err := scrapeStages(context.Background(), srv.URL)
	if err != nil || snap["mcp.policy"].count != 211 || len(snap) != 3 {
		t.Fatalf("%v %+v", err, snap)
	}
	if _, err := scrapeStages(context.Background(), srv.URL+"/nope"); err == nil {
		t.Fatal("a refused scrape was read")
	}
	srv.Close()
	if _, err := scrapeStages(context.Background(), srv.URL); err == nil {
		t.Fatal("a scrape of a stopped server was read")
	}
}
