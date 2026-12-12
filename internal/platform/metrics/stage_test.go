package metrics

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStage(t *testing.T) {
	r := New()
	s := r.Stage("mcp.policy")
	if r.Stage("mcp.policy").ok != s.ok {
		t.Fatal("a stage registered twice has two series")
	}
	out := write(t, r)
	// Both outcomes exist before anything is observed.
	for _, want := range []string{
		"# HELP authz_stage_duration_seconds " + StageHelp,
		"# TYPE authz_stage_duration_seconds histogram",
		`authz_stage_duration_seconds_count{stage="mcp.policy",outcome="ok"} 0`,
		`authz_stage_duration_seconds_count{stage="mcp.policy",outcome="error"} 0`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 0`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="30"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition lacks %s:\n%s", want, out)
		}
	}
	s.Observe(3*time.Millisecond, false)
	s.Observe(40*time.Second, true)
	s.Observe(-time.Second, false) // counts as zero
	if s.Start().IsZero() {
		t.Fatal("Start returned the zero time")
	}
	s.Since(time.Now().Add(-time.Second), false) // a second and a little
	if s.Count(false) != 3 || s.Count(true) != 1 {
		t.Fatalf("counts ok %d, error %d; want 3 and 1", s.Count(false), s.Count(true))
	}
	out = write(t, r)
	for _, want := range []string{
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.00001"} 1`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="0.005"} 2`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="1"} 2`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="ok",le="2.5"} 3`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="error",le="30"} 0`,
		`authz_stage_duration_seconds_bucket{stage="mcp.policy",outcome="error",le="+Inf"} 1`,
		`authz_stage_duration_seconds_count{stage="mcp.policy",outcome="error"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition lacks %s:\n%s", want, out)
		}
	}
}

func TestStageNil(t *testing.T) {
	var s *Stage
	s.Observe(time.Second, true)
	s.Since(time.Now(), false)
	if !s.Start().IsZero() {
		t.Fatal("a nil stage read the clock")
	}
	if s.Count(false) != 0 || s.Count(true) != 0 {
		t.Fatal("a nil stage counted")
	}
}

func TestStageNames(t *testing.T) {
	for _, ok := range []string{"a.b", "authn.decide", "mcp.list_tools", "x1.y_2", "authz.check_bulk",
		strings.Repeat("a", 31) + "." + strings.Repeat("b", 32)} {
		if !validStage(ok) {
			t.Errorf("validStage(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a", "a.", ".b", "a..b", "a.b.c", "A.b", "a.B", "1a.b", "a._b", "_a.b",
		"a-b.c", "a.b c", `a.b"`, "a.b\n", "é.b", strings.Repeat("a", 32) + "." + strings.Repeat("b", 32)} {
		if validStage(bad) {
			t.Errorf("validStage(%q) = true", bad)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Stage(%q) did not panic", bad)
				}
			}()
			New().Stage(bad)
		}()
	}
}

// TestStageCap: StageMetric holds StageLimit series, and stages past it
// fold into the overflow series rather than growing the registry.
func TestStageCap(t *testing.T) {
	r := New()
	var last *Stage
	for i := 0; i < StageLimit/2+3; i++ {
		last = r.Stage(fmt.Sprintf("part.stage%d", i))
	}
	last.Observe(time.Millisecond, false)
	out := write(t, r)
	if n := strings.Count(out, "authz_stage_duration_seconds_count{"); n != StageLimit+1 {
		t.Errorf("%d series, want StageLimit (%d) and the overflow one", n, StageLimit)
	}
	for _, want := range []string{
		`authz_stage_duration_seconds_count{overflow="true"} 1`,
		`authz_metrics_overflow_total{metric="authz_stage_duration_seconds"} 6`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition lacks %s", want)
		}
	}
	// A family's own cap, set before, is kept.
	r = New()
	r.LimitFamily(StageMetric, 2)
	r.Stage("a.one")
	r.Stage("a.two")
	if out := write(t, r); !strings.Contains(out, `authz_metrics_overflow_total{metric="authz_stage_duration_seconds"} 2`) {
		t.Errorf("the family's own cap was replaced:\n%s", out)
	}
}

func TestStageBuckets(t *testing.T) {
	if err := checkBounds(StageBuckets); err != nil {
		t.Fatal(err)
	}
	if StageBuckets[0] > 0.00001 || StageBuckets[len(StageBuckets)-1] < 30 {
		t.Fatalf("buckets %v do not span 10µs to 30s", StageBuckets)
	}
}

// TestStageNoAllocs: timing a stage allocates nothing, so it can sit on
// every request's path.
func TestStageNoAllocs(t *testing.T) {
	s := New().Stage("a.b")
	var nilStage *Stage
	if n := testing.AllocsPerRun(1000, func() {
		s.Since(s.Start(), false)
		s.Observe(time.Millisecond, true)
		nilStage.Since(nilStage.Start(), true)
	}); n != 0 {
		t.Fatalf("%v allocations a run", n)
	}
}

func TestStageConcurrent(t *testing.T) {
	r := New()
	const workers, each = 8, 1000
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Go(func() {
			s := r.Stage("a.b")
			for i := 0; i < each; i++ {
				s.Observe(time.Duration(i)*time.Microsecond, i%10 == 0)
			}
		})
	}
	wg.Wait()
	s := r.Stage("a.b")
	if s.Count(false)+s.Count(true) != workers*each || s.Count(true) != workers*each/10 {
		t.Fatalf("counts ok %d, error %d", s.Count(false), s.Count(true))
	}
}

// BenchmarkStage is the cost a stage adds to a request: two clock readings
// and one histogram observation.
func BenchmarkStage(b *testing.B) {
	s := New().Stage("a.b")
	b.ReportAllocs()
	for b.Loop() {
		s.Since(s.Start(), false)
	}
}

// BenchmarkStageOff is the cost of a stage without timing (a nil *Stage).
func BenchmarkStageOff(b *testing.B) {
	var s *Stage
	b.ReportAllocs()
	for b.Loop() {
		s.Since(s.Start(), false)
	}
}
