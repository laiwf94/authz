package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/report"
)

const fixtures = "../report/testdata/run"

// fake is an Executor that records every command and writes, for each
// authzbench and authzcollect command, a result file copied from the
// report's example run, so the report can be rendered from them.
type fake struct {
	t  *testing.T
	mu sync.Mutex
	// cmds are the commands run, in order, as quoted lines with the
	// added environment first.
	cmds []string
	// failRate makes authzbench at this rate or above write a result
	// that did not pass and exit 1.
	failRate float64
	// slow makes the authzbench runs whose -label holds it write a result
	// that did not pass and exit 1, as a product that does not keep up.
	slow string
	// exit makes a command whose line contains the key exit with the
	// value; err makes it fail to start.
	exit map[string]int
	err  map[string]error
	out  map[string]string // Output by first argument
}

func (f *fake) record(c Cmd) string {
	line := quoteArgs(append(slices.Clone(c.Env), c.Args...))
	f.mu.Lock()
	f.cmds = append(f.cmds, line)
	f.mu.Unlock()
	return line
}

func (f *fake) Run(ctx context.Context, c Cmd) (int, error) {
	line := f.record(c)
	for k, err := range f.err {
		if strings.Contains(line, k) {
			return 0, err
		}
	}
	for k, code := range f.exit {
		if strings.Contains(line, k) {
			return code, nil
		}
	}
	return f.result(c)
}

func (f *fake) result(c Cmd) (int, error) {
	tool := filepath.Base(c.Args[0])
	arg := func(name string) string {
		if i := slices.Index(c.Args, name); i >= 0 && i+1 < len(c.Args) {
			return c.Args[i+1]
		}
		return ""
	}
	switch {
	case tool == "authzbench":
		src := "check/authz.json"
		if slices.Contains(c.Args, "mcp_call=1") {
			src = "mcp/fake.json"
		}
		// A run of one other operation reports it under its own name.
		var op func(map[string]any)
		for _, name := range []string{"forward_auth", "oidc_login"} {
			if slices.Contains(c.Args, name+"=1") {
				op = func(m map[string]any) {
					ops := m["ops"].([]any)
					ops[0].(map[string]any)["name"] = name
					m["ops"] = ops[:1]
				}
			}
		}
		rate, _ := strconv.ParseFloat(arg("-rate"), 64)
		if (f.failRate > 0 && rate >= f.failRate) || (f.slow != "" && strings.Contains(arg("-label"), f.slow)) {
			f.copy(src, arg("-out"), func(m map[string]any) {
				if op != nil {
					op(m)
				}
				m["pass"] = false
			})
			return 1, nil
		}
		f.copy(src, arg("-out"), op)
	case tool == "authzcollect" && c.Args[1] == "memory":
		f.copy("check/authz-idle.json", arg("-o"), nil)
	case tool == "authzcollect" && c.Args[1] == "coldstart":
		f.copy("check/authz-cold.json", arg("-o"), nil)
	case tool == "authzcollect" && c.Args[1] == "image":
		var sizes []map[string]any
		for _, ref := range c.Args[4:] {
			sizes = append(sizes, map[string]any{"reference": ref, "manifest_digest": "sha256:aa11",
				"media_type": "application/vnd.oci.image.manifest.v1+json", "platform": "linux/amd64",
				"config_bytes": 1200, "layer_bytes": []int64{5680000}, "compressed_bytes": 5681200})
		}
		f.write(arg("-o"), sizes)
	}
	return 0, nil
}

func (f *fake) copy(src, dst string, edit func(map[string]any)) {
	b, err := os.ReadFile(filepath.Join(fixtures, src))
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		f.t.Fatal(err)
	}
	if edit != nil {
		edit(m)
	}
	f.write(dst, m)
}

func (f *fake) write(path string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

type fakeProc struct {
	code int
	err  error
}

func (p fakeProc) Wait() (int, error) { return p.code, p.err }

func (f *fake) Start(ctx context.Context, c Cmd) (Proc, error) {
	code, err := f.Run(ctx, c)
	return fakeProc{code: code}, err
}

func (f *fake) Output(ctx context.Context, c Cmd) ([]byte, error) {
	f.record(c)
	if v, ok := f.out[c.Args[0]]; ok {
		return []byte(v), nil
	}
	return nil, fmt.Errorf("%s: not faked", c.Args[0])
}

// index is the position of the first command containing s, or -1.
func (f *fake) index(s string) int {
	return slices.IndexFunc(f.cmds, func(c string) bool { return strings.Contains(c, s) })
}

func (f *fake) count(s string) int {
	n := 0
	for _, c := range f.cmds {
		if strings.Contains(c, s) {
			n++
		}
	}
	return n
}

// testPlan is a plan of two scenarios, the second with a baseline.
func testPlan(readyURL string) *Plan {
	return &Plan{
		Title:    "test run",
		Dataset:  PlanDataset{Size: "100k", Seed: 1},
		Limits:   PlanLimits{CPUs: 2, Memory: "4g"},
		Defaults: PlanMeasurements{Warmup: "1s", Duration: "5s", SweepDuration: "3s", Idle: "2s", ColdRuns: 3},
		Setup: []Step{
			{Run: []string{"setup-products"}, Env: map[string]string{"SIZE": "${SIZE}", "KEEP": "1"}},
			{Run: []string{"docker", "push", "localhost:5000/authz:bench"}},
		},
		Teardown: []Step{{Run: []string{"teardown-products"}}},
		Images:   []string{"localhost:5000/authz:bench", "example/other:v1@sha256:00"},
		Scenarios: []PlanScenario{
			{
				Key: "check", Title: "Checks", About: "checks", Op: "check", SLO: 10, Rate: 500,
				Sweep: []float64{1000, 2000, 4000, 8000},
				Bench: []string{"${KEYSPACE}", "-mix", "check=90,bulk_check=10"},
				Products: []PlanProduct{
					{Key: "authz", Name: "authz", Version: "${COMMIT}", Image: "localhost:5000/authz:bench",
						Container: "c-authz", Bench: []string{"-api", "http://a"}, Env: map[string]string{"AUTHZBENCH_API_KEY": "k"},
						ColdStart: &PlanColdStart{URL: "http://a/readyz", Command: []string{"start-authz"},
							Before: []Step{{Run: []string{"stop-authz"}}},
							After:  []Step{{Run: []string{"restart-authz"}, Wait: readyURL}}}},
					{Key: "other", Name: "Other", Version: "v1", Image: "example/other:v1@sha256:00",
						Bench: []string{"-target", "other"}},
				},
			},
			{
				Key: "mcp", Title: "MCP", Op: "mcp_call", Baseline: "upstream", Rate: 200,
				PlanMeasurements: PlanMeasurements{Duration: "7s"},
				Bench:            []string{"-mix", "mcp_call=1"},
				Products: []PlanProduct{
					{Key: "fake", Name: "upstream", Version: "${COMMIT}", Bench: []string{"-mcp-url", "http://f"}},
					{Key: "authz", Name: "authz", Version: "${COMMIT}", Image: "localhost:5000/authz:bench",
						Container: "c-mcp", Bench: []string{"-mcp-url", "http://m"}},
				},
			},
		},
		Targets: []report.Target{
			{Name: "check p99", Scenario: "check", Product: "authz", Metric: "p99", Max: 5},
			{Name: "added p99", Scenario: "mcp", Product: "authz", Metric: "added_p99", Max: 1},
		},
	}
}

func ready(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func newPublisher(t *testing.T, plan *Plan, x Executor) *Publisher {
	dir := t.TempDir()
	return &Publisher{
		Plan: plan, Exec: x, Log: &strings.Builder{},
		Results: filepath.Join(dir, "results"), Report: filepath.Join(dir, "BENCHMARKS.md"),
		Charts: filepath.Join(dir, "results", "charts"), Tools: filepath.Join(dir, "tools"),
		Hardware: report.Hardware{Machine: "test", CPU: "cpu", VCPUs: 4, Memory: "16 GB", OS: "os", Kernel: "k",
			Docker: "29", Cgroup: "v2", Go: "go1.27.4"},
		Commit: "abc123", Date: "2026-12-01",
	}
}

func TestRun(t *testing.T) {
	x := &fake{t: t, failRate: 4000}
	p := newPublisher(t, testPlan(ready(t)), x)
	// A stale file from an earlier run is removed.
	if err := os.MkdirAll(filepath.Join(p.Results, "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v\n%s", err, strings.Join(x.cmds, "\n"))
	}
	if _, err := os.Stat(filepath.Join(p.Results, "old")); !os.IsNotExist(err) {
		t.Errorf("the previous run's files were left: %v", err)
	}

	var run report.Run
	b, err := os.ReadFile(filepath.Join(p.Results, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &run); err != nil {
		t.Fatal(err)
	}
	if run.Commit != "abc123" || run.Date != "2026-12-01" || run.Limits.Memory != "4 GB" || run.Limits.CPUs != 2 ||
		run.Dataset.Relationships != 99997 || run.Dataset.Users != 2346 || run.Images != "images.json" || len(run.Targets) != 2 {
		t.Errorf("run.json: %+v", run)
	}
	if want := []string{"KEEP=1 SIZE=100k setup-products", "docker push localhost:5000/authz:bench"}; !slices.Equal(run.Setup, want) {
		t.Errorf("setup = %q, want %q", run.Setup, want)
	}
	check := run.Scenarios[0].Products[0]
	if check.Version != "abc123" || check.Load != "check/authz.json" || check.MemoryIdle != "check/authz-idle.json" ||
		check.MemoryLoad != "check/authz-load.json" || check.ColdStart != "check/authz-cold.json" {
		t.Errorf("authz in check: %+v", check)
	}
	// The sweep stops at the first run that fails: 4000 is kept, 8000
	// never runs.
	if want := []string{"check/authz-1000.json", "check/authz-2000.json", "check/authz-4000.json"}; !slices.Equal(check.Sweep, want) {
		t.Errorf("sweep = %q, want %q", check.Sweep, want)
	}
	if x.count("-rate 8000") != 0 {
		t.Error("the sweep went on after a failed run")
	}
	other := run.Scenarios[0].Products[1]
	if other.MemoryIdle != "" || other.MemoryLoad != "" || other.ColdStart != "" {
		t.Errorf("a product with no container or cold start got files: %+v", other)
	}
	if run.Scenarios[1].Baseline != "upstream" || len(run.Scenarios[1].Products[0].Sweep) != 0 {
		t.Errorf("mcp scenario: %+v", run.Scenarios[1])
	}

	// The commands, in order: tools, setup, measurements, images,
	// teardown.
	order := []string{"go build -o", "KEEP=1 SIZE=100k setup-products", "authzcollect memory -container c-authz -interval 100ms -duration 2s",
		"authzcollect memory -container c-authz -interval 100ms -duration 6s", "AUTHZBENCH_API_KEY=k", "stop-authz",
		"authzcollect coldstart -url http://a/readyz -runs 3", "restart-authz", "-target other", "-mcp-url http://f",
		"authzcollect image", "teardown-products"}
	last := -1
	for _, s := range order {
		i := x.index(s)
		if i <= last {
			t.Errorf("%q at %d, want after %d:\n%s", s, i, last, strings.Join(x.cmds, "\n"))
		}
		last = i
	}
	load := x.cmds[x.index("AUTHZBENCH_API_KEY=k")]
	for _, want := range []string{"-resource-type doc -resource-prefix d -resources 23466", "-mix check=90,bulk_check=10 -api http://a",
		"-rate 500 -warmup 1s -duration 5s -label check-authz-500"} {
		if !strings.Contains(load, want) {
			t.Errorf("load command %q lacks %q", load, want)
		}
	}
	if x.index("BENCH_CPUS=2 BENCH_MEMORY=4g KEEP=1") < 0 || x.index("BENCH_CPUS=2 BENCH_MEMORY=4g start-authz") > 0 {
		t.Errorf("limits are not passed to the setup steps:\n%s", strings.Join(x.cmds, "\n"))
	}
	if i := x.index("-label mcp-authz-200"); i < 0 || !strings.Contains(x.cmds[i], "-duration 7s") {
		t.Error("the scenario's own duration was not used")
	}
	if img := x.cmds[x.index("authzcollect image")]; !strings.HasSuffix(img, "localhost:5000/authz:bench example/other:v1@sha256:00") {
		t.Errorf("image command %q", img)
	}

	md, err := os.ReadFile(p.Report)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"test run.", "check p99", "upstream"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("BENCHMARKS.md lacks %q", want)
		}
	}
	charts, _ := os.ReadDir(p.Charts)
	if len(charts) == 0 {
		t.Error("no charts written")
	}
}

func TestRunOnly(t *testing.T) {
	x := &fake{t: t}
	p := newPublisher(t, testPlan(ready(t)), x)
	p.Only = []string{"mcp"}
	p.Keep = true
	if err := p.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var run report.Run
	b, _ := os.ReadFile(filepath.Join(p.Results, "run.json"))
	if err := json.Unmarshal(b, &run); err != nil {
		t.Fatal(err)
	}
	if len(run.Scenarios) != 1 || run.Scenarios[0].Key != "mcp" {
		t.Errorf("scenarios: %+v", run.Scenarios)
	}
	if len(run.Targets) != 1 || run.Targets[0].Scenario != "mcp" {
		t.Errorf("targets on scenarios not run were kept: %+v", run.Targets)
	}
	if x.index("teardown-products") >= 0 {
		t.Error("the teardown ran with Keep")
	}
	if x.index("example/other") >= 0 {
		t.Error("an image no measured product uses was measured")
	}
}

func TestRunFailures(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name     string
		x        *fake
		want     string
		teardown bool
		after    bool // the cold start's after step ran
	}{
		{"build", &fake{exit: map[string]int{"go build": 1}}, "build authzbench: go exited 1", false, false},
		{"setup", &fake{exit: map[string]int{"setup-products": 2}}, "setup: setup-products exited 2", true, false},
		{"setup start", &fake{err: map[string]error{"setup-products": boom}}, "setup: boom", true, false},
		{"idle memory", &fake{exit: map[string]int{"-duration 2s": 1}}, "scenario check: authz: idle memory", true, false},
		{"load", &fake{exit: map[string]int{"-label check-authz-500": 2}}, "load at 500/s: authzbench exited 2", true, false},
		{"load start", &fake{err: map[string]error{"-label check-authz-500": boom}}, "load at 500/s: boom", true, false},
		// Exit 1 with no result file written: the report cannot read it.
		{"load without result", &fake{exit: map[string]int{"-label check-authz-500": 1}}, "check/authz.json", true, true},
		{"memory under load", &fake{exit: map[string]int{"-duration 6s": 1}}, "memory under load exited 1", true, false},
		{"sweep setup", &fake{exit: map[string]int{"-rate 2000": 2}}, "sweep at 2000/s: authzbench exited 2", true, false},
		{"sweep start", &fake{err: map[string]error{"-rate 1000": boom}}, "boom", true, false},
		{"cold before", &fake{exit: map[string]int{"stop-authz": 1}}, "cold start, before", true, false},
		{"cold start", &fake{exit: map[string]int{"coldstart": 1}}, "cold start: authzcollect exited 1", true, true},
		{"cold after", &fake{exit: map[string]int{"restart-authz": 1}}, "cold start, after", true, true},
		{"images", &fake{exit: map[string]int{"authzcollect image": 1}}, "image sizes", true, true},
		{"teardown", &fake{exit: map[string]int{"teardown-products": 1}}, "teardown: teardown-products exited 1", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.x.t = t
			p := newPublisher(t, testPlan(ready(t)), tc.x)
			err := p.Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if got := tc.x.index("teardown-products") >= 0; got != tc.teardown {
				t.Errorf("teardown ran: %v, want %v", got, tc.teardown)
			}
			if got := tc.x.index("restart-authz") >= 0; got != tc.after {
				t.Errorf("cold start after step ran: %v, want %v", got, tc.after)
			}
		})
	}
}

// A product that does not keep up with the scenario's rate is measured all
// the same: the run goes on, its sweep is skipped, its cold start is
// measured, and the report says it did not keep up.
func TestRunDidNotKeepUp(t *testing.T) {
	x := &fake{t: t, slow: "check-authz-500"}
	p := newPublisher(t, testPlan(ready(t)), x)
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v\n%s", err, strings.Join(x.cmds, "\n"))
	}
	if x.index("-label check-authz-1000") >= 0 {
		t.Errorf("a product that did not keep up was swept:\n%s", strings.Join(x.cmds, "\n"))
	}
	if x.index("-label check-other-1000") < 0 || x.index("authzcollect coldstart -url http://a/readyz") < 0 {
		t.Errorf("the run did not go on:\n%s", strings.Join(x.cmds, "\n"))
	}
	if !strings.Contains(p.Log.(*strings.Builder).String(), "-- authz did not keep up at 500/s: no sweep\n") {
		t.Errorf("log:\n%s", p.Log)
	}
	var run report.Run
	b, _ := os.ReadFile(filepath.Join(p.Results, "run.json"))
	if err := json.Unmarshal(b, &run); err != nil {
		t.Fatal(err)
	}
	authz := run.Scenarios[0].Products[0]
	if authz.Load != "check/authz.json" || authz.Sweep != nil || authz.ColdStart != "check/authz-cold.json" || authz.MemoryLoad == "" {
		t.Errorf("authz in check: %+v", authz)
	}
	md, err := os.ReadFile(p.Report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "authz did not keep up with 500 requests per second") {
		t.Errorf("the report does not say authz did not keep up:\n%s", md)
	}
}

func TestRunBadPlanValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Plan)
		want string
	}{
		{"size", func(p *Plan) { p.Dataset.Size = "huge" }, "huge"},
		{"setup variable", func(p *Plan) { p.Setup[0].Env["X"] = "${NOPE}" }, "unknown variable NOPE"},
		{"setup keyspace", func(p *Plan) { p.Setup[0].Run = []string{"${KEYSPACE}"} }, "only for authzbench"},
		{"bench variable", func(p *Plan) { p.Scenarios[0].Bench = []string{"${NOPE}"} }, "unknown variable NOPE"},
		{"product bench", func(p *Plan) { p.Scenarios[0].Products[0].Bench = []string{"${NOPE}"} }, "NOPE"},
		{"product env", func(p *Plan) { p.Scenarios[0].Products[0].Env["X"] = "${NOPE}" }, "NOPE"},
		{"version", func(p *Plan) { p.Scenarios[0].Products[0].Version = "${NOPE}" }, "NOPE"},
		{"cold url", func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.URL = "${NOPE}" }, "NOPE"},
		{"cold command", func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.Command = []string{"${NOPE}"} }, "NOPE"},
		{"wait url", func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.After[0].Wait = "${NOPE}" }, "NOPE"},
		{"step env", func(p *Plan) {
			p.Scenarios[0].Products[0].ColdStart.Before[0].Env = map[string]string{"X": "${NOPE}"}
		}, "NOPE"},
		{"warmup", func(p *Plan) { p.Defaults.Warmup = "soon" }, "warmup"},
		{"duration", func(p *Plan) { p.Defaults.Duration = "soon" }, "duration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := testPlan(ready(t))
			tc.edit(plan)
			x := &fake{t: t}
			err := newPublisher(t, plan, x).Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestClean(t *testing.T) {
	for _, tc := range []struct{ results, charts string }{{"", "c"}, {".", "c"}, {"r", ""}, {"r", "./"}} {
		p := &Publisher{Results: tc.results, Charts: tc.charts}
		if err := p.clean(); err == nil {
			t.Errorf("clean(%q, %q): no error", tc.results, tc.charts)
		}
	}
}

func TestWait(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	p := &Publisher{WaitFor: 5 * time.Second}
	if err := p.wait(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Errorf("%d requests, want 3", calls.Load())
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	p.WaitFor = 500 * time.Millisecond
	if err := p.wait(context.Background(), down.URL); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("err = %v, want the last status", err)
	}
	if err := p.wait(context.Background(), "http://127.0.0.1:1/"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("err = %v, want the connection error", err)
	}
	if err := p.wait(context.Background(), "http://bad host/"); err == nil {
		t.Error("a bad URL: no error")
	}
}

// A capture step keeps a setup command's output for the steps and
// scenarios after it, and the report's setup shows where it came from.
func TestRunCapture(t *testing.T) {
	plan := testPlan(ready(t))
	plan.Setup = append(plan.Setup, Step{Run: []string{"client-id", "${SIZE}"}, Capture: "CLIENT_ID"},
		Step{Run: []string{"use-client", "${CLIENT_ID}"}})
	plan.Scenarios[0].Products[1].Bench = append(plan.Scenarios[0].Products[1].Bench, "-login-start", "http://z/?client_id=${CLIENT_ID}")
	x := &fake{t: t, out: map[string]string{"client-id": "  3141592\n"}}
	p := newPublisher(t, plan, x)
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v\n%s", err, strings.Join(x.cmds, "\n"))
	}
	if x.index("client-id 100k") < 0 || x.index("use-client 3141592") < 0 || x.index("-login-start 'http://z/?client_id=3141592'") < 0 {
		t.Errorf("the captured value was not used:\n%s", strings.Join(x.cmds, "\n"))
	}
	var run report.Run
	b, _ := os.ReadFile(filepath.Join(p.Results, "run.json"))
	if err := json.Unmarshal(b, &run); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(run.Setup, "CLIENT_ID=$(client-id 100k)") {
		t.Errorf("setup = %q", run.Setup)
	}

	for _, tc := range []struct {
		out  map[string]string
		want string
	}{
		{map[string]string{"client-id": " \n"}, "CLIENT_ID: client-id printed nothing"},
		{nil, "CLIENT_ID: client-id: not faked"},
	} {
		x := &fake{t: t, out: tc.out}
		err := newPublisher(t, plan, x).Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
		if x.index("use-client") >= 0 {
			t.Error("the setup went on after a failed capture")
		}
	}
}

// The plan's CA is trusted by the waits and passed to every cold start,
// with the cold start's own timeout.
func TestRunCA(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the untrusted handshakes below
	srv.StartTLS()
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	plan := testPlan(srv.URL)
	plan.CA = ca
	plan.Scenarios[0].Products[0].ColdStart.Timeout = "2m"
	plan.Scenarios[0].Products[1].Bench = append(plan.Scenarios[0].Products[1].Bench, "-cacert", "${CA}")
	x := &fake{t: t}
	p := newPublisher(t, plan, x)
	p.WaitFor = 5 * time.Second
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v\n%s", err, strings.Join(x.cmds, "\n"))
	}
	if x.index("authzcollect coldstart -url http://a/readyz -runs 3 -timeout 2m -cacert "+ca+" -o ") < 0 {
		t.Errorf("the cold start lacks the timeout or the CA:\n%s", strings.Join(x.cmds, "\n"))
	}
	if x.index("-target other -cacert "+ca) < 0 {
		t.Errorf("${CA} was not expanded:\n%s", strings.Join(x.cmds, "\n"))
	}

	// Without the CA the wait never gets an answer it trusts.
	plan.CA = ""
	p = newPublisher(t, plan, &fake{t: t})
	p.WaitFor = 500 * time.Millisecond
	if err := p.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an untrusted certificate: %v", err)
	}
	// Before a setup step has made the CA, a plain http wait does not read
	// it, as the registry's wait in a clean clone does not; an https wait
	// still fails on it.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	p = &Publisher{Plan: &Plan{CA: filepath.Join(dir, "not-yet.pem")}, WaitFor: 5 * time.Second}
	if err := p.wait(context.Background(), plain.URL); err != nil {
		t.Errorf("an http wait before the CA exists: %v", err)
	}
	if err := p.wait(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "the plan's CA") {
		t.Errorf("an https wait before the CA exists: %v", err)
	}

	// A CA file that holds no certificate fails the wait.
	plan.CA = filepath.Join(dir, "none.pem")
	if err := newPublisher(t, plan, &fake{t: t}).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "the plan's CA") {
		t.Errorf("a missing CA: %v", err)
	}
}

// okTransport answers every request 200, for the waits of a plan whose
// products are not running.
type okTransport struct{}

func (okTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
}

// The committed plan runs from end to end: every variable it names is
// set (Zitadel's sign-in URL captured from verify-identity.sh's state),
// every cold start trusts the benchmark's CA, and the report has every
// scenario.
func TestCommittedPlanRuns(t *testing.T) {
	plan, err := ReadPlan("../publish.json")
	if err != nil {
		t.Fatal(err)
	}
	plan.Dataset.Size = "100k"
	// The plan's paths are relative to the repository root, where a real
	// run works; this test works two levels down.
	if plan.PGO == "" {
		t.Fatal("the committed plan names no profile-guided build measurement")
	}
	plan.PGO = filepath.Join("..", "..", plan.PGO)
	if plan.MCPPath == "" {
		t.Fatal("the committed plan names no MCP path measurement")
	}
	plan.MCPPath = filepath.Join("..", "..", plan.MCPPath)
	for i, s := range plan.MCPSteps {
		plan.MCPSteps[i] = filepath.Join("..", "..", s)
	}
	start := "http://localhost:18280/oauth/v2/authorize?client_id=3141592"
	x := &fake{t: t, out: map[string]string{"cat": start + "\n"}}
	p := newPublisher(t, plan, x)
	p.HTTP = &http.Client{Transport: okTransport{}}
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v\n%s", err, strings.Join(x.cmds, "\n"))
	}
	all := strings.Join(x.cmds, "\n")
	for _, want := range []string{
		"KEEP=1 SIZE=100k USERS=500 bench/products/verify-identity.sh",
		"-login-start '" + start + "' -login-user-field loginName",
		"-forward-url https://127.0.0.1:14181/auth",
		"-cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials",
		"coldstart -url https://127.0.0.1:14182/readyz -runs 10 -cacert bench/products/tls/ca.pem",
		"coldstart -url http://127.0.0.1:19000/health/ready -runs 10 -timeout 2m -cacert bench/products/tls/ca.pem",
		"memory -container authz-bench-zitadel-1",
		"localhost:5000/authz-bench-keycloak:26.8.2",
		"--profile keycloak --profile zitadel --profile registry down -v --remove-orphans",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no command has %q", want)
		}
	}
	if x.index("verify-identity.sh") > x.index("cat bench/products/state/zitadel-login-start") {
		t.Error("the sign-in URL is read before verify-identity.sh writes it")
	}
	md, err := os.ReadFile(p.Report)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Forward-auth decisions", "OIDC sign-ins", "authz gateway", "oauth2-proxy", "Keycloak",
		"Zitadel", "forward-auth p99 under 1 ms", "## Profile-guided build"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("BENCHMARKS.md lacks %q", want)
		}
	}
}

func TestWithinSLO(t *testing.T) {
	dir := t.TempDir()
	x := &fake{t: t}
	path := filepath.Join(dir, "r.json")
	x.copy("check/authz.json", path, nil) // check p99 2.36 ms
	for _, tc := range []struct {
		op   string
		slo  float64
		want bool
	}{{"check", 10, true}, {"check", 2, false}, {"", 100, true}, {"all", 0.001, false}} {
		got, err := withinSLO(path, tc.op, tc.slo)
		if err != nil || got != tc.want {
			t.Errorf("withinSLO(%q, %v) = %v, %v; want %v", tc.op, tc.slo, got, err, tc.want)
		}
	}
	if _, err := withinSLO(path, "lookup", 10); err == nil {
		t.Error("a missing operation: no error")
	}
	x.copy("check/authz.json", path, func(m map[string]any) { m["pass"] = false })
	if ok, err := withinSLO(path, "check", 100); ok || err != nil {
		t.Errorf("a failed run: %v, %v", ok, err)
	}
	os.WriteFile(path, []byte("{"), 0o644)
	if _, err := withinSLO(path, "check", 10); err == nil {
		t.Error("bad JSON: no error")
	}
	if _, err := withinSLO(filepath.Join(dir, "none"), "check", 10); err == nil {
		t.Error("a missing file: no error")
	}
}

func TestQuoteArgs(t *testing.T) {
	got := quoteArgs([]string{"KEEP=1", "a b", "", "it's", "-mix", "check=90,bulk_check=10", `[{"x":1}]`})
	want := `KEEP=1 'a b' '' 'it'\''s' -mix check=90,bulk_check=10 '[{"x":1}]'`
	if got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func TestSum(t *testing.T) {
	if s, err := sum("5s", "30s"); err != nil || s != "35s" {
		t.Errorf("sum = %s, %v", s, err)
	}
	if _, err := sum("x", "1s"); err == nil {
		t.Error("bad warmup: no error")
	}
	if _, err := sum("1s", "x"); err == nil {
		t.Error("bad duration: no error")
	}
}

// A plan naming the profile-guided build's and the MCP path's measurements carries them into
// run.json, relative to run.json, and the report includes it; the run
// does not touch the file, which lives outside the results it empties.
func TestRunCarriesPGO(t *testing.T) {
	x := &fake{t: t, failRate: 4000}
	plan := testPlan(ready(t))
	p := newPublisher(t, plan, x)
	src, err := os.ReadFile("../report/testdata/run/pgo.json")
	if err != nil {
		t.Fatal(err)
	}
	pgo := filepath.Join(filepath.Dir(p.Results), "pgo.json")
	if err := os.WriteFile(pgo, src, 0o644); err != nil {
		t.Fatal(err)
	}
	plan.PGO = pgo
	pathSrc, err := os.ReadFile("../report/testdata/run/mcp-path.json")
	if err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(filepath.Dir(p.Results), "measured", "mcp-path.json")
	if err := os.MkdirAll(filepath.Dir(mcpPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mcpPath, pathSrc, 0o644); err != nil {
		t.Fatal(err)
	}
	plan.MCPPath = mcpPath
	// A step of the work, measured on its own, with a title.
	var step map[string]any
	if err := json.Unmarshal(pathSrc, &step); err != nil {
		t.Fatal(err)
	}
	step["title"] = "MCP path, step 1: stage timings"
	stepSrc, _ := json.Marshal(step)
	stepPath := filepath.Join(filepath.Dir(p.Results), "measured", "mcp-step-1.json")
	if err := os.WriteFile(stepPath, stepSrc, 0o644); err != nil {
		t.Fatal(err)
	}
	plan.MCPSteps = []string{stepPath}
	if err := p.Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	var run report.Run
	b, err := os.ReadFile(filepath.Join(p.Results, "run.json"))
	if err == nil {
		err = json.Unmarshal(b, &run)
	}
	if err != nil {
		t.Fatal(err)
	}
	if run.PGO != "../pgo.json" {
		t.Fatalf("run.json pgo %q, want ../pgo.json", run.PGO)
	}
	if run.MCPPath != "../measured/mcp-path.json" {
		t.Fatalf("run.json mcp_path %q, want ../measured/mcp-path.json", run.MCPPath)
	}
	if len(run.MCPSteps) != 1 || run.MCPSteps[0] != "../measured/mcp-step-1.json" {
		t.Fatalf("run.json mcp_steps %q, want [../measured/mcp-step-1.json]", run.MCPSteps)
	}
	if after, err := os.ReadFile(pgo); err != nil || !bytes.Equal(after, src) {
		t.Fatalf("the measurement changed: %v", err)
	}
	if after, err := os.ReadFile(mcpPath); err != nil || !bytes.Equal(after, pathSrc) {
		t.Fatalf("the MCP path measurement changed: %v", err)
	}
	md, err := os.ReadFile(p.Report)
	if err != nil || !strings.Contains(string(md), "## Profile-guided build") || !strings.Contains(string(md), "## MCP path, before and after") ||
		!strings.Contains(string(md), "## MCP path, step 1: stage timings") {
		t.Fatalf("report without the sections: %v", err)
	}
}
