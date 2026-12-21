package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/gate"
)

func module(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.24\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "p"), 0o755)
	src := fmt.Sprintf("package p\n\nimport \"testing\"\n\nvar sink int\n\nfunc BenchmarkWork(b *testing.B) {\n\tfor b.Loop() {\n\t\tfor i := range %d {\n\t\t\tsink += i * i\n\t\t}\n\t}\n}\n", n)
	if err := os.WriteFile(filepath.Join(dir, "p", "p_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// thresholds gates a toy benchmark. Each run is 10,000 iterations (about
// 35 ms), so a burst on a shared runner is averaged out, and its floor is
// 300%: the A/A cases compare runs taken at different times while other
// test packages load the machine, which moved identical code 80% at 2,000
// iterations (#269). The slow tree is fifty times slower, so it stays past
// the threshold of four times the base even when the baseline was taken
// under load: a base measured 2.5 times slow left a ten times slower tree
// at +296% (#284).
const thresholds = `{
  "settings": {"baseline_runs": 5, "compare_rounds": 5, "band_k": 3, "alpha": 0.01, "benchtime": "10000x", "serve": {}},
  "metrics": [
    {"name": "work ns/op", "source": "go", "package": "p", "bench": "BenchmarkWork", "stat": "ns/op", "floor": 3},
    {"name": "work allocs/op", "source": "go", "package": "p", "bench": "BenchmarkWork", "stat": "allocs/op", "slack": 0.5, "limit": 0}
  ]
}`

func runGate(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String() + errb.String()
}

func TestUsage(t *testing.T) {
	file := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(file, []byte(thresholds), 0o644)
	for _, args := range [][]string{
		nil,
		{"publish"},
		{"compare", "-thresholds", file},
		{"compare", "-thresholds", file, "-base", "x", "extra"},
		{"baseline", "-nope"},
		{"baseline", "-thresholds", filepath.Join(t.TempDir(), "none.json")},
		{"baseline", "-thresholds", file, "-runs", "-1"},
		{"check", "-thresholds", file},
		{"compare", "-thresholds", file, "-base", ".", "-head", "."},
	} {
		if code, out := runGate(t, args...); code != 2 {
			t.Errorf("%q: exit %d\n%s", args, code, out)
		}
	}
}

func TestGate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds test binaries")
	}
	cpu := filepath.Join(t.TempDir(), "cpuinfo")
	os.WriteFile(cpu, []byte("processor\t: 0\nmodel name\t:  Test   CPU @ 1GHz\n"), 0o644)
	cpuinfo = cpu
	now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	file := filepath.Join(dir, "thresholds.json")
	os.WriteFile(file, []byte(thresholds), 0o644)
	base := module(t, 2000)

	code, out := runGate(t, "baseline", "-thresholds", file, "-dir", base, "-label", "test-runner")
	if code != 0 || !strings.Contains(out, "wrote "+file+": 2 metrics, 5 runs on test-runner: ") || !strings.Contains(out, "robust cv") {
		t.Fatalf("baseline: exit %d\n%s", code, out)
	}
	f, err := gate.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.Recorded; r.Runner.CPU != "Test CPU @ 1GHz" || r.Runner.Label != "test-runner" || r.Date != "2026-11-30" || r.Commit != "unknown" ||
		!strings.HasPrefix(r.Command, "go run ./bench/cmd/authzgate baseline") || len(f.Metrics[0].Baseline.Samples) != 5 {
		t.Fatalf("recorded %+v", r)
	}

	// check: this tree against the baseline's own runs.
	code, out = runGate(t, "check", "-thresholds", file, "-dir", module(t, 2000))
	if code != 0 || !strings.Contains(out, "PASS: 2 metrics") {
		t.Fatalf("check, same code: exit %d\n%s", code, out)
	}
	report := filepath.Join(dir, "check.json")
	code, out = runGate(t, "check", "-thresholds", file, "-dir", module(t, 100000), "-o", report)
	if code != 1 || !strings.Contains(out, "REGRESSION work ns/op") || !strings.Contains(out, "FAIL: 1 of 2 metrics") {
		t.Fatalf("check, slow code: exit %d\n%s", code, out)
	}
	var rep Report
	b, _ := os.ReadFile(report)
	if err := json.Unmarshal(b, &rep); err != nil || rep.Pass || rep.Baseline == nil || len(rep.Results[0].Base) != 5 {
		t.Fatalf("report %s: %v", b, err)
	}

	// Another runner class is refused unless asked for.
	os.WriteFile(cpu, []byte("model name\t: Other CPU\n"), 0o644)
	if code, out = runGate(t, "check", "-thresholds", file, "-dir", base); code != 2 || !strings.Contains(out, "not the baseline's class") {
		t.Fatalf("other runner: exit %d\n%s", code, out)
	}
	if code, out = runGate(t, "check", "-thresholds", file, "-dir", base, "-any-runner", "-rounds", "5"); code != 0 {
		t.Fatalf("-any-runner: exit %d\n%s", code, out)
	}

	// compare: both trees on this machine, whatever the class.
	report = filepath.Join(dir, "compare.json")
	code, out = runGate(t, "compare", "-thresholds", file, "-base", base, "-head", module(t, 100000), "-o", report)
	if code != 1 || !strings.Contains(out, "regression") || !strings.Contains(out, "compare on Other CPU") && !strings.Contains(out, "Other CPU") {
		t.Fatalf("compare, slow head: exit %d\n%s", code, out)
	}
	b, _ = os.ReadFile(report)
	if err := json.Unmarshal(b, &rep); err != nil || rep.Pass || rep.Mode != "compare" || len(rep.Results[0].Head) != 5 {
		t.Fatalf("report %s: %v", b, err)
	}
	if code, out = runGate(t, "compare", "-thresholds", file, "-base", base, "-head", module(t, 2000), "-rounds", "6"); code != 0 || !strings.Contains(out, "6 rounds") {
		t.Fatalf("compare, same code: exit %d\n%s", code, out)
	}
	if code, out = runGate(t, "compare", "-thresholds", file, "-base", base, "-head", filepath.Join(dir, "nothing")); code != 2 {
		t.Fatalf("compare, no head: exit %d\n%s", code, out)
	}
}

func TestDetectRunner(t *testing.T) {
	cpuinfo = filepath.Join(t.TempDir(), "none")
	if r := detectRunner(); r.CPU != "unknown" || r.CPUs < 1 || r.Go == "" {
		t.Fatalf("%+v", r)
	}
	if value(1.5e6, "p99") != "1.500 ms" || value(3, "allocs/op") != "3.0" || value(64, "B/op") != "64 B" {
		t.Fatal("value")
	}
	if !needsServe(&gate.File{Metrics: []*gate.Metric{{Source: "serve"}}}) || needsServe(&gate.File{}) {
		t.Fatal("needsServe")
	}
	if c := commit(t.TempDir()); c != "unknown" {
		t.Fatalf("commit outside git = %q", c)
	}
	if c := commit("../../.."); c == "unknown" || len(c) < 12 {
		t.Fatalf("commit = %q", c)
	}
}

// TestLimits builds this module's authzdisk and holds a small dataset on
// disk to limits, one generous and one no store can meet.
func TestLimits(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authzdisk and loads a dataset")
	}
	file := filepath.Join(t.TempDir(), "t.json")
	write := func(p99 float64) {
		body := fmt.Sprintf(`{
  "settings": {"baseline_runs": 5, "compare_rounds": 5, "band_k": 3, "alpha": 0.01, "benchtime": "1x", "serve": {},
    "disk": {"3k": {"checks": 300, "warmup": 30, "workers": 2, "zipf": 1.1, "cache": 100}}},
  "metrics": [
    {"name": "work ns/op", "source": "go", "package": "p", "bench": "BenchmarkWork", "stat": "ns/op", "floor": 3},
    {"name": "disk-3k/check p99", "source": "disk", "size": "3k", "stat": "p99", "limit": %g},
    {"name": "disk-3k/peak rss", "source": "disk", "size": "3k", "stat": "peak_rss", "limit": 4294967296},
    {"name": "disk-3k/disk", "source": "disk", "size": "3k", "stat": "disk_bytes", "limit": 104857600},
    {"name": "disk-3k/open", "source": "disk", "size": "3k", "stat": "open", "limit": 10000000000}
  ]
}`, p99)
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(1e9)
	work := t.TempDir()
	report := filepath.Join(t.TempDir(), "limits.json")
	code, out := runGate(t, "limits", "-thresholds", file, "-dir", "../../..", "-size", "3k", "-work", work, "-o", report)
	if code != 0 || !strings.Contains(out, "PASS: 4 limits") || !strings.Contains(out, "3k on disk") || !strings.Contains(out, "MiB") {
		t.Fatalf("limits: exit %d\n%s", code, out)
	}
	var rep Report
	b, _ := os.ReadFile(report)
	if err := json.Unmarshal(b, &rep); err != nil || !rep.Pass || rep.Mode != "limits" || rep.Disk == nil || rep.Disk.Values["p99"] <= 0 || len(rep.Results) != 4 {
		t.Fatalf("report %s: %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(work, "disk-3k", "authzdisk.json")); err != nil {
		t.Fatalf("-work does not hold the store: %v", err)
	}

	write(1)
	code, out = runGate(t, "limits", "-thresholds", file, "-dir", "../../..", "-size", "3k")
	if code != 1 || !strings.Contains(out, "OVER_LIMIT disk-3k/check p99") || !strings.Contains(out, "FAIL: 1 of 4 limits") {
		t.Fatalf("limits, impossible p99: exit %d\n%s", code, out)
	}

	for _, args := range [][]string{
		{"limits", "-thresholds", file},
		{"limits", "-thresholds", file, "-size", "1m"},
		{"limits", "-thresholds", file, "-size", "3k", "-dir", t.TempDir()},
		{"limits", "-thresholds", file, "-size", "3k", "-work", filepath.Join(file, "x")},
		{"limits", "-thresholds", file, "-size", "3k", "-o", filepath.Join(t.TempDir(), "none", "r.json")},
	} {
		if code, out := runGate(t, args...); code != 2 {
			t.Errorf("%q: exit %d\n%s", args, code, out)
		}
	}
	if value(3<<20, "rss") != "3.0 MiB" || value(1.5e9, "open") != "1.500 s" {
		t.Fatal("value")
	}
}
