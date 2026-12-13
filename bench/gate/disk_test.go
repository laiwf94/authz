package gate

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDisk is authzdisk run: it checks its flags and writes a result
// whose figures GATE_FAKE_DISK chooses.
func fakeDisk(args []string) int {
	if len(args) == 0 || args[0] != "run" || os.Getenv("AUTHZ_LEAK") != "" {
		fmt.Fprintln(os.Stderr, "fake authzdisk: bad arguments or environment", args)
		return 2
	}
	fs := flag.NewFlagSet("authzdisk", flag.ContinueOnError)
	dir, size, out := fs.String("dir", "", ""), fs.String("size", "", ""), fs.String("o", "", "")
	checks, workers, zipf := fs.String("checks", "", ""), fs.String("workers", "", ""), fs.String("zipf", "", "")
	fs.String("warmup", "", "")
	fs.String("cache", "", "")
	if err := fs.Parse(args[1:]); err != nil || *dir == "" || *size != "10m" || *checks != "500" || *workers != "2" || *zipf != "1.1" {
		fmt.Fprintln(os.Stderr, "fake authzdisk: bad flags", args)
		return 2
	}
	res := map[string]any{"size": *size, "disk_bytes": 3e8, "open_seconds": 0.04, "verified": 1000,
		"latency": map[string]any{"p50_ns": 1.5e6, "p90_ns": 1e7, "p99_ns": 2e7, "p999_ns": 4e7},
		"memory":  map[string]any{"rss_bytes": 1.2e8, "peak_rss_bytes": 1.6e8}}
	switch os.Getenv("GATE_FAKE_DISK") {
	case "fail":
		fmt.Fprintln(os.Stderr, "fake authzdisk: a wrong answer")
		return 1
	case "slow":
		res["latency"].(map[string]any)["p99_ns"] = 9e8
	case "noproc":
		res["memory"] = map[string]any{"rss_bytes": 0, "peak_rss_bytes": 0}
	case "partial":
		delete(res, "latency")
	}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		return 1
	}
	return 0
}

func lim(x float64) *float64 { return &x }

func diskFile() *File {
	f := testFile(&Metric{Name: "check ns/op", Source: "go", Package: "p", Bench: "BenchmarkCheck", Stat: "ns/op", Floor: 0.1},
		&Metric{Name: "disk-10m/check p99", Source: "disk", Size: "10m", Stat: "p99", Limit: lim(5e7)},
		&Metric{Name: "disk-10m/peak rss", Source: "disk", Size: "10m", Stat: "peak_rss", Limit: lim(256 << 20)},
		&Metric{Name: "disk-100m/check p99", Source: "disk", Size: "100m", Stat: "p99", Limit: lim(5e8)})
	f.Settings.Disk = map[string]DiskSettings{"10m": {Checks: 500, Warmup: 50, Workers: 2, Zipf: 1.1, Cache: 1000},
		"100m": {Checks: 100, Workers: 2, Zipf: 1.1, Cache: 1000}}
	return f
}

func TestValidateDisk(t *testing.T) {
	if err := diskFile().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(f *File){
		"unknown size":     func(f *File) { f.Metrics[1].Size = "1m" },
		"no limit":         func(f *File) { f.Metrics[1].Limit = nil },
		"zero limit":       func(f *File) { f.Metrics[1].Limit = lim(0) },
		"floor":            func(f *File) { f.Metrics[1].Floor = 0.1 },
		"baseline":         func(f *File) { f.Metrics[1].Baseline = &Baseline{Samples: []float64{1}} },
		"bad stat":         func(f *File) { f.Metrics[1].Stat = "ns/op" },
		"a package":        func(f *File) { f.Metrics[1].Package = "p" },
		"size on go":       func(f *File) { f.Metrics[0].Size = "10m" },
		"no checks":        func(f *File) { f.Settings.Disk["10m"] = DiskSettings{} },
		"zipf of one":      func(f *File) { f.Settings.Disk["10m"] = DiskSettings{Checks: 1, Zipf: 1} },
		"negative workers": func(f *File) { f.Settings.Disk["10m"] = DiskSettings{Checks: 1, Workers: -1} },
		"empty size":       func(f *File) { f.Settings.Disk[""] = DiskSettings{Checks: 1} },
	} {
		f := diskFile()
		edit(f)
		if err := f.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A disk metric round-trips through the file format.
	f := diskFile()
	path := filepath.Join(t.TempDir(), "t.json")
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || back.Metrics[1].Size != "10m" || back.Settings.Disk["10m"].Checks != 500 {
		t.Fatalf("%+v, %v", back, err)
	}
}

func TestDiskMetricsAreNotCompared(t *testing.T) {
	f := diskFile()
	s := Samples{"check ns/op": {1, 1, 1, 1, 1}}
	if err := f.SetBaseline(s, Recorded{}); err != nil {
		t.Fatal(err)
	}
	if f.Metrics[1].Baseline != nil || f.Metrics[0].Baseline == nil {
		t.Fatal("a disk metric got a baseline")
	}
	res := f.Evaluate(s, s)
	if len(res) != 1 || res[0].Name != "check ns/op" {
		t.Fatalf("evaluated %+v", res)
	}
	// A baseline leaves disk metrics as they were, so the file still validates.
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateLimits(t *testing.T) {
	f := diskFile()
	res := f.EvaluateLimits("10m", map[string]float64{"p99": 6e7})
	if len(res) != 2 || res[0].Verdict != OverLimit || res[1].Verdict != Missing || !res[0].Failed() || !res[1].Failed() {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res[0].Detail, "over the limit of 50000000") {
		t.Fatalf("detail %q", res[0].Detail)
	}
	res = f.EvaluateLimits("10m", map[string]float64{"p99": 5e7, "peak_rss": 1 << 20})
	if res[0].Verdict != Pass || res[1].Verdict != Pass || res[0].HeadMedian != 5e7 {
		t.Fatalf("%+v", res)
	}
	if res := f.EvaluateLimits("1m", nil); len(res) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestLimits(t *testing.T) {
	fakeGo(t)
	t.Setenv("AUTHZ_LEAK", "must not reach authzdisk")
	ctx := context.Background()
	f := diskFile()
	var log strings.Builder
	run, res, err := Limits(ctx, f, "10m", modTree(t), Options{Work: t.TempDir(), Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	if run.Size != "10m" || run.Values["p99"] != 2e7 || run.Values["open"] != 0.04e9 || run.Values["disk_bytes"] != 3e8 || len(run.Result) == 0 {
		t.Fatalf("run %+v", run)
	}
	if len(res) != 2 || res[0].Verdict != Pass || res[1].Verdict != Pass {
		t.Fatalf("results %+v", res)
	}
	if !strings.Contains(log.String(), "disk 10m: loaded and measured") {
		t.Fatalf("log %q", log.String())
	}

	t.Setenv("GATE_FAKE_DISK", "slow")
	if _, res, err := Limits(ctx, f, "10m", modTree(t), Options{Work: t.TempDir()}); err != nil || res[0].Verdict != OverLimit {
		t.Fatalf("slow: %+v, %v", res, err)
	}
	t.Setenv("GATE_FAKE_DISK", "noproc")
	if _, res, err := Limits(ctx, f, "10m", modTree(t), Options{Work: t.TempDir()}); err != nil || res[1].Verdict != Missing {
		t.Fatalf("without /proc: %+v, %v", res, err)
	}
	for _, env := range []string{"fail", "partial"} {
		t.Setenv("GATE_FAKE_DISK", env)
		if _, _, err := Limits(ctx, f, "10m", modTree(t), Options{Work: t.TempDir()}); err == nil {
			t.Errorf("%s: no error", env)
		}
	}
	t.Setenv("GATE_FAKE_DISK", "")
	if _, _, err := Limits(ctx, f, "1m", modTree(t), Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a size without settings")
	}
	f.Settings.Disk["1m"] = DiskSettings{Checks: 1}
	if _, _, err := Limits(ctx, f, "1m", modTree(t), Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a size without metrics")
	}
	if _, _, err := Limits(ctx, f, "10m", t.TempDir(), Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a tree without go.mod")
	}
	t.Setenv("GATE_FAKE_BUILD_FAIL", "1")
	if _, _, err := Limits(ctx, f, "10m", modTree(t), Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a build that fails")
	}
}

func TestReadDiskResult(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadDiskResult(filepath.Join(dir, "none")); err == nil {
		t.Fatal("a missing file")
	}
	for _, body := range []string{"{", `{"latency":{},"memory":{},"disk_bytes":1,"open_seconds":1}`} {
		p := filepath.Join(dir, "r.json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := ReadDiskResult(p); err == nil {
			t.Errorf("%s: no error", body)
		}
	}
}
