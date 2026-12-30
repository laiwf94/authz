package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/collect"
	"github.com/laiwf94/authz/bench/hdr"
)

var update = flag.Bool("update", false, "rewrite testdata/run and testdata/golden")

// latency is a histogram of n values around base: most within 50% of it,
// one in twenty up to three times it and one in five hundred up to ten
// times, the shape of a real run.
func latency(base time.Duration, n int) Latency {
	h := hdr.MustNew(time.Minute, 3)
	for i := 0; i < n; i++ {
		v := base + base*time.Duration(i%100)/200
		switch {
		case i%500 == 499:
			v = base * time.Duration(4+i%7)
		case i%20 == 19:
			v = base + base*time.Duration(i%40)/20
		}
		h.Record(v)
	}
	return Latency{P50: int64(h.Quantile(0.5)), P90: int64(h.Quantile(0.9)), P99: int64(h.Quantile(0.99)),
		P999: int64(h.Quantile(0.999)), Max: int64(h.Max()), Mean: int64(h.Mean()), Count: h.Count(), Hist: h}
}

type opSpec struct {
	name   string
	weight int
	base   time.Duration
}

func loadResult(args []string, rate float64, pass bool, ops ...opSpec) *LoadResult {
	r := &LoadResult{StartedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Pass: pass}
	r.Config.Args, r.Config.Rate, r.Config.Warmup, r.Config.Duration = args, rate, "5s", "30s"
	r.Config.Workers, r.Config.Arrival, r.Config.Seed = 64, "uniform", 1
	total := hdr.MustNew(time.Minute, 3)
	sum := 0
	for _, o := range ops {
		sum += o.weight
	}
	n := int(rate) * 30
	for _, o := range ops {
		c := n * o.weight / sum
		l, s := latency(o.base, c), latency(o.base*9/10, c)
		r.Ops = append(r.Ops, OpLoad{Name: o.name, Weight: o.weight, OK: int64(c), Throughput: float64(c) / 30, Latency: l, Service: s})
		total.Merge(l.Hist)
	}
	r.Total = OpLoad{Name: "all", Weight: sum, OK: total.Count(), Throughput: float64(total.Count()) / 30, Service: latency(ops[0].base, 100)}
	r.Total.Latency = Latency{P50: int64(total.Quantile(0.5)), P90: int64(total.Quantile(0.9)), P99: int64(total.Quantile(0.99)),
		P999: int64(total.Quantile(0.999)), Max: int64(total.Max()), Mean: int64(total.Mean()), Count: total.Count(), Hist: total}
	r.Scheduled, r.Sent, r.Elapsed = total.Count(), total.Count(), int64(30*time.Second)
	r.Achieved = float64(total.Count()) / 30
	if !pass {
		r.Unsent = 12
	}
	return r
}

func memoryReport(cgroup string, median int64) collect.MemoryReport {
	m := collect.MemoryReport{Cgroup: cgroup, Interval: 100 * time.Millisecond}
	for i := 0; i < 100; i++ {
		v := median + int64(i%10-5)*median/100
		m.Samples = append(m.Samples, collect.Sample{At: time.Duration(i) * 100 * time.Millisecond, Memory: collect.Memory{Current: v, Anon: v * 4 / 5}})
	}
	m.Current = collect.Summary{Min: median * 95 / 100, Median: median, Mean: median, Max: median * 104 / 100, Last: median}
	m.Anon = collect.Summary{Min: median * 76 / 100, Median: median * 4 / 5, Mean: median * 4 / 5, Max: median * 83 / 100, Last: median * 4 / 5}
	return m
}

func benchArgs(target, api string, rate int, mix string) []string {
	a := []string{"-api", api, "-mix", mix, "-rate", strconv.Itoa(rate), "-duration", "30s", "-warmup", "5s", "-workers", "64", "-label", "run one"}
	if target != "" {
		a = append([]string{"-target", target}, a...)
	}
	return a
}

// fixture is a run of three authorization products and an MCP gateway
// beside its upstream, written into dir.
func fixture(t *testing.T, dir string) {
	t.Helper()
	write := func(name string, v any) {
		b, err := json.MarshalIndent(v, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mix := "check=90,bulk_check=10"
	checkOps := func(base time.Duration) []opSpec {
		return []opSpec{{"check", 90, base}, {"bulk_check", 10, base * 3}}
	}
	write("check/authz.json", loadResult(benchArgs("", "http://127.0.0.1:18080", 500, mix), 500, true, checkOps(800*time.Microsecond)...))
	write("check/authz-1000.json", loadResult(benchArgs("", "http://127.0.0.1:18080", 1000, mix), 1000, true, checkOps(time.Millisecond)...))
	write("check/authz-2000.json", loadResult(benchArgs("", "http://127.0.0.1:18080", 2000, mix), 2000, true, checkOps(4*time.Millisecond)...))
	write("check/spicedb.json", loadResult(benchArgs("spicedb", "http://127.0.0.1:18443", 500, mix), 500, true, checkOps(2*time.Millisecond)...))
	write("check/spicedb-1000.json", loadResult(benchArgs("spicedb", "http://127.0.0.1:18443", 1000, mix), 1000, false, checkOps(3*time.Millisecond)...))
	write("check/openfga.json", loadResult(benchArgs("openfga", "http://127.0.0.1:18081", 500, mix), 500, true, checkOps(3*time.Millisecond)...))
	write("check/authz-idle.json", memoryReport("/sys/fs/cgroup/docker/a1", 9_400_000))
	write("check/authz-load.json", memoryReport("/sys/fs/cgroup/docker/a1", 31_000_000))
	write("check/spicedb-idle.json", memoryReport("/sys/fs/cgroup/docker/s1", 61_000_000))
	write("check/authz-cold.json", collect.ColdStartReport{Command: []string{"./authz", "serve"}, URL: "http://127.0.0.1:18080/healthz",
		Runs: []time.Duration{5200 * time.Microsecond, 5500 * time.Microsecond, 6900 * time.Microsecond},
		Min:  5200 * time.Microsecond, Median: 5500 * time.Microsecond, Max: 6900 * time.Microsecond})
	write("check/spicedb-cold.json", collect.ColdStartReport{Command: []string{"docker", "run", "--rm", "-p", "18443:8443", "authzed/spicedb:v1.57.1", "serve", "--grpc-preshared-key", "it's a key"},
		URL: "http://127.0.0.1:18443/healthz", Runs: []time.Duration{410 * time.Millisecond}, Min: 410 * time.Millisecond, Median: 410 * time.Millisecond, Max: 410 * time.Millisecond})
	mcpArgs := func(url string) []string {
		return []string{"-mix", "mcp_call=1", "-mcp-url", url, "-rate", "200", "-duration", "30s", "-warmup", "5s"}
	}
	write("mcp/fake.json", loadResult(mcpArgs("http://127.0.0.1:18090/mcp"), 200, true, opSpec{"mcp_call", 1, 950 * time.Microsecond}))
	write("mcp/authz.json", loadResult(mcpArgs("http://127.0.0.1:18091/mcp"), 200, true, opSpec{"mcp_call", 1, 1500 * time.Microsecond}))
	write("images.json", []collect.ImageSize{
		{Reference: "localhost:5000/authz:bench", Digest: "sha256:aa11", MediaType: "application/vnd.oci.image.manifest.v1+json", Platform: "linux/amd64",
			ConfigBytes: 1200, LayerBytes: []int64{5_680_000}, CompressedBytes: 5_681_200},
		{Reference: "authzed/spicedb:v1.57.1@sha256:9ea6", Index: "sha256:9ea6", Digest: "sha256:bb22", Platform: "linux/amd64",
			ConfigBytes: 4000, LayerBytes: []int64{31_396_000}, CompressedBytes: 31_400_000},
		{Reference: "openfga/openfga:v1.23.0", Digest: "sha256:cc33", Platform: "linux/amd64", CompressedBytes: 28_000_000},
	})
	write("pgo.json", pgoFixture())
	write("mcp-path.json", mcpPathFixture())
	write("run.json", Run{
		Title: "authz against SpiceDB and OpenFGA, and authz mcp in front of an MCP upstream", Date: "2026-12-01", Commit: "0123abc",
		Hardware: Hardware{Machine: "GitHub ubuntu-latest", CPU: "AMD EPYC 7763", VCPUs: 4, Memory: "16 GB", OS: "Ubuntu 24.04", Kernel: "6.8",
			Docker: "29.9.3", Cgroup: "v2", Go: "go1.27.4"},
		Limits:  Limits{CPUs: 2, Memory: "2 GB"},
		Dataset: Dataset{Size: "1m", Seed: 1, Relationships: 999999, Users: 23466},
		Setup: []string{"docker compose -f bench/products/compose.yaml --profile authz --profile spicedb --profile openfga up -d",
			"./authzdata load -size 1m -api http://127.0.0.1:18080 -schema"},
		Images:  "images.json",
		PGO:     "pgo.json",
		MCPPath: "mcp-path.json",
		Scenarios: []Scenario{
			{Key: "check", Title: "Permission checks", About: "Checks and bulk checks | over the document-sharing graph.", Op: "check", SLO: 10,
				Products: []Product{
					{Name: "authz", Version: "0123abc", Image: "localhost:5000/authz:bench", Load: "check/authz.json",
						Sweep: []string{"check/authz-1000.json", "check/authz-2000.json"}, MemoryIdle: "check/authz-idle.json",
						MemoryLoad: "check/authz-load.json", ColdStart: "check/authz-cold.json"},
					{Name: "SpiceDB", Version: "v1.57.1", Image: "authzed/spicedb:v1.57.1@sha256:9ea6", CPUs: 4, Load: "check/spicedb.json",
						Sweep: []string{"check/spicedb-1000.json"}, MemoryIdle: "check/spicedb-idle.json", ColdStart: "check/spicedb-cold.json"},
					{Name: "OpenFGA", Version: "v1.23.0", Image: "openfga/openfga:v1.23.0", Load: "check/openfga.json"},
				}},
			{Key: "mcp", Title: "MCP tool calls", Op: "mcp_call", Baseline: "upstream alone",
				Products: []Product{
					{Name: "upstream alone", Version: "0123abc", Load: "mcp/fake.json"},
					{Name: "authz", Version: "0123abc", Image: "localhost:5000/authz:bench", Load: "mcp/authz.json"},
				}},
		},
		Targets: []Target{
			{Name: "check p99", Scenario: "check", Product: "authz", Metric: "p99", Max: 5},
			{Name: "check p50", Scenario: "check", Product: "authz", Metric: "p50", Max: 1},
			{Name: "MCP added p99", Scenario: "mcp", Product: "authz", Metric: "added_p99", Max: 1},
			{Name: "MCP added p50", Scenario: "mcp", Product: "authz", Metric: "added_p50", Max: 1},
			{Name: "check throughput", Scenario: "check", Product: "authz", Metric: "throughput_per_vcpu", Min: 400},
			{Name: "idle memory", Scenario: "check", Product: "authz", Metric: "memory_idle", Max: 30},
			{Name: "memory under load", Scenario: "check", Product: "authz", Metric: "memory_load", Max: 30},
			{Name: "cold start", Scenario: "check", Product: "authz", Metric: "cold_start", Max: 100},
			{Name: "image", Scenario: "check", Product: "authz", Metric: "image", Max: 25},
		},
	})
}

// render reads the manifest and renders into out.
func render(t *testing.T, manifest, out string) []File {
	t.Helper()
	d, err := Read(manifest)
	if err != nil {
		t.Fatal(err)
	}
	files, err := d.Render(filepath.Join(out, "BENCHMARKS.md"), filepath.Join(out, "charts"), "bench/results/run.json")
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The report of the committed fixture is the committed golden report, byte
// for byte; -update writes both again.
func TestGolden(t *testing.T) {
	if *update {
		os.RemoveAll("testdata/run")
		fixture(t, "testdata/run")
		os.RemoveAll("testdata/golden")
		for _, f := range render(t, "testdata/run/run.json", "testdata/golden") {
			os.MkdirAll(filepath.Dir(f.Path), 0o755)
			if err := os.WriteFile(f.Path, f.Body, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files := render(t, "testdata/run/run.json", "testdata/golden")
	if len(files) != 9 {
		t.Errorf("%d files, want the report and 8 charts", len(files))
	}
	for _, f := range files {
		want, err := os.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(f.Body, want) {
			t.Errorf("%s differs from what the fixture gives (go test ./bench/report -update)", f.Path)
		}
	}
	// The fixture generator still writes the committed fixture.
	dir := t.TempDir()
	fixture(t, dir)
	for _, name := range []string{"run.json", "check/authz.json", "mcp/fake.json", "images.json"} {
		a, _ := os.ReadFile(filepath.Join(dir, name))
		b, _ := os.ReadFile(filepath.Join("testdata/run", name))
		if !bytes.Equal(a, b) {
			t.Errorf("testdata/run/%s is not what fixture writes", name)
		}
	}
}

func TestReport(t *testing.T) {
	files := render(t, "testdata/run/run.json", t.TempDir())
	md := string(files[0].Body)
	for _, want := range []string{
		"# Benchmarks",
		"commit `0123abc` on GitHub ubuntu-latest, 4 vCPUs (AMD EPYC 7763), each product limited to 2 vCPUs and 2 GB of memory",
		"`authzdata -size 1m` seed 1, 999,999 relationships, 23,466 users",
		// Targets: met and missed.
		"| check p99 | 2.36 ms | at most 5 ms | met |",
		"| memory under load | 32.2 MB | at most 30 MB | **not met** |",
		"| check throughput | 500 requests/s per vCPU | at least 400 requests/s per vCPU | met |",
		"| image | 5.68 MB | at most 25 MB | met |",
		// The check table: authz's sweep counts 1000/s (2000/s is over the
		// SLO), SpiceDB's one sweep run did not pass, OpenFGA has none.
		"| Product | Version | p50 | p99 | throughput per vCPU | memory idle | memory under load | cold start | image |",
		"| authz | 0123abc | 1.00 ms | 2.36 ms | 500/s | 9.40 MB | 32.2 MB | 5.50 ms | 5.68 MB |",
		"| SpiceDB | v1.57.1 | 2.51 ms | 5.90 ms | none within the SLO | 61.0 MB |  | 410 ms | 31.4 MB |",
		"| OpenFGA | v1.23.0 | 3.77 ms | 8.86 ms |  |  |  |  | 28.0 MB |",
		"Checks and bulk checks | over the document-sharing graph.\n\nEach product",
		"offered 500 requests per second of `check=90,bulk_check=10` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `check`.",
		// The MCP table: added latency over the baseline.
		"| Product | Version | p50 | p99 | added p50 over upstream alone | added p99 |",
		"| upstream alone | 0123abc | 1.19 ms | 2.80 ms |  |  |",
		"| authz | 0123abc | 1.88 ms | 4.43 ms | 0.690 ms | 1.62 ms | 5.68 MB |",
		"![Permission checks latency, p50 and p99](charts/check-latency.svg)",
		"![Image size](charts/images.svg)",
		"| authz | bulk_check | 1,500 | 0 | 50.0 |",
		// Method: versions with the manifest digest when the reference has none.
		"| SpiceDB | v1.57.1 | `authzed/spicedb:v1.57.1@sha256:9ea6` (linux/amd64 manifest `sha256:bb22`) |",
		"| Per product | 2 vCPUs, 2 GB |",
		"authzbench -target spicedb -api http://127.0.0.1:18443 -mix check=90,bulk_check=10 -rate 500 -duration 30s -warmup 5s -workers 64 -label 'run one'",
		"authzcollect coldstart -url http://127.0.0.1:18443/healthz -runs 1 -- docker run --rm -p 18443:8443 authzed/spicedb:v1.57.1 serve --grpc-preshared-key 'it'\\''s a key'",
		"authzcollect memory -cgroup /sys/fs/cgroup/docker/a1 -interval 100ms -duration 10s",
		"go run ./bench/cmd/authzreport -run bench/results/run.json",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(md, "authz | 0123abc | 1.00 ms | 2.36 ms | 1000/s") {
		t.Error("the sweep run over the SLO was counted")
	}
	// Every chart is well-formed XML.
	for _, f := range files[1:] {
		dec := xml.NewDecoder(bytes.NewReader(f.Body))
		for {
			_, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", f.Path, err)
			}
		}
	}
}

func TestReadErrors(t *testing.T) {
	cases := []struct {
		name string
		edit func(r *Run)
		want string
	}{
		{"no title", func(r *Run) { r.Title = "" }, "title and commit"},
		{"bad date", func(r *Run) { r.Date = "1 Dec" }, "YYYY-MM-DD"},
		{"no cpu", func(r *Run) { r.Hardware.VCPUs = 0 }, "hardware"},
		{"no limits", func(r *Run) { r.Limits.CPUs = 0 }, "limits"},
		{"no scenarios", func(r *Run) { r.Scenarios = nil }, "no scenarios"},
		{"bad key", func(r *Run) { r.Scenarios[0].Key = "Check/1" }, "scenario key"},
		{"repeated key", func(r *Run) { r.Scenarios[1].Key = "check" }, "scenario key"},
		{"no title scenario", func(r *Run) { r.Scenarios[0].Title = "" }, "needs a title"},
		{"negative slo", func(r *Run) { r.Scenarios[0].SLO = -1 }, "negative slo"},
		{"repeated product", func(r *Run) { r.Scenarios[0].Products[1].Name = "authz" }, "empty or repeated"},
		{"no load", func(r *Run) { r.Scenarios[0].Products[0].Load = "" }, "no load result"},
		{"negative cpus", func(r *Run) { r.Scenarios[0].Products[0].CPUs = -2 }, "negative cpus"},
		{"sweep without slo", func(r *Run) { r.Scenarios[0].SLO = 0 }, "needs slo_p99_ms"},
		{"unknown baseline", func(r *Run) { r.Scenarios[1].Baseline = "nobody" }, "baseline"},
		{"unknown metric", func(r *Run) { r.Targets[0].Metric = "p42" }, "unknown metric"},
		{"max and min", func(r *Run) { r.Targets[0].Min = 1 }, "one of max or min"},
		{"missing load file", func(r *Run) { r.Scenarios[0].Products[0].Load = "nope.json" }, "nope.json"},
		{"no such op", func(r *Run) { r.Scenarios[1].Op = "check" }, "no operation check"},
		{"sweep op", func(r *Run) { r.Scenarios[0].Products[0].Sweep = []string{"mcp/fake.json"} }, "no operation check"},
		{"missing sweep", func(r *Run) { r.Scenarios[0].Products[0].Sweep = []string{"nope.json"} }, "nope.json"},
		{"not a load file", func(r *Run) { r.Scenarios[0].Products[0].Load = "check/authz-idle.json" }, "no histogram"},
		{"memory file", func(r *Run) { r.Scenarios[0].Products[0].MemoryIdle = "nope.json" }, "nope.json"},
		{"load memory file", func(r *Run) { r.Scenarios[0].Products[0].MemoryLoad = "check/authz-cold.json" }, "no samples"},
		{"cold start file", func(r *Run) { r.Scenarios[0].Products[0].ColdStart = "check/authz-idle.json" }, "no runs"},
		{"missing cold start file", func(r *Run) { r.Scenarios[0].Products[0].ColdStart = "nope.json" }, "nope.json"},
		{"unknown image", func(r *Run) { r.Scenarios[0].Products[0].Image = "authz:latest" }, "is not in "},
		{"missing images", func(r *Run) { r.Images = "nope.json" }, "nope.json"},
		{"target scenario", func(r *Run) { r.Targets[0].Scenario = "lookup" }, "no scenario lookup"},
		{"target product", func(r *Run) { r.Targets[0].Product = "Zanzibar" }, "no product Zanzibar"},
		{"added without baseline", func(r *Run) { r.Targets[2].Scenario = "check" }, "needs a baseline"},
		{"added of the baseline", func(r *Run) { r.Targets[2].Product = "upstream alone" }, "needs a baseline"},
		{"no qualifying sweep", func(r *Run) { r.Targets[4].Product = "SpiceDB" }, "no sweep run of SpiceDB"},
		{"no memory", func(r *Run) { r.Targets[5].Product = "OpenFGA" }, "no memory_idle file"},
		{"no cold start", func(r *Run) { r.Targets[7].Product = "OpenFGA" }, "no cold start file"},
		{"no image", func(r *Run) { r.Targets[8].Scenario, r.Targets[8].Product = "mcp", "upstream alone" }, "has no image"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Read(editedRun(t, c.edit))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
		})
	}
	t.Run("no request succeeded", func(t *testing.T) {
		dir := t.TempDir()
		r := loadResult(nil, 10, false, opSpec{"check", 1, time.Millisecond})
		r.Ops[0].Errors, r.Ops[0].OK = r.Ops[0].OK, 0
		b, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(dir, "l.json"), b, 0o644)
		_, err := Read(editedRun(t, func(r *Run) { r.Scenarios[0].Products[1].Load = filepath.Join(dir, "l.json") }))
		if err == nil || !strings.Contains(err.Error(), "no request succeeded") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("missing manifest", func(t *testing.T) {
		if _, err := Read(filepath.Join(t.TempDir(), "run.json")); err == nil {
			t.Fatal("read a missing manifest")
		}
	})
	t.Run("bad json", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "run.json")
		os.WriteFile(path, []byte("{"), 0o644)
		if _, err := Read(path); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("op without histogram", func(t *testing.T) {
		dir := t.TempDir()
		r := loadResult(nil, 10, true, opSpec{"check", 1, time.Millisecond})
		r.Ops[0].Latency.Hist = nil
		b, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(dir, "l.json"), b, 0o644)
		if _, err := readLoad(filepath.Join(dir, "l.json")); err == nil || !strings.Contains(err.Error(), "check has no histogram") {
			t.Fatalf("got %v", err)
		}
	})
}

// editedRun writes the fixture's manifest, changed by edit, to a temporary
// directory and returns its path. Its files are named by absolute paths,
// so the manifest still finds the fixture's results; edit may name others
// absolutely.
func editedRun(t *testing.T, edit func(r *Run)) string {
	t.Helper()
	base, err := os.ReadFile("testdata/run/run.json")
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs("testdata/run")
	var r Run
	if err := json.Unmarshal(base, &r); err != nil {
		t.Fatal(err)
	}
	join := func(f *string) {
		if *f != "" && !filepath.IsAbs(*f) {
			*f = filepath.Join(abs, *f)
		}
	}
	join(&r.Images)
	join(&r.PGO)
	join(&r.MCPPath)
	edit(&r)
	for i := range r.Scenarios {
		for j := range r.Scenarios[i].Products {
			p := &r.Scenarios[i].Products[j]
			for _, f := range []*string{&p.Load, &p.MemoryIdle, &p.MemoryLoad, &p.ColdStart} {
				join(f)
			}
			for k := range p.Sweep {
				join(&p.Sweep[k])
			}
		}
	}
	b, _ := json.Marshal(r)
	path := filepath.Join(t.TempDir(), "run.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// A product whose load run did not keep up is published as such: no
// latency, added latency or throughput, a sentence saying what it achieved,
// no percentile line, its latency bars marked, and a latency target on it
// not met; its memory and cold start still are. A baseline that did not
// keep up leaves the added latencies out.
func TestReportDidNotKeepUp(t *testing.T) {
	slow := filepath.Join(t.TempDir(), "fake-slow.json")
	b, _ := json.Marshal(loadResult(nil, 200, false, opSpec{"mcp_call", 1, time.Millisecond}))
	if err := os.WriteFile(slow, b, 0o644); err != nil {
		t.Fatal(err)
	}
	path := editedRun(t, func(r *Run) {
		r.Scenarios[0].Products[1].Load = "check/spicedb-1000.json"
		r.Scenarios[0].Products[1].Sweep = nil
		r.Scenarios[1].Products[0].Load = slow
		r.Targets[0].Product = "SpiceDB"
	})
	d, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	spicedb := d.Scenarios[0].Products[1]
	if spicedb.Kept() || !d.Scenarios[0].Products[0].Kept() {
		t.Fatal("Kept is wrong")
	}
	dir := t.TempDir()
	files, err := d.Render(filepath.Join(dir, "B.md"), filepath.Join(dir, "charts"), "run.json")
	if err != nil {
		t.Fatal(err)
	}
	md := string(files[0].Body)
	l := spicedb.Load
	for _, want := range []string{
		"| SpiceDB | v1.57.1 | did not keep up | did not keep up | none within the SLO | ",
		fmt.Sprintf("SpiceDB did not keep up with 1000 requests per second: it answered %s/s, with 12 of %s requests never sent and 0 errors, so it has no latency at that rate and was not swept to higher rates.",
			num(l.Achieved), thousands(l.Scheduled)),
		"| " + d.Run.Targets[0].Name + " | did not keep up | ",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if !strings.Contains(md, "| SpiceDB | check | ") {
		t.Error("the operations table lacks the requests SpiceDB did send")
	}
	// The MCP scenario's baseline did not keep up: no added latency for anyone.
	mcp := md[strings.Index(md, "## "+d.Scenarios[1].Title):]
	mcp = mcp[:strings.Index(mcp, "<details>")]
	for _, p := range d.Scenarios[1].Products[1:] {
		if !strings.Contains(mcp, "| "+p.Name+" | "+p.Version+" | ") {
			t.Fatalf("no row for %s:\n%s", p.Name, mcp)
		}
	}
	for _, p := range d.Scenarios[1].Products {
		o := d.Scenarios[1].headline(p)
		row := "| " + p.Name + " | " + p.Version + " | " + ms(o.Latency.P50) + " ms | " + ms(o.Latency.P99) + " ms |  |  |"
		if p == d.Scenarios[1].Baseline {
			row = "| " + p.Name + " | " + p.Version + " | did not keep up | did not keep up |  |  |"
		}
		if !strings.Contains(mcp, row) {
			t.Errorf("no row %q: added latencies were given over a baseline that did not keep up?\n%s", row, mcp)
		}
	}
	v, ok, err := d.measure(Target{Scenario: "mcp", Product: d.Scenarios[1].Products[1].Name, Metric: "added_p99", Max: 1})
	if err != nil || ok || !math.IsNaN(v) {
		t.Errorf("added p99 over a baseline that did not keep up = %v, %v, %v", v, ok, err)
	}
	for _, f := range files[1:] {
		svg := string(f.Body)
		switch {
		case strings.HasSuffix(f.Path, "check-latency.svg"):
			if !strings.Contains(svg, "did not keep up") {
				t.Error("the latency chart does not say SpiceDB did not keep up")
			}
		case strings.HasSuffix(f.Path, "check-percentiles.svg"):
			if strings.Contains(svg, "SpiceDB") {
				t.Error("the percentile chart has a line for SpiceDB")
			}
		case strings.HasSuffix(f.Path, "check-throughput.svg"):
			if !strings.Contains(svg, "did not keep up") {
				t.Error("the throughput chart does not say SpiceDB did not keep up")
			}
		}
	}
}

// A report without targets, images, sweeps, memory or cold starts has
// none of their sections, columns or charts, and a manifest given by an
// absolute path still links the charts relative to the report.
func TestReportMinimal(t *testing.T) {
	dir := t.TempDir()
	abs, _ := filepath.Abs("testdata/run/check/openfga.json")
	run := Run{Title: "One product.", Date: "2026-12-02", Commit: "abc", Hardware: Hardware{CPU: "x", VCPUs: 2}, Limits: Limits{CPUs: 1},
		Scenarios: []Scenario{{Key: "all-ops", Title: "Everything", Products: []Product{{Name: "OpenFGA", Version: "v1", Load: abs}}}}}
	b, _ := json.Marshal(run)
	os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644)
	d, err := Read(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := d.Render(filepath.Join(dir, "docs", "B.md"), filepath.Join(dir, "charts"), "run.json")
	if err != nil {
		t.Fatal(err)
	}
	md := string(files[0].Body)
	if len(files) != 3 {
		t.Errorf("%d files, want the report and two charts", len(files))
	}
	for _, want := range []string{"One product. Measured on 2026-12-02", "on one machine, 2 vCPUs (x), each product limited to 1 vCPUs. ",
		"`authzdata -size ?` seed 0.", "the table gives the whole mix.", "| OpenFGA | v1 | 3.86 ms | 13.3 ms |\n", "](../charts/all-ops-latency.svg)",
		"| OpenFGA | v1 |  |"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, unwanted := range []string{"## Targets", "## Footprint", "throughput per vCPU", "memory idle", "| Machine |"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("report has %q", unwanted)
		}
	}
}

func TestHelpers(t *testing.T) {
	for v, want := range map[float64]string{0: "0", 0.0004: "0.000", 0.5: "0.500", 1: "1.00", 9.999: "10.00", 12: "12.0", 12.34: "12.3", 123.4: "123", -2.5: "-2.50"} {
		if got := num(v); got != want {
			t.Errorf("num(%v) = %q, want %q", v, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 999999: "999,999", 1234567: "1,234,567", -1234: "-1,234"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
	for _, c := range []struct{ max, top, step float64 }{{0, 1, 0.2}, {math.NaN(), 1, 0.2}, {math.Inf(1), 1, 0.2}, {1, 1, 0.2}, {4.47, 5, 1},
		{7, 8, 2}, {32.2, 40, 10}, {0.003, 0.003, 0.001}, {123, 150, 50}, {1000, 1000, 200}} {
		top, step := niceScale(c.max)
		if math.Abs(top-c.top) > 1e-9 || math.Abs(step-c.step) > 1e-9 {
			t.Errorf("niceScale(%v) = %v, %v, want %v, %v", c.max, top, step, c.top, c.step)
		}
	}
	for s, want := range map[string]string{"-rate": "-rate", "a b": "'a b'", "it's": `'it'\''s'`, "": "''", "x=1,y=2": "x=1,y=2", `{"a":1}`: `'{"a":1}'`} {
		if got := shellQuote(s); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", s, got, want)
		}
	}
	args := []string{"-api", "x", "--mix=a=1", "mix", "-label", "-mix"}
	if v, ok := flagValue(args, "mix"); !ok || v != "a=1" {
		t.Errorf("flagValue mix = %q %v", v, ok)
	}
	if v, ok := flagValue(args, "api"); !ok || v != "x" {
		t.Errorf("flagValue api = %q %v", v, ok)
	}
	if _, ok := flagValue([]string{"-rate"}, "rate"); ok {
		t.Error("a flag with no value has one")
	}
	if _, ok := flagValue([]string{"mix", "a=1"}, "mix"); ok {
		t.Error("an argument without a dash is a flag")
	}
	r := loadResult(nil, 10, true, opSpec{"check", 3, time.Millisecond}, opSpec{"write", 1, time.Millisecond})
	if got := mixOf(r); got != "check=3,write=1" {
		t.Errorf("mixOf without -mix = %q", got)
	}
	if qs := percentiles(1); len(qs) != 1 || qs[0] != 0 {
		t.Errorf("percentiles(1) = %v", qs)
	}
	if qs := percentiles(1_000_000); len(qs) != 41 || math.Abs(qs[40]-0.9999) > 1e-12 || math.Abs(qs[10]-0.9) > 1e-12 {
		t.Errorf("percentiles(1e6) = %d ranks, last %v", len(qs), qs[len(qs)-1])
	}
	if qs := percentiles(1000); math.Abs(qs[len(qs)-1]-0.999) > 1e-12 {
		t.Errorf("percentiles(1000) ends at %v", qs[len(qs)-1])
	}
}

func TestCharts(t *testing.T) {
	c := BarChart{Title: "A & B <chart>", Unit: "ms", Groups: []string{"one", "two"},
		Series: []Series{{Name: "p50", Values: []float64{1, math.NaN()}}, {Name: "p99", Values: []float64{0, 3}}}}
	svg := string(c.SVG())
	for _, want := range []string{`aria-label="A &amp; B &lt;chart&gt;"`, "not measured", "prefers-color-scheme:dark", `fill="#2f6fdb"`, `fill="#e07b39"`,
		"<title>two p99: 3.00 ms</title>", `text-anchor="middle">3<`} {
		if !strings.Contains(svg, want) {
			t.Errorf("bar chart lacks %q", want)
		}
	}
	if strings.Contains(svg, "<script") || strings.Contains(svg, "href") {
		t.Error("a chart refers to something outside itself")
	}
	empty := BarChart{Title: "nothing", Groups: []string{"a"}, Series: []Series{{Name: "s", Values: []float64{math.NaN()}}}}
	if !strings.Contains(string(empty.SVG()), "not measured") {
		t.Error("an empty chart says nothing")
	}
	p := PercentileChart{Title: "p", Unit: "ms", Lines: []Line{{Name: "a", Points: []Point{{0, 1}, {0.9, 2}, {0.99999, 4}}}}}
	ps := string(p.SVG())
	for _, want := range []string{"99.99%", "percentile", `stroke="#2f6fdb"`, "<title>a</title>", "64.0,"} {
		if !strings.Contains(ps, want) {
			t.Errorf("percentile chart lacks %q", want)
		}
	}
	// A rank past 99.99% is drawn at the right edge, not beyond it.
	if !strings.Contains(ps, "736.0,") {
		t.Errorf("the last point is not at the right edge:\n%s", ps)
	}
}

// authzcollect image writes references in full (docker.io/...); a
// manifest names an image as compose.yaml does, and the two match.
func TestImageReferenceInFull(t *testing.T) {
	dir := t.TempDir()
	abs, _ := filepath.Abs("testdata/run/check/openfga.json")
	short := "openfga/openfga:v1.23.0@sha256:2a1b4ef95f2f27e6d420f11cf14390b4f537e699de8d18b6a07d8b355e11cf02"
	sizes := []collect.ImageSize{{Reference: "docker.io/" + short, Digest: "sha256:cc33", Platform: "linux/amd64",
		LayerBytes: []int64{28000000}, CompressedBytes: 28017772}}
	b, _ := json.Marshal(sizes)
	os.WriteFile(filepath.Join(dir, "images.json"), b, 0o644)
	run := Run{Title: "t", Date: "2026-12-02", Commit: "abc", Hardware: Hardware{CPU: "x", VCPUs: 2}, Limits: Limits{CPUs: 1},
		Images:    "images.json",
		Scenarios: []Scenario{{Key: "c", Title: "C", Products: []Product{{Name: "OpenFGA", Version: "v1.23.0", Image: short, Load: abs}}}}}
	b, _ = json.Marshal(run)
	os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644)
	d, err := Read(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	if p := d.Scenarios[0].Products[0]; p.Image == nil || p.Image.CompressedBytes != 28017772 {
		t.Errorf("image not matched: %+v", p.Image)
	}
	if imageKey("not a reference!") != "not a reference!" || imageKey("redis:8") != "docker.io/library/redis:8" {
		t.Errorf("imageKey: %q, %q", imageKey("not a reference!"), imageKey("redis:8"))
	}
}
