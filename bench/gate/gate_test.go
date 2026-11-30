package gate

import (
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testFile(metrics ...*Metric) *File {
	return &File{Settings: Settings{Runs: 20, Rounds: 10, K: 3, Alpha: 0.01, BenchTime: "100x"}, Metrics: metrics}
}

func goMetric(name, stat string, floor, slack float64) *Metric {
	return &Metric{Name: name, Source: "go", Package: "p", Bench: "BenchmarkX", Stat: stat, Floor: floor, Slack: slack}
}

func noisy(r *rand.Rand, n int, median, cv float64) []float64 {
	xs := make([]float64, n)
	for i := range xs {
		xs[i] = median * (1 + cv*r.NormFloat64())
	}
	return xs
}

func TestMedianMAD(t *testing.T) {
	if Median(nil) != 0 || Median([]float64{3}) != 3 || Median([]float64{4, 1, 3}) != 3 || Median([]float64{4, 1, 3, 2}) != 2.5 {
		t.Fatal("median")
	}
	xs := []float64{1, 1, 2, 2, 4, 6, 9}
	if MAD(xs) != 1 {
		t.Fatalf("MAD = %v, want 1", MAD(xs))
	}
	if xs[6] != 9 {
		t.Fatal("Median sorted its argument")
	}
}

func TestMannWhitneyGreater(t *testing.T) {
	near := func(got, want float64) bool { return math.Abs(got-want) < 1e-4 }
	// Completely separated, n = 5 each: U = 25, mean 12.5, variance
	// 25*11/12, z = 12/4.7871 = 2.5067.
	a, b := []float64{1, 2, 3, 4, 5}, []float64{6, 7, 8, 9, 10}
	if p := MannWhitneyGreater(a, b); !near(p, 0.0060914) {
		t.Fatalf("separated p = %v", p)
	}
	if p := MannWhitneyGreater(b, a); p < 0.99 {
		t.Fatalf("reversed p = %v", p)
	}
	// Ties use midranks and the tie-corrected variance: a = {1,1,2},
	// b = {2,3,3}. Ranks 1.5 1.5 3.5 | 3.5 5.5 5.5, R_b = 14.5, U = 8.5,
	// ties 2^3-2 three times = 18, variance 9/12*(7-18/30) = 4.8.
	if p := MannWhitneyGreater([]float64{1, 1, 2}, []float64{2, 3, 3}); !near(p, 0.5*math.Erfc((8.5-4.5-0.5)/math.Sqrt(4.8)/math.Sqrt2)) {
		t.Fatalf("tied p = %v", p)
	}
	if MannWhitneyGreater([]float64{2, 2, 2}, []float64{2, 2}) != 1 || MannWhitneyGreater(nil, b) != 1 {
		t.Fatal("no difference must give 1")
	}
	// Allocation counts: 0 every run against 1 every run is significant.
	if p := MannWhitneyGreater(make([]float64, 10), []float64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1}); p > 1e-4 {
		t.Fatalf("0 -> 1 allocs p = %v", p)
	}
}

func TestParseAndValidate(t *testing.T) {
	good := `{"settings":{"baseline_runs":20,"compare_rounds":10,"band_k":3,"alpha":0.01,"benchtime":"200ms",
	  "serve":{"size":"100k","mix":"check=1","rate":10,"workers":2,"duration":"1s"}},
	 "metrics":[{"name":"a","source":"go","package":"p","bench":"BenchmarkA","stat":"ns/op","floor":0.05},
	            {"name":"b","source":"serve","op":"check","stat":"p99","floor":0.2,"limit":5000000}]}`
	f, err := Parse([]byte(good))
	if err != nil || len(f.Metrics) != 2 || *f.Metrics[1].Limit != 5e6 {
		t.Fatalf("Parse = %v, %v", f, err)
	}
	for name, edit := range map[string][2]string{
		"unknown field":   {`"floor":0.05}`, `"floor":0.05,"x":1}`},
		"runs":            {`"baseline_runs":20`, `"baseline_runs":2`},
		"rounds":          {`"compare_rounds":10`, `"compare_rounds":1`},
		"k":               {`"band_k":3`, `"band_k":0`},
		"alpha":           {`"alpha":0.01`, `"alpha":0.7`},
		"benchtime":       {`"benchtime":"200ms"`, `"benchtime":""`},
		"source":          {`"source":"go"`, `"source":"js"`},
		"go stat":         {`"stat":"ns/op"`, `"stat":"p99"`},
		"go bench":        {`"bench":"BenchmarkA"`, `"bench":"A"`},
		"serve stat":      {`"stat":"p99"`, `"stat":"ns/op"`},
		"serve op":        {`"op":"check"`, `"op":""`},
		"duplicate":       {`"name":"b"`, `"name":"a"`},
		"no name":         {`"name":"b"`, `"name":""`},
		"negative":        {`"floor":0.2`, `"floor":-1`},
		"no floor":        {`"floor":0.05}`, `"floor":0}`},
		"serve settings":  {`"rate":10`, `"rate":0`},
		"no metrics":      {`"metrics":[{"name":"a"`, `"metrics":[],"x":[{"name":"a"`},
		"empty baseline":  {`"floor":0.05}`, `"floor":0.05,"baseline":{"samples":[]}}`},
		"not json":        {`{"settings"`, `{"settings`},
		"go metric op":    {`"bench":"BenchmarkA"`, `"bench":"BenchmarkA","op":"x"`},
		"serve with pkg":  {`"op":"check"`, `"op":"check","package":"p"`},
		"negative limit":  {`"limit":5000000`, `"limit":-1`},
		"negative slack":  {`"floor":0.2`, `"floor":0.2,"slack":-1`},
		"serve no mix":    {`"mix":"check=1"`, `"mix":""`},
		"serve no worker": {`"workers":2`, `"workers":0`},
	} {
		if !strings.Contains(good, edit[0]) {
			t.Fatalf("%s: %q not in the file", name, edit[0])
		}
		if _, err := Parse([]byte(strings.Replace(good, edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("Load of a missing file")
	}
}

// The committed thresholds file must parse, and every gated benchmark must
// exist where it says, so a rename cannot silently drop a metric.
func TestCommittedThresholds(t *testing.T) {
	f, err := Load("../thresholds.json")
	if err != nil {
		t.Fatal(err)
	}
	if f.Settings.Runs != 20 {
		t.Errorf("baseline_runs = %d, the roadmap asks for 20", f.Settings.Runs)
	}
	for _, m := range f.Metrics {
		if m.Baseline != nil && len(m.Baseline.Samples) != f.Settings.Runs {
			t.Errorf("%s: %d baseline samples, want %d", m.Name, len(m.Baseline.Samples), f.Settings.Runs)
		}
		if m.Source != "go" {
			continue
		}
		top, _, _ := strings.Cut(m.Bench, "/")
		files, _ := filepath.Glob(filepath.Join("..", "..", m.Package, "*_test.go"))
		found := false
		for _, fn := range files {
			b, _ := os.ReadFile(fn)
			if strings.Contains(string(b), "func "+top+"(b *testing.B)") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s in %s", m.Name, top, m.Package)
		}
	}
	if err := f.Save(filepath.Join(t.TempDir(), "t.json")); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluate(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	limit := 2000.0
	ns := goMetric("ns", "ns/op", 0.05, 0)
	allocs := goMetric("allocs", "allocs/op", 0, 0.5)
	limited := goMetric("limited", "ns/op", 0.05, 0)
	limited.Limit = &limit
	zeroAllocs := goMetric("zero", "allocs/op", 0, 0.5)
	zero := 0.0
	zeroAllocs.Limit = &zero
	f := testFile(ns, allocs, limited, zeroAllocs, goMetric("gone", "ns/op", 0.05, 0), goMetric("added", "ns/op", 0.05, 0))
	base := Samples{"ns": noisy(r, 20, 1000, 0.05), "allocs": make([]float64, 20), "limited": noisy(r, 20, 1500, 0.02),
		"zero": make([]float64, 20), "gone": noisy(r, 20, 10, 0.01)}
	if err := f.SetBaseline(base, Recorded{Commit: "c"}); err == nil {
		t.Fatal("a baseline without every metric")
	}
	base["added"] = noisy(r, 20, 10, 0.01)
	if err := f.SetBaseline(base, Recorded{Commit: "c"}); err != nil {
		t.Fatal(err)
	}
	b := ns.Baseline
	if b.RobustCV < 0.02 || b.RobustCV > 0.09 || b.Band != round(max(0.05, 3*1.2533*b.RobustCV*math.Sqrt(0.2)), 4) {
		t.Fatalf("ns baseline %+v", b)
	}
	if allocs.Baseline.Band != 0 || f.Recorded.Commit != "c" {
		t.Fatal("allocs band or recorded")
	}

	cmpBase := Samples{"ns": noisy(r, 10, 1000, 0.05), "allocs": make([]float64, 10), "limited": noisy(r, 10, 1500, 0.02),
		"zero": make([]float64, 10), "gone": noisy(r, 10, 10, 0.01)}
	verdicts := func(head Samples) map[string]Result {
		out := map[string]Result{}
		for _, res := range f.Evaluate(cmpBase, head) {
			out[res.Name] = res
		}
		return out
	}

	// The same build: everything passes, the added metric is new, the
	// removed one is missing.
	same := Samples{"ns": noisy(r, 10, 1000, 0.05), "allocs": make([]float64, 10), "limited": noisy(r, 10, 1500, 0.02),
		"zero": make([]float64, 10), "added": noisy(r, 10, 10, 0.01)}
	v := verdicts(same)
	for name, want := range map[string]Verdict{"ns": Pass, "allocs": Pass, "limited": Pass, "zero": Pass, "gone": Missing, "added": New} {
		if v[name].Verdict != want {
			t.Errorf("same build %s: %s, want %s (%s)", name, v[name].Verdict, want, v[name].Detail)
		}
	}
	if !v["gone"].Failed() || v["added"].Failed() {
		t.Fatal("missing must fail, new must not")
	}

	// A 40% slower head, one more allocation, a time over the limit and an
	// allocation where the limit is none.
	slow := Samples{"ns": noisy(r, 10, 1400, 0.05), "allocs": []float64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
		"limited": noisy(r, 10, 2500, 0.02), "zero": []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, "gone": noisy(r, 10, 10, 0.01)}
	v = verdicts(slow)
	for name, want := range map[string]Verdict{"ns": Regression, "allocs": Regression, "limited": OverLimit, "zero": OverLimit, "gone": Pass} {
		if v[name].Verdict != want || v[name].Failed() != (want != Pass) {
			t.Errorf("slow %s: %s, want %s (%s)", name, v[name].Verdict, want, v[name].Detail)
		}
	}
	if d := v["ns"].Detail; !strings.Contains(d, "threshold") || v["ns"].Change < 0.3 {
		t.Errorf("regression detail %q change %v", d, v["ns"].Change)
	}

	// Within the band (2% slower, significant or not), and one wild run
	// among normal ones: neither fails.
	slight := Samples{"ns": noisy(r, 10, 1020, 0.01), "gone": append(noisy(r, 9, 10, 0.01), 100)}
	v = verdicts(slight)
	if v["ns"].Verdict != Pass || v["gone"].Verdict != Pass {
		t.Errorf("slight: ns %s, wild run %s", v["ns"].Verdict, v["gone"].Verdict)
	}

	// A large improvement is reported, and passes.
	v = verdicts(Samples{"ns": noisy(r, 10, 500, 0.05)})
	if v["ns"].Verdict != Improved || v["ns"].Failed() || !strings.Contains(v["ns"].Detail, "new baseline") {
		t.Errorf("improved: %+v", v["ns"])
	}

	// From zero: any growth is an infinite change, and a regression.
	z := testFile(goMetric("z", "B/op", 0.02, 16))
	res := z.Evaluate(Samples{"z": make([]float64, 10)}, Samples{"z": {64, 64, 64, 64, 64, 64, 64, 64, 64, 64}})[0]
	if res.Verdict != Regression || !math.IsInf(res.Change, 1) {
		t.Errorf("from zero: %+v", res)
	}
	if num(math.Inf(1)) != "+Inf" || num(1.5) != "1.5" || num(1234.5) != "1234" || num(3) != "3" {
		t.Error("num")
	}
}

func TestParseGoBench(t *testing.T) {
	out := `goos: linux
BenchmarkInProcessCheck/raw-4         	   26868	      9151 ns/op	    3072 B/op	      12 allocs/op
BenchmarkInProcessCheck/engine/token-4         	   19891	     11197 ns/op	    3297 B/op	      18 allocs/op
BenchmarkCheckDeepFolders/depth=10-4        	    2458	    107768 ns/op
BenchmarkNoProcs 	 10	 5.5 ns/op
PASS
`
	res, err := ParseGoBench([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if res["BenchmarkInProcessCheck/raw"]["allocs/op"] != 12 || res["BenchmarkInProcessCheck/engine/token"]["ns/op"] != 11197 ||
		res["BenchmarkCheckDeepFolders/depth=10"]["ns/op"] != 107768 || res["BenchmarkNoProcs"]["ns/op"] != 5.5 {
		t.Fatalf("%v", res)
	}
	for _, bad := range []string{"BenchmarkX-4 10 5 ns/op 3\n", "BenchmarkX-4 10 five ns/op\n"} {
		if _, err := ParseGoBench([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRunnerSame(t *testing.T) {
	a := Runner{Label: "x", GOOS: "linux", GOARCH: "amd64", CPUs: 4, CPU: "c", Go: "go1"}
	b := a
	b.Label, b.Go = "y", "go2"
	if !a.Same(b) {
		t.Fatal("label and Go version are not the class")
	}
	b.CPU = "d"
	if a.Same(b) {
		t.Fatal("another CPU is another class")
	}
	if !strings.HasPrefix(a.String(), "x: linux/amd64, 4 CPUs") {
		t.Fatal(a.String())
	}
}
