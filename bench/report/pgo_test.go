package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pgoFixture is a measurement of a profile-guided build: three rounds,
// the build with the profile faster in each but one.
func pgoFixture() PGO {
	return PGO{
		Date: "2026-12-02", Commit: "4567def",
		Hardware: Hardware{Machine: "local", CPU: "AMD EPYC 7763", VCPUs: 4, Go: "go1.27.4"},
		About:    "The scenario is the published MCP one.", GatewayCPUs: 2,
		Rate: 200, Warmup: "5s", Duration: "30s", SLO: 10, LoadCeiling: 6000,
		Profile: PGOProfile{Path: "cmd/authz/default.pgo", SHA256: strings.Repeat("ab", 32), Bytes: 123456,
			Commit: "4567def", Rate: 500, Duration: "1m0s", Samples: 2345},
		Commands: []string{"go run ./bench/cmd/authzpgo run -rounds=3"},
		Builds: []PGOBuild{
			{Name: "without the profile", Flag: "-pgo=off", BinaryBytes: 12_000_000, Rounds: []PGORound{
				{P50: 2_000_000, P99: 5_000_000, CPUPerCall: 400_000, Sustained: 2000},
				{P50: 2_100_000, P99: 5_500_000, CPUPerCall: 410_000, Sustained: 2100},
				{P50: 1_900_000, P99: 4_800_000, CPUPerCall: 390_000, Sustained: 1900},
			}},
			{Name: "with the profile", Flag: "-pgo=cmd/authz/default.pgo", BinaryBytes: 12_480_000, Rounds: []PGORound{
				{P50: 1_800_000, P99: 4_500_000, CPUPerCall: 360_000, Sustained: 2300},
				{P50: 2_200_000, P99: 5_600_000, CPUPerCall: 420_000, Sustained: 2000},
				{P50: 1_700_000, P99: 4_400_000, CPUPerCall: 350_000, Sustained: 2400},
			}},
		},
	}
}

func TestPGOSummary(t *testing.T) {
	p := pgoFixture()
	a, b := p.Builds[0].Summary(), p.Builds[1].Summary()
	if a != (PGOSummary{P50: 2_000_000, P99: 5_000_000, CPUPerCall: 400_000, Sustained: 2000}) ||
		b != (PGOSummary{P50: 1_800_000, P99: 4_500_000, CPUPerCall: 360_000, Sustained: 2300}) {
		t.Fatalf("summaries %+v %+v", a, b)
	}
	if m := median([]int64{4, 1, 3, 2}); m != 2 {
		t.Fatalf("median of four: %d", m)
	}
	if m := median(nil); m != 0 {
		t.Fatalf("median of none: %d", m)
	}
	if c := change(0, 5); c != "n/a" {
		t.Fatal(c)
	}
	if c := change(200, 150); c != "-25.0%" {
		t.Fatal(c)
	}
	if c := change(100, 110); c != "+10.0%" {
		t.Fatal(c)
	}
}

func TestPGOCheck(t *testing.T) {
	ok := pgoFixture()
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(p *PGO){
		"no commit":        func(p *PGO) { p.Commit = "" },
		"no about":         func(p *PGO) { p.About = "" },
		"bad date":         func(p *PGO) { p.Date = "2 Dec" },
		"no cpu":           func(p *PGO) { p.Hardware.CPU = "" },
		"no vcpus":         func(p *PGO) { p.Hardware.VCPUs = 0 },
		"no gateway cpus":  func(p *PGO) { p.GatewayCPUs = 0 },
		"no rate":          func(p *PGO) { p.Rate = 0 },
		"no slo":           func(p *PGO) { p.SLO = 0 },
		"no ceiling":       func(p *PGO) { p.LoadCeiling = 0 },
		"bad warmup":       func(p *PGO) { p.Warmup = "soon" },
		"bad duration":     func(p *PGO) { p.Duration = "" },
		"bad rec duration": func(p *PGO) { p.Profile.Duration = "1 minute" },
		"no path":          func(p *PGO) { p.Profile.Path = "" },
		"bad sha":          func(p *PGO) { p.Profile.SHA256 = "AB" },
		"no samples":       func(p *PGO) { p.Profile.Samples = 0 },
		"no rec commit":    func(p *PGO) { p.Profile.Commit = "" },
		"one build":        func(p *PGO) { p.Builds = p.Builds[:1] },
		"unnamed build":    func(p *PGO) { p.Builds[1].Name = "" },
		"no binary size":   func(p *PGO) { p.Builds[0].BinaryBytes = 0 },
		"no rounds":        func(p *PGO) { p.Builds[0].Rounds, p.Builds[1].Rounds = nil, nil },
		"uneven rounds":    func(p *PGO) { p.Builds[1].Rounds = p.Builds[1].Rounds[:2] },
		"p99 below p50":    func(p *PGO) { p.Builds[1].Rounds[0].P99 = 1 },
		"no cpu per call":  func(p *PGO) { p.Builds[0].Rounds[2].CPUPerCall = 0 },
		"nothing held":     func(p *PGO) { p.Builds[0].Rounds[1].Sustained = 0 },
	} {
		p := pgoFixture()
		f(&p)
		if err := p.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReportPGO(t *testing.T) {
	files := render(t, "testdata/run/run.json", t.TempDir())
	md := string(files[0].Body)
	i, j := strings.Index(md, "## Profile-guided build"), strings.Index(md, "## Footprint")
	if i < 0 || j < i || strings.Index(md, "## MCP tool calls") > i {
		t.Fatalf("the section is not between the scenarios and the footprint:\n%s", md)
	}
	sec := md[i:j]
	for _, want := range []string{
		"`cmd/authz/default.pgo`", "recorded at 500 calls per second for 1m0s (2,345 samples, at commit `4567def`)",
		"200 calls per second for 30s after a 5s warmup", "p99 within 10 ms", "median of 3 rounds", "sustained 6000/s",
		"| without the profile (`-pgo=off`) | 12.0 MB | 2.00 ms | 5.00 ms | 400 µs | 1000/s |",
		"| with the profile (`-pgo=cmd/authz/default.pgo`) | 12.5 MB | 1.80 ms | 4.50 ms | 360 µs | 1150/s |",
		"| change | +4.0% | -10.0% | -10.0% | -10.0% | +15.0% |",
		"| 2 | with the profile | 2.20 | 5.60 | 420 | 2000 |",
		"go run ./bench/cmd/authzpgo run -rounds=3",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("section lacks %q:\n%s", want, sec)
		}
	}
	if strings.Contains(sec, "load side's limit") {
		t.Errorf("builds well under the ceiling are said to be limited by it:\n%s", sec)
	}
}

// writePGO writes a measurement next to an edited manifest naming it.
func writePGO(t *testing.T, edit func(p *PGO)) string {
	t.Helper()
	p := pgoFixture()
	edit(&p)
	b, _ := json.Marshal(p)
	path := filepath.Join(t.TempDir(), "pgo.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return editedRun(t, func(r *Run) { r.PGO = path })
}

func TestReportPGOAtTheCeiling(t *testing.T) {
	for _, tc := range []struct {
		ceiling int
		want    string
	}{
		{2500, "the build with the profile is within 10% of it"},
		{2100, "both builds are within 10% of it"},
	} {
		manifest := writePGO(t, func(p *PGO) { p.LoadCeiling = tc.ceiling })
		md := string(render(t, manifest, t.TempDir())[0].Body)
		if !strings.Contains(md, tc.want) || !strings.Contains(md, "load side's limit") {
			t.Errorf("ceiling %d: no %q", tc.ceiling, tc.want)
		}
	}
}

func TestReadPGOErrors(t *testing.T) {
	if _, err := Read(editedRun(t, func(r *Run) { r.PGO = filepath.Join(t.TempDir(), "missing.json") })); err == nil {
		t.Fatal("a missing pgo file read")
	}
	if _, err := Read(writePGO(t, func(p *PGO) { p.LoadCeiling = 0 })); err == nil || !strings.Contains(err.Error(), "load_ceiling") {
		t.Fatalf("an invalid pgo file: %v", err)
	}
	// Without one, there is no section.
	md := string(render(t, editedRun(t, func(r *Run) { r.PGO = "" }), t.TempDir())[0].Body)
	if strings.Contains(md, "Profile-guided") {
		t.Fatal("a section without a measurement")
	}
}
