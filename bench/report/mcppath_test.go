package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// mcpPathFixture is the MCP path measured before and after: three rounds,
// the upstream drifting between them, after faster in each but one.
func mcpPathFixture() MCPPath {
	return MCPPath{
		Date:     "2026-12-30",
		Hardware: Hardware{Machine: "local", CPU: "AMD EPYC 7763", VCPUs: 4, Go: "go1.27.5"},
		About:    "The scenario is the published MCP one.", GatewayCPUs: 2,
		Rate: 200, Warmup: "5s", Duration: "30s", SLO: 10, LoadCeiling: 6000, TargetAddedP99: 1,
		Commands: []string{"go run ./bench/cmd/authzpgo compare -before=329021d7e0c7"},
		Upstream: []MCPLatency{{P50: 800_000, P99: 1_400_000}, {P50: 900_000, P99: 1_600_000}, {P50: 850_000, P99: 1_500_000}},
		Builds: []MCPBuild{
			{Name: "before", Commit: "329021d7e0c7", BinaryBytes: 27_000_000, Rounds: []MCPRound{
				{P50: 2_000_000, P99: 3_400_000, CPUPerCall: 800_000, Sustained: 2000, PeakRSS: 24_000_000},
				{P50: 2_100_000, P99: 3_700_000, CPUPerCall: 820_000, Sustained: 1900, PeakRSS: 25_000_000},
				{P50: 1_950_000, P99: 3_600_000, CPUPerCall: 790_000, Sustained: 2100, PeakRSS: 23_000_000},
			}},
			{Name: "after", Commit: "347bed540c2b", BinaryBytes: 27_540_000, Rounds: []MCPRound{
				{P50: 1_500_000, P99: 2_300_000, CPUPerCall: 600_000, Sustained: 3000, PeakRSS: 22_000_000},
				{P50: 1_700_000, P99: 2_900_000, CPUPerCall: 640_000, Sustained: 2800, PeakRSS: 22_500_000},
				{P50: 1_600_000, P99: 3_800_000, CPUPerCall: 610_000, Sustained: 3200, PeakRSS: 21_000_000},
			}},
		},
		Notes: []string{"The rest of the added p99 is the audit log's fsync."},
	}
}

func TestMCPPathSummary(t *testing.T) {
	p := mcpPathFixture()
	// Added latency is taken round by round: before's added p99 are
	// 2.0, 2.1 and 2.1 ms, after's 0.9, 1.3 and 2.3 ms.
	a, b := p.Summary(0), p.Summary(1)
	if a != (MCPSummary{P50: 2_000_000, P99: 3_600_000, AddedP50: 1_200_000, AddedP99: 2_100_000, CPUPerCall: 800_000,
		PeakRSS: 24_000_000, Sustained: 2000}) {
		t.Fatalf("before %+v", a)
	}
	if b != (MCPSummary{P50: 1_600_000, P99: 2_900_000, AddedP50: 750_000, AddedP99: 1_300_000, CPUPerCall: 610_000,
		PeakRSS: 22_000_000, Sustained: 3000}) {
		t.Fatalf("after %+v", b)
	}
	if u := p.UpstreamSummary(); u != (MCPLatency{P50: 850_000, P99: 1_500_000}) {
		t.Fatalf("upstream %+v", u)
	}
	if signedMS(-250_000) != "−0.250" || signedMS(1_500_000) != "1.50" {
		t.Fatal(signedMS(-250_000), signedMS(1_500_000))
	}
}

func TestMCPPathCheck(t *testing.T) {
	ok := mcpPathFixture()
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(p *MCPPath){
		"no about":          func(p *MCPPath) { p.About = "" },
		"no commands":       func(p *MCPPath) { p.Commands = nil },
		"bad date":          func(p *MCPPath) { p.Date = "30 Dec" },
		"no cpu":            func(p *MCPPath) { p.Hardware.CPU = "" },
		"no vcpus":          func(p *MCPPath) { p.Hardware.VCPUs = 0 },
		"no gateway cpus":   func(p *MCPPath) { p.GatewayCPUs = 0 },
		"no rate":           func(p *MCPPath) { p.Rate = 0 },
		"no slo":            func(p *MCPPath) { p.SLO = 0 },
		"no ceiling":        func(p *MCPPath) { p.LoadCeiling = 0 },
		"negative target":   func(p *MCPPath) { p.TargetAddedP99 = -1 },
		"bad warmup":        func(p *MCPPath) { p.Warmup = "soon" },
		"bad duration":      func(p *MCPPath) { p.Duration = "" },
		"one build":         func(p *MCPPath) { p.Builds = p.Builds[:1] },
		"no upstream":       func(p *MCPPath) { p.Upstream = nil },
		"upstream p99 < 50": func(p *MCPPath) { p.Upstream[1].P99 = 1 },
		"upstream no p50":   func(p *MCPPath) { p.Upstream[2].P50 = 0 },
		"unnamed build":     func(p *MCPPath) { p.Builds[1].Name = "" },
		"no commit":         func(p *MCPPath) { p.Builds[0].Commit = "" },
		"no binary size":    func(p *MCPPath) { p.Builds[0].BinaryBytes = 0 },
		"uneven rounds":     func(p *MCPPath) { p.Builds[1].Rounds = p.Builds[1].Rounds[:2] },
		"p99 below p50":     func(p *MCPPath) { p.Builds[1].Rounds[0].P99 = 1 },
		"no cpu per call":   func(p *MCPPath) { p.Builds[0].Rounds[2].CPUPerCall = 0 },
		"nothing held":      func(p *MCPPath) { p.Builds[0].Rounds[1].Sustained = 0 },
		"no memory":         func(p *MCPPath) { p.Builds[1].Rounds[1].PeakRSS = 0 },
		"unnamed stage":     func(p *MCPPath) { p.Builds[1].Rounds[0].Stages = []MCPStage{{Runs: 1, Mean: 1}} },
		"stage never ran":   func(p *MCPPath) { p.Builds[1].Rounds[0].Stages = []MCPStage{{Name: "mcp.policy", Mean: 1}} },
		"stage no mean":     func(p *MCPPath) { p.Builds[1].Rounds[0].Stages = []MCPStage{{Name: "mcp.policy", Runs: 1}} },
		"stage p99 < p50": func(p *MCPPath) {
			p.Builds[1].Rounds[0].Stages = []MCPStage{{Name: "a.b", Runs: 1, Mean: 1, P50: 2, P99: 1}}
		},
		"stages unsorted": func(p *MCPPath) {
			p.Builds[0].Rounds[0].Stages = []MCPStage{{Name: "b.b", Runs: 1, Mean: 1}, {Name: "a.b", Runs: 1, Mean: 1}}
		},
		"env without =": func(p *MCPPath) { p.Builds[1].Env = []string{"AUTHZ_MCP_X"} },
		"env no name":   func(p *MCPPath) { p.Builds[1].Env = []string{"=1"} },
		"env backquote": func(p *MCPPath) { p.Builds[1].Env = []string{"AUTHZ_MCP_X=`x`"} },
		"env bar":       func(p *MCPPath) { p.Builds[0].Env = []string{"AUTHZ_MCP_X=a|b"} },
		"stage twice": func(p *MCPPath) {
			p.Builds[0].Rounds[0].Stages = []MCPStage{{Name: "a.b", Runs: 1, Mean: 1}, {Name: "a.b", Runs: 1, Mean: 1}}
		},
	} {
		p := mcpPathFixture()
		f(&p)
		if err := p.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReportMCPPath(t *testing.T) {
	md := string(render(t, "testdata/run/run.json", t.TempDir())[0].Body)
	i, j := strings.Index(md, "## MCP path, before and after"), strings.Index(md, "## Profile-guided build")
	if i < 0 || j < i || strings.Index(md, "## MCP tool calls") > i {
		t.Fatalf("the section is not between the scenarios and the profile-guided build:\n%s", md)
	}
	sec := md[i:j]
	for _, want := range []string{
		"authz mcp before (commit `329021d7e0c7`) against after (commit `347bed540c2b`)",
		"on local, 4 vCPUs (AMD EPYC 7763), built with go1.27.5, on 2026-12-30",
		"200 calls per second for 30s after a 5s warmup", "p99 within 10 ms", "median of 3 rounds", "sustained 6000/s",
		"| upstream alone | | | 0.850 ms | 1.50 ms | | | | | |",
		"| before | `329021d7e0c7` | 27.0 MB | 2.00 ms | 3.60 ms | 1.20 ms | 2.10 ms | 800 µs | 1000/s | 24.0 MB |",
		"| after | `347bed540c2b` | 27.5 MB | 1.60 ms | 2.90 ms | 0.750 ms | 1.30 ms | 610 µs | 1500/s | 22.0 MB |",
		"| change | | +2.0% | -20.0% | -19.4% | -37.5% | -38.1% | -23.8% | +50.0% | -8.3% |",
		"MCP added p99 under 1 ms: 2.10 ms before (not met), 1.30 ms after (**not met**).",
		"The rest of the added p99 is the audit log's fsync.\n\n",
		"| 3 | upstream alone | 0.850 | 1.50 | | | | |",
		"| 3 | after | 1.60 | 3.80 | 2.30 | 610 | 3200 | 21.0 MB |",
		"go run ./bench/cmd/authzpgo compare -before=329021d7e0c7",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("section lacks %q:\n%s", want, sec)
		}
	}
	if strings.Contains(sec, "load side's limit") {
		t.Errorf("builds well under the ceiling are said to be limited by it:\n%s", sec)
	}
}

// writeMCPPath writes a measurement next to an edited manifest naming it.
func writeMCPPath(t *testing.T, edit func(p *MCPPath)) string {
	t.Helper()
	p := mcpPathFixture()
	edit(&p)
	b, _ := json.Marshal(p)
	path := filepath.Join(t.TempDir(), "mcp-path.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return editedRun(t, func(r *Run) { r.MCPPath = path })
}

func TestReportMCPPathVariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(p *MCPPath)
		want []string
		not  []string
	}{
		{"after at the ceiling", func(p *MCPPath) { p.LoadCeiling = 3300 },
			[]string{"the build after is within 10% of it, so its sustained figure is the load side's limit"}, nil},
		{"both at the ceiling", func(p *MCPPath) { p.LoadCeiling = 2100 },
			[]string{"both builds are within 10% of it"}, nil},
		{"target met", func(p *MCPPath) { p.TargetAddedP99 = 1.5 },
			[]string{"under 1.5 ms: 2.10 ms before (not met), 1.30 ms after (**met**)"}, nil},
		{"no target, no notes", func(p *MCPPath) { p.TargetAddedP99, p.Notes = 0, nil },
			nil, []string{"roadmap's target", "fsync"}},
		{"no stages", func(p *MCPPath) {}, nil, []string{"Where the added time goes"}},
		{"no env", func(p *MCPPath) {}, []string{"in front of the same MCP fake. The gateway is pinned"}, []string{"runs with"}},
		{"after with a setting", func(p *MCPPath) {
			p.Builds[1].Env = []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "AUTHZ_MCP_X=1"}
		}, []string{"in front of the same MCP fake, except that after runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer` and `AUTHZ_MCP_X=1`. The gateway is pinned"}, nil},
		{"both with a setting", func(p *MCPPath) {
			p.Builds[0].Env = []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer"}
			p.Builds[1].Env = []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "AUTHZ_MCP_AUDIT_PREALLOCATE=on"}
		}, []string{"in front of the same MCP fake, except that before runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer`, " +
			"and after runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer` and `AUTHZ_MCP_AUDIT_PREALLOCATE=on`. The gateway is pinned"}, nil},
		{"stages", withStages, []string{
			"### Where the added time goes",
			"| Stage | runs per round | before mean | before p50 | before p99 | after mean | after p50 | after p99 |",
			// Medians over the rounds; the before build timed no audit
			// stages, and the after build timed one stage only once.
			"| `mcp.authenticate` | 6000 | 0.010 ms | 0.008 ms | 0.025 ms | 0.010 ms | 0.008 ms | 0.025 ms |",
			"| `mcp.call_tool` | 6000 | 1.90 ms | 1.80 ms | 3.00 ms | 1.40 ms | 1.30 ms | 2.10 ms |",
			"| `mcp.audit_started` | 6000 | — | — | — | 0.200 ms | 0.180 ms | 0.450 ms |",
			"| `mcp.upstream` | 6000 | 1.20 ms | 1.10 ms | 2.00 ms | 0.900 ms | 0.850 ms | 1.60 ms |",
			"| `mcp.zz_other` | 5 | — | — | — | 0.001 ms | 0.001 ms | 0.001 ms |",
			"| call less upstream | | 0.700 ms | | | 0.500 ms | | |",
		}, nil},
		{"faster than the upstream", func(p *MCPPath) {
			for i := range p.Builds[1].Rounds {
				p.Builds[1].Rounds[i].P50 = p.Upstream[i].P50 - 50_000
				p.Builds[1].Rounds[i].P99 = p.Upstream[i].P99 - 100_000
			}
		}, []string{"−0.100 ms after (**met**)", "| 1 | after | 0.750 | 1.30 | −0.100 |", "−0.050 ms"}, nil},
	} {
		md := string(render(t, writeMCPPath(t, tc.edit), t.TempDir())[0].Body)
		for _, w := range tc.want {
			if !strings.Contains(md, w) {
				t.Errorf("%s: no %q", tc.name, w)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(md, w) {
				t.Errorf("%s: %q", tc.name, w)
			}
		}
	}
}

// withStages gives each round stage timings: the before build without
// the audit stages, the after build with them, the call and the upstream
// varying between rounds so the medians are taken.
func withStages(p *MCPPath) {
	for i := range p.Builds {
		for j := range p.Builds[i].Rounds {
			d := int64(j-1) * 100_000 // -0.1, 0, +0.1 ms
			call, up := int64(1_900_000), int64(1_200_000)
			if i == 1 {
				call, up = 1_400_000, 900_000
			}
			st := []MCPStage{
				{Name: "mcp.authenticate", Runs: 6000, Mean: 10_000, P50: 8_000, P99: 25_000},
				{Name: "mcp.call_tool", Runs: 6000, Mean: call + d, P50: call - 100_000 + d, P99: call*3/2 + d + 150_000*int64(1-i)},
				{Name: "mcp.upstream", Runs: 6000, Mean: up + d, P50: up - 50_000 - 50_000*int64(1-i) + d, P99: up*16/9*int64(i) + 2_000_000*int64(1-i) + d},
			}
			if i == 1 {
				st = append(st, MCPStage{Name: "mcp.audit_started", Runs: 6000, Mean: 200_000, P50: 180_000, P99: 450_000})
				if j == 0 {
					st = append(st, MCPStage{Name: "mcp.zz_other", Runs: 5, Mean: 1_000, P50: 1_000, P99: 1_000})
				}
			}
			slices.SortFunc(st, func(a, b MCPStage) int { return strings.Compare(a.Name, b.Name) })
			p.Builds[i].Rounds[j].Stages = st
		}
	}
}

func TestMCPPathStages(t *testing.T) {
	p := mcpPathFixture()
	withStages(&p)
	if err := p.Check(); err != nil {
		t.Fatal(err)
	}
	a, b := p.Stages(0), p.Stages(1)
	if len(a) != 3 || len(b) != 5 {
		t.Fatalf("before %v, after %v", a, b)
	}
	if got := b["mcp.call_tool"]; got != (StageSummary{Rounds: 3, Runs: 6000, Mean: 1_400_000, P50: 1_300_000, P99: 2_100_000}) {
		t.Fatalf("after call_tool %+v", got)
	}
	if got := b["mcp.zz_other"]; got.Rounds != 1 || got.Runs != 5 {
		t.Fatalf("a stage in one round %+v", got)
	}
	if _, ok := a["mcp.audit_started"]; ok {
		t.Fatal("before has a stage it never timed")
	}
}

func TestReadMCPPathErrors(t *testing.T) {
	if _, err := Read(editedRun(t, func(r *Run) { r.MCPPath = filepath.Join(t.TempDir(), "missing.json") })); err == nil {
		t.Fatal("a missing mcp_path file read")
	}
	if _, err := Read(writeMCPPath(t, func(p *MCPPath) { p.Upstream = nil })); err == nil || !strings.Contains(err.Error(), "upstream") {
		t.Fatalf("an invalid mcp_path file: %v", err)
	}
	md := string(render(t, editedRun(t, func(r *Run) { r.MCPPath = "" }), t.TempDir())[0].Body)
	if strings.Contains(md, "MCP path, before and after") {
		t.Fatal("a section without a measurement")
	}
}

// The steps of a piece of work on the MCP path each get a section of
// their own after the before-and-after one, in order, under their titles.
func TestReportMCPSteps(t *testing.T) {
	dir := t.TempDir()
	var steps []string
	for i, title := range []string{"MCP path, step 1: stage timings", "MCP path, step 2: earlier answers"} {
		p := mcpPathFixture()
		p.Title = title
		withStages(&p)
		b, _ := json.Marshal(p)
		path := filepath.Join(dir, "step-"+string(rune('1'+i))+".json")
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, path)
	}
	md := string(render(t, editedRun(t, func(r *Run) { r.MCPSteps = steps }), t.TempDir())[0].Body)
	i := strings.Index(md, "## MCP path, before and after")
	j := strings.Index(md, "## MCP path, step 1: stage timings")
	k := strings.Index(md, "## MCP path, step 2: earlier answers")
	l := strings.Index(md, "## Profile-guided build")
	if i < 0 || j < i || k < j || l < k {
		t.Fatalf("sections out of order (%d %d %d %d):\n%s", i, j, k, l, md)
	}
	if n := strings.Count(md[j:l], "### Where the added time goes"); n != 2 {
		t.Fatalf("%d stage breakdowns in the steps, want 2", n)
	}
	if strings.Contains(md[i:j], "### Where the added time goes") {
		t.Fatal("the section without stage timings has a breakdown")
	}

	// A step without a title, or one that does not check, is refused.
	p := mcpPathFixture()
	b, _ := json.Marshal(p)
	untitled := filepath.Join(dir, "untitled.json")
	if err := os.WriteFile(untitled, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(editedRun(t, func(r *Run) { r.MCPSteps = []string{untitled} })); err == nil || !strings.Contains(err.Error(), "title") {
		t.Fatalf("an untitled step: %v", err)
	}
	p.Title, p.Upstream = "x", nil
	b, _ = json.Marshal(p)
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(editedRun(t, func(r *Run) { r.MCPSteps = []string{bad} })); err == nil || !strings.Contains(err.Error(), "upstream") {
		t.Fatalf("a step that does not check: %v", err)
	}
	if _, err := Read(editedRun(t, func(r *Run) { r.MCPSteps = []string{filepath.Join(dir, "missing.json")} })); err == nil {
		t.Fatal("a missing step read")
	}
}
