package publish

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		edit func(*Plan)
		want string
	}{
		{func(p *Plan) { p.Title = "" }, "no title"},
		{func(p *Plan) { p.PGO = "/abs/pgo.json" }, "pgo"},
		{func(p *Plan) { p.PGO = "../pgo.json" }, "pgo"},
		{func(p *Plan) { p.MCPPath = "/abs/mcp-path.json" }, "mcp_path"},
		{func(p *Plan) { p.MCPPath = "../mcp-path.json" }, "mcp_path"},
		{func(p *Plan) { p.MCPSteps = []string{"bench/a.json", "/abs/b.json"} }, "mcp_steps 2"},
		{func(p *Plan) { p.MCPSteps = []string{"../a.json"} }, "mcp_steps 1"},
		{func(p *Plan) { p.MCPSteps = []string{""} }, "mcp_steps 1: no path"},
		{func(p *Plan) { p.Dataset.Size = "" }, "no dataset size"},
		{func(p *Plan) { p.Limits.CPUs = 0 }, "limits"},
		{func(p *Plan) { p.Limits.Memory = "4 GB" }, "memory limit"},
		{func(p *Plan) { p.Scenarios = nil }, "no scenarios"},
		{func(p *Plan) { p.Setup[0].Run = nil }, "setup step 1"},
		{func(p *Plan) { p.Teardown[0].Run = nil }, "teardown step 1"},
		{func(p *Plan) { p.Defaults.Idle = "-1s" }, "defaults: idle"},
		{func(p *Plan) { p.Defaults.ColdRuns = -1 }, "cold_runs"},
		{func(p *Plan) { p.Scenarios[0].Key = "Check" }, "scenario key"},
		{func(p *Plan) { p.Scenarios[1].Key = "check" }, "scenario check twice"},
		{func(p *Plan) { p.Scenarios[0].Title = "" }, "no title"},
		{func(p *Plan) { p.Scenarios[0].Rate = 0 }, "rate"},
		{func(p *Plan) { p.Scenarios[0].Sweep = []float64{1000, 1000} }, "rising"},
		{func(p *Plan) { p.Scenarios[0].Sweep = []float64{-1} }, "rising"},
		{func(p *Plan) { p.Scenarios[0].SLO = 0 }, "slo_p99_ms"},
		{func(p *Plan) { p.Scenarios[0].Warmup = "x" }, "scenario check: warmup"},
		{func(p *Plan) { p.Defaults.Warmup = "" }, "no warmup"},
		{func(p *Plan) { p.Defaults.SweepDuration = "" }, "sweep_duration"},
		{func(p *Plan) { p.Scenarios[0].Products = nil }, "no products"},
		{func(p *Plan) { p.Scenarios[0].Products[1].Key = "A" }, "product key"},
		{func(p *Plan) { p.Scenarios[0].Products[1].Key = "authz" }, "twice"},
		{func(p *Plan) { p.Scenarios[0].Products[1].Name = "authz" }, "twice"},
		{func(p *Plan) { p.Scenarios[0].Products[1].Version = "" }, "a name and a version"},
		{func(p *Plan) { p.Scenarios[0].Products[1].Image = "x:1" }, "not in images"},
		{func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.URL = "" }, "a url and a command"},
		{func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.After[0].Run = nil }, "step runs nothing"},
		{func(p *Plan) { p.Scenarios[1].Baseline = "nobody" }, "baseline"},
		{func(p *Plan) { p.Targets[0].Scenario = "nope" }, "no scenario nope"},
		{func(p *Plan) { p.Setup[0].Capture = "lower" }, "capture"},
		{func(p *Plan) { p.Setup[0].Capture = "SIZE" }, "capture"},
		{func(p *Plan) { p.Setup[0].Capture = "CA" }, "capture"},
		{func(p *Plan) { p.Setup[0].Capture, p.Setup[1].Capture = "X", "X" }, "capture"},
		{func(p *Plan) { p.Setup[0].Capture, p.Setup[0].Wait = "X", "http://x" }, "waits for nothing"},
		{func(p *Plan) { p.Teardown[0].Capture = "X" }, "only a setup step captures"},
		{func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.After[0].Capture = "X" }, "only a setup step captures"},
		{func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.Timeout = "soon" }, "cold start timeout"},
		{func(p *Plan) { p.Scenarios[0].Products[0].ColdStart.Timeout = "0s" }, "cold start timeout"},
	} {
		p := testPlan("http://x")
		if err := p.Check(); err != nil {
			t.Fatalf("the test plan: %v", err)
		}
		tc.edit(p)
		if err := p.Check(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
	}
}

func TestReadPlan(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		path := filepath.Join(dir, "plan.json")
		os.WriteFile(path, []byte(body), 0o644)
		return path
	}
	if _, err := ReadPlan(filepath.Join(dir, "none.json")); err == nil {
		t.Error("a missing plan: no error")
	}
	if _, err := ReadPlan(write(`{"title": "x", "nope": 1}`)); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("an unknown field: %v", err)
	}
	if _, err := ReadPlan(write(`{"title": "x"}`)); err == nil || !strings.Contains(err.Error(), "dataset") {
		t.Errorf("an incomplete plan: %v", err)
	}
}

// The committed plan is valid, measures every product it names at the
// image compose.yaml runs, and gates the roadmap's targets.
func TestCommittedPlan(t *testing.T) {
	p, err := ReadPlan("../publish.json")
	if err != nil {
		t.Fatal(err)
	}
	compose, err := os.ReadFile("../products/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range p.Images {
		// A locally built image is measured from the local registry a
		// setup step pushes it to.
		local, pushed := strings.CutPrefix(ref, "localhost:5000/")
		if pushed && !slices.ContainsFunc(p.Setup, func(s Step) bool {
			return slices.Equal(s.Run, []string{"docker", "push", "-q", ref}) || slices.Equal(s.Run, []string{"docker", "push", ref})
		}) {
			t.Errorf("image %s is never pushed", ref)
		}
		if !strings.Contains(string(compose), "image: "+local+"\n") {
			t.Errorf("image %s is not the one compose.yaml runs", ref)
		}
	}
	// Every service a product's container, cold start or URL names
	// exists in compose.yaml.
	service := regexp.MustCompile(`(?m)^  ([a-z0-9-]+):$`)
	var services []string
	for _, m := range service.FindAllStringSubmatch(string(compose), -1) {
		services = append(services, m[1])
	}
	for _, sc := range p.Scenarios {
		for _, pr := range sc.Products {
			if pr.Container == "" {
				continue
			}
			name, ok := strings.CutPrefix(pr.Container, "authz-bench-")
			name, _ = strings.CutSuffix(name, "-1")
			if !ok || !slices.Contains(services, name) {
				t.Errorf("%s/%s: container %s is no compose.yaml service", sc.Key, pr.Key, pr.Container)
			}
			if c := pr.ColdStart; c != nil && c.Command[len(c.Command)-1] != name {
				t.Errorf("%s/%s: the cold start starts %s, not %s", sc.Key, pr.Key, c.Command[len(c.Command)-1], name)
			}
		}
	}
	var metrics, scenarios []string
	for _, tg := range p.Targets {
		if tg.Product != "authz" && tg.Product != "authz gateway" {
			t.Errorf("target %q is not on authz", tg.Name)
		}
		metrics = append(metrics, tg.Metric)
		scenarios = append(scenarios, tg.Scenario)
	}
	for _, want := range []string{"p99", "added_p99", "memory_idle", "cold_start", "image"} {
		if !slices.Contains(metrics, want) {
			t.Errorf("no target on %s", want)
		}
	}
	for _, want := range []string{"check", "forward-auth", "mcp"} {
		if !slices.Contains(scenarios, want) {
			t.Errorf("no target on scenario %s", want)
		}
	}
	// Every product of the published comparison is measured.
	var names []string
	for _, sc := range p.Scenarios {
		for _, pr := range sc.Products {
			names = append(names, sc.Key+"/"+pr.Name)
		}
	}
	for _, want := range []string{"check/authz", "check/SpiceDB", "check/OpenFGA", "forward-auth/authz gateway",
		"forward-auth/oauth2-proxy", "login/authz gateway", "login/oauth2-proxy", "login/Keycloak", "login/Zitadel",
		"mcp/authz", "mcp/agentgateway", "mcp/Kong"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s is not measured", want)
		}
	}
	// The identity products are proved and kept up by verify-identity.sh,
	// whose credentials file and CA the scenarios read, and torn down.
	if !slices.ContainsFunc(p.Setup, func(s Step) bool {
		return slices.Contains(s.Run, "bench/products/verify-identity.sh") && s.Env["KEEP"] == "1"
	}) {
		t.Error("verify-identity.sh is not in the setup with KEEP=1")
	}
	if p.CA != "bench/products/tls/ca.pem" {
		t.Errorf("ca = %q, the CA verify-identity.sh makes is bench/products/tls/ca.pem", p.CA)
	}
	down := strings.Join(p.Teardown[0].Run, " ")
	for _, profile := range []string{"authz", "spicedb", "openfga", "mcp", "keycloak", "zitadel", "registry"} {
		if !strings.Contains(down, "--profile "+profile+" ") {
			t.Errorf("the teardown leaves the %s profile up", profile)
		}
	}
}

func TestOverride(t *testing.T) {
	p := testPlan("http://x")
	p.Override(PlanMeasurements{Warmup: "2s", Duration: "3s", SweepDuration: "4s", Idle: "5s", ColdRuns: 6})
	want := PlanMeasurements{Warmup: "2s", Duration: "3s", SweepDuration: "4s", Idle: "5s", ColdRuns: 6}
	if p.Defaults != want || p.Scenarios[1].PlanMeasurements != want {
		t.Errorf("defaults %+v, mcp %+v", p.Defaults, p.Scenarios[1].PlanMeasurements)
	}
	p = testPlan("http://x")
	p.Override(PlanMeasurements{})
	if p.Scenarios[1].Duration != "7s" || p.Defaults.Duration != "5s" {
		t.Error("an empty override changed the plan")
	}
	if !p.HasScenario("mcp") || p.HasScenario("nope") {
		t.Error("HasScenario")
	}
}

func TestMemoryLabel(t *testing.T) {
	for in, want := range map[string]string{"4g": "4 GB", "512m": "512 MB", "2G": "2 GB"} {
		if got, err := memoryLabel(in); err != nil || got != want {
			t.Errorf("memoryLabel(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "4", "4gb", "x"} {
		if _, err := memoryLabel(in); err == nil {
			t.Errorf("memoryLabel(%q): no error", in)
		}
	}
}
