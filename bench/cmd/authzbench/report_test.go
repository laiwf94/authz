package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	benchreport "github.com/laiwf94/authz/bench/report"
)

// A result file authzbench writes is one bench/report reads: the report's
// numbers are the file's and its method section repeats the command line.
func TestResultInReport(t *testing.T) {
	apiURL := newAPI(t)
	dir := t.TempDir()
	code, stdout, stderr := runBench(t, keys, "-api", apiURL, "-mix", "check=9,bulk_check=1", "-rate", "200",
		"-warmup", "100ms", "-duration", "500ms", "-resources", "50", "-subjects", "50", "-label", "report test",
		"-out", filepath.Join(dir, "check.json"))
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	run := benchreport.Run{Title: "One run", Date: "2026-12-01", Commit: "abc", Hardware: benchreport.Hardware{CPU: "test", VCPUs: 1},
		Limits:    benchreport.Limits{CPUs: 1},
		Scenarios: []benchreport.Scenario{{Key: "check", Title: "Checks", Op: "check", SLO: 1000, Products: []benchreport.Product{{Name: "authz", Version: "dev", Load: "check.json", Sweep: []string{"check.json"}}}}}}
	b, _ := json.Marshal(run)
	os.WriteFile(filepath.Join(dir, "run.json"), b, 0o644)
	d, err := benchreport.Read(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := d.Render(filepath.Join(dir, "B.md"), filepath.Join(dir, "charts"), "run.json")
	if err != nil {
		t.Fatal(err)
	}
	p := d.Scenarios[0].Products[0]
	if p.Load.Ops[0].Name != "check" || p.Load.Ops[0].Latency.Hist.Count() != p.Load.Ops[0].OK || p.Load.Ops[0].OK == 0 || !p.Load.Pass {
		t.Fatalf("read %+v", p.Load.Ops)
	}
	md := string(files[0].Body)
	for _, want := range []string{"offered 200 requests per second of `check=9,bulk_check=1` for 500ms after a 100ms warmup",
		"authzbench -api " + apiURL + " -mix check=9,bulk_check=1 -rate 200", "-label 'report test'", "| authz | dev |"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, benchKey) {
		t.Fatal("the key reached the report")
	}
}
