package pgo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/report"
)

// tiny are settings for a test: the real binaries and scenario, unpinned,
// for a second or so per run.
func tiny(t *testing.T) Settings {
	s := Defaults()
	s.Tree, _ = filepath.Abs(filepath.Join("..", ".."))
	s.Work = t.TempDir()
	s.GatewayCPUs, s.LoadCPUs = "", ""
	s.Workers, s.Rate = 8, 50
	s.Warmup, s.Duration = 200*time.Millisecond, time.Second
	s.SLO = 2 * time.Second
	s.SearchStart, s.SearchMax, s.Resolution = 40, 80, 0.5
	s.SearchWarmup, s.SearchDuration = 0, 500*time.Millisecond
	return s
}

// The whole path through the real authz binary: record a profile of the
// gateway under the scenario's load, then build with and without it and
// measure both.
func TestRecordAndMeasure(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz twice and runs it under load")
	}
	ctx := context.Background()
	s := tiny(t)
	var log strings.Builder
	s.Log = &log
	// The profile goes to the test's scratch directory; Measure reads it
	// by its path relative to the tree.
	out := filepath.Join(s.Work, "default.pgo")
	rec, err := Record(ctx, s, out, "abc123", 100, 2*time.Second)
	if err != nil {
		t.Fatalf("record: %v\n%s", err, log.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	p := rec.Profile
	if p.SHA256 != hex.EncodeToString(sum[:]) || p.Bytes != int64(len(b)) || p.Samples <= 0 || p.Rate != 100 ||
		p.Duration != "2s" || p.Commit != "abc123" {
		t.Fatalf("recording %+v", p)
	}
	if !strings.Contains(strings.Join(rec.Args, " "), "-rate 100") {
		t.Fatalf("recorded load args %v", rec.Args)
	}
	// The profile names the gateway's own code: it is of authz mcp.
	if n, err := Samples(b); err != nil || n != p.Samples {
		t.Fatalf("samples %d, %v", n, err)
	}

	rel, err := filepath.Rel(s.Tree, out)
	if err != nil {
		t.Fatal(err)
	}
	p.Path = filepath.ToSlash(rel)
	res, err := Measure(ctx, s, p, 2)
	if err != nil {
		t.Fatalf("measure: %v\n%s", err, log.String())
	}
	res.Date, res.Commit, res.About = "2026-12-29", "abc123", "test"
	res.Hardware = report.Hardware{CPU: "test", VCPUs: 1}
	res.Commands = []string{"test"}
	if err := res.Check(); err != nil {
		t.Fatalf("%v: %+v", err, res)
	}
	if res.LoadCeiling < 40 || res.Builds[0].Flag != "-pgo=off" || res.Builds[1].Flag != "-pgo="+p.Path ||
		len(res.Builds[0].Rounds) != 2 || len(res.Builds[1].Rounds) != 2 {
		t.Fatalf("result %+v", res)
	}
	for _, bd := range res.Builds {
		for _, r := range bd.Rounds {
			if r.Sustained < 40 || r.Sustained > 80 {
				t.Errorf("%s: sustained %d outside the search's range", bd.Name, r.Sustained)
			}
		}
	}
	// Alternating: round 1 measures without first, round 2 with first.
	l := log.String()
	if i, j := strings.Index(l, "round 2, with the profile\n"), strings.Index(l, "round 2, without the profile\n"); i < 0 || j < i {
		t.Fatalf("round 2 did not start with the profile:\n%s", l)
	}

	// A profile changed since it was recorded is refused.
	if err := os.WriteFile(out, append(b, 0), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Measure(ctx, s, p, 1); err == nil || !strings.Contains(err.Error(), "not the profile recorded") {
		t.Fatalf("a changed profile: %v", err)
	}
}

func TestRecordAndMeasureRefuse(t *testing.T) {
	ctx := context.Background()
	s := tiny(t)
	if _, err := Record(ctx, s, filepath.Join(s.Work, "p"), "c", 0, time.Second); err == nil {
		t.Fatal("record at rate 0")
	}
	if _, err := Measure(ctx, s, report.PGOProfile{Path: "missing.pgo"}, 0); err == nil {
		t.Fatal("measure with no rounds")
	}
	if _, err := Measure(ctx, s, report.PGOProfile{Path: "missing.pgo"}, 1); err == nil {
		t.Fatal("measure with no profile")
	}
	bad := s
	bad.Tree = ""
	if _, err := Record(ctx, bad, "p", "c", 1, time.Second); err == nil {
		t.Fatal("record without a tree")
	}
	if _, err := Measure(ctx, bad, report.PGOProfile{}, 1); err == nil {
		t.Fatal("measure without a tree")
	}
	// A tree that does not build.
	broken := s
	broken.Tree = t.TempDir()
	broken.Authzbench = "/bin/true"
	if _, err := Record(ctx, broken, filepath.Join(s.Work, "p"), "c", 1, time.Second); err == nil {
		t.Fatal("record of a tree that does not build")
	}
	if _, err := Build(ctx, broken.Tree, filepath.Join(s.Work, "x"), "off"); err == nil {
		t.Fatal("built nothing")
	}
}
