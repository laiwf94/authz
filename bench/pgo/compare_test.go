package pgo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/report"
)

func TestParseHWM(t *testing.T) {
	status := "Name:\tauthz\nVmPeak:\t 1300000 kB\nVmHWM:\t   24576 kB\nVmRSS:\t   20000 kB\n"
	if n, err := parseHWM(status); err != nil || n != 24576*1024 {
		t.Fatalf("%d %v", n, err)
	}
	for _, bad := range []string{
		"Name:\tauthz\n", "VmHWM:\t 12 MB\n", "VmHWM:\t x kB\n", "VmHWM:\t 0 kB\n", "VmHWM:\n",
	} {
		if _, err := parseHWM(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	// This process's own.
	if n, err := procPeakRSS("/proc/self/status"); err != nil || n <= 0 {
		t.Fatalf("own peak: %d %v", n, err)
	}
	if _, err := procPeakRSS(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing status file read")
	}
}

// The whole comparison through real builds: the tree against itself,
// so both are the same code and both must be measured alike.
func TestCompareSameTree(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz three times and runs it under load")
	}
	s := tiny(t)
	var log strings.Builder
	s.Log = &log
	before := Tree{Name: "before", Commit: "aaa", Dir: s.Tree}
	// The after build runs with a setting, which its gateway must accept
	// (a value it refused would stop it from starting).
	after := Tree{Name: "after", Commit: "bbb", Dir: s.Tree, Env: []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer"}}
	res, err := Compare(context.Background(), s, before, after, 2)
	if err != nil {
		t.Fatalf("compare: %v\n%s", err, log.String())
	}
	res.Date, res.About, res.Commands = "2026-12-30", "test", []string{"test"}
	res.Hardware = report.Hardware{CPU: "test", VCPUs: 1}
	if err := res.Check(); err != nil {
		t.Fatalf("%v: %+v", err, res)
	}
	if res.LoadCeiling < 40 || len(res.Upstream) != 2 || res.Builds[0].Commit != "aaa" || res.Builds[1].Name != "after" ||
		res.Builds[0].BinaryBytes != res.Builds[1].BinaryBytes || res.Builds[0].Env != nil || len(res.Builds[1].Env) != 1 {
		t.Fatalf("result %+v", res)
	}
	for _, bd := range res.Builds {
		for _, r := range bd.Rounds {
			if r.Sustained < 40 || r.Sustained > 80 || r.PeakRSS < 1<<20 {
				t.Errorf("%s: sustained %d outside the search's range, or peak memory %d", bd.Name, r.Sustained, r.PeakRSS)
			}
			// The stages over the fixed-rate run: every call authenticated,
			// decided, recorded twice and sent upstream, none waiting for
			// approval.
			runs := map[string]int64{}
			for _, st := range r.Stages {
				runs[st.Name] = st.Runs
			}
			calls := runs["mcp.call_tool"]
			if calls == 0 || runs["mcp.policy"] != calls || runs["mcp.audit_started"] != calls || runs["mcp.audit_result"] != calls ||
				runs["mcp.upstream"] != calls || runs["mcp.authenticate"] < calls || runs["mcp.approval"] != 0 {
				t.Errorf("%s: stages %+v", bd.Name, r.Stages)
			}
		}
	}
	// Each round starts with the upstream alone, then alternates.
	l := log.String()
	for _, order := range [][]string{
		{"round 1, upstream alone", "round 1, before:", "round 1, after:"},
		{"round 2, upstream alone", "round 2, after:", "round 2, before:"},
	} {
		at := -1
		for _, step := range order {
			i := strings.Index(l, step)
			if i <= at {
				t.Fatalf("%q out of order:\n%s", step, l)
			}
			at = i
		}
	}
	if !strings.Contains(l, "building before at aaa") || !strings.Contains(l, "peak ") {
		t.Fatalf("log:\n%s", l)
	}
}

func TestCompareRefuses(t *testing.T) {
	ctx := context.Background()
	s := tiny(t)
	ok := Tree{Name: "after", Commit: "b", Dir: s.Tree}
	if _, err := Compare(ctx, s, Tree{Name: "before", Commit: "a", Dir: s.Tree}, ok, 0); err == nil {
		t.Fatal("compare with no rounds")
	}
	for _, bad := range []Tree{{Commit: "a", Dir: s.Tree}, {Name: "before", Dir: s.Tree}, {Name: "before", Commit: "a"}} {
		if _, err := Compare(ctx, s, bad, ok, 1); err == nil || !strings.Contains(err.Error(), "each tree needs") {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	for _, env := range [][]string{{"PATH=/tmp"}, {"AUTHZ_MCP_X"}} {
		bad := ok
		bad.Env = env
		if _, err := Compare(ctx, s, Tree{Name: "before", Commit: "a", Dir: s.Tree}, bad, 1); err == nil || !strings.Contains(err.Error(), "want AUTHZ_MCP_NAME=VALUE") {
			t.Fatalf("env %q: %v", env, err)
		}
	}
	noTree := s
	noTree.Tree = ""
	if _, err := Compare(ctx, noTree, ok, ok, 1); err == nil {
		t.Fatal("compare without settings' tree")
	}
	// A before tree that does not build.
	broken := s
	broken.Authzbench = "/bin/true"
	if _, err := Compare(ctx, broken, Tree{Name: "before", Commit: "a", Dir: t.TempDir()}, ok, 1); err == nil ||
		!strings.Contains(err.Error(), "before:") {
		t.Fatalf("a before tree that does not build: %v", err)
	}
	// A fake that cannot start fails the upstream run.
	if _, err := s.upstream(ctx, filepath.Join(t.TempDir(), "no-authz"), t.TempDir()); err == nil {
		t.Fatal("upstream with no fake binary")
	}
	// A directory that cannot be made.
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	if _, err := s.upstream(ctx, "/bin/true", filepath.Join(file, "x")); err == nil {
		t.Fatal("upstream under a file")
	}
}
