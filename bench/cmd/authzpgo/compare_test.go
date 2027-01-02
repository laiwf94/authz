package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/pgo"
	"github.com/laiwf94/authz/bench/report"
)

// stubCompare replaces bench/pgo's Compare and the git checkout for one
// test, recording what they were asked for.
func stubCompare(t *testing.T) (trees *[]pgo.Tree, checkouts *[]string, removed *int) {
	t.Helper()
	stub(t)
	var tr []pgo.Tree
	var co []string
	rm := 0
	oldC, oldK := compareFunc, checkoutFunc
	t.Cleanup(func() { compareFunc, checkoutFunc = oldC, oldK })
	checkoutFunc = func(_ context.Context, root, rev, dir string) (string, func(), error) {
		co = append(co, rev, dir)
		return "be4e00000000", func() { rm++ }, nil
	}
	compareFunc = func(_ context.Context, s pgo.Settings, before, after pgo.Tree, rounds int) (*report.MCPPath, error) {
		tr = append(tr, before, after)
		res := &report.MCPPath{GatewayCPUs: 2, Rate: s.Rate, Warmup: s.Warmup.String(), Duration: s.Duration.String(), SLO: 10, LoadCeiling: 5000}
		for _, t := range []pgo.Tree{before, after} {
			res.Builds = append(res.Builds, report.MCPBuild{Name: t.Name, Commit: t.Commit, BinaryBytes: 10, Env: t.Env})
		}
		for n := range rounds {
			res.Upstream = append(res.Upstream, report.MCPLatency{P50: 1e6, P99: 2e6})
			res.Builds[0].Rounds = append(res.Builds[0].Rounds, report.MCPRound{P50: 2e6, P99: 4e6, CPUPerCall: 8e5, Sustained: 1000 + n, PeakRSS: 25 << 20})
			res.Builds[1].Rounds = append(res.Builds[1].Rounds, report.MCPRound{P50: 15e5, P99: 3e6, CPUPerCall: 6e5, Sustained: 2000 + n, PeakRSS: 24 << 20})
		}
		return res, nil
	}
	return &tr, &co, &rm
}

func TestCompare(t *testing.T) {
	trees, checkouts, removed := stubCompare(t)
	tree, work := t.TempDir(), t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"compare", "-tree", tree, "-work", work, "-before", "v1^", "-rounds", "3", "-machine", "test box"},
		&stdout, &stderr, &fakeExec{})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if len(*checkouts) != 2 || (*checkouts)[0] != "v1^" || (*checkouts)[1] != filepath.Join(work, "before-tree") || *removed != 1 {
		t.Fatalf("checkouts %q, removed %d", *checkouts, *removed)
	}
	if got := *trees; len(got) != 2 || !reflect.DeepEqual(got[0], pgo.Tree{Name: "before", Commit: "be4e00000000", Dir: filepath.Join(work, "before-tree")}) ||
		!reflect.DeepEqual(got[1], pgo.Tree{Name: "after", Commit: "c0ffee", Dir: tree}) {
		t.Fatalf("trees %+v", got)
	}
	read := func() report.MCPPath {
		t.Helper()
		var res report.MCPPath
		b, err := os.ReadFile(filepath.Join(tree, "bench/mcp-path.json"))
		if err == nil {
			err = json.Unmarshal(b, &res)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := res.Check(); err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := read()
	if res.TargetAddedP99 != 1 || res.Hardware.Machine != "test box" || res.Hardware.Docker != "" || !strings.Contains(res.About, "published MCP") ||
		len(res.Upstream) != 3 || res.Date == "" {
		t.Fatalf("result %+v", res)
	}
	if len(res.Commands) != 1 || res.Commands[0] != "go run ./bench/cmd/authzpgo compare -before=v1^ -machine=test box -rounds=3" {
		t.Fatalf("commands %q", res.Commands)
	}
	if !strings.Contains(stdout.String(), "added p99 2.000 -> 1.000 ms") || !strings.Contains(stdout.String(), "peak memory 25.0 -> 24.0 MB") {
		t.Fatalf("stdout %q", stdout.String())
	}

	// Measuring again keeps the notes written into the result and
	// replaces the rest.
	res.Notes, res.Title = []string{"What the figures show."}, "MCP path, step 1"
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(tree, "bench/mcp-path.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run(context.Background(), []string{"compare", "-tree", tree, "-work", work, "-before", "v2", "-rounds", "1", "-target-added-p99", "0"},
		&bytes.Buffer{}, &stderr, &fakeExec{}); code != 0 {
		t.Fatalf("again: exit %d: %s", code, stderr.String())
	}
	res = read()
	if len(res.Notes) != 1 || res.Notes[0] != "What the figures show." || len(res.Upstream) != 1 || res.TargetAddedP99 != 0 ||
		res.Commands[0] != "go run ./bench/cmd/authzpgo compare -before=v2 -rounds=1 -target-added-p99=0" || res.Title != "MCP path, step 1" {
		t.Fatalf("again: %+v", res)
	}
	// -title replaces the title kept.
	if code := run(context.Background(), []string{"compare", "-tree", tree, "-work", work, "-before", "v2", "-rounds", "1", "-title", "MCP path, step 2"},
		&bytes.Buffer{}, &stderr, &fakeExec{}); code != 0 {
		t.Fatalf("titled: exit %d: %s", code, stderr.String())
	}
	if res = read(); res.Title != "MCP path, step 2" || len(res.Notes) != 1 {
		t.Fatalf("titled: %+v", res)
	}
	// -after-env reaches the after build only, is recorded in the result
	// and repeated in the command line, once per value.
	*trees = nil
	if code := run(context.Background(), []string{"compare", "-tree", tree, "-work", work, "-before", "v2", "-rounds", "1",
		"-after-env", "AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "-after-env", "AUTHZ_MCP_LOG_LEVEL=error"},
		&bytes.Buffer{}, &stderr, &fakeExec{}); code != 0 {
		t.Fatalf("after-env: exit %d: %s", code, stderr.String())
	}
	wantEnv := []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "AUTHZ_MCP_LOG_LEVEL=error"}
	if got := *trees; len(got) != 2 || got[0].Env != nil || !slices.Equal(got[1].Env, wantEnv) {
		t.Fatalf("after-env: trees %+v", got)
	}
	res = read()
	if res.Builds[0].Env != nil || !slices.Equal(res.Builds[1].Env, wantEnv) ||
		res.Commands[0] != "go run ./bench/cmd/authzpgo compare -after-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer -after-env=AUTHZ_MCP_LOG_LEVEL=error -before=v2 -rounds=1" {
		t.Fatalf("after-env: %+v", res)
	}
	// -before-env reaches the before build only, beside -after-env, so a
	// step is measured on top of an earlier step's setting.
	*trees = nil
	if code := run(context.Background(), []string{"compare", "-tree", tree, "-work", work, "-before", "v2", "-rounds", "1",
		"-before-env", "AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer",
		"-after-env", "AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "-after-env", "AUTHZ_MCP_AUDIT_PREALLOCATE=on"},
		&bytes.Buffer{}, &stderr, &fakeExec{}); code != 0 {
		t.Fatalf("before-env: exit %d: %s", code, stderr.String())
	}
	wantBefore := []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer"}
	wantAfter := []string{"AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer", "AUTHZ_MCP_AUDIT_PREALLOCATE=on"}
	if got := *trees; len(got) != 2 || !slices.Equal(got[0].Env, wantBefore) || !slices.Equal(got[1].Env, wantAfter) {
		t.Fatalf("before-env: trees %+v", got)
	}
	res = read()
	if !slices.Equal(res.Builds[0].Env, wantBefore) || !slices.Equal(res.Builds[1].Env, wantAfter) ||
		res.Commands[0] != "go run ./bench/cmd/authzpgo compare -after-env=AUTHZ_MCP_AUDIT_PREALLOCATE=on -after-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer "+
			"-before-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer -before=v2 -rounds=1" {
		t.Fatalf("before-env: %+v", res)
	}
}

func TestCompareRefuses(t *testing.T) {
	stubCompare(t)
	tree := t.TempDir()
	for _, tc := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"compare", "-tree", tree}, 2, "-before, -title, -before-env and -after-env are for compare"},
		{[]string{"run", "-tree", tree, "-before", "HEAD~1"}, 2, "-before, -title, -before-env and -after-env are for compare"},
		{[]string{"compare", "-tree", tree, "-before", "x", "-target-added-p99", "-1"}, 2, "cannot be negative"},
		{[]string{"measure", "-tree", tree, "-title", "x"}, 2, "-after-env are for compare"},
		{[]string{"run", "-tree", tree, "-after-env", "AUTHZ_MCP_X=1"}, 2, "-after-env are for compare"},
		{[]string{"compare", "-tree", tree, "-before", "x", "-after-env", "PATH=/tmp"}, 2, "want AUTHZ_MCP_NAME=VALUE"},
		{[]string{"compare", "-tree", tree, "-before", "x", "-after-env", "AUTHZ_MCP_X"}, 2, "want AUTHZ_MCP_NAME=VALUE"},
		{[]string{"compare", "-tree", tree, "-before", "x", "-after-env", "AUTHZ_MCP_=1"}, 2, "want AUTHZ_MCP_NAME=VALUE"},
		{[]string{"measure", "-tree", tree, "-before-env", "AUTHZ_MCP_X=1"}, 2, "-after-env are for compare"},
		{[]string{"compare", "-tree", tree, "-before", "x", "-before-env", "HOME=/"}, 2, "want AUTHZ_MCP_NAME=VALUE"},
	} {
		var stderr bytes.Buffer
		if code := run(context.Background(), tc.args, &bytes.Buffer{}, &stderr, &fakeExec{}); code != tc.code || !strings.Contains(stderr.String(), tc.msg) {
			t.Errorf("%v: exit %d, stderr %q; want %d with %q", tc.args, code, stderr.String(), tc.code, tc.msg)
		}
	}

	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		f    func(tree string)
		want string
	}{
		"checkout": {func(string) {
			checkoutFunc = func(context.Context, string, string, string) (string, func(), error) { return "", nil, boom }
		}, "boom"},
		"compare": {func(string) {
			compareFunc = func(context.Context, pgo.Settings, pgo.Tree, pgo.Tree, int) (*report.MCPPath, error) {
				return nil, boom
			}
		}, "compare: boom"},
		"invalid result": {func(string) {
			compareFunc = func(context.Context, pgo.Settings, pgo.Tree, pgo.Tree, int) (*report.MCPPath, error) {
				return &report.MCPPath{}, nil
			}
		}, "must be positive"},
		"unreadable previous result": {func(tree string) {
			os.MkdirAll(filepath.Join(tree, "bench"), 0o755)
			os.WriteFile(filepath.Join(tree, "bench/mcp-path.json"), []byte("{"), 0o644)
		}, "bench/mcp-path.json"},
		"previous result is a directory": {func(tree string) {
			os.MkdirAll(filepath.Join(tree, "bench/mcp-path.json"), 0o755)
		}, "is a directory"},
		"result path blocked": {func(tree string) {
			// bench is a file, so bench/mcp-path.json can be neither
			// read nor written.
			os.WriteFile(filepath.Join(tree, "bench"), nil, 0o644)
		}, "not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, removed := stubCompare(t)
			tree := t.TempDir()
			tc.f(tree)
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"compare", "-tree", tree, "-before", "HEAD~1"}, &bytes.Buffer{}, &stderr, &fakeExec{}); code != 1 ||
				!strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("exit %d, stderr %q; want %q", code, stderr.String(), tc.want)
			}
			if name == "compare" && *removed != 1 {
				t.Fatalf("the worktree was not removed after a failure (%d)", *removed)
			}
		})
	}
}

// checkout adds a real worktree of the revision and removes it again.
func TestCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	os.WriteFile(filepath.Join(repo, "f"), []byte("one"), 0o644)
	git("add", "f")
	git("commit", "-q", "-m", "one")
	first := git("rev-parse", "--short=12", "HEAD")
	os.WriteFile(filepath.Join(repo, "f"), []byte("two"), 0o644)
	git("commit", "-q", "-am", "two")

	dir := filepath.Join(t.TempDir(), "before")
	commit, cleanup, err := checkout(context.Background(), repo, "HEAD^", dir)
	if err != nil {
		t.Fatal(err)
	}
	if commit != first {
		t.Fatalf("commit %q, want %q", commit, first)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f")); string(b) != "one" {
		t.Fatalf("worktree holds %q", b)
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("worktree left behind: %v", err)
	}
	if list := git("worktree", "list"); strings.Count(list, "\n") != 0 {
		t.Fatalf("worktree still registered:\n%s", list)
	}
	if _, _, err := checkout(context.Background(), repo, "no-such-rev", dir); err == nil || !strings.Contains(err.Error(), "-before no-such-rev") {
		t.Fatalf("unknown revision: %v", err)
	}
	// A directory that is already there cannot take the worktree.
	os.MkdirAll(filepath.Join(dir, "x"), 0o755)
	if _, _, err := checkout(context.Background(), repo, "HEAD", dir); err == nil || !strings.Contains(err.Error(), "worktree add") {
		t.Fatalf("occupied directory: %v", err)
	}
}
