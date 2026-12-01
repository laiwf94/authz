package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/publish"
)

// fakeExec answers the hardware and git commands, and writes authzbench's
// result from the report's example run.
type fakeExec struct {
	t     *testing.T
	cmds  []string
	noGit bool
}

func (f *fakeExec) Run(ctx context.Context, c publish.Cmd) (int, error) {
	f.cmds = append(f.cmds, strings.Join(c.Args, " "))
	if filepath.Base(c.Args[0]) == "authzbench" {
		b, err := os.ReadFile("../../report/testdata/run/check/authz.json")
		if err != nil {
			return 0, err
		}
		out := c.Args[slices.Index(c.Args, "-out")+1]
		return 0, os.WriteFile(out, b, 0o644)
	}
	return 0, nil
}

func (f *fakeExec) Start(ctx context.Context, c publish.Cmd) (publish.Proc, error) {
	return nil, errors.New("not used")
}

func (f *fakeExec) Output(ctx context.Context, c publish.Cmd) ([]byte, error) {
	switch c.Args[0] {
	case "docker":
		return []byte("29.9.3\n"), nil
	case "go":
		return []byte("go1.27.4\n"), nil
	case "git":
		if f.noGit {
			return nil, errors.New("not a repository")
		}
		if c.Args[1] == "rev-parse" {
			return []byte("0123456789ab\n"), nil
		}
		return nil, nil
	}
	return nil, errors.New("unexpected")
}

func root(t *testing.T) string {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"proc/cpuinfo": "model name: test cpu\n", "proc/meminfo": "MemTotal: 8388608 kB\n",
		"etc/os-release": "PRETTY_NAME=\"Test OS\"\n", "proc/sys/kernel/osrelease": "6.8\n",
	} {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(body), 0o644)
	}
	return dir
}

const plan = `{
 "title": "trial",
 "dataset": {"size": "1m", "seed": 1},
 "limits": {"cpus": 2, "memory": "2g"},
 "defaults": {"warmup": "5s", "duration": "30s"},
 "setup": [{"run": ["start-products"], "env": {"SIZE": "${SIZE}"}}],
 "scenarios": [
  {"key": "check", "title": "Checks", "about": "", "op": "check", "rate": 500,
   "bench": ["${KEYSPACE}"], "products": [{"key": "authz", "name": "authz", "version": "${COMMIT}", "bench": ["-api", "http://a"]}]},
  {"key": "other", "title": "Other", "about": "", "op": "check", "rate": 100,
   "bench": [], "products": [{"key": "authz", "name": "authz", "version": "1", "bench": []}]}
 ],
 "targets": [{"name": "p99", "scenario": "check", "product": "authz", "metric": "p99", "max": 5}]
}`

func TestRun(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	os.WriteFile(planPath, []byte(plan), 0o644)
	x := &fakeExec{t: t}
	var stderr bytes.Buffer
	args := []string{"-plan", planPath, "-results", filepath.Join(dir, "results"), "-o", filepath.Join(dir, "B.md"),
		"-charts", filepath.Join(dir, "charts"), "-size", "100k", "-only", "check", "-duration", "3s", "-warmup", "1s",
		"-date", "2026-12-01", "-machine", "test box"}
	if code := run(context.Background(), args, x, root(t), &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	md, err := os.ReadFile(filepath.Join(dir, "B.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"trial.", "2026-12-01", "`0123456789ab`", "test box", "test cpu", "99,997 relationships"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if !slices.ContainsFunc(x.cmds, func(c string) bool { return strings.Contains(c, "-rate 500 -warmup 1s -duration 3s") }) {
		t.Errorf("the duration flags were not applied: %q", x.cmds)
	}
	if slices.ContainsFunc(x.cmds, func(c string) bool { return strings.Contains(c, "-rate 100") }) {
		t.Error("a scenario left out by -only was measured")
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "plan.json")
	os.WriteFile(good, []byte(plan), 0o644)
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"title": ""}`), 0o644)
	out := []string{"-results", filepath.Join(dir, "r"), "-o", filepath.Join(dir, "B.md"), "-charts", filepath.Join(dir, "c")}
	for _, tc := range []struct {
		name string
		args []string
		x    *fakeExec
		root string
		code int
		want string
	}{
		{"help", []string{"-h"}, nil, "", 0, ""},
		{"bad flag", []string{"-nope"}, nil, "", 2, "nope"},
		{"arguments", []string{"extra"}, nil, "", 2, "unexpected arguments"},
		{"no plan", []string{"-plan", filepath.Join(dir, "none.json")}, nil, "", 2, "none.json"},
		{"bad plan", []string{"-plan", bad}, nil, "", 2, "no title"},
		{"only", []string{"-plan", good, "-only", "check,nope"}, nil, "", 2, `no scenario "nope"`},
		{"override", []string{"-plan", good, "-warmup", "soon"}, nil, "", 2, "warmup"},
		{"date", []string{"-plan", good, "-date", "1 Dec"}, nil, "", 2, "YYYY-MM-DD"},
		{"hardware", []string{"-plan", good}, &fakeExec{}, "/nonexistent", 1, "cpuinfo"},
		{"git", []string{"-plan", good}, &fakeExec{noGit: true}, "", 1, "git rev-parse"},
		{"size", append([]string{"-plan", good, "-size", "lots"}, out...), &fakeExec{}, "", 1, "lots"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.root
			if r == "" {
				r = root(t)
			}
			var x publish.Executor = &fakeExec{t: t}
			if tc.x != nil {
				tc.x.t = t
				x = tc.x
			}
			var stderr bytes.Buffer
			if code := run(context.Background(), tc.args, x, r, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("exit %d, %q; want %d, %q", code, stderr.String(), tc.code, tc.want)
			}
		})
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("AUTHZPUBLISH_TEST", "set")
	if envOr("AUTHZPUBLISH_TEST", "d") != "set" || envOr("AUTHZPUBLISH_TEST_UNSET", "d") != "d" {
		t.Error("envOr")
	}
}
