package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/pgo"
	"github.com/laiwf94/authz/bench/publish"
	"github.com/laiwf94/authz/bench/report"
)

// fakeExec answers go env and taskset as a machine would; tasksetFails
// makes pinning impossible.
type fakeExec struct {
	publish.Executor
	tasksetFails bool
	ran          [][]string
}

func (x *fakeExec) Output(_ context.Context, c publish.Cmd) ([]byte, error) {
	x.ran = append(x.ran, c.Args)
	switch c.Args[0] {
	case "go":
		return []byte("go1.99.0\n"), nil
	case "taskset":
		if x.tasksetFails {
			return nil, errors.New("sched_setaffinity: invalid argument")
		}
		return nil, nil
	case "docker":
		return nil, errors.New("docker must not be asked")
	}
	return nil, errors.New("unexpected command " + strings.Join(c.Args, " "))
}

const sum = "0000000000000000000000000000000000000000000000000000000000000001"

// stub replaces bench/pgo's record and measure and git for one test.
func stub(t *testing.T) (records, measures *int, got *[]pgo.Settings) {
	t.Helper()
	r, m, s := 0, 0, []pgo.Settings{}
	oldR, oldM, oldC := recordFunc, measureFunc, commitFunc
	t.Cleanup(func() { recordFunc, measureFunc, commitFunc = oldR, oldM, oldC })
	commitFunc = func(context.Context, string) (string, error) { return "c0ffee", nil }
	recordFunc = func(_ context.Context, st pgo.Settings, out, commit string, rate int, d time.Duration) (*pgo.Recording, error) {
		r++
		s = append(s, st)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(out, []byte("profile"), 0o644); err != nil {
			return nil, err
		}
		return &pgo.Recording{Profile: report.PGOProfile{Path: out, SHA256: sum, Bytes: 7, Commit: commit, Rate: rate,
			Duration: d.String(), Samples: 99}}, nil
	}
	measureFunc = func(_ context.Context, st pgo.Settings, rec report.PGOProfile, rounds int) (*report.PGO, error) {
		m++
		s = append(s, st)
		round := report.PGORound{P50: 1e6, P99: 3e6, CPUPerCall: 2e5, Sustained: 900}
		res := &report.PGO{GatewayCPUs: 2, Rate: st.Rate, Warmup: st.Warmup.String(), Duration: st.Duration.String(),
			SLO: 10, LoadCeiling: 4000, Profile: rec,
			Builds: []report.PGOBuild{{Name: "without the profile", Flag: "-pgo=off", BinaryBytes: 10},
				{Name: "with the profile", Flag: "-pgo=" + rec.Path, BinaryBytes: 11}}}
		for i := range res.Builds {
			for range rounds {
				res.Builds[i].Rounds = append(res.Builds[i].Rounds, round)
			}
		}
		return res, nil
	}
	return &r, &m, &s
}

func TestRunRecordsThenMeasures(t *testing.T) {
	records, measures, got := stub(t)
	tree := t.TempDir()
	x := &fakeExec{}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"run", "-tree", tree, "-work", t.TempDir(), "-rounds", "3", "-rate", "150",
		"-record-rate", "400", "-machine", "test box"}, &stdout, &stderr, x)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if *records != 1 || *measures != 1 || (*got)[1].Rate != 150 || (*got)[0].GatewayCPUs != "0,1" || (*got)[0].Tree != tree {
		t.Fatalf("records %d, measures %d, settings %+v", *records, *measures, *got)
	}
	var res report.PGO
	b, err := os.ReadFile(filepath.Join(tree, "bench/pgo.json"))
	if err == nil {
		err = json.Unmarshal(b, &res)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Check(); err != nil {
		t.Fatal(err)
	}
	if res.Commit != "c0ffee" || res.Profile.Path != "cmd/authz/default.pgo" || res.Profile.Rate != 400 || res.Hardware.Machine != "test box" ||
		res.Hardware.Go != "go1.99.0" || res.Hardware.Docker != "" || len(res.Builds[0].Rounds) != 3 || !strings.Contains(res.About, "published MCP") {
		t.Fatalf("result %+v", res)
	}
	// The command line, without the directories of this machine.
	if len(res.Commands) != 1 || res.Commands[0] != "go run ./bench/cmd/authzpgo run -machine=test box -rate=150 -record-rate=400 -rounds=3" {
		t.Fatalf("commands %q", res.Commands)
	}
	if !strings.Contains(stdout.String(), "p99 3.000 -> 3.000 ms") {
		t.Fatalf("stdout %q", stdout.String())
	}

	// measure keeps the recording and how it was made, and replaces how
	// it was measured.
	stdout.Reset()
	code = run(context.Background(), []string{"measure", "-tree", tree, "-work", t.TempDir(), "-rounds", "2"}, &stdout, &stderr, x)
	if code != 0 {
		t.Fatalf("measure exit %d: %s", code, stderr.String())
	}
	if *records != 1 || *measures != 2 {
		t.Fatalf("records %d, measures %d", *records, *measures)
	}
	b, _ = os.ReadFile(filepath.Join(tree, "bench/pgo.json"))
	res = report.PGO{}
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if res.Profile.Rate != 400 || len(res.Builds[0].Rounds) != 2 || len(res.Commands) != 2 ||
		!strings.Contains(res.Commands[0], "authzpgo run ") || res.Commands[1] != "go run ./bench/cmd/authzpgo measure -rounds=2" {
		t.Fatalf("after measure %+v", res)
	}
}

func TestRunUnpinned(t *testing.T) {
	_, _, got := stub(t)
	x := &fakeExec{tasksetFails: true}
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"run", "-tree", t.TempDir(), "-gateway-cpus=", "-load-cpus="}, &bytes.Buffer{}, &stderr, x); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if (*got)[0].GatewayCPUs != "" || (*got)[0].Work == "" {
		t.Fatalf("settings %+v", (*got)[0])
	}
	// The temporary work directory is gone afterwards.
	if _, err := os.Stat((*got)[0].Work); !os.IsNotExist(err) {
		t.Fatalf("work directory left behind: %v", err)
	}
	for _, c := range x.ran {
		if c[0] == "taskset" {
			t.Fatal("taskset asked for an unpinned run")
		}
	}
}

func TestRunRefuses(t *testing.T) {
	stub(t)
	tree := t.TempDir()
	for _, tc := range []struct {
		args []string
		x    *fakeExec
		code int
		msg  string
	}{
		{nil, &fakeExec{}, 2, "usage"},
		{[]string{"record"}, &fakeExec{}, 2, "usage"},
		{[]string{"run", "-nope"}, &fakeExec{}, 2, "flag provided but not defined"},
		{[]string{"run", "extra"}, &fakeExec{}, 2, "unexpected arguments"},
		{[]string{"run", "-o", "/abs/pgo.json"}, &fakeExec{}, 2, "inside the tree"},
		{[]string{"run", "-profile", "../x.pgo"}, &fakeExec{}, 2, "inside the tree"},
		{[]string{"run", "-tree", tree, "-rate", "0"}, &fakeExec{}, 2, "must be positive"},
		{[]string{"run", "-tree", tree, "-load-cpus="}, &fakeExec{}, 2, "pin both"},
		{[]string{"run", "-tree", tree}, &fakeExec{tasksetFails: true}, 1, "cannot pin"},
		{[]string{"measure", "-tree", tree}, &fakeExec{}, 1, "measure needs the recording"},
	} {
		var stderr bytes.Buffer
		if code := run(context.Background(), tc.args, &bytes.Buffer{}, &stderr, tc.x); code != tc.code || !strings.Contains(stderr.String(), tc.msg) {
			t.Errorf("%v: exit %d, stderr %q; want %d with %q", tc.args, code, stderr.String(), tc.code, tc.msg)
		}
	}
	var stdout bytes.Buffer
	if code := run(context.Background(), []string{"-h"}, &stdout, &bytes.Buffer{}, &fakeExec{}); code != 0 || !strings.Contains(stdout.String(), "usage") {
		t.Fatalf("-h: %d %q", code, stdout.String())
	}
	if code := run(context.Background(), []string{"run", "-h"}, &bytes.Buffer{}, &bytes.Buffer{}, &fakeExec{}); code != 0 {
		t.Fatalf("run -h: %d", code)
	}

	// A recording for another profile path.
	if err := os.MkdirAll(filepath.Join(tree, "bench"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(tree, "bench/pgo.json"), []byte(`{"profile":{"path":"other.pgo"}}`), 0o644)
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"measure", "-tree", tree}, &bytes.Buffer{}, &stderr, &fakeExec{}); code != 1 || !strings.Contains(stderr.String(), "describes other.pgo") {
		t.Fatalf("other profile: %d %q", code, stderr.String())
	}
}

func TestRunFailures(t *testing.T) {
	boom := errors.New("boom")
	for name, f := range map[string]func(){
		"git": func() { commitFunc = func(context.Context, string) (string, error) { return "", boom } },
		"record": func() {
			recordFunc = func(context.Context, pgo.Settings, string, string, int, time.Duration) (*pgo.Recording, error) {
				return nil, boom
			}
		},
		"measure": func() {
			measureFunc = func(context.Context, pgo.Settings, report.PGOProfile, int) (*report.PGO, error) { return nil, boom }
		},
		"invalid result": func() {
			measureFunc = func(context.Context, pgo.Settings, report.PGOProfile, int) (*report.PGO, error) {
				return &report.PGO{}, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			stub(t)
			f()
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"run", "-tree", t.TempDir()}, &bytes.Buffer{}, &stderr, &fakeExec{}); code != 1 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
		})
	}
	t.Run("unwritable result", func(t *testing.T) {
		stub(t)
		tree := t.TempDir()
		// bench is a file, so bench/pgo.json cannot be written.
		os.WriteFile(filepath.Join(tree, "bench"), nil, 0o644)
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"run", "-tree", tree, "-profile", "p.pgo"}, &bytes.Buffer{}, &stderr, &fakeExec{}); code != 1 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	})
}

func TestNoDocker(t *testing.T) {
	x := noDocker{&fakeExec{}}
	if out, err := x.Output(context.Background(), publish.Cmd{Args: []string{"docker", "version"}}); err != nil || string(out) != "not used" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := x.Output(context.Background(), publish.Cmd{Args: []string{"go", "env", "GOVERSION"}}); err != nil || string(out) != "go1.99.0\n" {
		t.Fatalf("%q %v", out, err)
	}
}
