package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/disk"
)

// The child that run starts is this test binary, which runs main's run
// when AUTHZDISK_MAIN is set.
func TestMain(m *testing.M) {
	if os.Getenv("AUTHZDISK_MAIN") == "1" {
		os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func runDisk(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"serve"},
		{"load"},
		{"load", "-dir", t.TempDir()},
		{"run", "-size", "1k"},
		{"measure", "-dir", t.TempDir(), "extra"},
		{"measure", "-nope"},
		{"writes", "-dir", t.TempDir()},
		{"writes", "-dir", t.TempDir(), "-authz", "x", "-writers", "4,zero"},
		{"writes", "-dir", t.TempDir(), "-authz", "x", "-writers", "-1"},
		{"writes", "-dir", t.TempDir(), "-authz", "x", "-writers", " , "},
		{"writes", "-dir", t.TempDir(), "-authz", "x", "-storage", ","},
	} {
		if code, _, errs := runDisk(t, args...); code != 2 {
			t.Errorf("%q: exit %d\n%s", args, code, errs)
		}
	}
}

func TestRun(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self = exe
	t.Setenv("AUTHZDISK_MAIN", "1")
	dir := filepath.Join(t.TempDir(), "d")
	result := filepath.Join(t.TempDir(), "r.json")
	code, out, errs := runDisk(t, "run", "-dir", dir, "-size", "3k", "-checks", "400", "-warmup", "40", "-workers", "2", "-cache", "10", "-o", result)
	if code != 0 || !strings.Contains(errs, "loaded 3000 relationships (3k)") || strings.Count(errs, "3k on disk (") != 1 {
		t.Fatalf("run: exit %d\n%s", code, errs)
	}
	var r disk.Result
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Checks != 400 || r.Workers != 2 || r.Verified == 0 {
		t.Fatalf("result %s: %v", out, err)
	}
	if b, err := os.ReadFile(result); err != nil || string(b) != out {
		t.Fatalf("-o wrote %q, printed %q: %v", b, out, err)
	}
	// A second run measures the store already there.
	code, _, errs = runDisk(t, "run", "-dir", dir, "-size", "3k", "-checks", "100")
	if code != 0 || !strings.Contains(errs, "already holds the 3k dataset") {
		t.Fatalf("second run: exit %d\n%s", code, errs)
	}
	for _, args := range [][]string{
		{"run", "-dir", dir, "-size", "4k"},
		{"run", "-dir", dir, "-size", "3k", "-seed", "2"},
		{"run", "-dir", dir, "-size", "3k", "-zipf", "0.5"},
		{"run", "-dir", filepath.Join(t.TempDir(), "x"), "-size", "lots"},
		{"run", "-dir", dir, "-size", "3k", "-checks", "10", "-o", filepath.Join(dir, "none", "r.json")},
	} {
		if code, _, errs := runDisk(t, args...); code != 1 {
			t.Errorf("%q: exit %d\n%s", args, code, errs)
		}
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, disk.ManifestName), []byte("{"), 0o644)
	if code, _, _ := runDisk(t, "run", "-dir", bad, "-size", "3k"); code != 1 {
		t.Fatal("a broken manifest")
	}
	self = filepath.Join(t.TempDir(), "missing")
	if code, _, _ := runDisk(t, "run", "-dir", dir, "-size", "3k", "-checks", "10"); code != 1 {
		t.Fatal("a child that cannot start")
	}
}

func TestLoadAndMeasure(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := runDisk(t, "load", "-dir", dir, "-size", "2k", "-batch", "100")
	if code != 0 || !strings.Contains(out, "loaded 1") || !strings.Contains(out, "segments") {
		t.Fatalf("load: exit %d\n%s%s", code, out, errs)
	}
	if code, _, _ := runDisk(t, "load", "-dir", dir, "-size", "2k"); code != 1 {
		t.Fatal("loading twice")
	}
	prof := filepath.Join(t.TempDir(), "cpu.out")
	code, out, errs = runDisk(t, "measure", "-dir", dir, "-checks", "200", "-cpuprofile", prof)
	if code != 0 || !strings.Contains(errs, "2k on disk (") || !strings.Contains(out, `"verified"`) {
		t.Fatalf("measure: exit %d\n%s%s", code, out, errs)
	}
	if st, err := os.Stat(prof); err != nil || st.Size() == 0 {
		t.Fatalf("profile: %v", err)
	}
	for _, args := range [][]string{
		{"measure", "-dir", t.TempDir(), "-checks", "10"},
		{"measure", "-dir", dir, "-checks", "10", "-cpuprofile", filepath.Join(dir, "none", "p")},
	} {
		if code, _, errs := runDisk(t, args...); code != 1 {
			t.Errorf("%q: exit %d\n%s", args, code, errs)
		}
	}
}

func TestServeMode(t *testing.T) {
	if code, _, errs := runDisk(t, "serve", "-dir", t.TempDir()); code != 2 || !strings.Contains(errs, "-authz for serve") {
		t.Fatalf("serve without -authz: exit %d\n%s", code, errs)
	}
	dir := filepath.Join(t.TempDir(), "d")
	if code, _, errs := runDisk(t, "load", "-dir", dir, "-size", "2k"); code != 0 {
		t.Fatalf("load: exit %d\n%s", code, errs)
	}
	fake := filepath.Join(t.TempDir(), "authz")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho no store >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runDisk(t, "serve", "-dir", dir, "-authz", fake, "-checks", "10")
	if code != 1 || !strings.Contains(errs, "authzdisk serve: authz serve exited before listening: exit status 1: no store") {
		t.Fatalf("a server that fails: exit %d\n%s", code, errs)
	}
}

// serve through the real binary prints its summary and writes its result.
func TestServeModeEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz")
	}
	bin := filepath.Join(t.TempDir(), "authz")
	build := exec.Command("go", "build", "-o", bin, "./cmd/authz")
	build.Dir = filepath.Join("..", "..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dir := filepath.Join(t.TempDir(), "d")
	if code, _, errs := runDisk(t, "load", "-dir", dir, "-size", "5k"); code != 0 {
		t.Fatalf("load: exit %d\n%s", code, errs)
	}
	result := filepath.Join(t.TempDir(), "serve.json")
	code, out, errs := runDisk(t, "serve", "-dir", dir, "-authz", bin, "-checks", "300", "-warmup", "30", "-workers", "2", "-o", result)
	if code != 0 || !strings.Contains(errs, "authz serve on disk (5k, ") || !strings.Contains(errs, "restarted in") {
		t.Fatalf("serve: exit %d\n%s", code, errs)
	}
	var r disk.ServeResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(result)
	if err != nil || string(b) != out {
		t.Fatalf("result file %q, %v", b, err)
	}
	if r.Checks != 300 || r.Workers != 2 || r.Restart.Revision != r.Revision+1 || r.Verified == 0 {
		t.Fatalf("result %+v", r)
	}
}

// writes through the real binary prints its table and writes its result.
func TestWritesMode(t *testing.T) {
	if code, _, errs := runDisk(t, "writes", "-dir", t.TempDir()); code != 2 || !strings.Contains(errs, "-authz for serve, writes and replicas") {
		t.Fatalf("writes without -authz: exit %d\n%s", code, errs)
	}
	if code, _, errs := runDisk(t, "writes", "-dir", t.TempDir(), "-authz", "x", "-storage", "memory"); code != 1 || !strings.Contains(errs, `storage "memory": want log or disk`) {
		t.Fatalf("a bad storage: exit %d\n%s", code, errs)
	}
	if testing.Short() {
		t.Skip("builds authz")
	}
	bin := filepath.Join(t.TempDir(), "authz")
	build := exec.Command("go", "build", "-o", bin, "./cmd/authz")
	build.Dir = filepath.Join("..", "..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	result := filepath.Join(t.TempDir(), "writes.json")
	code, out, errs := runDisk(t, "writes", "-dir", t.TempDir(), "-authz", bin, "-label", "after", "-storage", "disk",
		"-writers", "1, 4", "-duration", "200ms", "-warmup", "20ms", "-o", result)
	if code != 0 || !strings.Contains(errs, "storage  writers  writes/s") {
		t.Fatalf("writes: exit %d\n%s", code, errs)
	}
	var r disk.WritesResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(result); err != nil || string(b) != out {
		t.Fatalf("result file %q, %v", b, err)
	}
	if r.Label != "after" || len(r.Steps) != 2 || r.Steps[0].Writers != 1 || r.Steps[1].Writers != 4 || r.Steps[1].Storage != "disk" ||
		r.Steps[1].Writes <= 0 || r.Steps[1].Restarted != r.Steps[1].Revision {
		t.Fatalf("result %+v", r)
	}
	for _, line := range []string{"disk        1 ", "disk        4 "} {
		if !strings.Contains(errs, line) {
			t.Errorf("table lacks %q:\n%s", line, errs)
		}
	}
}

// replicas checks its flags, reports a run that fails, and prints a
// summary of a result.
func TestReplicasMode(t *testing.T) {
	for _, args := range [][]string{
		{"replicas", "-dir", t.TempDir()},
		{"replicas", "-dir", t.TempDir(), "-authz", "x", "-writers", "0"},
		{"replicas", "-dir", t.TempDir(), "-authz", "x", "-readers", "-2"},
		{"replicas", "-dir", t.TempDir(), "-authz", "x", "-duration", "0s"},
	} {
		if code, _, errs := runDisk(t, args...); code != 2 {
			t.Errorf("%q: exit %d\n%s", args, code, errs)
		}
	}
	fake := filepath.Join(t.TempDir(), "authz")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runDisk(t, "replicas", "-dir", t.TempDir(), "-authz", fake, "-preload", "0"); code != 1 || !strings.Contains(errs, "authzdisk replicas: starting leader") {
		t.Fatalf("a server that exits: exit %d\n%s", code, errs)
	}

	var b bytes.Buffer
	cu := disk.CatchUp{Follower: "b", Revisions: 1200, Checkpoint: true, Seconds: 0.25, PerSecond: 4800}
	printReplicas(&b, disk.ReplicasResult{Start: []disk.CatchUp{{Follower: "a", Revisions: 41, Seconds: 0.01, PerSecond: 4100}}, Outage: cu,
		Load: disk.ReplicaLoad{WritesPerSecond: 900, WriteLatency: disk.Quantiles{P99: 4e6}, Reads: 5000, ReadLatency: disk.Quantiles{P99: 2e6},
			Redirected: 3, LagRevisions: disk.LagQuantiles{P99: 7, Max: 9}, LagSeconds: disk.LagQuantiles{Max: 0.012}},
		DrainSeconds: 0.004, Promotion: disk.Promotion{Epoch: 1, PromoteSeconds: 0.02, FencedStatus: 503, Follower: cu},
		StaleLeader: disk.StaleLeader{FencedBy: 1}})
	for _, want := range []string{
		"catch-up  follower  revisions  checkpoint  seconds  revisions/s",
		"start         a         41       false    0.010         4100",
		"outage         b       1200        true    0.250         4800",
		"first leader       900          4.00   5000         2.00           3        7        9      0.012",
		"drained in 0.004 s; promoted to epoch 1 in 0.020 s, old leader fenced (503), back fenced by 1 after a restart",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, b.String())
		}
	}
}
