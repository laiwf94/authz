package collect

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Through a rename, so a sampler reading concurrently sees the old
	// file or the new one, never a truncated one.
	if err := os.WriteFile(path+".new", []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// v2Cgroup writes a cgroup v2 directory with the given counters.
func v2Cgroup(t *testing.T, dir string, current, anon int64) {
	write(t, filepath.Join(dir, "memory.current"), strconv.FormatInt(current, 10)+"\n")
	write(t, filepath.Join(dir, "memory.stat"), "file 100\nanon "+strconv.FormatInt(anon, 10)+"\nkernel 7\n")
}

func TestCgroup(t *testing.T) {
	root := t.TempDir()
	proc, cg := filepath.Join(root, "proc"), filepath.Join(root, "cgroup")
	// Unified only, as on a cgroup v2 host; a docker container under
	// systemd, the path holding a colon.
	write(t, filepath.Join(proc, "10", "cgroup"), "0::/system.slice/docker-ab:cd.scope\n")
	v2Cgroup(t, filepath.Join(cg, "system.slice", "docker-ab:cd.scope"), 5<<20, 3<<20)
	// Hybrid: memory on a v1 hierarchy wins over the empty unified one.
	write(t, filepath.Join(proc, "11", "cgroup"), "12:cpu,cpuacct:/x\n4:memory:/docker/abc\n0::/\n")
	write(t, filepath.Join(cg, "memory", "docker", "abc", "memory.usage_in_bytes"), "4096\n")
	write(t, filepath.Join(cg, "memory", "docker", "abc", "memory.stat"), "cache 10\nrss 20\ntotal_rss 30\n")
	// A v1 host with no memory controller mounted.
	write(t, filepath.Join(proc, "12", "cgroup"), "3:cpu:/\n")
	// Unified, but the cgroup has no memory controller enabled.
	write(t, filepath.Join(proc, "13", "cgroup"), "0::/nomem\n")
	write(t, filepath.Join(cg, "nomem", "cgroup.procs"), "13\n")
	write(t, filepath.Join(proc, "14", "cgroup"), "garbage\n")
	write(t, filepath.Join(proc, "15", "cgroup"), "0::relative\n")

	for _, tc := range []struct {
		pid  int
		dir  string
		mem  Memory
		fail string
	}{
		{pid: 10, dir: filepath.Join(cg, "system.slice", "docker-ab:cd.scope"), mem: Memory{Current: 5 << 20, Anon: 3 << 20}},
		{pid: 11, dir: filepath.Join(cg, "memory", "docker", "abc"), mem: Memory{Current: 4096, Anon: 30}},
		{pid: 12, fail: "no memory cgroup"},
		{pid: 13, fail: "no memory counter"},
		{pid: 14, fail: "bad line"},
		{pid: 15, fail: "bad line"},
		{pid: 16, fail: "no such file"},
		{pid: 0, fail: "pid 0"},
	} {
		dir, err := Cgroup(proc, cg, tc.pid)
		if tc.fail != "" {
			if err == nil || !strings.Contains(err.Error(), tc.fail) {
				t.Errorf("pid %d: err %v, want %q", tc.pid, err, tc.fail)
			}
			continue
		}
		if err != nil || dir != tc.dir {
			t.Errorf("pid %d: %q, %v; want %q", tc.pid, dir, err, tc.dir)
			continue
		}
		if m, err := ReadMemory(dir); err != nil || m != tc.mem {
			t.Errorf("pid %d: %+v, %v; want %+v", tc.pid, m, err, tc.mem)
		}
	}
}

func TestReadMemoryErrors(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"bad current":  {"memory.current": "lots\n", "memory.stat": "anon 1\n"},
		"negative":     {"memory.current": "-1\n", "memory.stat": "anon 1\n"},
		"no stat":      {"memory.current": "1\n"},
		"no anon":      {"memory.current": "1\n", "memory.stat": "file 1\n"},
		"bad anon":     {"memory.current": "1\n", "memory.stat": "anon x\n"},
		"v1 no rss":    {"memory.usage_in_bytes": "1\n", "memory.stat": "rss 1\n"},
		"long stat":    {"memory.current": "1\n", "memory.stat": strings.Repeat("x", 70000) + "\n"},
		"no counter":   {"memory.stat": "anon 1\n"},
		"v1 bad usage": {"memory.usage_in_bytes": "\n", "memory.stat": "total_rss 1\n"},
	} {
		dir := t.TempDir()
		for f, s := range files {
			write(t, filepath.Join(dir, f), s)
		}
		if m, err := ReadMemory(dir); err == nil {
			t.Errorf("%s: %+v, want an error", name, m)
		}
	}
}

func TestSampleMemory(t *testing.T) {
	dir := t.TempDir()
	v2Cgroup(t, dir, 10, 1)
	// Change the counters after the first reading, and end the run at the
	// first reading of the new ones: no sleep races the sampling (#272).
	ctx, stop := context.WithCancel(context.Background())
	sampled = func(s Sample) {
		switch {
		case s.Current == 10:
			v2Cgroup(t, dir, 30, 3)
		case s.Current == 30:
			stop()
		}
	}
	rep, err := SampleMemory(ctx, dir, time.Millisecond, time.Hour)
	sampled = nil
	stop()
	if err != nil {
		t.Fatal(err)
	}
	// A tick ready with the cancellation may take one more reading.
	if len(rep.Samples) < 2 || rep.Samples[0].Current != 10 {
		t.Fatalf("samples %+v", rep.Samples)
	}
	for _, s := range rep.Samples[1:] {
		if s.Current != 30 || s.Anon != 3 {
			t.Fatalf("samples %+v", rep.Samples)
		}
	}
	if rep.Current.Min != 10 || rep.Current.Max != 30 || rep.Current.Last != 30 || rep.Anon.Min != 1 || rep.Anon.Last != 3 {
		t.Errorf("summaries %+v %+v", rep.Current, rep.Anon)
	}

	// For its duration, at its interval.
	v2Cgroup(t, dir, 10, 1)
	rep, err = SampleMemory(context.Background(), dir, 5*time.Millisecond, 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Cgroup != dir || rep.Interval != 5*time.Millisecond {
		t.Errorf("report %q %v", rep.Cgroup, rep.Interval)
	}
	if n := len(rep.Samples); n < 4 || n > 18 {
		t.Errorf("%d samples in 80ms at 5ms", n)
	}
	if rep.Samples[0].Current != 10 {
		t.Errorf("first sample %+v", rep.Samples[0])
	}
	for i := 1; i < len(rep.Samples); i++ {
		if rep.Samples[i].At <= rep.Samples[i-1].At {
			t.Fatalf("samples out of order: %+v", rep.Samples)
		}
	}
	if rep.Current.Min != 10 || rep.Current.Max != 10 || rep.Anon.Last != 1 {
		t.Errorf("summaries %+v %+v", rep.Current, rep.Anon)
	}

	// The first reading comes at once, not after the first tick: a run
	// whose interval and duration are an hour, cancelled at its first
	// reading, has exactly that one (#282).
	ctx, stop = context.WithCancel(context.Background())
	sampled = func(Sample) { stop() }
	rep, err = SampleMemory(ctx, dir, time.Hour, time.Hour)
	sampled = nil
	stop()
	if err != nil || len(rep.Samples) != 1 || rep.Samples[0].Current != 10 {
		t.Fatalf("first reading: %+v, %v", rep.Samples, err)
	}
	v2Cgroup(t, dir, 30, 3)

	// Cancelling ends sampling early with what was read.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = SampleMemory(ctx, dir, time.Hour, time.Hour)
	if err != nil || len(rep.Samples) != 1 || rep.Current.Last != 30 {
		t.Errorf("cancelled: %+v, %v", rep, err)
	}
	// A zero duration takes one reading.
	if rep, err = SampleMemory(context.Background(), dir, time.Millisecond, 0); err != nil || len(rep.Samples) < 1 {
		t.Errorf("zero duration: %+v, %v", rep, err)
	}

	// The cgroup going away fails the run.
	go func() {
		time.Sleep(20 * time.Millisecond)
		os.Remove(filepath.Join(dir, "memory.current"))
	}()
	if _, err := SampleMemory(context.Background(), dir, 2*time.Millisecond, 5*time.Second); err == nil {
		t.Error("a removed cgroup was sampled")
	}
	if _, err := SampleMemory(context.Background(), dir, 0, time.Second); err == nil {
		t.Error("zero interval accepted")
	}
}

func TestSummarize(t *testing.T) {
	s := summarize([]int64{5, 1, 9, 3})
	if s != (Summary{Min: 1, Median: 3, Mean: 5, Max: 9, Last: 3}) {
		t.Errorf("%+v", s)
	}
	if s := summarize([]int64{7}); s != (Summary{7, 7, 7, 7, 7}) {
		t.Errorf("%+v", s)
	}
	if s := summarize([]int64{1, 2}); s.Mean != 2 || s.Median != 1 {
		t.Errorf("mean rounds half up, median is the lower middle: %+v", s)
	}
}

// TestCgroupSelf reads this process's own cgroup on the host, when it has
// a memory controller (containers often hide it).
func TestCgroupSelf(t *testing.T) {
	dir, err := Cgroup(ProcRoot, CgroupRoot, os.Getpid())
	if err != nil {
		t.Skipf("no readable memory cgroup here: %v", err)
	}
	m, err := ReadMemory(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The test binary alone holds a few megabytes.
	if m.Current < 1<<20 || m.Anon <= 0 {
		t.Errorf("own cgroup %s: %+v", dir, m)
	}
}

// fakeDocker writes a docker stand-in that prints out (or fails with
// stderr when code is not 0) and records its arguments.
func fakeDocker(t *testing.T, out, stderr string, code int) (bin, args string) {
	t.Helper()
	dir := t.TempDir()
	bin, args = filepath.Join(dir, "docker"), filepath.Join(dir, "args")
	script := "#!/bin/sh\necho \"$@\" > " + args + "\nprintf '%s' '" + out + "'\nprintf '%s' '" + stderr + "' >&2\nexit " + strconv.Itoa(code) + "\n"
	write(t, bin, script)
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, args
}

func TestContainerPID(t *testing.T) {
	ctx := context.Background()
	bin, args := fakeDocker(t, "true 4242\n", "", 0)
	pid, err := ContainerPID(ctx, bin, "bench-authz-1")
	if err != nil || pid != 4242 {
		t.Fatalf("%d, %v", pid, err)
	}
	if b, _ := os.ReadFile(args); strings.TrimSpace(string(b)) != "inspect --format {{.State.Running}} {{.State.Pid}} bench-authz-1" {
		t.Errorf("args %q", b)
	}
	for _, tc := range []struct {
		out, stderr string
		code        int
		fail        string
	}{
		{out: "false 0\n", fail: "not running"},
		{out: "true x\n", fail: "not running"},
		{out: "", stderr: "Error: No such object: nope", code: 1, fail: "No such object"},
		{code: 1, fail: "exit status 1"},
	} {
		bin, _ := fakeDocker(t, tc.out, tc.stderr, tc.code)
		if _, err := ContainerPID(ctx, bin, "nope"); err == nil || !strings.Contains(err.Error(), tc.fail) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
