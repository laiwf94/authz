// Package collect measures what the benchmark publishes beside latency: the
// memory a product holds, read from its cgroup; its cold start, from exec to
// the first 200 answer; and its image size, from the registry manifest.
//
// Memory is read from the cgroup rather than from /proc/<pid>/status because
// a product is often more than one process (a JVM and its helpers, a shell
// entrypoint, a database beside the server) and its container's cgroup holds
// all of them, as the kernel charges them. On cgroup v2 that is
// memory.current, which counts anonymous memory, page cache and kernel
// memory; memory.stat's anon is reported beside it, the part a product
// cannot give back under pressure. On a cgroup v1 host (memory controller
// on a v1 hierarchy) the same two are memory.usage_in_bytes and
// memory.stat's total_rss.
package collect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Default roots of the proc and cgroup file systems.
const (
	ProcRoot   = "/proc"
	CgroupRoot = "/sys/fs/cgroup"
)

// Cgroup returns the directory of pid's memory cgroup under cgroupRoot, as
// /proc/<pid>/cgroup under procRoot names it. A memory controller on a v1
// hierarchy wins (cgroupRoot/memory/<path>); otherwise the unified (v2)
// hierarchy is used (cgroupRoot/<path>). The directory must hold a memory
// counter that ReadMemory reads.
func Cgroup(procRoot, cgroupRoot string, pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("collect: pid %d", pid)
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", fmt.Errorf("collect: cgroup of pid %d: %w", pid, err)
	}
	var v1, v2 string
	var haveV1, haveV2 bool
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		// hierarchy-ID:controller-list:cgroup-path; the path may hold ':'.
		id, rest, ok1 := strings.Cut(line, ":")
		controllers, path, ok2 := strings.Cut(rest, ":")
		if !ok1 || !ok2 || !strings.HasPrefix(path, "/") {
			return "", fmt.Errorf("collect: cgroup of pid %d: bad line %q", pid, line)
		}
		switch {
		case id == "0" && controllers == "":
			v2, haveV2 = path, true
		case slices.Contains(strings.Split(controllers, ","), "memory"):
			v1, haveV1 = path, true
		}
	}
	var dir string
	switch {
	case haveV1:
		dir = filepath.Join(cgroupRoot, "memory", v1)
	case haveV2:
		dir = filepath.Join(cgroupRoot, v2)
	default:
		return "", fmt.Errorf("collect: pid %d has no memory cgroup", pid)
	}
	if _, err := ReadMemory(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// Memory is one reading of a cgroup's memory, in bytes.
type Memory struct {
	// Current is what the kernel charges the cgroup: memory.current (v2)
	// or memory.usage_in_bytes (v1).
	Current int64 `json:"current_bytes"`
	// Anon is its anonymous memory: memory.stat's anon (v2) or
	// total_rss (v1).
	Anon int64 `json:"anon_bytes"`
}

// ReadMemory reads the memory of the cgroup in dir, v2 when dir has
// memory.current and v1 otherwise.
func ReadMemory(dir string) (Memory, error) {
	currentFile, anonKey := "memory.current", "anon"
	if _, err := os.Stat(filepath.Join(dir, currentFile)); err != nil {
		currentFile, anonKey = "memory.usage_in_bytes", "total_rss"
	}
	b, err := os.ReadFile(filepath.Join(dir, currentFile))
	if err != nil {
		return Memory{}, fmt.Errorf("collect: no memory counter in %s: %w", dir, err)
	}
	cur, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || cur < 0 {
		return Memory{}, fmt.Errorf("collect: %s: bad value %q", filepath.Join(dir, currentFile), strings.TrimSpace(string(b)))
	}
	anon, err := statValue(filepath.Join(dir, "memory.stat"), anonKey)
	if err != nil {
		return Memory{}, err
	}
	return Memory{Current: cur, Anon: anon}, nil
}

// statValue returns key's value in a memory.stat file.
func statValue(path, key string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("collect: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " ")
		if !ok || k != key {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("collect: %s: bad %s %q", path, key, v)
		}
		return n, nil
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("collect: %s: %w", path, err)
	}
	return 0, fmt.Errorf("collect: %s has no %s", path, key)
}

// Sample is one reading taken At after sampling started.
type Sample struct {
	At time.Duration `json:"at_ns"`
	Memory
}

// Summary describes a series of byte counts.
type Summary struct {
	Min    int64 `json:"min_bytes"`
	Median int64 `json:"median_bytes"`
	Mean   int64 `json:"mean_bytes"`
	Max    int64 `json:"max_bytes"`
	Last   int64 `json:"last_bytes"`
}

// MemoryReport is a sampling run over one cgroup.
type MemoryReport struct {
	Cgroup   string        `json:"cgroup"`
	Interval time.Duration `json:"interval_ns"`
	Current  Summary       `json:"current"`
	Anon     Summary       `json:"anon"`
	Samples  []Sample      `json:"samples"`
}

// sampled, when set by a test, sees each reading as it is taken, so the
// test can change the cgroup between readings instead of racing a sleep
// against the sampling window (#272).
var sampled func(Sample)

// SampleMemory reads the cgroup in dir every interval, the first reading at
// once, for duration or until ctx ends, and summarizes the readings. It
// fails if any reading fails, as when the cgroup goes away because the
// product exited: a report must cover the whole run.
func SampleMemory(ctx context.Context, dir string, interval, duration time.Duration) (MemoryReport, error) {
	if interval <= 0 || duration < 0 {
		return MemoryReport{}, fmt.Errorf("collect: interval %v, duration %v", interval, duration)
	}
	rep := MemoryReport{Cgroup: dir, Interval: interval}
	start := time.Now()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	end := time.NewTimer(duration)
	defer end.Stop()
	for {
		m, err := ReadMemory(dir)
		if err != nil {
			return MemoryReport{}, err
		}
		rep.Samples = append(rep.Samples, Sample{At: time.Since(start), Memory: m})
		if sampled != nil {
			sampled(rep.Samples[len(rep.Samples)-1])
		}
		select {
		case <-tick.C:
			continue
		case <-end.C:
		case <-ctx.Done():
		}
		break
	}
	cur := make([]int64, len(rep.Samples))
	anon := make([]int64, len(rep.Samples))
	for i, s := range rep.Samples {
		cur[i], anon[i] = s.Current, s.Anon
	}
	rep.Current, rep.Anon = summarize(cur), summarize(anon)
	return rep, nil
}

// summarize describes a non-empty series.
func summarize(v []int64) Summary {
	s := Summary{Last: v[len(v)-1]}
	sorted := slices.Clone(v)
	slices.Sort(sorted)
	s.Min, s.Max = sorted[0], sorted[len(sorted)-1]
	s.Median = sorted[(len(sorted)-1)/2]
	var sum float64
	for _, x := range v {
		sum += float64(x)
	}
	s.Mean = int64(math.Round(sum / float64(len(v))))
	return s
}

// ContainerPID returns the host PID of a running container's first
// process, asking the docker binary (usually "docker").
func ContainerPID(ctx context.Context, docker, container string) (int, error) {
	out, err := exec.CommandContext(ctx, docker, "inspect", "--format", "{{.State.Running}} {{.State.Pid}}", container).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return 0, fmt.Errorf("collect: docker inspect %s: %s", container, strings.TrimSpace(string(ee.Stderr)))
		}
		return 0, fmt.Errorf("collect: docker inspect %s: %w", container, err)
	}
	running, pid, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	n, err := strconv.Atoi(pid)
	if running != "true" || err != nil || n <= 0 {
		return 0, fmt.Errorf("collect: container %s is not running (%q)", container, strings.TrimSpace(string(out)))
	}
	return n, nil
}
