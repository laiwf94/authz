package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// DiskRun is one authzdisk run at a dataset size and the values it gave
// for each of DiskStats.
type DiskRun struct {
	Size   string             `json:"size"`
	Values map[string]float64 `json:"values"`
	// Result is authzdisk's own result file, as it wrote it.
	Result json.RawMessage `json:"result"`
}

// Limits builds authzdisk from tree, loads the dataset of size into a disk
// store under opts.Work and measures it once in a fresh process, then
// holds every disk metric of that size to its limit.
func Limits(ctx context.Context, f *File, size, tree string, opts Options) (DiskRun, []Result, error) {
	set, ok := f.Settings.Disk[size]
	if !ok {
		return DiskRun{}, nil, fmt.Errorf("no settings.disk entry for size %q", size)
	}
	n := 0
	for _, m := range f.Metrics {
		if m.Source == "disk" && m.Size == size {
			n++
		}
	}
	if n == 0 {
		return DiskRun{}, nil, fmt.Errorf("no disk metric has size %q", size)
	}
	if _, err := os.Stat(filepath.Join(tree, "go.mod")); err != nil {
		return DiskRun{}, nil, fmt.Errorf("tree %s: not a module root: %v", tree, err)
	}
	bin := filepath.Join(opts.Work, "authzdisk")
	if err := goRun(ctx, tree, "build", "-o", bin, "./bench/cmd/authzdisk"); err != nil {
		return DiskRun{}, nil, err
	}
	dir := filepath.Join(opts.Work, "disk-"+size)
	out := filepath.Join(opts.Work, "disk-"+size+".json")
	args := []string{"run", "-dir", dir, "-size", size, "-o", out,
		"-checks", strconv.Itoa(set.Checks), "-warmup", strconv.Itoa(set.Warmup), "-workers", strconv.Itoa(set.Workers),
		"-zipf", strconv.FormatFloat(set.Zipf, 'g', -1, 64), "-cache", strconv.Itoa(set.Cache)}
	start := time.Now()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = cleanEnv()
	if opts.Log != nil {
		cmd.Stderr = opts.Log
	}
	if err := cmd.Run(); err != nil {
		return DiskRun{}, nil, fmt.Errorf("authzdisk %v: %v", args, err)
	}
	opts.logf("disk %s: loaded and measured in %s", size, time.Since(start).Round(time.Second))
	run, err := ReadDiskResult(out)
	if err != nil {
		return DiskRun{}, nil, err
	}
	run.Size = size
	return run, f.EvaluateLimits(size, run.Values), nil
}

// ReadDiskResult reads an authzdisk result file into the values of
// DiskStats.
func ReadDiskResult(path string) (DiskRun, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return DiskRun{}, err
	}
	var r struct {
		Size        string   `json:"size"`
		DiskBytes   *float64 `json:"disk_bytes"`
		OpenSeconds *float64 `json:"open_seconds"`
		Verified    int      `json:"verified"`
		Latency     *struct {
			P50  float64 `json:"p50_ns"`
			P90  float64 `json:"p90_ns"`
			P99  float64 `json:"p99_ns"`
			P999 float64 `json:"p999_ns"`
		} `json:"latency"`
		Memory *struct {
			RSS     float64 `json:"rss_bytes"`
			PeakRSS float64 `json:"peak_rss_bytes"`
		} `json:"memory"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return DiskRun{}, fmt.Errorf("%s: %v", path, err)
	}
	if r.Latency == nil || r.Memory == nil || r.DiskBytes == nil || r.OpenSeconds == nil || r.Verified == 0 {
		return DiskRun{}, fmt.Errorf("%s: not a complete authzdisk result", path)
	}
	l, m := r.Latency, r.Memory
	vals := map[string]float64{"p50": l.P50, "p90": l.P90, "p99": l.P99, "p999": l.P999,
		"open": *r.OpenSeconds * 1e9, "disk_bytes": *r.DiskBytes}
	// Without /proc there is no resident set to hold to a limit: leave
	// the stats out, so their metrics fail as missing, not pass at zero.
	if m.RSS > 0 {
		vals["rss"] = m.RSS
	}
	if m.PeakRSS > 0 {
		vals["peak_rss"] = m.PeakRSS
	}
	return DiskRun{Size: r.Size, Values: vals, Result: json.RawMessage(b)}, nil
}
