// Command authzdisk measures the authorization store on disk at scale
// (bench/disk, #89).
//
//	authzdisk load    -dir DIR -size SIZE [-seed N] [-batch N]
//	authzdisk measure -dir DIR [-checks N] [-warmup N] [-workers N] [-zipf S] [-cache N] [-o FILE]
//	authzdisk run     -dir DIR -size SIZE [load and measure flags] [-o FILE]
//	authzdisk serve   -dir DIR -authz BIN [-checks N] [-warmup N] [-workers N] [-zipf S] [-o FILE]
//	authzdisk writes  -dir DIR -authz BIN [-label NAME] [-storage log,disk] [-writers 1,4,16,64,256] [-duration D] [-warmup D] [-o FILE]
//
// load writes the seeded dataset of SIZE (1m, 10m, 100m or a count) into a
// new disk store under DIR and closes it. measure opens it again in this
// process, checks the sampled answers, times the checks and reads the
// process's memory, then prints and writes the result as JSON. run loads
// DIR unless it already holds a store of SIZE, then runs measure in a
// child process, so the memory measured is a process that only opened the
// store and served checks, not one that loaded it. serve checks the
// loaded store end to end through the authz binary BIN: "authz serve"
// with GRANTD_STORAGE=disk opens it, answers the sampled checks and timed
// drawn checks over HTTP, takes a write, and is stopped with SIGTERM and
// started again, which must keep the write (bench/disk.Serve). writes
// measures relationship write throughput through BIN: for each storage and
// number of closed-loop writers, a fresh "authz serve" in a new directory
// under DIR takes one-touch writes for -duration, then must reopen at the
// head the acknowledged writes reached (bench/disk.Writes). Running it with
// two builds on the same DIR compares them on the same disk.
//
// The exit status is 0 on success, 1 when a measurement fails (a wrong
// answer, a store that does not open) and 2 for bad flags.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/laiwf94/authz/bench/disk"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  authzdisk load    -dir DIR -size SIZE [-seed N] [-batch N]
  authzdisk measure -dir DIR [-checks N] [-warmup N] [-workers N] [-zipf S] [-cache N] [-o FILE]
  authzdisk run     -dir DIR -size SIZE [load and measure flags] [-o FILE]
  authzdisk serve   -dir DIR -authz BIN [-checks N] [-warmup N] [-workers N] [-zipf S] [-o FILE]
  authzdisk writes  -dir DIR -authz BIN [-label NAME] [-storage log,disk] [-writers 1,4,16,64,256] [-duration D] [-warmup D] [-o FILE]
`

// self is the program run for run's child; a variable for tests.
var self = os.Args[0]

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	mode := args[0]
	fs := flag.NewFlagSet("authzdisk "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the directory of the loaded store (required)")
	var size *string
	var seed *uint64
	var batch *int
	if mode == "load" || mode == "run" {
		size = fs.String("size", "", "the dataset: 1m, 10m, 100m or a relationship count (required)")
		seed = fs.Uint64("seed", 1, "the dataset seed")
		batch = fs.Int("batch", 0, "updates per write (default 1000, the most a write takes)")
	}
	var mo disk.MeasureOptions
	var out *string
	if mode == "measure" || mode == "run" {
		fs.IntVar(&mo.Checks, "checks", 200_000, "timed checks")
		fs.IntVar(&mo.Warmup, "warmup", 20_000, "untimed checks first")
		fs.IntVar(&mo.Workers, "workers", 0, "concurrent checkers (default GOMAXPROCS)")
		fs.Float64Var(&mo.Zipf, "zipf", 1.1, "Zipf exponent for documents and users, above 1; 0 draws uniformly")
		fs.IntVar(&mo.CacheSize, "cache", 100_000, "check cache entries, as GRANTD_CACHE_SIZE")
		fs.Uint64Var(&mo.Seed, "check-seed", 1, "seed of the drawn checks")
		out = fs.String("o", "", "also write the result to `FILE`")
	}
	var so disk.ServeOptions
	if mode == "serve" {
		fs.StringVar(&so.Binary, "authz", "", "the authz `binary` to run serve from (required)")
		fs.IntVar(&so.Checks, "checks", 20_000, "timed checks over HTTP")
		fs.IntVar(&so.Warmup, "warmup", 2_000, "untimed checks first")
		fs.IntVar(&so.Workers, "workers", 0, "concurrent clients (default GOMAXPROCS)")
		fs.Float64Var(&so.Zipf, "zipf", 1.1, "Zipf exponent for documents and users, above 1; 0 draws uniformly")
		fs.Uint64Var(&so.Seed, "check-seed", 1, "seed of the drawn checks")
		out = fs.String("o", "", "also write the result to `FILE`")
		so.Log = stderr
	}
	var wo disk.WritesOptions
	var label, storages, writers *string
	if mode == "writes" {
		fs.StringVar(&wo.Binary, "authz", "", "the authz `binary` to run serve from (required)")
		label = fs.String("label", "", "a `name` for the binary in the result, such as before or after")
		storages = fs.String("storage", "log,disk", "GRANTD_STORAGE values to measure, comma separated")
		writers = fs.String("writers", "1,4,16,64,256", "concurrent writers, one step each, comma separated")
		fs.DurationVar(&wo.Duration, "duration", 10*time.Second, "timed length of each step")
		fs.DurationVar(&wo.Warmup, "warmup", 2*time.Second, "untimed writes before each step")
		out = fs.String("o", "", "also write the result to `FILE`")
		wo.Log = stderr
	}
	var cpuprofile *string
	if mode == "measure" {
		cpuprofile = fs.String("cpuprofile", "", "write a CPU profile of the checks to `FILE`")
	}
	switch mode {
	case "load", "measure", "run", "serve", "writes":
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *dir == "" || (size != nil && *size == "") || (mode == "serve" && so.Binary == "") || (mode == "writes" && wo.Binary == "") {
		fmt.Fprintf(stderr, "authzdisk %s: -dir is required, -size for load and run, -authz for serve and writes; no arguments\n", mode)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "authzdisk %s: %v\n", mode, err)
		return 1
	}
	loadOpts := func() disk.LoadOptions {
		return disk.LoadOptions{Size: *size, Seed: *seed, Batch: *batch, Progress: func(w, t int64) {
			fmt.Fprintf(stderr, "loaded %d of %d relationships (%.0f%%)\n", w, t, 100*float64(w)/float64(t))
		}}
	}

	switch mode {
	case "load":
		m, err := disk.Load(ctx, *dir, loadOpts())
		if err != nil {
			return fail(err)
		}
		printLoad(stdout, m)
		return 0
	case "measure":
		if *cpuprofile != "" {
			f, err := os.Create(*cpuprofile)
			if err != nil {
				return fail(err)
			}
			defer f.Close()
			if err := pprof.StartCPUProfile(f); err != nil {
				return fail(err)
			}
			defer pprof.StopCPUProfile()
		}
		r, err := disk.Measure(ctx, *dir, mo)
		if err != nil {
			return fail(err)
		}
		return emit(stdout, stderr, r, *out, true)
	case "serve":
		r, err := disk.Serve(ctx, *dir, so)
		if err != nil {
			return fail(err)
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		b = append(b, '\n')
		if *out != "" {
			if err := os.WriteFile(*out, b, 0o644); err != nil {
				return fail(err)
			}
		}
		printServe(stderr, r)
		stdout.Write(b)
		return 0
	case "writes":
		if wo.Storages = splitList(*storages); len(wo.Storages) == 0 {
			fmt.Fprintln(stderr, "authzdisk writes: -storage names no storage")
			return 2
		}
		for _, s := range splitList(*writers) {
			n, err := strconv.Atoi(s)
			if err != nil || n <= 0 {
				fmt.Fprintf(stderr, "authzdisk writes: -writers: %q is not a positive number\n", s)
				return 2
			}
			wo.Writers = append(wo.Writers, n)
		}
		if len(wo.Writers) == 0 {
			fmt.Fprintln(stderr, "authzdisk writes: -writers names no step")
			return 2
		}
		r, err := disk.Writes(ctx, *dir, wo)
		if err != nil {
			return fail(err)
		}
		r.Label = *label
		b, _ := json.MarshalIndent(r, "", "  ")
		b = append(b, '\n')
		if *out != "" {
			if err := os.WriteFile(*out, b, 0o644); err != nil {
				return fail(err)
			}
		}
		printWrites(stderr, r)
		stdout.Write(b)
		return 0
	}

	// run
	m, err := disk.ReadManifest(*dir)
	switch {
	case err == nil:
		if m.Size != *size || m.Graph.Seed != *seed {
			return fail(fmt.Errorf("%s holds the %s dataset with seed %d, not %s with seed %d", *dir, m.Size, m.Graph.Seed, *size, *seed))
		}
		fmt.Fprintf(stderr, "%s already holds the %s dataset: measuring it\n", *dir, m.Size)
	case errors.Is(err, os.ErrNotExist):
		if m, err = disk.Load(ctx, *dir, loadOpts()); err != nil {
			return fail(err)
		}
		printLoad(stderr, m)
	default:
		return fail(err)
	}
	child := exec.CommandContext(ctx, self, "measure", "-dir", *dir,
		"-checks", strconv.Itoa(mo.Checks), "-warmup", strconv.Itoa(mo.Warmup), "-workers", strconv.Itoa(mo.Workers),
		"-zipf", strconv.FormatFloat(mo.Zipf, 'g', -1, 64), "-cache", strconv.Itoa(mo.CacheSize),
		"-check-seed", strconv.FormatUint(mo.Seed, 10))
	child.Stderr = stderr
	b, err := child.Output()
	if err != nil {
		return fail(fmt.Errorf("measure: %v", err))
	}
	var r disk.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return fail(fmt.Errorf("measure printed %q: %v", b, err))
	}
	// The child printed the summary.
	return emit(stdout, stderr, r, *out, false)
}

func printLoad(w io.Writer, m disk.Manifest) {
	fmt.Fprintf(w, "loaded %d relationships (%s) in %.1f s, %.0f per second, peak RSS %s; %d segments, %s on disk\n",
		m.Relationships, m.Size, m.Load.Seconds, m.Load.PerSecond, mib(m.Load.PeakRSS), m.Store.Segments, mib(m.Store.SegmentBytes))
}

func emit(stdout, stderr io.Writer, r disk.Result, out string, summary bool) int {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	b = append(b, '\n')
	if out != "" {
		if err := os.WriteFile(out, b, 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if summary {
		printSummary(stderr, r)
	}
	stdout.Write(b)
	return 0
}

func printSummary(w io.Writer, r disk.Result) {
	fmt.Fprintf(w, "%s on disk (%d relationships, %s): opened in %.3f s, %d sampled answers right; "+
		"%d checks on %d workers, %.0f/s, p50 %.1f us, p99 %.1f us, p99.9 %.1f us; RSS %s, peak %s, Go heap %s\n",
		r.Size, r.Relationships, mib(r.DiskBytes), r.OpenSeconds, r.Verified, r.Checks, r.Workers, r.PerSecond,
		r.Latency.P50/1e3, r.Latency.P99/1e3, r.Latency.P999/1e3, mib(r.Memory.RSS), mib(r.Memory.PeakRSS), mib(int64(r.Memory.HeapInuse)))
}

func printServe(w io.Writer, r disk.ServeResult) {
	fmt.Fprintf(w, "authz serve on disk (%s, %d relationships, %s): listening in %.3f s at revision %d, %d sampled answers right; "+
		"%d checks over HTTP on %d clients, %.0f/s, p50 %.1f us, p99 %.1f us, p99.9 %.1f us; server RSS %s, peak %s; "+
		"wrote %s, restarted in %.3f s at revision %d with %d answers right\n",
		r.Size, r.Relationships, mib(r.DiskBytes), r.ReadySeconds, r.Revision, r.Verified, r.Checks, r.Workers, r.PerSecond,
		r.Latency.P50/1e3, r.Latency.P99/1e3, r.Latency.P999/1e3, mib(r.Server.RSS), mib(r.Server.PeakRSS),
		r.Restart.Relationship, r.Restart.ReadySeconds, r.Restart.Revision, r.Restart.Verified)
}

func mib(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func printWrites(w io.Writer, r disk.WritesResult) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "storage\twriters\twrites/s\tp50 ms\tp99 ms\tp99.9 ms\thead\t")
	for _, s := range r.Steps {
		fmt.Fprintf(tw, "%s\t%d\t%.0f\t%.3f\t%.3f\t%.3f\t%d\t\n", s.Storage, s.Writers, s.PerSecond,
			s.Latency.P50/1e6, s.Latency.P99/1e6, s.Latency.P999/1e6, s.Revision)
	}
	tw.Flush()
}
