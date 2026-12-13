// Command authzgate is the benchmark regression gate (bench/gate, #86).
//
//	authzgate baseline [-thresholds FILE] [-dir DIR] [-runs N] [-label L] [-o FILE]
//	authzgate compare  [-thresholds FILE] -base DIR [-head DIR] [-rounds N] [-o REPORT]
//	authzgate check    [-thresholds FILE] [-dir DIR] [-rounds N] [-any-runner] [-o REPORT]
//	authzgate limits   [-thresholds FILE] [-dir DIR] -size SIZE [-work DIR] [-o REPORT]
//
// baseline measures the tree at -dir -runs times (the file's
// baseline_runs, 20) and writes the thresholds file with every metric's
// runs, spread and band, and the runner they were measured on.
//
// compare builds the trees at -base and -head, measures them in turn
// -rounds times on this machine, and fails if the head regresses a metric
// beyond its band (see bench/gate). This is the CI gate: the base is the
// commit a pull request or push starts from.
//
// check measures one tree against the baseline's own runs. Those were
// taken on one runner class, so check refuses another class unless
// -any-runner is given.
//
// limits loads the dataset of -size (a key of settings.disk, such as 10m)
// into a disk store, measures it once in a fresh process with authzdisk
// built from -dir, and holds every disk metric of that size to its limit.
// The store is written under -work (default a temporary directory,
// removed afterwards); at 100m it takes about 3 GB.
//
// All print a table and write a JSON report with every run to -o. The
// exit status is 0 when no metric fails, 1 when one does, 2 on a usage or
// setup error.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/laiwf94/authz/bench/gate"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  authzgate baseline [-thresholds FILE] [-dir DIR] [-runs N] [-label L] [-o FILE]
  authzgate compare  [-thresholds FILE] -base DIR [-head DIR] [-rounds N] [-o REPORT]
  authzgate check    [-thresholds FILE] [-dir DIR] [-rounds N] [-any-runner] [-o REPORT]
  authzgate limits   [-thresholds FILE] [-dir DIR] -size SIZE [-work DIR] [-o REPORT]
`

// What the tests replace.
var (
	cpuinfo = "/proc/cpuinfo"
	now     = time.Now
)

// Report is the JSON written by compare and check.
type Report struct {
	Mode     string        `json:"mode"`
	Runner   gate.Runner   `json:"runner"`
	Baseline *gate.Runner  `json:"baseline_runner,omitempty"`
	Base     string        `json:"base"`
	Head     string        `json:"head"`
	Settings gate.Settings `json:"settings"`
	Results  []gate.Result `json:"results"`
	Pass     bool          `json:"pass"`
	// Disk is the authzdisk run of limits.
	Disk *gate.DiskRun `json:"disk,omitempty"`
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	mode := args[0]
	fs := flag.NewFlagSet("authzgate "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	thresholds := fs.String("thresholds", "bench/thresholds.json", "the thresholds `FILE`")
	out := fs.String("o", "", "write the result to `FILE`")
	var dir, base, head, label, size, workDir *string
	var runs, rounds *int
	anyRunner := new(bool)
	switch mode {
	case "baseline":
		dir = fs.String("dir", ".", "the source tree to measure")
		runs = fs.Int("runs", 0, "runs (default: the file's baseline_runs)")
		label = fs.String("label", "", "a name for the runner class, such as github-ubuntu-24.04")
	case "compare":
		base = fs.String("base", "", "the base source tree (required)")
		head = fs.String("head", ".", "the head source tree")
		rounds = fs.Int("rounds", 0, "runs of each tree (default: the file's compare_rounds)")
	case "check":
		dir = fs.String("dir", ".", "the source tree to measure")
		rounds = fs.Int("rounds", 0, "runs (default: the file's compare_rounds)")
		anyRunner = fs.Bool("any-runner", false, "compare even on another runner class than the baseline's")
	case "limits":
		dir = fs.String("dir", ".", "the source tree to measure")
		size = fs.String("size", "", "the dataset size, a key of settings.disk (required)")
		workDir = fs.String("work", "", "where to write the store (default a temporary directory, removed afterwards)")
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		if err == nil {
			fmt.Fprintf(stderr, "authzgate %s: unexpected arguments %q\n", mode, fs.Args())
		}
		return 2
	}
	setupErr := func(err error) int {
		fmt.Fprintf(stderr, "authzgate %s: %v\n", mode, err)
		return 2
	}
	f, err := gate.Load(*thresholds)
	if err != nil {
		return setupErr(err)
	}
	if runs != nil && *runs > 0 {
		f.Settings.Runs = *runs
	}
	if rounds != nil && *rounds > 0 {
		f.Settings.Rounds = *rounds
	}
	if (runs != nil && *runs < 0) || (rounds != nil && *rounds < 0) {
		return setupErr(errors.New("-runs and -rounds cannot be negative"))
	}
	if mode == "compare" && *base == "" {
		return setupErr(errors.New("-base is required"))
	}
	runner := detectRunner()
	if mode == "limits" {
		if *size == "" {
			return setupErr(errors.New("-size is required"))
		}
		return limits(ctx, f, *size, *dir, *workDir, *out, runner, stdout, stderr)
	}
	if mode == "check" {
		if f.Recorded == nil {
			return setupErr(errors.New("the thresholds file has no baseline: run authzgate baseline"))
		}
		if !runner.Same(f.Recorded.Runner) && !*anyRunner {
			return setupErr(fmt.Errorf("this runner (%s) is not the baseline's class (%s); use compare against a base tree, or -any-runner", runner, f.Recorded.Runner))
		}
	}

	work, err := os.MkdirTemp("", "authzgate-")
	if err != nil {
		return setupErr(err)
	}
	defer os.RemoveAll(work)
	toolTree := "."
	switch mode {
	case "compare":
		toolTree = *head
	default:
		toolTree = *dir
	}
	opts := gate.Options{Work: work, Log: stderr}
	if needsServe(f) {
		if opts.Tools, err = gate.BuildTools(ctx, toolTree, filepath.Join(work, "tools")); err != nil {
			return setupErr(err)
		}
	}

	if mode == "baseline" {
		if label != nil && *label != "" {
			runner.Label = *label
		}
		s, err := gate.Measure(ctx, f, *dir, opts)
		if err != nil {
			return setupErr(err)
		}
		cmd := "go run ./bench/cmd/authzgate " + strings.Join(args, " ")
		if err := f.SetBaseline(s, gate.Recorded{Command: cmd, Commit: commit(*dir), Date: now().UTC().Format("2006-01-02"), Runner: runner}); err != nil {
			return setupErr(err)
		}
		dst := *out
		if dst == "" {
			dst = *thresholds
		}
		if err := f.Save(dst); err != nil {
			return setupErr(err)
		}
		printBaseline(stdout, f)
		fmt.Fprintf(stdout, "wrote %s: %d metrics, %d runs on %s\n", dst, len(f.Metrics), f.Settings.Runs, runner)
		return 0
	}

	rep := Report{Mode: mode, Runner: runner, Settings: f.Settings}
	var baseS, headS gate.Samples
	if mode == "compare" {
		rep.Base, rep.Head = *base, *head
		if baseS, headS, err = gate.Compare(ctx, f, *base, *head, opts); err != nil {
			return setupErr(err)
		}
	} else {
		r := f.Recorded.Runner
		rep.Baseline = &r
		rep.Base, rep.Head = "baseline "+f.Recorded.Commit, *dir
		f.Settings.Runs = f.Settings.Rounds
		if headS, err = gate.Measure(ctx, f, *dir, opts); err != nil {
			return setupErr(err)
		}
		baseS = gate.Samples{}
		for _, m := range f.Metrics {
			if m.Baseline != nil {
				baseS[m.Name] = m.Baseline.Samples
			}
		}
	}
	rep.Results = f.Evaluate(baseS, headS)
	rep.Pass = true
	for _, r := range rep.Results {
		if r.Failed() {
			rep.Pass = false
		}
	}
	printResults(stdout, rep)
	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			return setupErr(err)
		}
	}
	if !rep.Pass {
		return 1
	}
	return 0
}

// limits runs authzgate limits: one authzdisk run held to the disk
// metrics' limits.
func limits(ctx context.Context, f *gate.File, size, dir, workDir, out string, runner gate.Runner, stdout, stderr io.Writer) int {
	setupErr := func(err error) int {
		fmt.Fprintf(stderr, "authzgate limits: %v\n", err)
		return 2
	}
	work := workDir
	if work == "" {
		w, err := os.MkdirTemp("", "authzgate-disk-")
		if err != nil {
			return setupErr(err)
		}
		defer os.RemoveAll(w)
		work = w
	} else if err := os.MkdirAll(work, 0o755); err != nil {
		return setupErr(err)
	}
	run, results, err := gate.Limits(ctx, f, size, dir, gate.Options{Work: work, Log: stderr})
	if err != nil {
		return setupErr(err)
	}
	rep := Report{Mode: "limits", Runner: runner, Head: dir, Settings: f.Settings, Results: results, Pass: true, Disk: &run}
	for _, r := range results {
		if r.Failed() {
			rep.Pass = false
		}
	}
	printLimits(stdout, rep, size)
	if out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
			return setupErr(err)
		}
	}
	if !rep.Pass {
		return 1
	}
	return 0
}

func printLimits(w io.Writer, rep Report, size string) {
	fmt.Fprintf(w, "limits on %s: %s on disk, tree %s\n", rep.Runner, size, rep.Head)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "metric\tvalue\tlimit\tverdict\t")
	failed := 0
	for _, r := range rep.Results {
		v := "-"
		if len(r.Head) > 0 {
			v = value(r.HeadMedian, r.Stat)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t\n", r.Name, v, value(*r.Limit, r.Stat), r.Verdict)
		if r.Failed() {
			failed++
		}
	}
	tw.Flush()
	for _, r := range rep.Results {
		if r.Detail != "" && r.Verdict != gate.Pass {
			fmt.Fprintf(w, "%s %s: %s\n", strings.ToUpper(string(r.Verdict)), r.Name, r.Detail)
		}
	}
	if failed > 0 {
		fmt.Fprintf(w, "FAIL: %d of %d limits\n", failed, len(rep.Results))
	} else {
		fmt.Fprintf(w, "PASS: %d limits\n", len(rep.Results))
	}
}

func needsServe(f *gate.File) bool {
	for _, m := range f.Metrics {
		if m.Source == "serve" {
			return true
		}
	}
	return false
}

func detectRunner() gate.Runner {
	r := gate.Runner{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CPUs: runtime.NumCPU(), CPU: "unknown", Go: runtime.Version()}
	if fh, err := os.Open(cpuinfo); err == nil {
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), ":")
			if ok && strings.TrimSpace(k) == "model name" {
				r.CPU = strings.Join(strings.Fields(v), " ")
				break
			}
		}
	}
	return r
}

// commit names the tree's commit, with -dirty for uncommitted changes.
func commit(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--short=12", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if st, err := exec.Command("git", "-C", dir, "status", "--porcelain", "--untracked-files=no").Output(); err == nil && len(st) > 0 {
		c += "-dirty"
	}
	return c
}

func printBaseline(w io.Writer, f *gate.File) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "metric\tmedian\tmad\trobust cv\tband\t")
	for _, m := range f.Metrics {
		b := m.Baseline
		fmt.Fprintf(tw, "%s\t%s\t%s\t%.1f%%\t%.1f%%\t\n", m.Name, value(b.Median, m.Stat), value(b.MAD, m.Stat), 100*b.RobustCV, 100*b.Band)
	}
	tw.Flush()
}

func printResults(w io.Writer, rep Report) {
	fmt.Fprintf(w, "%s on %s: base %s, head %s, %d rounds\n", rep.Mode, rep.Runner, rep.Base, rep.Head, rep.Settings.Rounds)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "metric\tbase\thead\tchange\tband\tp\tverdict\t")
	failed := 0
	for _, r := range rep.Results {
		change := "-"
		if r.BaseMedian > 0 && !math.IsInf(r.Change, 0) {
			change = fmt.Sprintf("%+.1f%%", 100*r.Change)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.1f%%\t%.2g\t%s\t\n", r.Name, value(r.BaseMedian, r.Stat), value(r.HeadMedian, r.Stat),
			change, 100*r.Band, r.P, r.Verdict)
		if r.Failed() {
			failed++
		}
	}
	tw.Flush()
	for _, r := range rep.Results {
		if r.Detail != "" && r.Verdict != gate.Pass {
			fmt.Fprintf(w, "%s %s: %s\n", strings.ToUpper(string(r.Verdict)), r.Name, r.Detail)
		}
	}
	if failed > 0 {
		fmt.Fprintf(w, "FAIL: %d of %d metrics\n", failed, len(rep.Results))
	} else {
		fmt.Fprintf(w, "PASS: %d metrics\n", len(rep.Results))
	}
}

// value prints a metric in its unit: serve and disk quantiles are
// nanoseconds, shown as milliseconds, and the disk source's memory and
// size are bytes, shown in MiB.
func value(x float64, stat string) string {
	switch stat {
	case "rss", "peak_rss", "disk_bytes":
		return fmt.Sprintf("%.1f MiB", x/(1<<20))
	case "open":
		return fmt.Sprintf("%.3f s", x/1e9)
	case "ns/op":
		return fmt.Sprintf("%.1f ns", x)
	case "B/op":
		return fmt.Sprintf("%.0f B", x)
	case "allocs/op":
		return fmt.Sprintf("%.1f", x)
	}
	return fmt.Sprintf("%.3f ms", x/1e6)
}
