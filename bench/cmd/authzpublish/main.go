// Command authzpublish runs the whole benchmark from a plan and writes
// BENCHMARKS.md (bench/publish, #86). `make bench-publish` runs it from the
// repository root with bench/publish.json:
//
//	authzpublish [-plan FILE] [-results DIR] [-o FILE] [-charts DIR]
//	             [-size SIZE] [-only KEYS] [-machine LABEL] [-keep]
//	             [-warmup D] [-duration D] [-sweep-duration D] [-idle D] [-cold-runs N]
//
// It builds authzbench and authzcollect, runs the plan's setup (which
// starts every product at its pinned version and loads the dataset),
// measures each scenario on each product, measures the images, writes the
// result files and run.json to -results, renders the report, and tears
// the products down unless -keep is given. The duration flags replace the
// plan's, for a shorter trial run; the published run uses the plan's.
//
// The exit status is 0 when the report was written, 1 when a step failed
// and 2 for bad flags.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/bench/publish"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], publish.OS{Stdout: os.Stderr, Stderr: os.Stderr}, "/", os.Stderr))
}

func run(ctx context.Context, args []string, x publish.Executor, root string, stderr io.Writer) int {
	fs := flag.NewFlagSet("authzpublish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	planPath := fs.String("plan", "bench/publish.json", "the plan")
	results := fs.String("results", "bench/results", "the directory for the result files and run.json")
	out := fs.String("o", "BENCHMARKS.md", "the report to write")
	charts := fs.String("charts", "bench/results/charts", "the directory for the charts")
	size := fs.String("size", "", "the dataset size, instead of the plan's")
	only := fs.String("only", "", "measure only these scenarios (comma-separated keys)")
	machine := fs.String("machine", envOr("BENCH_MACHINE", "local"), "the machine's runner label or instance type, for the report")
	keep := fs.Bool("keep", false, "leave the products running afterwards")
	date := fs.String("date", "", "the run's date, YYYY-MM-DD (default today, UTC)")
	var o publish.PlanMeasurements
	fs.StringVar(&o.Warmup, "warmup", "", "every run's warmup, instead of the plan's")
	fs.StringVar(&o.Duration, "duration", "", "every load run's duration, instead of the plan's")
	fs.StringVar(&o.SweepDuration, "sweep-duration", "", "every sweep run's duration, instead of the plan's")
	fs.StringVar(&o.Idle, "idle", "", "how long idle memory is sampled, instead of the plan's")
	fs.IntVar(&o.ColdRuns, "cold-runs", 0, "cold starts per product, instead of the plan's")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "authzpublish: unexpected arguments:", fs.Args())
		return 2
	}
	plan, err := publish.ReadPlan(*planPath)
	if err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 2
	}
	if *size != "" {
		plan.Dataset.Size = *size
	}
	plan.Override(o)
	var keys []string
	if *only != "" {
		keys = strings.Split(*only, ",")
		for _, k := range keys {
			if !plan.HasScenario(k) {
				fmt.Fprintf(stderr, "authzpublish: -only: no scenario %q\n", k)
				return 2
			}
		}
	}
	if err := plan.Check(); err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 2
	}
	if *date == "" {
		*date = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", *date); err != nil {
		fmt.Fprintf(stderr, "authzpublish: -date %q: want YYYY-MM-DD\n", *date)
		return 2
	}
	hw, err := publish.Detect(ctx, x, root, *machine)
	if err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 1
	}
	commit, err := publish.Commit(ctx, x)
	if err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 1
	}
	tools, err := os.MkdirTemp("", "authzpublish-")
	if err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 1
	}
	defer os.RemoveAll(tools)
	p := &publish.Publisher{
		Plan: plan, Exec: x, Log: stderr, Results: *results, Report: *out, Charts: *charts, Tools: tools,
		Hardware: hw, Commit: commit, Date: *date, Keep: *keep, Only: keys,
	}
	if err := p.Run(ctx); err != nil {
		fmt.Fprintln(stderr, "authzpublish:", err)
		return 1
	}
	return 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
