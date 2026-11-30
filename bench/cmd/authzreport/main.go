// Command authzreport writes BENCHMARKS.md and its SVG charts from a
// benchmark run's result files (bench/report).
//
//	authzreport [-run bench/results/run.json] [-o BENCHMARKS.md] [-charts bench/results/charts] [-check]
//
// -run names the run's manifest, which names the hardware, the dataset,
// the setup commands and, for each scenario and product, the files
// authzbench and authzcollect wrote. With -check nothing is written: the
// exit status is 1 if the report or a chart differs from what the results
// give, so a committed BENCHMARKS.md cannot drift from its results.
//
// The exit status is 0 on success, 1 when the results cannot be read or
// -check finds a difference, and 2 on a usage error.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/laiwf94/authz/bench/report"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("authzreport", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifest := fs.String("run", "bench/results/run.json", "the run's manifest")
	out := fs.String("o", "BENCHMARKS.md", "the report to write")
	charts := fs.String("charts", "bench/results/charts", "the directory for the charts")
	check := fs.Bool("check", false, "write nothing; fail if the files differ from what the results give")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "authzreport: unexpected arguments:", fs.Args())
		return 2
	}
	d, err := report.Read(*manifest)
	if err != nil {
		fmt.Fprintln(stderr, "authzreport:", err)
		return 1
	}
	files, err := d.Render(*out, *charts, filepath.ToSlash(*manifest))
	if err != nil {
		fmt.Fprintln(stderr, "authzreport:", err)
		return 1
	}
	if *check {
		stale := 0
		for _, f := range files {
			if b, err := os.ReadFile(f.Path); err != nil || !bytes.Equal(b, f.Body) {
				fmt.Fprintf(stderr, "authzreport: %s is not what %s gives\n", f.Path, *manifest)
				stale++
			}
		}
		if stale > 0 {
			fmt.Fprintf(stderr, "authzreport: %d of %d files out of date; run go run ./bench/cmd/authzreport -run %s\n", stale, len(files), *manifest)
			return 1
		}
		fmt.Fprintf(stdout, "%d files match %s\n", len(files), *manifest)
		return 0
	}
	if err := os.MkdirAll(*charts, 0o755); err != nil {
		fmt.Fprintln(stderr, "authzreport:", err)
		return 1
	}
	for _, f := range files {
		if err := os.WriteFile(f.Path, f.Body, 0o644); err != nil {
			fmt.Fprintln(stderr, "authzreport:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "wrote %s and %d charts in %s\n", *out, len(files)-1, *charts)
	return 0
}
