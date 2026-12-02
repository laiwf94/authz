// Command authzcollect measures what the benchmark publishes beside
// latency (bench/collect): memory from a cgroup, cold start from exec to
// the first 200, and image size from the registry manifest. Each
// subcommand writes its result as JSON to standard output or -o, and a
// one-line summary to standard error.
//
//	authzcollect memory (-container NAME | -pid PID | -cgroup DIR) [-interval 100ms] [-duration 10s]
//	authzcollect coldstart -url URL [-runs 10] [-timeout 30s] [-cacert FILE] -- COMMAND [ARG...]
//	authzcollect image [-platform linux/amd64] REF...
//
// memory samples the cgroup of a running container (found with docker
// inspect), of a process, or a cgroup directory: memory.current and
// memory.stat's anon on cgroup v2, memory.usage_in_bytes and total_rss on
// v1. Idle memory is a sampling run with no load offered; memory under
// load is one taken while authzbench runs.
//
// coldstart starts COMMAND -runs times and times each from exec to the
// first 200 from -url, stopping it (SIGTERM, then SIGKILL after -grace)
// before the next. For a container, COMMAND is `docker run --rm ...`,
// which counts docker's own start as well. An https URL is checked
// against the system's CAs, or against -cacert's for a product serving a
// certificate of the benchmark's own CA (bench/products/tls/ca.pem).
//
// image reads each reference's manifest from its registry anonymously,
// picks -platform from an index, and adds up its config and layer sizes,
// what a pull downloads. A locally built image is measured by pushing it
// to a local registry (localhost:5000 is reached over plain HTTP).
//
// The exit status is 0 on success, 1 when a measurement fails and 2 on a
// usage error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/bench/collect"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  authzcollect memory (-container NAME | -pid PID | -cgroup DIR) [-interval D] [-duration D] [-o FILE]
  authzcollect coldstart -url URL [-runs N] [-timeout D] [-poll D] [-grace D] [-cacert FILE] [-o FILE] -- COMMAND [ARG...]
  authzcollect image [-platform OS/ARCH] [-o FILE] REF...
`

// Paths and programs the tests replace.
var (
	procRoot   = collect.ProcRoot
	cgroupRoot = collect.CgroupRoot
	docker     = "docker"
)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var (
		result  any
		summary string
		err     error
		out     string
	)
	fs := flag.NewFlagSet("authzcollect "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&out, "o", "", "write the JSON result to `FILE` instead of standard output")
	switch args[0] {
	case "memory":
		container := fs.String("container", "", "sample this running container's cgroup")
		pid := fs.Int("pid", 0, "sample this process's cgroup")
		dir := fs.String("cgroup", "", "sample this cgroup directory")
		interval := fs.Duration("interval", 100*time.Millisecond, "time between readings")
		duration := fs.Duration("duration", 10*time.Second, "how long to sample")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		n := 0
		for _, set := range []bool{*container != "", *pid != 0, *dir != ""} {
			if set {
				n++
			}
		}
		if n != 1 || fs.NArg() != 0 || *interval <= 0 || *duration < 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		var rep collect.MemoryReport
		rep, err = memory(ctx, *container, *pid, *dir, *interval, *duration)
		result = rep
		summary = fmt.Sprintf("memory %s: current median %s max %s, anon median %s, %d samples",
			rep.Cgroup, mb(rep.Current.Median), mb(rep.Current.Max), mb(rep.Anon.Median), len(rep.Samples))
	case "coldstart":
		var cfg collect.ColdStartConfig
		fs.StringVar(&cfg.URL, "url", "", "the URL that answers 200 once the product serves")
		fs.IntVar(&cfg.Runs, "runs", 10, "cold starts to measure")
		fs.DurationVar(&cfg.Timeout, "timeout", 30*time.Second, "longest one start may take")
		fs.DurationVar(&cfg.Poll, "poll", time.Millisecond, "time between requests to -url")
		fs.DurationVar(&cfg.Grace, "grace", 5*time.Second, "time between SIGTERM and SIGKILL when stopping")
		cacert := fs.String("cacert", "", "PEM `FILE` of the CAs an https URL is checked against, instead of the system's")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		cfg.Command = fs.Args()
		if cfg.URL == "" || len(cfg.Command) == 0 || cfg.Runs <= 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		if *cacert != "" {
			pool, err := collect.CertPool(*cacert)
			if err != nil {
				fmt.Fprintln(stderr, "authzcollect:", err)
				return 2
			}
			cfg.RootCAs = pool
		}
		var rep collect.ColdStartReport
		rep, err = collect.MeasureColdStart(ctx, cfg)
		result = rep
		summary = fmt.Sprintf("cold start %s: median %s, min %s, max %s over %d runs",
			strings.Join(cfg.Command, " "), ms(rep.Median), ms(rep.Min), ms(rep.Max), len(rep.Runs))
	case "image":
		platform := fs.String("platform", "linux/amd64", "the platform picked from an index: os/arch or os/arch/variant")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if fs.NArg() == 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		reg := &collect.Registry{}
		var sizes []collect.ImageSize
		var lines []string
		for _, ref := range fs.Args() {
			s, e := reg.ImageSize(ctx, ref, *platform)
			if e != nil {
				err = e
				break
			}
			sizes = append(sizes, s)
			lines = append(lines, fmt.Sprintf("image %s: %s compressed in %d layers", s.Reference, mb(s.CompressedBytes), len(s.LayerBytes)))
		}
		result, summary = sizes, strings.Join(lines, "\n")
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "authzcollect: unknown subcommand %q\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "authzcollect:", err)
		return 1
	}
	if err := writeJSON(out, stdout, result); err != nil {
		fmt.Fprintln(stderr, "authzcollect:", err)
		return 1
	}
	fmt.Fprintln(stderr, summary)
	return 0
}

// memory finds the cgroup to sample and samples it.
func memory(ctx context.Context, container string, pid int, dir string, interval, duration time.Duration) (collect.MemoryReport, error) {
	if container != "" {
		p, err := collect.ContainerPID(ctx, docker, container)
		if err != nil {
			return collect.MemoryReport{}, err
		}
		pid = p
	}
	if pid != 0 {
		d, err := collect.Cgroup(procRoot, cgroupRoot, pid)
		if err != nil {
			return collect.MemoryReport{}, err
		}
		dir = d
	}
	return collect.SampleMemory(ctx, dir, interval, duration)
}

func writeJSON(path string, stdout io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if path == "" {
		_, err = stdout.Write(b)
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func mb(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond)) }
