// Command authzpgo records cmd/authz/default.pgo, the CPU profile every
// `go build ./cmd/authz` optimises with, and measures what it buys
// (bench/pgo).
//
//	authzpgo run     [flags]   record the profile, then measure both builds
//	authzpgo measure [flags]   measure both builds with the profile -o already describes
//	authzpgo compare -before REV [flags]   measure the gateway at REV against the tree
//
// run builds the tree without a profile, runs `authz mcp` in front of
// `authz mcpfake` with the published MCP scenario's configuration at
// -record-rate for -record-duration with AUTHZ_CPU_PROFILE set, and
// writes the profile to -profile. Both commands then build the tree with
// -pgo=off and with the profile, and measure each for -rounds rounds,
// alternating which goes first: a run at -rate for latency and the
// gateway's CPU time per call, and a search for the highest rate it
// sustains with p99 within -slo. The result goes to -o, which a run
// manifest names in its pgo member so BENCHMARKS.md reports it.
//
// compare measures the MCP path before and after a piece of work on it:
// it checks REV out into a git worktree, builds authz there and in the
// tree, each with its own `go build ./cmd/authz`, and measures both in the
// same alternating rounds, each round starting with the fake alone at
// -rate so the latency the gateway adds is taken within the round. Its
// result, by default bench/mcp-path.json, keeps the notes of the file it
// replaces; a run manifest names it in its mcp_path member. Each step of
// a piece of work can be measured into a file of its own with -o and
// -title, the section's heading, against the commit before the step; a
// run manifest lists those in its mcp_steps member. A step that measures
// a setting passes it with -after-env NAME=VALUE (repeatable), which only
// the after build's gateway gets; -before-env does the same for the before
// build, so a step can be measured on top of an earlier step's setting.
// Every round also
// reads the gateway's stage timings over the fixed-rate run from its
// metrics, which the report breaks the added latency down by.
//
// The gateway is pinned to -gateway-cpus and the fake and authzbench to
// -load-cpus with taskset, so the load never competes with what it
// measures. Measure from a clean checkout: the commit recorded is the
// checked-out one, with -dirty when the tree has changes.
//
// The exit status is 0 on success, 1 when a build or a measurement fails,
// and 2 on a usage error.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/bench/pgo"
	"github.com/laiwf94/authz/bench/publish"
	"github.com/laiwf94/authz/bench/report"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, publish.OS{})
	stop()
	os.Exit(code)
}

const usage = "usage: authzpgo run|measure|compare [flags]; authzpgo <command> -h for the flags"

// noDocker answers docker with "not used", since nothing here runs in
// a container, and runs everything else.
type noDocker struct{ publish.Executor }

func (x noDocker) Output(ctx context.Context, c publish.Cmd) ([]byte, error) {
	if len(c.Args) > 0 && c.Args[0] == "docker" {
		return []byte("not used"), nil
	}
	return x.Executor.Output(ctx, c)
}

// measureFunc and recordFunc are bench/pgo's, replaced in tests.
var (
	recordFunc  = pgo.Record
	measureFunc = pgo.Measure
	commitFunc  = func(ctx context.Context, root string) (string, error) {
		return publish.Commit(ctx, publish.OS{Dir: root})
	}
	compareFunc  = pgo.Compare
	checkoutFunc = checkout
)

// checkout adds a detached git worktree of rev at dir and returns its
// commit and a function that removes it again.
func checkout(ctx context.Context, root, rev, dir string) (string, func(), error) {
	x := publish.OS{Dir: root}
	out, err := x.Output(ctx, publish.Cmd{Args: []string{"git", "rev-parse", "--verify", "--short=12", rev + "^{commit}"}})
	if err != nil {
		return "", nil, fmt.Errorf("-before %s: %w", rev, err)
	}
	commit := strings.TrimSpace(string(out))
	if _, err := x.Output(ctx, publish.Cmd{Args: []string{"git", "worktree", "add", "--detach", dir, commit}}); err != nil {
		return "", nil, fmt.Errorf("git worktree add: %w", err)
	}
	return commit, func() {
		_, _ = x.Output(context.WithoutCancel(ctx), publish.Cmd{Args: []string{"git", "worktree", "remove", "--force", dir}})
	}, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, x publish.Executor) int {
	if len(args) == 0 || (args[0] != "run" && args[0] != "measure" && args[0] != "compare") {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "help" || args[0] == "--help") {
			fmt.Fprintln(stdout, usage)
			return 0
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	cmd := args[0]
	d := pgo.Defaults()
	fs := flag.NewFlagSet("authzpgo "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	tree := fs.String("tree", ".", "the module root to build")
	work := fs.String("work", "", "scratch directory (default: a new temporary one, removed after)")
	defOut := "bench/pgo.json"
	if cmd == "compare" {
		defOut = "bench/mcp-path.json"
	}
	out := fs.String("o", defOut, "the result, relative to the tree")
	before := fs.String("before", "", "compare: the revision to measure the tree against")
	target := fs.Float64("target-added-p99", 1, "compare: the roadmap's goal for the added p99, in ms (0: none)")
	title := fs.String("title", "", "compare: the report section's heading, for a step of a piece of work (default: the replaced result's)")
	var afterEnv envList
	fs.Var(&afterEnv, "after-env", "compare: NAME=VALUE added to the after build's gateway environment, for a step that measures a setting (repeatable; AUTHZ_MCP_ names only)")
	var beforeEnv envList
	fs.Var(&beforeEnv, "before-env", "compare: NAME=VALUE added to the before build's gateway environment, for a step measured on top of an earlier step's setting (repeatable; AUTHZ_MCP_ names only)")
	profile := fs.String("profile", "cmd/authz/default.pgo", "the profile, relative to the tree")
	machine := fs.String("machine", "local", "the machine's name, as the report should give it")
	rounds := fs.Int("rounds", 5, "rounds per build")
	recordRate := fs.Int("record-rate", 500, "run: calls per second while recording")
	recordFor := fs.Duration("record-duration", 60*time.Second, "run: how long to record")
	fs.StringVar(&d.GatewayCPUs, "gateway-cpus", d.GatewayCPUs, "CPUs authz mcp runs on (taskset list; empty: unpinned)")
	fs.StringVar(&d.LoadCPUs, "load-cpus", d.LoadCPUs, "CPUs mcpfake and authzbench run on")
	fs.IntVar(&d.Workers, "workers", d.Workers, "authzbench workers")
	fs.IntVar(&d.Rate, "rate", d.Rate, "calls per second of the fixed-rate run")
	fs.DurationVar(&d.Warmup, "warmup", d.Warmup, "warmup before the fixed-rate run and the recording")
	fs.DurationVar(&d.Duration, "duration", d.Duration, "length of the fixed-rate run")
	fs.DurationVar(&d.SLO, "slo", d.SLO, "p99 a throughput search run must stay within")
	fs.IntVar(&d.SearchStart, "search-start", d.SearchStart, "first rate of the throughput search")
	fs.IntVar(&d.SearchMax, "search-max", d.SearchMax, "highest rate the search tries")
	fs.Float64Var(&d.Resolution, "resolution", d.Resolution, "the search stops within this share of the rate found")
	fs.DurationVar(&d.SearchWarmup, "search-warmup", d.SearchWarmup, "warmup of each search run")
	fs.DurationVar(&d.SearchDuration, "search-duration", d.SearchDuration, "length of each search run")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "authzpgo: unexpected arguments:", fs.Args())
		return 2
	}
	if (cmd == "compare") != (*before != "") || *target < 0 || ((*title != "" || len(afterEnv) > 0 || len(beforeEnv) > 0) && cmd != "compare") {
		fmt.Fprintln(stderr, "authzpgo: -before, -title, -before-env and -after-env are for compare, which needs -before; -target-added-p99 cannot be negative")
		return 2
	}
	for _, p := range []string{*out, *profile} {
		if !filepath.IsLocal(p) {
			fmt.Fprintf(stderr, "authzpgo: %s: give a path inside the tree, relative to it\n", p)
			return 2
		}
	}
	root, err := filepath.Abs(*tree)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	d.Tree, d.Log = root, stderr
	if *work == "" {
		if *work, err = os.MkdirTemp("", "authzpgo-"); err != nil {
			fmt.Fprintln(stderr, "authzpgo:", err)
			return 1
		}
		defer os.RemoveAll(*work)
	}
	d.Work = *work
	if err := d.Check(); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 2
	}
	if d.GatewayCPUs != "" {
		if _, err := x.Output(ctx, publish.Cmd{Args: []string{"taskset", "-c", d.GatewayCPUs, "true"}}); err != nil {
			fmt.Fprintf(stderr, "authzpgo: cannot pin to CPUs %s with taskset (%v); pass -gateway-cpus= -load-cpus= to run unpinned\n", d.GatewayCPUs, err)
			return 1
		}
	}
	commit, err := commitFunc(ctx, root)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	hw, err := publish.Detect(ctx, noDocker{x}, "/", *machine)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	hw.Docker = ""

	outPath := filepath.Join(root, *out)
	line := strings.TrimSpace("go run ./bench/cmd/authzpgo " + cmd + " " + strings.Join(flagLine(fs), " "))
	if cmd == "compare" {
		return compare(ctx, d, root, commit, *before, outPath, *out, line, *title, beforeEnv, afterEnv, *target, *rounds, hw, stdout, stderr)
	}
	var rec report.PGOProfile
	var commands []string
	switch cmd {
	case "run":
		r, err := recordFunc(ctx, d, filepath.Join(root, *profile), commit, *recordRate, *recordFor)
		if err != nil {
			fmt.Fprintln(stderr, "authzpgo: record:", err)
			return 1
		}
		rec = r.Profile
		rec.Path = filepath.ToSlash(*profile)
		commands = []string{line}
	case "measure":
		var prev report.PGO
		b, err := os.ReadFile(outPath)
		if err == nil {
			err = json.Unmarshal(b, &prev)
		}
		if err != nil {
			fmt.Fprintf(stderr, "authzpgo: measure needs the recording %s describes: %v\n", *out, err)
			return 1
		}
		if prev.Profile.Path != filepath.ToSlash(*profile) {
			fmt.Fprintf(stderr, "authzpgo: %s describes %s, not %s\n", *out, prev.Profile.Path, *profile)
			return 1
		}
		rec = prev.Profile
		// Keep how the profile was recorded; replace how it was measured.
		for _, c := range prev.Commands {
			if strings.Contains(c, "authzpgo run ") {
				commands = append(commands, c)
			}
		}
		commands = append(commands, line)
	}
	res, err := measureFunc(ctx, d, rec, *rounds)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo: measure:", err)
		return 1
	}
	res.Date = time.Now().UTC().Format(time.DateOnly)
	res.Commit = commit
	res.Hardware = hw
	res.About = fmt.Sprintf("The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, "+
		"through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, %d workers.", d.Workers)
	res.Commands = commands
	if err := res.Check(); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	b, err := json.MarshalIndent(res, "", " ")
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	off, on := res.Builds[0].Summary(), res.Builds[1].Summary()
	fmt.Fprintf(stdout, "%s: p99 %.3f -> %.3f ms, CPU per call %.1f -> %.1f µs, sustained %d -> %d/s\n", *out,
		float64(off.P99)/1e6, float64(on.P99)/1e6, float64(off.CPUPerCall)/1e3, float64(on.CPUPerCall)/1e3, off.Sustained, on.Sustained)
	return 0
}

// compare measures the gateway at before against the tree and writes the
// result to outPath, keeping the notes of the result it replaces, and its
// title unless title replaces it.
func compare(ctx context.Context, d pgo.Settings, root, commit, before, outPath, out, line, title string, beforeEnv, afterEnv []string, target float64,
	rounds int, hw report.Hardware, stdout, stderr io.Writer) int {
	var notes []string
	keepTitle := ""
	if b, err := os.ReadFile(outPath); err == nil {
		var prev report.MCPPath
		if err := json.Unmarshal(b, &prev); err != nil {
			fmt.Fprintf(stderr, "authzpgo: %s: %v\n", out, err)
			return 1
		}
		notes, keepTitle = prev.Notes, prev.Title
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	dir := filepath.Join(d.Work, "before-tree")
	beforeCommit, cleanup, err := checkoutFunc(ctx, root, before, dir)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	defer cleanup()
	res, err := compareFunc(ctx, d, pgo.Tree{Name: "before", Commit: beforeCommit, Dir: dir, Env: beforeEnv},
		pgo.Tree{Name: "after", Commit: commit, Dir: root, Env: afterEnv}, rounds)
	if err != nil {
		fmt.Fprintln(stderr, "authzpgo: compare:", err)
		return 1
	}
	res.Date = time.Now().UTC().Format(time.DateOnly)
	res.Hardware = hw
	res.About = fmt.Sprintf("The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, "+
		"through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, %d workers.", d.Workers)
	res.TargetAddedP99 = target
	res.Commands = []string{line}
	res.Notes = notes
	res.Title = nonEmpty(title, keepTitle)
	if err := res.Check(); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	if err := writeJSON(outPath, res); err != nil {
		fmt.Fprintln(stderr, "authzpgo:", err)
		return 1
	}
	a, b := res.Summary(0), res.Summary(1)
	fmt.Fprintf(stdout, "%s: added p99 %.3f -> %.3f ms, CPU per call %.1f -> %.1f µs, sustained %d -> %d/s, peak memory %.1f -> %.1f MB\n", out,
		float64(a.AddedP99)/1e6, float64(b.AddedP99)/1e6, float64(a.CPUPerCall)/1e3, float64(b.CPUPerCall)/1e3,
		a.Sustained, b.Sustained, float64(a.PeakRSS)/(1<<20), float64(b.PeakRSS)/(1<<20))
	return 0
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// flagLine is the flags set on the command line, sorted, leaving out
// -work and -tree, which name directories on this machine.
func flagLine(fs *flag.FlagSet) []string {
	var set []string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "work" || f.Name == "tree" {
			return
		}
		if l, ok := f.Value.(*envList); ok {
			for _, kv := range *l {
				set = append(set, "-"+f.Name+"="+kv)
			}
			return
		}
		set = append(set, "-"+f.Name+"="+f.Value.String())
	})
	slices.Sort(set)
	return set
}

func nonEmpty(s, def string) string {
	if s != "" {
		return s
	}
	return def
}

// envList is a repeatable NAME=VALUE flag.
type envList []string

func (l *envList) String() string { return strings.Join(*l, " ") }

func (l *envList) Set(v string) error {
	k, _, ok := strings.Cut(v, "=")
	if !ok || !strings.HasPrefix(k, "AUTHZ_MCP_") || len(k) == len("AUTHZ_MCP_") {
		return fmt.Errorf("%q: want AUTHZ_MCP_NAME=VALUE", v)
	}
	*l = append(*l, v)
	return nil
}
