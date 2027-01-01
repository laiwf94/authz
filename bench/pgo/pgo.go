// Package pgo records authz's profile for profile-guided optimisation and
// measures what it buys (#105).
//
// Record builds authz without a profile, runs `authz mcp` in front of
// `authz mcpfake` with the published MCP scenario's configuration
// (bench/products/mcp), offers it the scenario's calls with authzbench
// and writes the CPU profile the gateway records of itself
// (AUTHZ_CPU_PROFILE) to cmd/authz/default.pgo, the file every
// `go build ./cmd/authz` then optimises with.
//
// Measure builds the tree twice, with -pgo=off and with the profile, and
// runs both through the same scenario in alternating rounds: a fixed-rate
// run gives p50, p99 and the gateway's CPU time per call, and a search
// gives the highest rate the build sustains within the SLO. The gateway
// is pinned to its own CPUs and the fake and the load generator to the
// others, so the client never competes with what it measures.
package pgo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/bench/report"
)

// GoCmd is the go command the builds use.
var GoCmd = "go"

// The scenario's fixed parts: the agent's key and the tools it calls, as
// bench/publish.json gives them for authz. The key is public on purpose
// (bench/products/compose.yaml) and guards nothing.
const (
	mcpKey   = "bench-mcp-key-0123456789abcdefghij"
	mcpTools = `[{"name":"fake.echo","arguments":{"text":"hello"}},{"name":"fake.translate","arguments":{"text":"hello","language":"de"}}]`
	// adminToken and auditKey are the throwaway gateway's; they never
	// leave the machine.
	adminToken = "authz-pgo-admin-0123456789abcdef"
	auditKey   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// Settings say what to build and how to load it.
type Settings struct {
	// Tree is the module root to build and read the scenario from.
	Tree string
	// Work is a scratch directory for binaries, state and results.
	Work string
	// Authzbench is the load generator's binary; Build makes one when
	// empty.
	Authzbench string
	// GatewayCPUs and LoadCPUs are taskset CPU lists ("0,1", "2-3"):
	// authz mcp runs on the first, mcpfake and authzbench on the second.
	// Empty runs unpinned; the throughput per vCPU is then per CPU of
	// the machine.
	GatewayCPUs, LoadCPUs string
	Workers               int
	// Rate, Warmup and Duration are the fixed-rate run.
	Rate             int
	Warmup, Duration time.Duration
	// SLO is the p99 a search run must stay within.
	SLO time.Duration
	// The throughput search starts at SearchStart calls per second,
	// doubles until a run fails or SearchMax is passed, then halves the
	// gap until it is within Resolution of the rate that passed. Each
	// run is SearchWarmup then SearchDuration.
	SearchStart, SearchMax       int
	Resolution                   float64
	SearchWarmup, SearchDuration time.Duration
	Log                          io.Writer
}

// Defaults are the published scenario's (bench/publish.json, "mcp"):
// 200 calls per second, 64 workers, p99 within 10 ms, on two CPUs for the
// gateway as every product there gets.
func Defaults() Settings {
	return Settings{
		GatewayCPUs: "0,1", LoadCPUs: "2,3", Workers: 64,
		Rate: 200, Warmup: 5 * time.Second, Duration: 30 * time.Second,
		SLO:         10 * time.Millisecond,
		SearchStart: 250, SearchMax: 64000, Resolution: 0.05,
		SearchWarmup: 2 * time.Second, SearchDuration: 10 * time.Second,
	}
}

func (s Settings) logf(format string, args ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, format+"\n", args...)
	}
}

// CPUs counts the CPUs in a taskset list such as "0,1" or "0-3,6".
func CPUs(list string) (int, error) {
	n := 0
	for _, part := range strings.Split(list, ",") {
		lo, hi, ranged := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 0 {
			return 0, fmt.Errorf("CPU list %q: %q is not a CPU number", list, lo)
		}
		b := a
		if ranged {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return 0, fmt.Errorf("CPU list %q: %q is not a range", list, part)
			}
		}
		n += b - a + 1
	}
	return n, nil
}

// Check checks the settings.
func (s Settings) Check() error {
	if s.Tree == "" || s.Work == "" {
		return errors.New("tree and work are required")
	}
	if (s.GatewayCPUs == "") != (s.LoadCPUs == "") {
		return errors.New("pin both the gateway and the load, or neither")
	}
	if s.GatewayCPUs != "" {
		for _, l := range []string{s.GatewayCPUs, s.LoadCPUs} {
			if _, err := CPUs(l); err != nil {
				return err
			}
		}
	}
	if s.Workers <= 0 || s.Rate <= 0 || s.Duration <= 0 || s.Warmup < 0 || s.SLO <= 0 {
		return errors.New("workers, rate, duration and slo must be positive")
	}
	if s.SearchStart <= 0 || s.SearchMax < s.SearchStart || !(s.Resolution > 0 && s.Resolution < 1) ||
		s.SearchDuration <= 0 || s.SearchWarmup < 0 {
		return errors.New("the search needs a start, a max at least the start, a resolution between 0 and 1 and a duration")
	}
	return nil
}

// gatewayCPUs is how many CPUs the gateway may use.
func (s Settings) gatewayCPUs() int {
	if s.GatewayCPUs == "" {
		return runtime.NumCPU()
	}
	n, _ := CPUs(s.GatewayCPUs) // checked by Check
	return n
}

// pinned is the command to run args on cpus.
func pinned(cpus string, args ...string) []string {
	if cpus == "" {
		return args
	}
	return append([]string{"taskset", "-c", cpus}, args...)
}

// Build builds authz from the tree with the given -pgo flag value ("off"
// or a profile's path) and returns its path and size.
func Build(ctx context.Context, tree, out, pgo string) (int64, error) {
	if err := goRun(ctx, tree, "build", "-pgo="+pgo, "-o", out, "./cmd/authz"); err != nil {
		return 0, err
	}
	st, err := os.Stat(out)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

func goRun(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, GoCmd, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %v\n%s", GoCmd, strings.Join(args, " "), err, tail(out))
	}
	return nil
}

func tail(b []byte) string {
	const n = 4000
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// buildBench builds authzbench into the work directory unless given.
func (s *Settings) buildBench(ctx context.Context) error {
	if s.Authzbench != "" {
		return nil
	}
	s.Authzbench = filepath.Join(s.Work, "authzbench")
	return goRun(ctx, s.Tree, "build", "-o", s.Authzbench, "./bench/cmd/authzbench")
}

// proc is a started process.
type proc struct {
	cmd    *exec.Cmd
	logs   *bytes.Buffer
	exited chan struct{}
	err    error
}

func start(args, env []string) (*proc, error) {
	p := &proc{cmd: exec.Command(args[0], args[1:]...), logs: &bytes.Buffer{}, exited: make(chan struct{})}
	p.cmd.Env = env
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() { p.err = p.cmd.Wait(); close(p.exited) }()
	return p, nil
}

// stop sends SIGTERM and waits for a clean exit, killing the process if
// it takes longer than grace; only a clean exit returns nil.
func (p *proc) stop(grace time.Duration) error {
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
		if p.err != nil {
			return fmt.Errorf("%v\n%s", p.err, tail(p.logs.Bytes()))
		}
		return nil
	case <-time.After(grace):
		_ = p.cmd.Process.Kill()
		<-p.exited
		return fmt.Errorf("did not stop within %s after SIGTERM\n%s", grace, tail(p.logs.Bytes()))
	}
}

// cpuTime is the process's user and system CPU time so far, from
// /proc/<pid>/stat, whose clock ticks are USER_HZ, 100 per second on
// Linux.
func (p *proc) cpuTime() (time.Duration, error) {
	return procCPUTime(fmt.Sprintf("/proc/%d/stat", p.cmd.Process.Pid))
}

func procCPUTime(path string) (time.Duration, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return parseStat(string(b))
}

// parseStat reads utime and stime, the 14th and 15th fields, counting
// from after the command name, which may hold spaces and brackets.
func parseStat(s string) (time.Duration, error) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, fmt.Errorf("stat %q: no command name", s)
	}
	f := strings.Fields(s[i+1:])
	// f[0] is the state, the 3rd field; utime is the 14th.
	if len(f) < 13 {
		return 0, fmt.Errorf("stat %q: too few fields", s)
	}
	var ticks int64
	for _, v := range f[11:13] {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("stat %q: bad CPU time %q", s, v)
		}
		ticks += n
	}
	return time.Duration(ticks) * (time.Second / 100), nil
}

// stack is mcpfake and authz mcp in front of it.
type stack struct {
	fake, gw *proc
	mcpURL   string
	adminURL string // the gateway's admin API, for its metrics
}

// cleanEnv is the environment without authz's own variables, so a
// developer's configuration cannot change what is measured.
func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !slices.ContainsFunc([]string{"GRANTD_", "AUTHZ_", "AUTHZBENCH_", "TOOLGATE_", "MCPFAKE_", "WICKET_"},
			func(p string) bool { return strings.HasPrefix(kv, p) }) {
			env = append(env, kv)
		}
	}
	return env
}

func freeAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

// readyTimeout bounds how long a process may take to answer.
var readyTimeout = 30 * time.Second

// waitReady polls url until it answers want, or the process exits.
func waitReady(ctx context.Context, p *proc, url string, want int) error {
	deadline := time.Now().Add(readyTimeout)
	c := &http.Client{Timeout: time.Second}
	for {
		select {
		case <-p.exited:
			return fmt.Errorf("exited before it was ready: %v\n%s", p.err, tail(p.logs.Bytes()))
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if resp, err := c.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == want {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not ready at %s after %s\n%s", url, readyTimeout, tail(p.logs.Bytes()))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// gatewayConfig is the scenario's gateway configuration with its
// upstream pointed at the local fake.
func gatewayConfig(tree, fakeURL string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(tree, "bench/products/mcp/authz-mcp.json"))
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("authz-mcp.json: %v", err)
	}
	ups, _ := cfg["upstreams"].([]any)
	if len(ups) != 1 {
		return nil, fmt.Errorf("authz-mcp.json: %d upstreams, want the one fake", len(ups))
	}
	up, ok := ups[0].(map[string]any)
	if !ok {
		return nil, errors.New("authz-mcp.json: the upstream is not an object")
	}
	up["url"] = fakeURL
	return json.MarshalIndent(cfg, "", "  ")
}

// startFake starts mcpfake from bin on the load CPUs and returns its URL.
func (s Settings) startFake(ctx context.Context, bin string) (*proc, string, error) {
	addr, err := freeAddr()
	if err != nil {
		return nil, "", err
	}
	fake, err := start(pinned(s.LoadCPUs, bin, "mcpfake"), append(cleanEnv(),
		"MCPFAKE_ADDR="+addr, "MCPFAKE_SANDBOX="+filepath.Join(s.Tree, "toolgate/examples/sandbox")))
	if err != nil {
		return nil, "", err
	}
	url := "http://" + addr + "/mcp"
	// The fake has no health route: GET /mcp answering 405 means it serves.
	if err := waitReady(ctx, fake, url, http.StatusMethodNotAllowed); err != nil {
		fake.stop(10 * time.Second)
		return nil, "", fmt.Errorf("mcpfake: %w", err)
	}
	return fake, url, nil
}

// startStack starts the fake from fakeBin and the gateway from gwBin, with
// fresh state in dir; a non-empty profile has the gateway record its CPU
// profile there. The fake comes from the build without a profile whatever
// the gateway's build, so both builds are measured against the same
// upstream. extra is added to the gateway's environment last.
func (s Settings) startStack(ctx context.Context, gwBin, fakeBin, dir, profile string, extra []string) (_ *stack, err error) {
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o755); err != nil {
		return nil, err
	}
	fake, fakeURL, err := s.startFake(ctx, fakeBin)
	if err != nil {
		return nil, err
	}
	st := &stack{fake: fake}
	defer func() {
		if err != nil {
			st.stop()
		}
	}()
	cfg, err := gatewayConfig(s.Tree, fakeURL)
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(cfgPath, cfg, 0o644); err != nil {
		return nil, err
	}
	addr, err := freeAddr()
	if err != nil {
		return nil, err
	}
	admin, err := freeAddr()
	if err != nil {
		return nil, err
	}
	env := append(cleanEnv(),
		"AUTHZ_MCP_ADDR="+addr, "AUTHZ_MCP_ADMIN_ADDR="+admin, "AUTHZ_MCP_ADMIN_TOKEN="+adminToken,
		"AUTHZ_MCP_CONFIG="+cfgPath, "AUTHZ_MCP_POLICY="+filepath.Join(s.Tree, "bench/products/mcp/authz-mcp-policy.json"),
		"AUTHZ_MCP_AUDIT_LOG="+filepath.Join(dir, "state/audit.log"), "AUTHZ_MCP_AUDIT_KEY="+auditKey,
		"AUTHZ_MCP_STATE_DIR="+filepath.Join(dir, "state"), "AUTHZ_MCP_LOG_LEVEL=warn")
	if profile != "" {
		env = append(env, "AUTHZ_CPU_PROFILE="+profile)
	}
	env = append(env, extra...)
	if st.gw, err = start(pinned(s.GatewayCPUs, gwBin, "mcp"), env); err != nil {
		return nil, err
	}
	if err := waitReady(ctx, st.gw, "http://"+admin+"/readyz", http.StatusOK); err != nil {
		return nil, fmt.Errorf("authz mcp: %w", err)
	}
	st.mcpURL = "http://" + addr + "/mcp"
	st.adminURL = "http://" + admin
	return st, nil
}

// stop stops the gateway, then the fake. The gateway must exit cleanly,
// or a profile it was writing is not complete.
func (st *stack) stop() error {
	var err error
	if st.gw != nil {
		if e := st.gw.stop(30 * time.Second); e != nil {
			err = fmt.Errorf("authz mcp: %w", e)
		}
	}
	if e := st.fake.stop(10 * time.Second); e != nil && err == nil {
		err = fmt.Errorf("mcpfake: %w", e)
	}
	return err
}

// load is one authzbench run's figures.
type load struct {
	Pass     bool
	OK       int64
	P50, P99 int64
	Args     []string // authzbench's arguments, as its result records them
}

// fakeTools are the same calls made straight to the fake, whose tools
// have no upstream prefix.
const fakeTools = `[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]`

// bench runs authzbench against the stack at rate and reads its result.
func (s Settings) bench(ctx context.Context, st *stack, rate int, warmup, duration time.Duration, out string) (load, error) {
	return s.benchURL(ctx, st.mcpURL, mcpTools, rate, warmup, duration, out)
}

// benchURL runs authzbench against an MCP endpoint.
func (s Settings) benchURL(ctx context.Context, url, tools string, rate int, warmup, duration time.Duration, out string) (load, error) {
	args := pinned(s.LoadCPUs, s.Authzbench, "-mix", "mcp_call=1", "-mcp-protocol", "2026-07-28",
		"-workers", strconv.Itoa(s.Workers), "-mcp-url", url, "-mcp-tools", tools,
		"-rate", strconv.Itoa(rate), "-warmup", warmup.String(), "-duration", duration.String(), "-out", out)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(cleanEnv(), "AUTHZBENCH_MCP_KEY="+mcpKey)
	output, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	// authzbench exits 1 for a run that did not pass and still writes
	// its result; anything else is a broken run.
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 1) {
		return load{}, fmt.Errorf("authzbench: %v\n%s", err, tail(output))
	}
	l, rerr := readLoad(out)
	if rerr != nil {
		return load{}, fmt.Errorf("authzbench: %v\n%s", rerr, tail(output))
	}
	return l, nil
}

func readLoad(path string) (load, error) {
	var r report.LoadResult
	b, err := os.ReadFile(path)
	if err != nil {
		return load{}, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return load{}, fmt.Errorf("%s: %v", path, err)
	}
	for _, o := range r.Ops {
		if o.Name == "mcp_call" {
			return load{Pass: r.Pass, OK: o.OK, P50: o.Latency.P50, P99: o.Latency.P99, Args: r.Config.Args}, nil
		}
	}
	return load{}, fmt.Errorf("%s: no mcp_call operation", path)
}

// within is whether a search run counts: it passed and kept the SLO.
func (s Settings) within(l load) bool { return l.Pass && l.P99 <= s.SLO.Nanoseconds() }

// Search finds the highest rate try passes at: from start it doubles
// until a rate fails or max is passed, then halves the gap between the
// highest pass and the lowest failure until it is within resolution of
// the pass (and at least one call per second). It returns 0 when start
// itself fails and nothing below it passes down to one call per second.
func Search(start, max int, resolution float64, try func(rate int) (bool, error)) (int, error) {
	lo, hi := 0, 0
	for r := start; ; r *= 2 {
		if r > max {
			// Passed at max: the search's ceiling is the answer.
			ok, err := try(max)
			if err != nil {
				return 0, err
			}
			if ok {
				return max, nil
			}
			hi = max
			break
		}
		ok, err := try(r)
		if err != nil {
			return 0, err
		}
		if !ok {
			hi = r
			break
		}
		lo = r
	}
	for hi-lo > 1 && float64(hi-lo) > resolution*float64(lo) {
		mid := lo + (hi-lo)/2
		ok, err := try(mid)
		if err != nil {
			return 0, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// search runs the throughput search against url with tools, naming its
// result files after prefix.
func (s Settings) search(ctx context.Context, url, tools, prefix string) (int, error) {
	n := 0
	return Search(s.SearchStart, s.SearchMax, s.Resolution, func(rate int) (bool, error) {
		n++
		l, err := s.benchURL(ctx, url, tools, rate, s.SearchWarmup, s.SearchDuration, fmt.Sprintf("%s-%d.json", prefix, n))
		if err != nil {
			return false, err
		}
		ok := s.within(l)
		s.logf("  %d/s: p99 %.2f ms, pass %v -> %v", rate, float64(l.P99)/1e6, l.Pass, ok)
		if !ok {
			// Let the queue an overloaded server built drain before the
			// next, lower rate.
			time.Sleep(2 * time.Second)
		}
		return ok, nil
	})
}

// ceiling is the highest rate the load side sustains on its own: the
// search run straight at the fake, which shares the load CPUs with
// authzbench. A gateway cannot be measured above it.
func (s Settings) ceiling(ctx context.Context, fakeBin, dir string) (int, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	fake, url, err := s.startFake(ctx, fakeBin)
	if err != nil {
		return 0, err
	}
	n, err := s.search(ctx, url, fakeTools, filepath.Join(dir, "search"))
	if serr := fake.stop(10 * time.Second); serr != nil && err == nil {
		err = fmt.Errorf("mcpfake: %w", serr)
	}
	if err == nil && n == 0 {
		err = errors.New("the fake alone kept no rate within the SLO")
	}
	return n, err
}

// round measures one build once: a fixed-rate run for latency and CPU
// per call, then the throughput search, on a fresh stack.
func (s Settings) round(ctx context.Context, gwBin, fakeBin, dir string) (report.PGORound, []string, error) {
	return s.roundWith(ctx, gwBin, fakeBin, dir, nil, nil, nil)
}

// roundWith is round with env added to the gateway's environment, calling beforeFixed (when not nil) with the stack
// after the warmup and before the fixed-rate run, and afterFixed (when not
// nil) once the fixed-rate run is over and before the search.
func (s Settings) roundWith(ctx context.Context, gwBin, fakeBin, dir string, env []string, beforeFixed, afterFixed func(*stack) error) (report.PGORound, []string, error) {
	st, err := s.startStack(ctx, gwBin, fakeBin, dir, "", env)
	if err != nil {
		return report.PGORound{}, nil, err
	}
	defer st.stop()
	// The warmup is its own run, so the CPU time read around the
	// measured run is the measured run's alone.
	if s.Warmup > 0 {
		if _, err := s.bench(ctx, st, s.Rate, 0, s.Warmup, filepath.Join(dir, "warmup.json")); err != nil {
			return report.PGORound{}, nil, err
		}
	}
	if beforeFixed != nil {
		if err := beforeFixed(st); err != nil {
			return report.PGORound{}, nil, err
		}
	}
	cpu0, err := st.gw.cpuTime()
	if err != nil {
		return report.PGORound{}, nil, err
	}
	fixed, err := s.bench(ctx, st, s.Rate, 0, s.Duration, filepath.Join(dir, "fixed.json"))
	if err != nil {
		return report.PGORound{}, nil, err
	}
	cpu1, err := st.gw.cpuTime()
	if err != nil {
		return report.PGORound{}, nil, err
	}
	if !fixed.Pass || fixed.OK == 0 {
		return report.PGORound{}, nil, fmt.Errorf("the fixed-rate run at %d/s did not pass, so its latencies do not measure the build", s.Rate)
	}
	if afterFixed != nil {
		if err := afterFixed(st); err != nil {
			return report.PGORound{}, nil, err
		}
	}
	r := report.PGORound{P50: fixed.P50, P99: fixed.P99, CPUPerCall: (cpu1 - cpu0).Nanoseconds() / fixed.OK}
	if r.CPUPerCall <= 0 {
		return report.PGORound{}, nil, fmt.Errorf("the gateway used no measurable CPU time over %d calls", fixed.OK)
	}
	r.Sustained, err = s.search(ctx, st.mcpURL, mcpTools, filepath.Join(dir, "search"))
	if err != nil {
		return report.PGORound{}, nil, err
	}
	if r.Sustained == 0 {
		return report.PGORound{}, nil, errors.New("the throughput search found no rate within the SLO")
	}
	if err := st.stop(); err != nil {
		return report.PGORound{}, nil, err
	}
	return r, fixed.Args, nil
}

// Recording is what Record did.
type Recording struct {
	Profile report.PGOProfile
	Args    []string // authzbench's arguments for the recorded load
}

// Record builds the tree without a profile, runs the gateway at rate for
// duration with its CPU profile on and writes the profile to out.
// commit names the tree's commit in the result.
func Record(ctx context.Context, s Settings, out, commit string, rate int, duration time.Duration) (*Recording, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if rate <= 0 || duration <= 0 {
		return nil, errors.New("record needs a positive rate and duration")
	}
	dir := filepath.Join(s.Work, "record")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := s.buildBench(ctx); err != nil {
		return nil, err
	}
	bin := filepath.Join(dir, "authz")
	if _, err := Build(ctx, s.Tree, bin, "off"); err != nil {
		return nil, err
	}
	prof := filepath.Join(dir, "cpu.pprof")
	st, err := s.startStack(ctx, bin, bin, filepath.Join(dir, "run"), prof, nil)
	if err != nil {
		return nil, err
	}
	s.logf("recording at %d/s for %s", rate, duration)
	l, err := s.bench(ctx, st, rate, s.Warmup, duration, filepath.Join(dir, "load.json"))
	if err != nil {
		st.stop()
		return nil, err
	}
	if err := st.stop(); err != nil {
		return nil, err
	}
	if !l.Pass {
		return nil, fmt.Errorf("the gateway did not keep up with %d/s while recording; record at a rate it sustains", rate)
	}
	b, err := os.ReadFile(prof)
	if err != nil {
		return nil, err
	}
	samples, err := Samples(b)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return &Recording{
		Profile: report.PGOProfile{Path: filepath.ToSlash(out), SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(b)),
			Commit: commit, Rate: rate, Duration: duration.String(), Samples: samples},
		Args: l.Args,
	}, nil
}

// Measure builds the tree without and with the profile and measures both
// for rounds rounds, alternating which goes first. rec describes the
// profile, as Record returned it or as a previous measurement kept it.
func Measure(ctx context.Context, s Settings, rec report.PGOProfile, rounds int) (*report.PGO, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if rounds <= 0 {
		return nil, errors.New("measure needs at least one round")
	}
	profile := filepath.Join(s.Tree, filepath.FromSlash(rec.Path))
	b, err := os.ReadFile(profile)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != rec.SHA256 {
		return nil, fmt.Errorf("%s is not the profile recorded (sha256 %s)", rec.Path, rec.SHA256)
	}
	if err := s.buildBench(ctx); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(profile)
	if err != nil {
		return nil, err
	}
	res := &report.PGO{
		GatewayCPUs: s.gatewayCPUs(), Rate: s.Rate, Warmup: s.Warmup.String(), Duration: s.Duration.String(),
		SLO: float64(s.SLO) / float64(time.Millisecond), Profile: rec,
		Builds: []report.PGOBuild{{Name: "without the profile", Flag: "-pgo=off"}, {Name: "with the profile", Flag: "-pgo=" + rec.Path}},
	}
	bins := make([]string, 2)
	for i, flag := range []string{"off", abs} {
		bins[i] = filepath.Join(s.Work, fmt.Sprintf("authz-%d", i))
		if res.Builds[i].BinaryBytes, err = Build(ctx, s.Tree, bins[i], flag); err != nil {
			return nil, err
		}
	}
	s.logf("the load side alone")
	if res.LoadCeiling, err = s.ceiling(ctx, bins[0], filepath.Join(s.Work, "ceiling")); err != nil {
		return nil, fmt.Errorf("load ceiling: %w", err)
	}
	s.logf("the load side alone sustained %d/s", res.LoadCeiling)
	for n := range rounds {
		order := []int{0, 1}
		if n%2 == 1 {
			order = []int{1, 0}
		}
		for _, i := range order {
			s.logf("round %d, %s", n+1, res.Builds[i].Name)
			r, _, err := s.round(ctx, bins[i], bins[0], filepath.Join(s.Work, fmt.Sprintf("round-%d-%d", n+1, i)))
			if err != nil {
				return nil, fmt.Errorf("round %d, %s: %w", n+1, res.Builds[i].Name, err)
			}
			s.logf("round %d, %s: p50 %.3f ms, p99 %.3f ms, %.1f µs CPU per call, %d/s sustained",
				n+1, res.Builds[i].Name, float64(r.P50)/1e6, float64(r.P99)/1e6, float64(r.CPUPerCall)/1e3, r.Sustained)
			res.Builds[i].Rounds = append(res.Builds[i].Rounds, r)
		}
	}
	return res, nil
}

// Samples counts the CPU samples in a gzipped pprof profile. It reads
// just enough of the protobuf to do so: each Sample is field 2 of the
// Profile message, and the first of its values (field 2 of the Sample,
// packed or not) is the number of times its stack was seen. A profile
// without samples would optimise nothing, so it is an error.
func Samples(b []byte) (int64, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return 0, fmt.Errorf("not a gzipped pprof profile: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return 0, fmt.Errorf("not a gzipped pprof profile: %v", err)
	}
	var n int64
	err = fields(raw, func(field, wire uint64, v uint64, msg []byte) error {
		if field != 2 || wire != 2 {
			return nil
		}
		count, found := int64(0), false
		if err := fields(msg, func(field, wire uint64, v uint64, data []byte) error {
			if field != 2 || found {
				return nil
			}
			switch wire {
			case 0:
				count, found = int64(v), true
			case 2:
				c, k := binary.Uvarint(data)
				if k <= 0 {
					return errors.New("bad sample value")
				}
				count, found = int64(c), true
			}
			return nil
		}); err != nil {
			return err
		}
		n += count
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("pprof profile: %w", err)
	}
	if n == 0 {
		return 0, errors.New("pprof profile has no samples")
	}
	return n, nil
}

// fields walks a protobuf message, calling f with each field's number,
// wire type, value (varints) and bytes (length-delimited fields).
func fields(b []byte, f func(field, wire, v uint64, data []byte) error) error {
	for len(b) > 0 {
		key, k := binary.Uvarint(b)
		if k <= 0 {
			return errors.New("bad field key")
		}
		b = b[k:]
		field, wire := key>>3, key&7
		var v uint64
		var data []byte
		switch wire {
		case 0:
			if v, k = binary.Uvarint(b); k <= 0 {
				return errors.New("bad varint")
			}
			b = b[k:]
		case 1, 5:
			w := 8
			if wire == 5 {
				w = 4
			}
			if len(b) < w {
				return errors.New("short fixed-width field")
			}
			b = b[w:]
		case 2:
			l, k := binary.Uvarint(b)
			if k <= 0 || uint64(len(b)-k) < l {
				return errors.New("bad length")
			}
			data, b = b[k:k+int(l)], b[k+int(l):]
		default:
			return fmt.Errorf("wire type %d", wire)
		}
		if err := f(field, wire, v, data); err != nil {
			return err
		}
	}
	return nil
}
