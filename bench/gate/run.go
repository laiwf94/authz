package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// GoCmd is the go command used to build test binaries and authz.
var GoCmd = "go"

// Tools are the benchmark's own programs, built once from the head: the
// serve source loads its dataset with authzdata and offers its load with
// authzbench, so both trees are measured by the same client.
type Tools struct {
	Authzdata  string
	Authzbench string
}

// Options configure a measurement.
type Options struct {
	// Work is a scratch directory for binaries and result files.
	Work  string
	Tools Tools
	// Log receives one line per run; nil discards.
	Log io.Writer
}

func (o Options) logf(format string, args ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, format+"\n", args...)
	}
}

// BuildTools builds authzdata and authzbench from tree into dir.
func BuildTools(ctx context.Context, tree, dir string) (Tools, error) {
	t := Tools{Authzdata: filepath.Join(dir, "authzdata"), Authzbench: filepath.Join(dir, "authzbench")}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Tools{}, err
	}
	for _, b := range []struct{ out, pkg string }{{t.Authzdata, "./bench/cmd/authzdata"}, {t.Authzbench, "./bench/cmd/authzbench"}} {
		if err := goRun(ctx, tree, "build", "-o", b.out, b.pkg); err != nil {
			return Tools{}, err
		}
	}
	return t, nil
}

func goRun(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, GoCmd, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s in %s: %v\n%s", GoCmd, strings.Join(args, " "), dir, err, tail(out))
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

// tree is one source tree, built and ready to measure.
type tree struct {
	name, dir string
	f         *File
	opts      Options
	// goBins maps a package to its test binary, "" when the tree has no
	// such package (its metrics are then new on the head side).
	goBins map[string]string
	authz  string // "" when no metric needs it
	flags  []string
	n      int
}

// prepare builds the tree's test binaries and, when serve metrics are
// gated, its authz binary.
func prepare(ctx context.Context, f *File, name, dir string, opts Options) (*tree, error) {
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		return nil, fmt.Errorf("%s tree %s: not a module root: %v", name, dir, err)
	}
	t := &tree{name: name, dir: dir, f: f, opts: opts, goBins: map[string]string{}}
	work := filepath.Join(opts.Work, name)
	if err := os.MkdirAll(work, 0o755); err != nil {
		return nil, err
	}
	for _, m := range f.Metrics {
		switch m.Source {
		case "go":
			if _, done := t.goBins[m.Package]; done {
				continue
			}
			if st, err := os.Stat(filepath.Join(dir, m.Package)); err != nil || !st.IsDir() {
				t.goBins[m.Package] = ""
				continue
			}
			bin := filepath.Join(work, strings.ReplaceAll(m.Package, "/", "_")+".test")
			if err := goRun(ctx, dir, "test", "-c", "-o", bin, "./"+m.Package); err != nil {
				return nil, err
			}
			t.goBins[m.Package] = bin
		case "serve":
			if t.authz != "" {
				continue
			}
			t.authz = filepath.Join(work, "authz")
			if err := goRun(ctx, dir, "build", "-o", t.authz, "./cmd/authz"); err != nil {
				return nil, err
			}
			out, err := exec.CommandContext(ctx, opts.Tools.Authzdata, "manifest", "-size", f.Settings.Serve.Size).Output()
			if err != nil {
				return nil, fmt.Errorf("authzdata manifest: %v", err)
			}
			var man struct {
				Flags []string `json:"authzbench_flags"`
			}
			if err := json.Unmarshal(out, &man); err != nil || len(man.Flags) == 0 {
				return nil, fmt.Errorf("authzdata manifest: no authzbench_flags in %q", out)
			}
			t.flags = man.Flags
		}
	}
	return t, nil
}

// run measures every metric once.
func (t *tree) run(ctx context.Context) (map[string]float64, error) {
	t.n++
	got := map[string]float64{}
	start := time.Now()
	pkgs := map[string][]*Metric{}
	var order []string
	serve := false
	for _, m := range t.f.Metrics {
		if m.Source == "serve" {
			serve = true
			continue
		}
		if m.Source != "go" {
			continue
		}
		if _, ok := pkgs[m.Package]; !ok {
			order = append(order, m.Package)
		}
		pkgs[m.Package] = append(pkgs[m.Package], m)
	}
	for _, pkg := range order {
		bin := t.goBins[pkg]
		if bin == "" {
			continue
		}
		var tops []string
		for _, m := range pkgs[pkg] {
			top, _, _ := strings.Cut(m.Bench, "/")
			if !slices.Contains(tops, top) {
				tops = append(tops, top)
			}
		}
		res, err := runGoBench(ctx, bin, filepath.Join(t.dir, pkg), tops, t.f.Settings.BenchTime)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", t.name, pkg, err)
		}
		for _, m := range pkgs[pkg] {
			if v, ok := res[m.Bench][m.Stat]; ok {
				got[m.Name] = v
			}
		}
	}
	if serve {
		rep, err := t.runServe(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: serve: %w", t.name, err)
		}
		for _, m := range t.f.Metrics {
			if m.Source != "serve" {
				continue
			}
			if v, ok := rep[m.Op][m.Stat]; ok {
				got[m.Name] = v
			}
		}
	}
	t.opts.logf("%s run %d: %d metrics in %s", t.name, t.n, len(got), time.Since(start).Round(time.Millisecond))
	return got, nil
}

// benchLine is a result line: name with its GOMAXPROCS suffix, the
// iteration count, then value-unit pairs.
var benchLine = regexp.MustCompile(`^(Benchmark\S+?)(?:-\d+)?\s+\d+\s+(.*)$`)

// runGoBench runs the named top-level benchmarks of a test binary once,
// in the package's directory as go test would, and returns each
// benchmark's values by unit.
func runGoBench(ctx context.Context, bin, dir string, tops []string, benchtime string) (map[string]map[string]float64, error) {
	pattern := "^(" + strings.Join(tops, "|") + ")$"
	cmd := exec.CommandContext(ctx, bin, "-test.run=^$", "-test.bench="+pattern, "-test.benchmem",
		"-test.benchtime="+benchtime, "-test.count=1")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%v\n%s", err, tail(out))
	}
	return ParseGoBench(out)
}

// ParseGoBench reads go test -bench output. A benchmark printed twice
// keeps its last values.
func ParseGoBench(out []byte) (map[string]map[string]float64, error) {
	res := map[string]map[string]float64{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		m := benchLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		f := strings.Fields(m[2])
		if len(f)%2 != 0 {
			return nil, fmt.Errorf("cannot read %q", sc.Text())
		}
		vals := map[string]float64{}
		for i := 0; i < len(f); i += 2 {
			v, err := strconv.ParseFloat(f[i], 64)
			if err != nil {
				return nil, fmt.Errorf("cannot read %q: %v", sc.Text(), err)
			}
			vals[f[i+1]] = v
		}
		res[m[1]] = vals
	}
	return res, sc.Err()
}

// serveKey is the bearer key of the throwaway serve; it never leaves the
// machine and guards nothing.
const serveKey = "authz-gate-bench-key-0123456789"

// runServe starts the tree's authz serve in memory, loads the dataset,
// runs authzbench against it and returns each operation's corrected
// latency figures in nanoseconds.
func (t *tree) runServe(ctx context.Context) (map[string]map[string]float64, error) {
	s := t.f.Settings.Serve
	addr, err := freeAddr()
	if err != nil {
		return nil, err
	}
	api := "http://" + addr
	cmd := exec.Command(t.authz, "serve")
	cmd.Env = append(cleanEnv(), "GRANTD_ADDR="+addr, "GRANTD_API_KEYS="+serveKey, "GRANTD_LOG_LEVEL=error")
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	defer stop(cmd, exited)
	if err := waitReady(ctx, api+"/readyz", exited, &waitErr); err != nil {
		return nil, fmt.Errorf("%v\n%s", err, tail(logs.Bytes()))
	}
	env := append(cleanEnv(), "AUTHZBENCH_API_KEY="+serveKey)
	load := exec.CommandContext(ctx, t.opts.Tools.Authzdata, "load", "-size", s.Size, "-api", api, "-schema")
	load.Env = env
	if out, err := load.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("authzdata load: %v\n%s", err, tail(out))
	}
	result := filepath.Join(t.opts.Work, t.name, fmt.Sprintf("serve-%d.json", t.n))
	args := append([]string{"-api", api}, t.flags...)
	args = append(args, "-mix", s.Mix, "-rate", strconv.Itoa(s.Rate), "-workers", strconv.Itoa(s.Workers),
		"-duration", s.Duration, "-max-error-rate", "0", "-label", t.name, "-out", result)
	if s.Warmup != "" {
		args = append(args, "-warmup", s.Warmup)
	}
	if s.Zipf != "" {
		args = append(args, "-zipf", s.Zipf)
	}
	b := exec.CommandContext(ctx, t.opts.Tools.Authzbench, args...)
	b.Env = env
	if out, err := b.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("authzbench: %v\n%s", err, tail(out))
	}
	return readBenchResult(result)
}

// readBenchResult reads an authzbench result file. A run that did not
// pass (it fell behind or had errors) is an error: its latencies do not
// measure the product.
func readBenchResult(path string) (map[string]map[string]float64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r struct {
		Pass   bool  `json:"pass"`
		Unsent int64 `json:"unsent"`
		Ops    []struct {
			Name    string `json:"name"`
			Errors  int64  `json:"errors"`
			Latency struct {
				P50  float64 `json:"p50_ns"`
				P90  float64 `json:"p90_ns"`
				P99  float64 `json:"p99_ns"`
				P999 float64 `json:"p999_ns"`
				Mean float64 `json:"mean_ns"`
			} `json:"latency"`
		} `json:"ops"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if !r.Pass {
		return nil, fmt.Errorf("%s: the run did not pass (%d unsent)", path, r.Unsent)
	}
	res := map[string]map[string]float64{}
	for _, op := range r.Ops {
		l := op.Latency
		res[op.Name] = map[string]float64{"p50": l.P50, "p90": l.P90, "p99": l.P99, "p999": l.P999, "mean": l.Mean}
	}
	return res, nil
}

// cleanEnv is the environment without authz's own variables, so a
// developer's configuration cannot change what is measured.
func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GRANTD_") || strings.HasPrefix(kv, "AUTHZ_") || strings.HasPrefix(kv, "AUTHZBENCH_") {
			continue
		}
		env = append(env, kv)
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

// readyTimeout bounds how long a serve may take to answer /readyz.
var readyTimeout = 30 * time.Second

// waitReady polls url until it answers 200. exited is closed when the
// process ends, with its error in *waitErr.
func waitReady(ctx context.Context, url string, exited <-chan struct{}, waitErr *error) error {
	deadline := time.Now().Add(readyTimeout)
	c := &http.Client{Timeout: time.Second}
	for {
		select {
		case <-exited:
			return fmt.Errorf("authz serve exited before it was ready: %v", *waitErr)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if resp, err := c.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("authz serve not ready at %s after %s", url, readyTimeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func stop(cmd *exec.Cmd, exited <-chan struct{}) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-exited
	}
}

// Measure runs every metric of dir Settings.Runs times.
func Measure(ctx context.Context, f *File, dir string, opts Options) (Samples, error) {
	t, err := prepare(ctx, f, "baseline", dir, opts)
	if err != nil {
		return nil, err
	}
	s := Samples{}
	for range f.Settings.Runs {
		got, err := t.run(ctx)
		if err != nil {
			return nil, err
		}
		for k, v := range got {
			s[k] = append(s[k], v)
		}
	}
	return s, nil
}

// Compare measures base and head Settings.Rounds times each, alternating
// which goes first (base, head, head, base, ...), so slow drift in the
// machine falls on both sides.
func Compare(ctx context.Context, f *File, baseDir, headDir string, opts Options) (base, head Samples, err error) {
	if filepath.Clean(baseDir) == filepath.Clean(headDir) {
		return nil, nil, errors.New("base and head are the same directory")
	}
	b, err := prepare(ctx, f, "base", baseDir, opts)
	if err != nil {
		return nil, nil, err
	}
	h, err := prepare(ctx, f, "head", headDir, opts)
	if err != nil {
		return nil, nil, err
	}
	base, head = Samples{}, Samples{}
	for i := range f.Settings.Rounds {
		sides := []struct {
			t *tree
			s Samples
		}{{b, base}, {h, head}}
		if i%2 == 1 {
			slices.Reverse(sides)
		}
		for _, side := range sides {
			got, err := side.t.run(ctx)
			if err != nil {
				return nil, nil, err
			}
			for k, v := range got {
				side.s[k] = append(side.s[k], v)
			}
		}
	}
	return base, head, nil
}
