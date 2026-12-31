package publish

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/bench/collect"
	"github.com/laiwf94/authz/bench/datasets"
	"github.com/laiwf94/authz/bench/report"
)

// Cmd is one command the publisher runs, from the repository root.
type Cmd struct {
	Args []string
	Env  []string // KEY=VALUE added to the environment
}

// Proc is a command started in the background.
type Proc interface {
	// Wait returns the command's exit status once it has exited, or an
	// error if it could not be waited for.
	Wait() (int, error)
}

// Executor runs commands. Run returns the exit status, or an error when
// the command could not be started; Output returns standard output of a
// command that must succeed.
type Executor interface {
	Run(ctx context.Context, c Cmd) (int, error)
	Start(ctx context.Context, c Cmd) (Proc, error)
	Output(ctx context.Context, c Cmd) ([]byte, error)
}

// Publisher runs a plan.
type Publisher struct {
	Plan *Plan
	Exec Executor
	Log  io.Writer
	// Results is the directory the result files and run.json are
	// written to; Report and Charts are where BENCHMARKS.md and its
	// charts go. All are relative to the repository root, the working
	// directory of every command.
	Results, Report, Charts string
	// Tools is the directory the tools are built into.
	Tools string
	// Hardware is the machine, as Detect finds it.
	Hardware report.Hardware
	// Commit is the authz commit measured; Date the day of the run.
	Commit, Date string
	// Keep skips the teardown, leaving the products up.
	Keep bool
	// Only, if set, limits the run to these scenario keys.
	Only []string
	// HTTP polls the steps' wait URLs (by default a client trusting the
	// plan's CA as well); WaitFor bounds each wait.
	HTTP    *http.Client
	WaitFor time.Duration
}

// The tools the publisher builds and runs.
const (
	toolBench   = "authzbench"
	toolCollect = "authzcollect"
)

// Run measures everything in the plan and writes the manifest and the
// report. The teardown runs however the run ends, unless Keep is set.
func (p *Publisher) Run(ctx context.Context) (err error) {
	g, err := p.graph()
	if err != nil {
		return err
	}
	vars := p.vars()
	for _, tool := range []string{toolBench, toolCollect} {
		if err := p.must(ctx, "build "+tool, Cmd{Args: []string{"go", "build", "-o", p.tool(tool), "./bench/cmd/" + tool}}); err != nil {
			return err
		}
	}
	if err := p.clean(); err != nil {
		return err
	}
	if !p.Keep {
		defer func() {
			for _, s := range p.Plan.Teardown {
				if terr := p.step(context.WithoutCancel(ctx), "teardown", s, vars); terr != nil && err == nil {
					err = terr
				}
			}
		}()
	}
	run := report.Run{
		Title: p.Plan.Title, Date: p.Date, Commit: p.Commit, Hardware: p.Hardware,
		Limits:  report.Limits{CPUs: p.Plan.Limits.CPUs},
		Dataset: report.Dataset{Size: p.Plan.Dataset.Size, Seed: p.Plan.Dataset.Seed, Relationships: g.Count(), Users: int64(g.Users)},
		Targets: p.Plan.Targets,
	}
	run.Limits.Memory, _ = memoryLabel(p.Plan.Limits.Memory)
	for _, s := range p.Plan.Setup {
		line, err := s.display(vars)
		if err != nil {
			return err
		}
		run.Setup = append(run.Setup, line)
		if err := p.step(ctx, "setup", s, vars); err != nil {
			return err
		}
	}
	keyspace := g.Describe().BenchFlags
	images := map[string]bool{}
	for _, sc := range p.Plan.Scenarios {
		if len(p.Only) > 0 && !slices.Contains(p.Only, sc.Key) {
			continue
		}
		rs, err := p.scenario(ctx, sc, vars, keyspace)
		if err != nil {
			return fmt.Errorf("scenario %s: %w", sc.Key, err)
		}
		for _, pr := range rs.Products {
			if pr.Image != "" {
				images[pr.Image] = true
			}
		}
		run.Scenarios = append(run.Scenarios, rs)
	}
	var refs []string
	for _, ref := range p.Plan.Images {
		if images[ref] {
			refs = append(refs, ref)
		}
	}
	if len(refs) > 0 {
		run.Images = "images.json"
		args := append([]string{p.tool(toolCollect), "image", "-o", filepath.Join(p.Results, run.Images)}, refs...)
		if err := p.must(ctx, "image sizes", Cmd{Args: args}); err != nil {
			return err
		}
	}
	// Targets on a scenario left out by Only cannot be measured.
	run.Targets = slices.DeleteFunc(slices.Clone(run.Targets), func(t report.Target) bool {
		return !slices.ContainsFunc(run.Scenarios, func(s report.Scenario) bool { return s.Key == t.Scenario })
	})
	// run.json names the measurements made on their own schedule
	// relative to itself, as it does every file.
	for _, f := range []struct {
		name     string
		from     string
		manifest *string
	}{{"pgo", p.Plan.PGO, &run.PGO}, {"mcp_path", p.Plan.MCPPath, &run.MCPPath}} {
		if f.from == "" {
			continue
		}
		rel, err := p.relative(f.from)
		if err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		*f.manifest = rel
	}
	for i, s := range p.Plan.MCPSteps {
		rel, err := p.relative(s)
		if err != nil {
			return fmt.Errorf("mcp_steps %d: %w", i+1, err)
		}
		run.MCPSteps = append(run.MCPSteps, rel)
	}
	return p.write(run)
}

// relative is path relative to the results directory, with slashes.
func (p *Publisher) relative(path string) (string, error) {
	results, err := filepath.Abs(p.Results)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(results, abs)
	if err != nil {
		return "", err
	}
	return filepath.ToSlash(rel), nil
}

// scenario measures every product of a scenario in turn.
func (p *Publisher) scenario(ctx context.Context, sc PlanScenario, vars map[string]string, keyspace []string) (report.Scenario, error) {
	m := sc.PlanMeasurements.merge(p.Plan.Defaults)
	rs := report.Scenario{Key: sc.Key, Title: sc.Title, About: sc.About, Op: sc.Op, SLO: sc.SLO, Baseline: sc.Baseline}
	dir := filepath.Join(p.Results, sc.Key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return rs, err
	}
	common, err := expandArgs(sc.Bench, vars, keyspace)
	if err != nil {
		return rs, err
	}
	for _, pr := range sc.Products {
		fmt.Fprintf(p.Log, "== %s: %s\n", sc.Title, pr.Name)
		rp, err := p.product(ctx, sc, m, pr, common, vars, keyspace)
		if err != nil {
			return rs, fmt.Errorf("%s: %w", pr.Name, err)
		}
		rs.Products = append(rs.Products, rp)
	}
	return rs, nil
}

func (p *Publisher) product(ctx context.Context, sc PlanScenario, m PlanMeasurements, pr PlanProduct,
	common []string, vars map[string]string, keyspace []string) (report.Product, error) {
	file := func(suffix string) string { return sc.Key + "/" + pr.Key + suffix + ".json" }
	version, err := expand(pr.Version, vars)
	if err != nil {
		return report.Product{}, err
	}
	rp := report.Product{Name: pr.Name, Version: version, Image: pr.Image, CPUs: pr.CPUs}
	own, err := expandArgs(pr.Bench, vars, keyspace)
	if err != nil {
		return rp, err
	}
	env, err := expandEnv(pr.Env, vars)
	if err != nil {
		return rp, err
	}
	bench := func(rate float64, duration, out string) Cmd {
		args := append([]string{p.tool(toolBench)}, common...)
		args = append(args, own...)
		args = append(args, "-rate", num(rate), "-warmup", m.Warmup, "-duration", duration,
			"-label", sc.Key+"-"+pr.Key+"-"+num(rate), "-out", filepath.Join(p.Results, out))
		return Cmd{Args: args, Env: env}
	}

	if pr.Container != "" && m.Idle != "" {
		rp.MemoryIdle = file("-idle")
		if err := p.must(ctx, "idle memory", p.memory(pr.Container, m.Idle, rp.MemoryIdle)); err != nil {
			return rp, err
		}
	}

	rp.Load = file("")
	var sampler Proc
	if pr.Container != "" {
		rp.MemoryLoad = file("-load")
		span, err := sum(m.Warmup, m.Duration)
		if err != nil {
			return rp, err
		}
		fmt.Fprintf(p.Log, "-- memory under load: %s\n", pr.Container)
		if sampler, err = p.Exec.Start(ctx, p.memory(pr.Container, span, rp.MemoryLoad)); err != nil {
			return rp, err
		}
	}
	// A product that does not keep up with the scenario's rate, or has more
	// errors than authzbench allows (exit 1), is measured all the same: the
	// result file says what it achieved and the report shows it as not
	// keeping up. Its sweep, at higher rates still, is skipped.
	load := bench(sc.Rate, m.Duration, rp.Load)
	fmt.Fprintf(p.Log, "-- load at %s/s: %s\n", num(sc.Rate), quoteArgs(load.Args))
	code, loadErr := p.Exec.Run(ctx, load)
	if loadErr != nil {
		loadErr = fmt.Errorf("load at %s/s: %w", num(sc.Rate), loadErr)
	} else if code != 0 && code != 1 {
		loadErr = fmt.Errorf("load at %s/s: %s exited %d", num(sc.Rate), filepath.Base(load.Args[0]), code)
	}
	kept := code == 0
	if sampler != nil {
		code, err := sampler.Wait()
		if err == nil && code != 0 {
			err = fmt.Errorf("memory under load exited %d", code)
		}
		if loadErr == nil {
			loadErr = err
		}
	}
	if loadErr != nil {
		return rp, loadErr
	}

	sweep := sc.Sweep
	if !kept {
		fmt.Fprintf(p.Log, "-- %s did not keep up at %s/s: no sweep\n", pr.Name, num(sc.Rate))
		sweep = nil
	}
	for _, rate := range sweep {
		out := file("-" + num(rate))
		fmt.Fprintf(p.Log, "-- sweep at %s/s\n", num(rate))
		code, err := p.Exec.Run(ctx, bench(rate, m.SweepDuration, out))
		if err != nil {
			return rp, err
		}
		if code != 0 && code != 1 {
			return rp, fmt.Errorf("sweep at %s/s: authzbench exited %d", num(rate), code)
		}
		rp.Sweep = append(rp.Sweep, out)
		ok, err := withinSLO(filepath.Join(p.Results, out), sc.Op, sc.SLO)
		if err != nil {
			return rp, err
		}
		if !ok {
			fmt.Fprintf(p.Log, "-- sweep stops: the run at %s/s failed or missed the %s ms p99\n", num(rate), num(sc.SLO))
			break
		}
	}

	if c := pr.ColdStart; c != nil && m.ColdRuns > 0 {
		rp.ColdStart = file("-cold")
		if err := p.coldStart(ctx, c, m.ColdRuns, rp.ColdStart, vars); err != nil {
			return rp, err
		}
	}
	return rp, nil
}

// coldStart stops the product, measures its starts and brings it back.
// After runs even when the measurement fails, so the products are left as
// the next scenario expects.
func (p *Publisher) coldStart(ctx context.Context, c *PlanColdStart, runs int, out string, vars map[string]string) (err error) {
	for _, s := range c.Before {
		if err := p.step(ctx, "cold start, before", s, vars); err != nil {
			return err
		}
	}
	defer func() {
		for _, s := range c.After {
			if aerr := p.step(ctx, "cold start, after", s, vars); aerr != nil && err == nil {
				err = aerr
			}
		}
	}()
	url, err := expand(c.URL, vars)
	if err != nil {
		return err
	}
	command, err := expandArgs(c.Command, vars, nil)
	if err != nil {
		return err
	}
	args := []string{p.tool(toolCollect), "coldstart", "-url", url, "-runs", strconv.Itoa(runs)}
	if c.Timeout != "" {
		args = append(args, "-timeout", c.Timeout)
	}
	if p.Plan.CA != "" {
		args = append(args, "-cacert", p.Plan.CA)
	}
	args = append(append(args, "-o", filepath.Join(p.Results, out), "--"), command...)
	return p.must(ctx, "cold start", Cmd{Args: args, Env: p.limitsEnv()})
}

func (p *Publisher) memory(container, duration, out string) Cmd {
	return Cmd{Args: []string{p.tool(toolCollect), "memory", "-container", container, "-interval", "100ms",
		"-duration", duration, "-o", filepath.Join(p.Results, out)}}
}

// step runs a setup, teardown or cold start step and waits for its URL.
func (p *Publisher) step(ctx context.Context, what string, s Step, vars map[string]string) error {
	args, err := expandArgs(s.Run, vars, nil)
	if err != nil {
		return err
	}
	env, err := expandEnv(s.Env, vars)
	if err != nil {
		return err
	}
	c := Cmd{Args: args, Env: append(p.limitsEnv(), env...)}
	if s.Capture != "" {
		return p.capture(ctx, what, s.Capture, c, vars)
	}
	if err := p.must(ctx, what, c); err != nil {
		return err
	}
	if s.Wait == "" {
		return nil
	}
	url, err := expand(s.Wait, vars)
	if err != nil {
		return err
	}
	return p.wait(ctx, url)
}

// capture runs c and keeps its trimmed standard output in vars[name].
func (p *Publisher) capture(ctx context.Context, what, name string, c Cmd, vars map[string]string) error {
	fmt.Fprintf(p.Log, "-- %s: %s=$(%s)\n", what, name, quoteArgs(c.Args))
	out, err := p.Exec.Output(ctx, c)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", what, name, err)
	}
	v := string(bytes.TrimSpace(out))
	if v == "" {
		return fmt.Errorf("%s: %s: %s printed nothing", what, name, filepath.Base(c.Args[0]))
	}
	vars[name] = v
	return nil
}

// client is the HTTP client a wait for url uses: p.HTTP, or one that
// checks an https url against the plan's CA, when it has one, instead of
// the system's. The CA is read at each https wait, as a setup step makes
// it: from a clean clone it does not exist until verify-identity.sh has
// run, so a plain http wait before then (the registry's) must not need it.
func (p *Publisher) client(url string) (*http.Client, error) {
	if p.HTTP != nil {
		return p.HTTP, nil
	}
	c := &http.Client{Timeout: 2 * time.Second}
	if p.Plan == nil || p.Plan.CA == "" || !strings.HasPrefix(strings.ToLower(url), "https://") {
		return c, nil
	}
	pool, err := collect.CertPool(p.Plan.CA)
	if err != nil {
		return nil, fmt.Errorf("the plan's CA: %w", err)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	c.Transport = t
	return c, nil
}

// wait polls url until it answers 200 or WaitFor passes.
func (p *Publisher) wait(ctx context.Context, url string) error {
	client, err := p.client(url)
	if err != nil {
		return err
	}
	limit := p.WaitFor
	if limit <= 0 {
		limit = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	last := "no answer"
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		if resp, err := client.Do(req); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = resp.Status
		} else {
			last = err.Error()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not answer 200 within %s (last: %s)", url, limit, last)
		case <-tick.C:
		}
	}
}

// must runs c and fails unless it exits 0.
func (p *Publisher) must(ctx context.Context, what string, c Cmd) error {
	fmt.Fprintf(p.Log, "-- %s: %s\n", what, quoteArgs(c.Args))
	code, err := p.Exec.Run(ctx, c)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if code != 0 {
		return fmt.Errorf("%s: %s exited %d", what, filepath.Base(c.Args[0]), code)
	}
	return nil
}

func (p *Publisher) limitsEnv() []string {
	return []string{"BENCH_CPUS=" + num(p.Plan.Limits.CPUs), "BENCH_MEMORY=" + p.Plan.Limits.Memory}
}

func (p *Publisher) tool(name string) string { return filepath.Join(p.Tools, name) }

func (p *Publisher) graph() (datasets.Graph, error) {
	n, err := datasets.ParseSize(p.Plan.Dataset.Size)
	if err != nil {
		return datasets.Graph{}, err
	}
	seed := p.Plan.Dataset.Seed
	if seed == 0 {
		seed = 1
	}
	return datasets.Size(n, seed)
}

// vars are the names a plan may use as ${NAME}.
func (p *Publisher) vars() map[string]string {
	seed := p.Plan.Dataset.Seed
	if seed == 0 {
		seed = 1
	}
	return map[string]string{
		"SIZE": p.Plan.Dataset.Size, "SEED": strconv.FormatUint(seed, 10), "COMMIT": p.Commit,
		"BENCH_CPUS": num(p.Plan.Limits.CPUs), "BENCH_MEMORY": p.Plan.Limits.Memory, "CA": p.Plan.CA,
	}
}

// clean removes the previous run's results, so nothing stale is
// published beside the new ones.
func (p *Publisher) clean() error {
	if p.Results == "" || filepath.Clean(p.Results) == "." || p.Charts == "" || filepath.Clean(p.Charts) == "." {
		return errors.New("the results and charts directories must be set and not the repository root")
	}
	for _, d := range []string{p.Results, p.Charts} {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	return os.MkdirAll(p.Results, 0o755)
}

// write writes run.json, then BENCHMARKS.md and the charts from it.
func (p *Publisher) write(run report.Run) error {
	b, err := json.MarshalIndent(run, "", " ")
	if err != nil {
		return err
	}
	manifest := filepath.Join(p.Results, "run.json")
	if err := os.WriteFile(manifest, append(b, '\n'), 0o644); err != nil {
		return err
	}
	d, err := report.Read(manifest)
	if err != nil {
		return err
	}
	files, err := d.Render(p.Report, p.Charts, filepath.ToSlash(manifest))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.Charts, 0o755); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.WriteFile(f.Path, f.Body, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(p.Log, "wrote %s, %s and %d charts in %s\n", manifest, p.Report, len(files)-1, p.Charts)
	return nil
}

// withinSLO reports whether an authzbench result passed with op's p99
// within slo milliseconds.
func withinSLO(path, op string, slo float64) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var r struct {
		Pass  bool    `json:"pass"`
		Ops   []sloOp `json:"ops"`
		Total sloOp   `json:"total"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !r.Pass {
		return false, nil
	}
	p99 := r.Total.Latency.P99
	if op != "" && op != "all" {
		i := slices.IndexFunc(r.Ops, func(o sloOp) bool { return o.Name == op })
		if i < 0 {
			return false, fmt.Errorf("%s: no operation %s", path, op)
		}
		p99 = r.Ops[i].Latency.P99
	}
	return float64(p99) <= slo*1e6, nil
}

// sloOp is the part of an authzbench operation withinSLO reads.
type sloOp struct {
	Name    string `json:"name"`
	Latency struct {
		P99 int64 `json:"p99_ns"`
	} `json:"latency"`
}

// expand replaces ${NAME} in s with the plan's variables; an unknown name
// is an error, so a typo cannot pass as an empty string.
func expand(s string, vars map[string]string) (string, error) {
	var missing []string
	out := os.Expand(s, func(k string) string {
		v, ok := vars[k]
		if !ok {
			missing = append(missing, k)
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("%q: unknown variable %s", s, strings.Join(missing, ", "))
	}
	return out, nil
}

// expandArgs expands each argument; an argument that is exactly
// ${KEYSPACE} becomes the dataset's keyspace flags.
func expandArgs(args []string, vars map[string]string, keyspace []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if a == "${KEYSPACE}" {
			if keyspace == nil {
				return nil, errors.New("${KEYSPACE} is only for authzbench flags")
			}
			out = append(out, keyspace...)
			continue
		}
		v, err := expand(a, vars)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func expandEnv(env map[string]string, vars map[string]string) ([]string, error) {
	var out []string
	for _, k := range sortedKeys(env) {
		v, err := expand(env[k], vars)
		if err != nil {
			return nil, err
		}
		out = append(out, k+"="+v)
	}
	return out, nil
}

// display is the step as a shell line, for the report's method section.
func (s Step) display(vars map[string]string) (string, error) {
	env, err := expandEnv(s.Env, vars)
	if err != nil {
		return "", err
	}
	args, err := expandArgs(s.Run, vars, nil)
	if err != nil {
		return "", err
	}
	line := quoteArgs(append(env, args...))
	if s.Capture != "" {
		line = s.Capture + "=$(" + line + ")"
	}
	return line, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// quoteArgs joins args as a shell would read them back.
func quoteArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,@%+") == "" {
			q[i] = a
		} else {
			q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(q, " ")
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// sum adds two durations written as Go durations.
func sum(a, b string) (string, error) {
	x, err := time.ParseDuration(a)
	if err != nil {
		return "", fmt.Errorf("warmup %q: %w", a, err)
	}
	y, err := time.ParseDuration(b)
	if err != nil {
		return "", fmt.Errorf("duration %q: %w", b, err)
	}
	return (x + y).String(), nil
}
