// Package publish runs the whole benchmark from one plan (#86): it builds
// the tools, brings every product up and loads it through the setup steps,
// measures each scenario on each product (idle memory, a load run with
// memory sampled beside it, a rate sweep, cold starts), measures the image
// sizes, writes the run's manifest and renders BENCHMARKS.md from it.
// `make bench-publish` runs it with bench/publish.json, so the quarterly
// re-runs are one command.
//
// Everything is measured by authzbench and authzcollect, run as separate
// processes, so each result file records the exact command line that
// wrote it and the report's method section prints it.
package publish

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/laiwf94/authz/bench/report"
)

// Plan is bench/publish.json: what to set up and what to measure.
type Plan struct {
	Title   string      `json:"title"`
	Dataset PlanDataset `json:"dataset"`
	// Limits are passed to every command as BENCH_CPUS and BENCH_MEMORY,
	// which compose.yaml gives each product's containers.
	Limits PlanLimits `json:"limits"`
	// Setup runs in order before anything is measured; Teardown after,
	// whether the run succeeded or not (unless kept).
	Setup    []Step `json:"setup"`
	Teardown []Step `json:"teardown,omitempty"`
	// Images are measured from their registries; a locally built image
	// is pushed to a local registry by a setup step first.
	Images []string `json:"images"`
	// CA, if set, is a PEM file of the CA some products serve
	// certificates of, made by a setup step: the publisher's waits
	// check https URLs against it and every cold start passes it to
	// authzcollect coldstart -cacert. A plan names it in authzbench
	// flags as ${CA}.
	CA        string           `json:"ca,omitempty"`
	Scenarios []PlanScenario   `json:"scenarios"`
	Targets   []report.Target  `json:"targets,omitempty"`
	Defaults  PlanMeasurements `json:"defaults"`
	// PGO, if set, is the profile-guided build's measurement, relative
	// to the repository root (bench/pgo.json). It is recorded by
	// authzpgo, not by this run, and kept outside the results directory,
	// which a run starts by emptying; run.json names it so the report
	// carries it.
	PGO string `json:"pgo,omitempty"`
	// MCPPath, if set, is the MCP gateway measured before and after a
	// piece of work on it (bench/mcp-path.json, written by authzpgo
	// compare), carried into run.json the same way.
	MCPPath string `json:"mcp_path,omitempty"`
	// MCPSteps, if set, are the steps of a piece of work on the MCP path,
	// each measured on its own by authzpgo compare against the commit
	// before it, carried into run.json the same way, in order.
	MCPSteps []string `json:"mcp_steps,omitempty"`
}

// PlanDataset is the seeded dataset every product is loaded with.
type PlanDataset struct {
	Size string `json:"size"` // authzdata -size
	Seed uint64 `json:"seed"`
}

// PlanLimits are each product container's resources, in compose.yaml's
// form (BENCH_CPUS, BENCH_MEMORY such as 4g).
type PlanLimits struct {
	CPUs   float64 `json:"cpus"`
	Memory string  `json:"memory"`
}

// PlanMeasurements are the durations every scenario uses unless it sets
// its own.
type PlanMeasurements struct {
	Warmup        string `json:"warmup,omitempty"`         // authzbench -warmup of every run
	Duration      string `json:"duration,omitempty"`       // authzbench -duration of the load run
	SweepDuration string `json:"sweep_duration,omitempty"` // authzbench -duration of each sweep run
	Idle          string `json:"idle,omitempty"`           // how long idle memory is sampled
	ColdRuns      int    `json:"cold_runs,omitempty"`      // cold starts per product
}

// Step is one command of the setup or teardown. Run is the command and
// its arguments; Env adds variables to the environment. Wait, if set, is
// a URL polled after the command until it answers 200, for a service the
// command started. Capture, on a setup step only, names a variable the
// command's standard output (trimmed, and not empty) is kept in, for a
// value the setup makes that later steps and scenarios need, such as a
// client ID a provider assigns; the plan uses it as ${NAME}.
type Step struct {
	Run     []string          `json:"run"`
	Env     map[string]string `json:"env,omitempty"`
	Wait    string            `json:"wait,omitempty"`
	Capture string            `json:"capture,omitempty"`
}

// PlanScenario is one path compared across products.
type PlanScenario struct {
	Key      string  `json:"key"`
	Title    string  `json:"title"`
	About    string  `json:"about"`
	Op       string  `json:"op,omitempty"`
	SLO      float64 `json:"slo_p99_ms,omitempty"`
	Baseline string  `json:"baseline,omitempty"`
	// Rate is the rate every product is offered in the load run; Sweep
	// the rising rates of the throughput sweep, stopped at the first run
	// that fails or misses the SLO.
	Rate  float64   `json:"rate"`
	Sweep []float64 `json:"sweep,omitempty"`
	// Bench are authzbench flags every product's runs get, before the
	// product's own; "${KEYSPACE}" alone in an argument stands for the
	// dataset's keyspace flags.
	Bench []string `json:"bench"`
	PlanMeasurements
	Products []PlanProduct `json:"products"`
}

// PlanProduct is one product in a scenario.
type PlanProduct struct {
	Key     string  `json:"key"` // names its result files
	Name    string  `json:"name"`
	Version string  `json:"version"`
	Image   string  `json:"image,omitempty"` // as listed in Images
	CPUs    float64 `json:"cpus,omitempty"`
	// Container is the running container whose cgroup memory is
	// sampled; empty measures no memory.
	Container string            `json:"container,omitempty"`
	Bench     []string          `json:"bench"`
	Env       map[string]string `json:"env,omitempty"`
	ColdStart *PlanColdStart    `json:"cold_start,omitempty"`
}

// PlanColdStart measures a product's cold start: Before stops the running
// product, authzcollect coldstart starts Command until URL answers 200,
// Runs times, and After brings the product back for the next scenario.
// Timeout bounds one start (authzcollect's default, 30s, if empty), for a
// product that takes longer than that to start.
type PlanColdStart struct {
	URL     string   `json:"url"`
	Command []string `json:"command"`
	Timeout string   `json:"timeout,omitempty"`
	Before  []Step   `json:"before,omitempty"`
	After   []Step   `json:"after,omitempty"`
}

var (
	keyRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	captureRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

// builtinVars are the variables the publisher sets; a capture may not
// replace one.
var builtinVars = []string{"SIZE", "SEED", "COMMIT", "BENCH_CPUS", "BENCH_MEMORY", "CA"}

// ReadPlan reads and checks a plan.
func ReadPlan(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := p.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}

// Check reports the first thing wrong with the plan.
func (p *Plan) Check() error {
	if p.Title == "" {
		return errors.New("no title")
	}
	if p.Dataset.Size == "" {
		return errors.New("no dataset size")
	}
	if p.Limits.CPUs <= 0 || p.Limits.Memory == "" {
		return errors.New("limits need cpus and memory")
	}
	if _, err := memoryLabel(p.Limits.Memory); err != nil {
		return err
	}
	files := []struct{ name, path string }{{"pgo", p.PGO}, {"mcp_path", p.MCPPath}}
	for i, s := range p.MCPSteps {
		if s == "" {
			return fmt.Errorf("mcp_steps %d: no path", i+1)
		}
		files = append(files, struct{ name, path string }{fmt.Sprintf("mcp_steps %d", i+1), s})
	}
	for _, f := range files {
		if f.path != "" && (filepath.IsAbs(f.path) || !filepath.IsLocal(f.path)) {
			return fmt.Errorf("%s %q: a path inside the repository, relative to its root", f.name, f.path)
		}
	}
	if len(p.Scenarios) == 0 {
		return errors.New("no scenarios")
	}
	captured := map[string]bool{}
	for i, s := range p.Setup {
		if len(s.Run) == 0 {
			return fmt.Errorf("setup step %d runs nothing", i+1)
		}
		if s.Capture == "" {
			continue
		}
		if !captureRE.MatchString(s.Capture) || slices.Contains(builtinVars, s.Capture) || captured[s.Capture] {
			return fmt.Errorf("setup step %d: capture %q: an upper case name of its own, not one of %s",
				i+1, s.Capture, strings.Join(builtinVars, ", "))
		}
		if s.Wait != "" {
			return fmt.Errorf("setup step %d: a capture step waits for nothing", i+1)
		}
		captured[s.Capture] = true
	}
	for i, s := range p.Teardown {
		if len(s.Run) == 0 {
			return fmt.Errorf("teardown step %d runs nothing", i+1)
		}
		if s.Capture != "" {
			return fmt.Errorf("teardown step %d: only a setup step captures", i+1)
		}
	}
	if err := p.Defaults.check("defaults"); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, sc := range p.Scenarios {
		if !keyRE.MatchString(sc.Key) {
			return fmt.Errorf("scenario key %q: lower case letters, digits and dashes", sc.Key)
		}
		if seen[sc.Key] {
			return fmt.Errorf("scenario %s twice", sc.Key)
		}
		seen[sc.Key] = true
		if sc.Title == "" {
			return fmt.Errorf("scenario %s: no title", sc.Key)
		}
		if sc.Rate <= 0 {
			return fmt.Errorf("scenario %s: rate must be above 0", sc.Key)
		}
		for i, r := range sc.Sweep {
			if r <= 0 || (i > 0 && r <= sc.Sweep[i-1]) {
				return fmt.Errorf("scenario %s: sweep rates must be above 0 and rising", sc.Key)
			}
		}
		if len(sc.Sweep) > 0 && sc.SLO <= 0 {
			return fmt.Errorf("scenario %s: a sweep needs slo_p99_ms", sc.Key)
		}
		if err := sc.PlanMeasurements.check("scenario " + sc.Key); err != nil {
			return err
		}
		if m := sc.PlanMeasurements.merge(p.Defaults); m.Warmup == "" || m.Duration == "" ||
			(len(sc.Sweep) > 0 && m.SweepDuration == "") {
			return fmt.Errorf("scenario %s: no warmup, duration or sweep_duration, here or in defaults", sc.Key)
		}
		if len(sc.Products) == 0 {
			return fmt.Errorf("scenario %s: no products", sc.Key)
		}
		products := map[string]bool{}
		names := map[string]bool{}
		for _, pr := range sc.Products {
			if !keyRE.MatchString(pr.Key) {
				return fmt.Errorf("scenario %s: product key %q: lower case letters, digits and dashes", sc.Key, pr.Key)
			}
			if products[pr.Key] || names[pr.Name] {
				return fmt.Errorf("scenario %s: product %s twice", sc.Key, pr.Key)
			}
			products[pr.Key], names[pr.Name] = true, true
			if pr.Name == "" || pr.Version == "" {
				return fmt.Errorf("scenario %s, %s: needs a name and a version", sc.Key, pr.Key)
			}
			if pr.Image != "" && !slices.Contains(p.Images, pr.Image) {
				return fmt.Errorf("scenario %s, %s: image %s is not in images", sc.Key, pr.Key, pr.Image)
			}
			if c := pr.ColdStart; c != nil {
				if c.URL == "" || len(c.Command) == 0 {
					return fmt.Errorf("scenario %s, %s: a cold start needs a url and a command", sc.Key, pr.Key)
				}
				if c.Timeout != "" {
					if d, err := time.ParseDuration(c.Timeout); err != nil || d <= 0 {
						return fmt.Errorf("scenario %s, %s: cold start timeout %q is not a duration above 0", sc.Key, pr.Key, c.Timeout)
					}
				}
				for _, s := range append(slices.Clone(c.Before), c.After...) {
					if len(s.Run) == 0 {
						return fmt.Errorf("scenario %s, %s: a cold start step runs nothing", sc.Key, pr.Key)
					}
					if s.Capture != "" {
						return fmt.Errorf("scenario %s, %s: only a setup step captures", sc.Key, pr.Key)
					}
				}
			}
		}
		if sc.Baseline != "" && !names[sc.Baseline] {
			return fmt.Errorf("scenario %s: baseline %q is not one of its products", sc.Key, sc.Baseline)
		}
	}
	for _, t := range p.Targets {
		if !seen[t.Scenario] {
			return fmt.Errorf("target %q: no scenario %s", t.Name, t.Scenario)
		}
	}
	return nil
}

func (m PlanMeasurements) check(where string) error {
	for _, d := range []struct{ name, v string }{
		{"warmup", m.Warmup}, {"duration", m.Duration}, {"sweep_duration", m.SweepDuration}, {"idle", m.Idle},
	} {
		if d.v == "" {
			continue
		}
		if v, err := time.ParseDuration(d.v); err != nil || v < 0 {
			return fmt.Errorf("%s: %s %q is not a duration", where, d.name, d.v)
		}
	}
	if m.ColdRuns < 0 {
		return fmt.Errorf("%s: cold_runs below 0", where)
	}
	return nil
}

// merge returns m with its empty fields taken from d.
func (m PlanMeasurements) merge(d PlanMeasurements) PlanMeasurements {
	pick := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	m.Warmup = pick(m.Warmup, d.Warmup)
	m.Duration = pick(m.Duration, d.Duration)
	m.SweepDuration = pick(m.SweepDuration, d.SweepDuration)
	m.Idle = pick(m.Idle, d.Idle)
	if m.ColdRuns == 0 {
		m.ColdRuns = d.ColdRuns
	}
	return m
}

// memoryLabel turns compose's 4g or 512m into the report's 4 GB or 512 MB.
func memoryLabel(s string) (string, error) {
	m := regexp.MustCompile(`^([0-9]+)([mMgG])$`).FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("memory limit %q: want a number and m or g, as compose takes it", s)
	}
	return m[1] + " " + strings.ToUpper(m[2]) + "B", nil
}

// Override replaces every scenario's measurements with the non-empty
// fields of o, for a shorter trial run.
func (p *Plan) Override(o PlanMeasurements) {
	set := func(m *PlanMeasurements) {
		if o.Warmup != "" {
			m.Warmup = o.Warmup
		}
		if o.Duration != "" {
			m.Duration = o.Duration
		}
		if o.SweepDuration != "" {
			m.SweepDuration = o.SweepDuration
		}
		if o.Idle != "" {
			m.Idle = o.Idle
		}
		if o.ColdRuns != 0 {
			m.ColdRuns = o.ColdRuns
		}
	}
	set(&p.Defaults)
	for i := range p.Scenarios {
		set(&p.Scenarios[i].PlanMeasurements)
	}
}

// HasScenario reports whether the plan has a scenario with this key.
func (p *Plan) HasScenario(key string) bool {
	return slices.ContainsFunc(p.Scenarios, func(s PlanScenario) bool { return s.Key == key })
}
