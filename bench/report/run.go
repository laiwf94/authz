// Package report turns a benchmark run's result files into BENCHMARKS.md
// and its charts (#86). A run is described by a manifest, run.json, that
// names the hardware, the dataset, the commands that set the products up,
// and for every scenario and product the files authzbench and authzcollect
// wrote. Every number in the report is read from those files, and the
// report's method section prints the commands that wrote them, so a third
// party can measure again and compare.
//
// The output depends on the files alone, byte for byte, so a committed
// BENCHMARKS.md can be checked against its results.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/laiwf94/authz/bench/collect"
)

// Run is the manifest, run.json. Paths in it are relative to its own
// directory.
type Run struct {
	Title    string   `json:"title"`
	Date     string   `json:"date"`   // YYYY-MM-DD, the day the run was made
	Commit   string   `json:"commit"` // the authz commit measured
	Hardware Hardware `json:"hardware"`
	// Limits are the CPU and memory every product's containers get
	// (compose.yaml's BENCH_CPUS and BENCH_MEMORY); a product's CPUs
	// override CPUs.
	Limits  Limits   `json:"limits"`
	Dataset Dataset  `json:"dataset"`
	Setup   []string `json:"setup"` // commands that brought the products up and loaded them
	// Images is authzcollect image's output for every product's image.
	Images    string     `json:"images,omitempty"`
	Scenarios []Scenario `json:"scenarios"`
	Targets   []Target   `json:"targets,omitempty"`
	// PGO, if set, is the profile-guided build's measurement
	// (bench/pgo.json, written by authzpgo measure). It is measured on
	// its own schedule, when the profile is recorded again, not by every
	// run, so it keeps its own date, commit and hardware.
	PGO string `json:"pgo,omitempty"`
	// MCPPath, if set, is the MCP gateway measured before and after a
	// piece of work on it (bench/mcp-path.json, written by authzpgo
	// compare). Like PGO it keeps its own date and hardware.
	MCPPath string `json:"mcp_path,omitempty"`
	// MCPSteps, if set, are the steps of a piece of work on the MCP path,
	// in order, each an MCPPath with a title measured against the commit
	// before it.
	MCPSteps []string `json:"mcp_steps,omitempty"`
}

// Hardware is the machine the run was made on.
type Hardware struct {
	Machine string `json:"machine"` // a runner label or instance type
	CPU     string `json:"cpu"`
	VCPUs   int    `json:"vcpus"`
	Memory  string `json:"memory"`
	OS      string `json:"os"`
	Kernel  string `json:"kernel"`
	Docker  string `json:"docker"`
	Cgroup  string `json:"cgroup"` // v1 or v2
	Go      string `json:"go"`
}

// Limits are a product container's resources.
type Limits struct {
	CPUs   float64 `json:"cpus"`
	Memory string  `json:"memory"`
}

// Dataset is the seeded data every product was loaded with.
type Dataset struct {
	Size          string `json:"size"` // authzdata -size
	Seed          uint64 `json:"seed"`
	Relationships int64  `json:"relationships"`
	Users         int64  `json:"users,omitempty"`
}

// Scenario is one path compared across products: checks, forward-auth or
// MCP calls.
type Scenario struct {
	Key   string `json:"key"` // names its charts: lower case, digits and dashes
	Title string `json:"title"`
	About string `json:"about"`
	// Op is the operation whose latency heads the table, as authzbench
	// names it; "all" or empty means the whole mix.
	Op string `json:"op,omitempty"`
	// SLO is the p99 of Op a sweep run must stay within to count for
	// throughput, in milliseconds.
	SLO float64 `json:"slo_p99_ms,omitempty"`
	// Baseline names the product the others' added latency is taken
	// from, such as the MCP upstream alone.
	Baseline string    `json:"baseline,omitempty"`
	Products []Product `json:"products"`
}

// Product is one product's files in a scenario.
type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Image is the reference measured by authzcollect image, as it
	// appears in the images file.
	Image string  `json:"image,omitempty"`
	CPUs  float64 `json:"cpus,omitempty"` // 0 for the run's limit
	// Load is authzbench's result at the rate every product in the
	// scenario was offered; its latencies fill the table.
	Load string `json:"load"`
	// Sweep is authzbench's results at rising rates; the highest
	// achieved rate of a run that passed within the SLO, per vCPU, is
	// the product's throughput.
	Sweep      []string `json:"sweep,omitempty"`
	MemoryIdle string   `json:"memory_idle,omitempty"` // authzcollect memory with no load
	MemoryLoad string   `json:"memory_load,omitempty"` // authzcollect memory during Load
	ColdStart  string   `json:"cold_start,omitempty"`  // authzcollect coldstart
}

// Target is a roadmap goal checked against the run.
type Target struct {
	Name     string `json:"name"`
	Scenario string `json:"scenario"`
	Product  string `json:"product"`
	// Metric is p50, p99, added_p50, added_p99, throughput_per_vcpu,
	// memory_idle, memory_load, cold_start or image.
	Metric string `json:"metric"`
	// Max is the limit in the metric's unit: milliseconds for latencies
	// and cold start, MB for memory and images. Min is the floor for
	// throughput, in requests per second per vCPU.
	Max float64 `json:"max,omitempty"`
	Min float64 `json:"min,omitempty"`
}

// metricUnits are the metrics a target may name and their units.
var metricUnits = map[string]string{
	"p50": "ms", "p99": "ms", "added_p50": "ms", "added_p99": "ms", "cold_start": "ms",
	"memory_idle": "MB", "memory_load": "MB", "image": "MB", "throughput_per_vcpu": "requests/s per vCPU",
}

// Data is a run with every file it names read and checked.
type Data struct {
	Run       Run
	Dir       string // the manifest's directory
	Scenarios []*ScenarioData
	Images    map[string]collect.ImageSize
	PGO       *PGO     // nil without one
	MCPPath   *MCPPath // nil without one
	MCPSteps  []*MCPPath
}

// ScenarioData is a scenario with its products' results.
type ScenarioData struct {
	Scenario
	Products []*ProductData
	Baseline *ProductData // nil without one
}

// ProductData is a product's results in a scenario.
type ProductData struct {
	Product
	Load       *LoadResult
	Sweep      []*LoadResult
	MemoryIdle *collect.MemoryReport
	MemoryLoad *collect.MemoryReport
	ColdStart  *collect.ColdStartReport
	Image      *collect.ImageSize
}

var keyRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Read reads the manifest at path and every file it names. A load run
// that did not pass is a product that did not keep up with the scenario's
// rate: its latencies are left out of the report, since the requests it
// never sent are not in them, and what it achieved is said instead. Not
// one request of the scenario's operation succeeding is an error, since
// that is a broken setup rather than a slow product. A sweep run that did
// not pass only does not count for throughput.
func Read(path string) (*Data, error) {
	var run Run
	if err := readJSON(path, &run); err != nil {
		return nil, err
	}
	d := &Data{Run: run, Dir: filepath.Dir(path), Images: map[string]collect.ImageSize{}}
	if err := d.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if run.Images != "" {
		var sizes []collect.ImageSize
		if err := readJSON(d.path(run.Images), &sizes); err != nil {
			return nil, err
		}
		for _, s := range sizes {
			d.Images[imageKey(s.Reference)] = s
		}
	}
	if run.PGO != "" {
		var p PGO
		if err := readJSON(d.path(run.PGO), &p); err != nil {
			return nil, err
		}
		if err := p.Check(); err != nil {
			return nil, fmt.Errorf("%s: %w", run.PGO, err)
		}
		d.PGO = &p
	}
	if run.MCPPath != "" {
		var p MCPPath
		if err := readJSON(d.path(run.MCPPath), &p); err != nil {
			return nil, err
		}
		if err := p.Check(); err != nil {
			return nil, fmt.Errorf("%s: %w", run.MCPPath, err)
		}
		d.MCPPath = &p
	}
	for _, path := range run.MCPSteps {
		var p MCPPath
		if err := readJSON(d.path(path), &p); err != nil {
			return nil, err
		}
		if err := p.Check(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if p.Title == "" {
			return nil, fmt.Errorf("%s: a step of the MCP path needs a title", path)
		}
		d.MCPSteps = append(d.MCPSteps, &p)
	}
	for _, sc := range run.Scenarios {
		sd := &ScenarioData{Scenario: sc}
		for _, p := range sc.Products {
			pd, err := d.readProduct(sc, p)
			if err != nil {
				return nil, fmt.Errorf("scenario %s, %s: %w", sc.Key, p.Name, err)
			}
			sd.Products = append(sd.Products, pd)
			if p.Name == sc.Baseline {
				sd.Baseline = pd
			}
		}
		d.Scenarios = append(d.Scenarios, sd)
	}
	for _, t := range run.Targets {
		if _, _, err := d.measure(t); err != nil {
			return nil, fmt.Errorf("%s: target %q: %w", path, t.Name, err)
		}
	}
	return d, nil
}

// check checks the manifest itself.
func (d *Data) check() error {
	r := d.Run
	if r.Title == "" || r.Commit == "" {
		return errors.New("title and commit are required")
	}
	if _, err := time.Parse(time.DateOnly, r.Date); err != nil {
		return fmt.Errorf("date %q, want YYYY-MM-DD", r.Date)
	}
	if r.Hardware.CPU == "" || r.Hardware.VCPUs <= 0 {
		return errors.New("hardware needs its cpu and vcpus")
	}
	if r.Limits.CPUs <= 0 {
		return errors.New("limits needs cpus")
	}
	if len(r.Scenarios) == 0 {
		return errors.New("no scenarios")
	}
	keys := map[string]bool{}
	for _, sc := range r.Scenarios {
		if !keyRE.MatchString(sc.Key) || keys[sc.Key] {
			return fmt.Errorf("scenario key %q is not a new name of lower case letters, digits and dashes", sc.Key)
		}
		keys[sc.Key] = true
		if sc.Title == "" || len(sc.Products) == 0 {
			return fmt.Errorf("scenario %s needs a title and products", sc.Key)
		}
		if sc.SLO < 0 {
			return fmt.Errorf("scenario %s: negative slo_p99_ms", sc.Key)
		}
		names := map[string]bool{}
		for _, p := range sc.Products {
			if p.Name == "" || names[p.Name] {
				return fmt.Errorf("scenario %s: product name %q is empty or repeated", sc.Key, p.Name)
			}
			names[p.Name] = true
			if p.Load == "" {
				return fmt.Errorf("scenario %s, %s: no load result", sc.Key, p.Name)
			}
			if p.CPUs < 0 {
				return fmt.Errorf("scenario %s, %s: negative cpus", sc.Key, p.Name)
			}
			if len(p.Sweep) > 0 && sc.SLO == 0 {
				return fmt.Errorf("scenario %s: a sweep needs slo_p99_ms", sc.Key)
			}
		}
		if sc.Baseline != "" && !names[sc.Baseline] {
			return fmt.Errorf("scenario %s: baseline %q is not one of its products", sc.Key, sc.Baseline)
		}
	}
	for _, t := range r.Targets {
		if _, ok := metricUnits[t.Metric]; !ok {
			return fmt.Errorf("target %q: unknown metric %q", t.Name, t.Metric)
		}
		if t.Name == "" || (t.Max <= 0) == (t.Min <= 0) {
			return fmt.Errorf("target %q needs a name and one of max or min", t.Name)
		}
	}
	return nil
}

func (d *Data) path(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(d.Dir, p)
}

func (d *Data) readProduct(sc Scenario, p Product) (*ProductData, error) {
	pd := &ProductData{Product: p}
	if pd.CPUs == 0 {
		pd.CPUs = d.Run.Limits.CPUs
	}
	var err error
	if pd.Load, err = readLoad(d.path(p.Load)); err != nil {
		return nil, err
	}
	o, err := pd.Load.op(sc.Op)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Load, err)
	}
	if !pd.Load.Pass && o.OK == 0 {
		return nil, fmt.Errorf("%s: no request succeeded (%d unsent, %d errors), so it does not measure the product",
			p.Load, pd.Load.Unsent, o.Errors)
	}
	for _, s := range p.Sweep {
		r, err := readLoad(d.path(s))
		if err != nil {
			return nil, err
		}
		if _, err := r.op(sc.Op); err != nil {
			return nil, fmt.Errorf("%s: %w", s, err)
		}
		pd.Sweep = append(pd.Sweep, r)
	}
	readMem := func(name string) (*collect.MemoryReport, error) {
		if name == "" {
			return nil, nil
		}
		var m collect.MemoryReport
		if err := readJSON(d.path(name), &m); err != nil {
			return nil, err
		}
		if len(m.Samples) == 0 {
			return nil, fmt.Errorf("%s: no samples", name)
		}
		return &m, nil
	}
	if pd.MemoryIdle, err = readMem(p.MemoryIdle); err != nil {
		return nil, err
	}
	if pd.MemoryLoad, err = readMem(p.MemoryLoad); err != nil {
		return nil, err
	}
	if p.ColdStart != "" {
		var c collect.ColdStartReport
		if err := readJSON(d.path(p.ColdStart), &c); err != nil {
			return nil, err
		}
		if len(c.Runs) == 0 {
			return nil, fmt.Errorf("%s: no runs", p.ColdStart)
		}
		pd.ColdStart = &c
	}
	if p.Image != "" {
		s, ok := d.Images[imageKey(p.Image)]
		if !ok {
			return nil, fmt.Errorf("image %s is not in %s", p.Image, d.Run.Images)
		}
		pd.Image = &s
	}
	return pd, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	return nil
}

func (d *Data) scenario(key string) *ScenarioData {
	for _, s := range d.Scenarios {
		if s.Key == key {
			return s
		}
	}
	return nil
}

func (s *ScenarioData) product(name string) *ProductData {
	i := slices.IndexFunc(s.Products, func(p *ProductData) bool { return p.Name == name })
	if i < 0 {
		return nil
	}
	return s.Products[i]
}

// imageKey is a reference written out in full, as authzcollect image
// records it (docker.io/authzed/spicedb for authzed/spicedb), so a
// manifest may name an image as compose.yaml does. A reference that does
// not parse is its own key.
func imageKey(ref string) string {
	if r, err := collect.ParseReference(ref); err == nil {
		return r.String()
	}
	return ref
}
