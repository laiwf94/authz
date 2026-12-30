package report

import (
	"errors"
	"fmt"
	"time"
)

// MCPPath is the MCP gateway's path measured at two commits, before and
// after a piece of work on it (#105): bench/mcp-path.json, written by
// bench/cmd/authzpgo compare. A run manifest names it in its mcp_path
// member. Both builds serve the same MCP scenario, with the same
// configuration and the same upstream, on the same pinned CPUs, in
// alternating rounds; each round also measures the upstream alone at the
// same rate, so the latency the gateway adds is taken within the round.
type MCPPath struct {
	Date     string   `json:"date"` // YYYY-MM-DD
	Hardware Hardware `json:"hardware"`
	// About says what was offered, in a sentence.
	About string `json:"about"`
	// GatewayCPUs is how many CPUs authz mcp was pinned to; throughput
	// is per one of them.
	GatewayCPUs int    `json:"gateway_cpus"`
	Rate        int    `json:"rate_per_s"`
	Warmup      string `json:"warmup"`
	Duration    string `json:"duration"`
	// SLO is the p99 a throughput search run must stay within, in ms.
	SLO float64 `json:"slo_p99_ms"`
	// LoadCeiling is the highest rate the search found for the MCP fake
	// alone on the load CPUs: no build can be measured above it.
	LoadCeiling int `json:"load_ceiling_per_s"`
	// TargetAddedP99 is the roadmap's goal for the added p99, in ms; 0
	// for none.
	TargetAddedP99 float64 `json:"target_added_p99_ms,omitempty"`
	// Commands are the commands that measured the builds.
	Commands []string `json:"commands"`
	// Upstream is the fake alone, one entry per round.
	Upstream []MCPLatency `json:"upstream"`
	Builds   []MCPBuild   `json:"builds"` // before, then after
	// Notes are paragraphs the report gives after the figures: what
	// they show and what is left.
	Notes []string `json:"notes,omitempty"`
}

// MCPLatency is a fixed-rate run's latency.
type MCPLatency struct {
	P50 int64 `json:"p50_ns"`
	P99 int64 `json:"p99_ns"`
}

// MCPBuild is one commit's build and its rounds.
type MCPBuild struct {
	Name        string     `json:"name"`
	Commit      string     `json:"commit"`
	BinaryBytes int64      `json:"binary_bytes"`
	Rounds      []MCPRound `json:"rounds"`
}

// MCPRound is one round's figures for a build.
type MCPRound struct {
	P50 int64 `json:"p50_ns"`
	P99 int64 `json:"p99_ns"`
	// CPUPerCall is the gateway's user and system CPU time during the
	// fixed-rate run divided by the calls it answered.
	CPUPerCall int64 `json:"cpu_per_call_ns"`
	// Sustained is the highest rate the search found within the SLO.
	Sustained int `json:"sustained_per_s"`
	// PeakRSS is the gateway's peak resident memory (VmHWM) after the
	// fixed-rate run, in bytes.
	PeakRSS int64 `json:"peak_rss_bytes"`
}

// Check checks an MCPPath result for what the report needs.
func (p *MCPPath) Check() error {
	if p.About == "" || len(p.Commands) == 0 {
		return errors.New("about and commands are required")
	}
	if _, err := time.Parse(time.DateOnly, p.Date); err != nil {
		return fmt.Errorf("date %q, want YYYY-MM-DD", p.Date)
	}
	if p.Hardware.CPU == "" || p.Hardware.VCPUs <= 0 {
		return errors.New("hardware needs its cpu and vcpus")
	}
	if p.GatewayCPUs <= 0 || p.Rate <= 0 || p.SLO <= 0 || p.LoadCeiling <= 0 || p.TargetAddedP99 < 0 {
		return errors.New("gateway_cpus, rate_per_s, slo_p99_ms and load_ceiling_per_s must be positive, target_added_p99_ms not negative")
	}
	for _, d := range []string{p.Warmup, p.Duration} {
		if _, err := time.ParseDuration(d); err != nil {
			return fmt.Errorf("duration %q: %v", d, err)
		}
	}
	if len(p.Builds) != 2 {
		return fmt.Errorf("%d builds, want two: before, then after", len(p.Builds))
	}
	n := len(p.Upstream)
	if n == 0 {
		return errors.New("no rounds of the upstream alone")
	}
	for i, u := range p.Upstream {
		if u.P50 <= 0 || u.P99 < u.P50 {
			return fmt.Errorf("upstream, round %d: p50 must be positive, p99 at least p50", i+1)
		}
	}
	for _, b := range p.Builds {
		if b.Name == "" || b.Commit == "" || b.BinaryBytes <= 0 {
			return fmt.Errorf("build %q needs a name, its commit and binary_bytes", b.Name)
		}
		if len(b.Rounds) != n {
			return fmt.Errorf("build %q: %d rounds, want one per round of the upstream (%d)", b.Name, len(b.Rounds), n)
		}
		for i, r := range b.Rounds {
			if r.P50 <= 0 || r.P99 < r.P50 || r.CPUPerCall <= 0 || r.Sustained <= 0 || r.PeakRSS <= 0 {
				return fmt.Errorf("build %q, round %d: p50, p99, cpu_per_call, sustained and peak_rss must be positive, p99 at least p50", b.Name, i+1)
			}
		}
	}
	return nil
}

// MCPSummary is a build's medians over its rounds. AddedP50 and AddedP99
// are the medians of each round's difference from the upstream alone in
// the same round, so drift between rounds does not count as the gateway's.
type MCPSummary struct {
	P50, P99, AddedP50, AddedP99, CPUPerCall, PeakRSS int64
	Sustained                                         int
}

// Summary is build i's medians.
func (p *MCPPath) Summary(i int) MCPSummary {
	b := p.Builds[i]
	pick := func(f func(int, MCPRound) int64) int64 {
		v := make([]int64, len(b.Rounds))
		for j, r := range b.Rounds {
			v[j] = f(j, r)
		}
		return median(v)
	}
	return MCPSummary{
		P50:        pick(func(_ int, r MCPRound) int64 { return r.P50 }),
		P99:        pick(func(_ int, r MCPRound) int64 { return r.P99 }),
		AddedP50:   pick(func(j int, r MCPRound) int64 { return r.P50 - p.Upstream[j].P50 }),
		AddedP99:   pick(func(j int, r MCPRound) int64 { return r.P99 - p.Upstream[j].P99 }),
		CPUPerCall: pick(func(_ int, r MCPRound) int64 { return r.CPUPerCall }),
		PeakRSS:    pick(func(_ int, r MCPRound) int64 { return r.PeakRSS }),
		Sustained:  int(pick(func(_ int, r MCPRound) int64 { return int64(r.Sustained) })),
	}
}

// UpstreamSummary is the upstream alone's medians.
func (p *MCPPath) UpstreamSummary() MCPLatency {
	a, b := make([]int64, len(p.Upstream)), make([]int64, len(p.Upstream))
	for i, u := range p.Upstream {
		a[i], b[i] = u.P50, u.P99
	}
	return MCPLatency{P50: median(a), P99: median(b)}
}

// signedMS is a signed duration in milliseconds, as ms gives it.
func signedMS(ns int64) string {
	if ns < 0 {
		return "−" + ms(-ns)
	}
	return ms(ns)
}

func (r *renderer) mcpPath() {
	p := r.d.MCPPath
	if p == nil {
		return
	}
	before, after := p.Builds[0], p.Builds[1]
	a, b := p.Summary(0), p.Summary(1)
	up := p.UpstreamSummary()
	hw := p.Hardware
	r.p("## MCP path, before and after\n\n")
	r.p("authz mcp %s (commit `%s`) against %s (commit `%s`), each built with `go build ./cmd/authz` from its own tree "+
		"and measured on %s, %d vCPUs (%s), built with %s, on %s. %s ",
		before.Name, before.Commit, after.Name, after.Commit, nonEmpty(hw.Machine, "one machine"), hw.VCPUs, hw.CPU,
		nonEmpty(hw.Go, "?"), p.Date, p.About)
	r.p("Both serve the same configuration in front of the same MCP fake. The gateway is pinned to %d vCPUs, the fake and the load generator to the others.\n\n", p.GatewayCPUs)
	r.p("Latency, CPU per call and peak memory come from %d calls per second for %s after a %s warmup; the added latency is the gateway's minus "+
		"the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, "+
		"errors within authzbench's limit and p99 within %s ms, divided by the gateway's vCPUs. ",
		p.Rate, p.Duration, p.Warmup, plain(p.SLO))
	r.p("Each figure is the median of %d rounds, the two builds alternating in each. ", len(p.Upstream))
	r.p("The fake alone, beside the load generator, sustained %d/s in the same search: no build can be measured above that", p.LoadCeiling)
	var limited []string
	for i, s := range []MCPSummary{a, b} {
		if float64(s.Sustained) >= 0.9*float64(p.LoadCeiling) {
			limited = append(limited, p.Builds[i].Name)
		}
	}
	switch len(limited) {
	case 1:
		r.p(", and the build %s is within 10%% of it, so its sustained figure is the load side's limit as much as the build's", limited[0])
	case 2:
		r.p(", and both builds are within 10%% of it, so their sustained figures are the load side's limit as much as the builds'")
	}
	r.p(".\n\n")
	r.p("| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |\n")
	r.p("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	r.p("| upstream alone | | | %s ms | %s ms | | | | | |\n", ms(up.P50), ms(up.P99))
	for i, s := range []MCPSummary{a, b} {
		bd := p.Builds[i]
		r.p("| %s | `%s` | %s | %s ms | %s ms | %s ms | %s ms | %s µs | %d/s | %s |\n", cell(bd.Name), bd.Commit, megabytes(bd.BinaryBytes),
			ms(s.P50), ms(s.P99), signedMS(s.AddedP50), signedMS(s.AddedP99), num(float64(s.CPUPerCall)/1e3), s.Sustained/p.GatewayCPUs, megabytes(s.PeakRSS))
	}
	r.p("| change | | %s | %s | %s | %s | %s | %s | %s | %s |\n\n",
		change(float64(before.BinaryBytes), float64(after.BinaryBytes)), change(float64(a.P50), float64(b.P50)),
		change(float64(a.P99), float64(b.P99)), change(float64(a.AddedP50), float64(b.AddedP50)),
		change(float64(a.AddedP99), float64(b.AddedP99)), change(float64(a.CPUPerCall), float64(b.CPUPerCall)),
		change(float64(a.Sustained), float64(b.Sustained)), change(float64(a.PeakRSS), float64(b.PeakRSS)))
	if p.TargetAddedP99 > 0 {
		goal := int64(p.TargetAddedP99 * 1e6)
		verdict := func(v int64) string {
			if v <= goal {
				return "met"
			}
			return "not met"
		}
		r.p("The roadmap's target, MCP added p99 under %s ms: %s ms before (%s), %s ms after (**%s**).\n\n",
			plain(p.TargetAddedP99), signedMS(a.AddedP99), verdict(a.AddedP99), signedMS(b.AddedP99), verdict(b.AddedP99))
	}
	for _, n := range p.Notes {
		r.p("%s\n\n", n)
	}
	r.p("<details><summary>Every round</summary>\n\n")
	r.p("| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |\n| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for i, u := range p.Upstream {
		r.p("| %d | upstream alone | %s | %s | | | | |\n", i+1, ms(u.P50), ms(u.P99))
		for _, bd := range p.Builds {
			x := bd.Rounds[i]
			r.p("| %d | %s | %s | %s | %s | %s | %d | %s |\n", i+1, cell(bd.Name), ms(x.P50), ms(x.P99), signedMS(x.P99-u.P99),
				num(float64(x.CPUPerCall)/1e3), x.Sustained, megabytes(x.PeakRSS))
		}
	}
	r.p("\n</details>\n\nThe builds were measured with:\n\n```\n")
	for _, c := range p.Commands {
		r.p("%s\n", c)
	}
	r.p("```\n\n")
}
