package report

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// PGO is a profile-guided build of authz measured against the same tree
// built without the profile (#105): bench/pgo.json, written by
// bench/cmd/authzpgo measure. A run manifest names it in its pgo member.
// Both builds serve the same MCP scenario on the same pinned CPUs, in
// alternating rounds so drift on the machine falls on both alike; every
// round keeps its own figures and the report gives their medians.
type PGO struct {
	Date     string   `json:"date"`   // YYYY-MM-DD
	Commit   string   `json:"commit"` // the authz commit both builds came from
	Hardware Hardware `json:"hardware"`
	// About says what was offered, in a sentence.
	About string `json:"about"`
	// GatewayCPUs is how many CPUs authz mcp was pinned to; throughput
	// is per one of them.
	GatewayCPUs int `json:"gateway_cpus"`
	// Rate is the calls per second of the fixed-rate run whose
	// latencies and CPU per call are given, for Duration after Warmup.
	Rate     int    `json:"rate_per_s"`
	Warmup   string `json:"warmup"`
	Duration string `json:"duration"`
	// SLO is the p99 a run of the throughput search must stay within, in
	// milliseconds, besides passing (nothing unsent, errors within
	// authzbench's limit).
	SLO float64 `json:"slo_p99_ms"`
	// LoadCeiling is the highest rate the same search found for the
	// MCP fake alone on the load CPUs, beside authzbench: no build can be
	// measured above it, so a build that reaches it is limited by the
	// load side, not by itself.
	LoadCeiling int        `json:"load_ceiling_per_s"`
	Profile     PGOProfile `json:"profile"`
	// Commands are the commands that recorded the profile and measured
	// the builds.
	Commands []string   `json:"commands"`
	Builds   []PGOBuild `json:"builds"` // without the profile, then with it
}

// PGOProfile is the CPU profile the second build was optimised with.
type PGOProfile struct {
	Path     string `json:"path"` // as committed: cmd/authz/default.pgo
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Commit   string `json:"commit"`     // the build it was recorded from
	Rate     int    `json:"rate_per_s"` // the load it was recorded under
	Duration string `json:"duration"`
	// Samples is the number of CPU samples in it.
	Samples int64 `json:"samples"`
}

// PGOBuild is one build and its rounds.
type PGOBuild struct {
	Name        string     `json:"name"`
	Flag        string     `json:"flag"` // the go build -pgo flag
	BinaryBytes int64      `json:"binary_bytes"`
	Rounds      []PGORound `json:"rounds"`
}

// PGORound is one round's figures for a build.
type PGORound struct {
	P50 int64 `json:"p50_ns"`
	P99 int64 `json:"p99_ns"`
	// CPUPerCall is the gateway process's user and system CPU time
	// during the fixed-rate run divided by the calls it answered.
	CPUPerCall int64 `json:"cpu_per_call_ns"`
	// Sustained is the highest rate the throughput search found the
	// build keeping within the SLO, in calls per second.
	Sustained int `json:"sustained_per_s"`
}

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Check checks a PGO result for what the report needs.
func (p *PGO) Check() error {
	if p.Commit == "" || p.About == "" {
		return errors.New("commit and about are required")
	}
	if _, err := time.Parse(time.DateOnly, p.Date); err != nil {
		return fmt.Errorf("date %q, want YYYY-MM-DD", p.Date)
	}
	if p.Hardware.CPU == "" || p.Hardware.VCPUs <= 0 {
		return errors.New("hardware needs its cpu and vcpus")
	}
	if p.GatewayCPUs <= 0 || p.Rate <= 0 || p.SLO <= 0 || p.LoadCeiling <= 0 {
		return errors.New("gateway_cpus, rate_per_s, slo_p99_ms and load_ceiling_per_s must be positive")
	}
	for _, d := range []string{p.Warmup, p.Duration, p.Profile.Duration} {
		if _, err := time.ParseDuration(d); err != nil {
			return fmt.Errorf("duration %q: %v", d, err)
		}
	}
	pr := p.Profile
	if pr.Path == "" || !sha256RE.MatchString(pr.SHA256) || pr.Bytes <= 0 || pr.Rate <= 0 || pr.Samples <= 0 || pr.Commit == "" {
		return errors.New("profile needs its path, sha256, bytes, commit, rate_per_s and samples")
	}
	if len(p.Builds) != 2 {
		return fmt.Errorf("%d builds, want two: without the profile, then with it", len(p.Builds))
	}
	for _, b := range p.Builds {
		if b.Name == "" || b.Flag == "" || b.BinaryBytes <= 0 {
			return fmt.Errorf("build %q needs a name, its flag and binary_bytes", b.Name)
		}
		if len(b.Rounds) == 0 || len(b.Rounds) != len(p.Builds[0].Rounds) {
			return fmt.Errorf("build %q: %d rounds; both builds need the same number, at least one", b.Name, len(b.Rounds))
		}
		for i, r := range b.Rounds {
			if r.P50 <= 0 || r.P99 < r.P50 || r.CPUPerCall <= 0 || r.Sustained <= 0 {
				return fmt.Errorf("build %q, round %d: p50, p99, cpu_per_call and sustained must be positive, p99 at least p50", b.Name, i+1)
			}
		}
	}
	return nil
}

// PGOSummary is a build's medians over its rounds.
type PGOSummary struct {
	P50, P99, CPUPerCall int64
	Sustained            int
}

// Summary is the build's medians.
func (b PGOBuild) Summary() PGOSummary {
	pick := func(f func(PGORound) int64) int64 {
		v := make([]int64, len(b.Rounds))
		for i, r := range b.Rounds {
			v[i] = f(r)
		}
		return median(v)
	}
	return PGOSummary{
		P50:        pick(func(r PGORound) int64 { return r.P50 }),
		P99:        pick(func(r PGORound) int64 { return r.P99 }),
		CPUPerCall: pick(func(r PGORound) int64 { return r.CPUPerCall }),
		Sustained:  int(pick(func(r PGORound) int64 { return int64(r.Sustained) })),
	}
}

// median is the middle value, or the mean of the two middle values.
func median(v []int64) int64 {
	s := slices.Clone(v)
	slices.Sort(s)
	n := len(s)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// ceilingBound names the builds whose sustained rate is within 10% of the
// load side's ceiling.
func ceilingBound(p *PGO, sums ...PGOSummary) string {
	var names []string
	for i, s := range sums {
		if float64(s.Sustained) >= 0.9*float64(p.LoadCeiling) {
			names = append(names, "the build "+p.Builds[i].Name)
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0] + " is"
	}
	return "both builds are"
}

// change is the relative change from a to b as a signed percentage.
func change(a, b float64) string {
	if a == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%+.1f%%", (b-a)/a*100)
}

func (r *renderer) pgo() {
	p := r.d.PGO
	if p == nil {
		return
	}
	off, on := p.Builds[0], p.Builds[1]
	a, b := off.Summary(), on.Summary()
	hw := p.Hardware
	r.p("## Profile-guided build\n\n")
	r.p("authz is built with profile-guided optimisation: `go build ./cmd/authz` picks up `%s`, a CPU profile of `authz mcp` "+
		"recorded at %d calls per second for %s (%s samples, at commit `%s`), and the compiler inlines and lays out the hot paths it shows. ",
		p.Profile.Path, p.Profile.Rate, p.Profile.Duration, thousands(p.Profile.Samples), p.Profile.Commit)
	r.p("Here the same tree, at commit `%s`, is built with and without it and measured on %s, %d vCPUs (%s), built with %s, on %s. %s ",
		p.Commit, nonEmpty(hw.Machine, "one machine"), hw.VCPUs, hw.CPU, nonEmpty(hw.Go, "?"), p.Date, p.About)
	r.p("The gateway is pinned to %d vCPUs, the MCP fake and the load generator to the others.\n\n", p.GatewayCPUs)
	r.p("Latency and CPU per call come from %d calls per second for %s after a %s warmup; sustained throughput is the highest rate a search found "+
		"with nothing left unsent, errors within authzbench's limit and p99 within %s ms, divided by the gateway's vCPUs. ",
		p.Rate, p.Duration, p.Warmup, plain(p.SLO))
	r.p("Each figure is the median of %d rounds, the two builds alternating in each. ", len(off.Rounds))
	r.p("The fake alone, beside the load generator, sustained %d/s in the same search: no build can be measured above that", p.LoadCeiling)
	if limited := ceilingBound(p, a, b); limited != "" {
		r.p(", and %s within 10%% of it, so that sustained figure is the load side's limit as much as the build's", limited)
	}
	r.p(".\n\n")
	r.p("| Build | binary | p50 | p99 | CPU per call | sustained per vCPU |\n| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, x := range []struct {
		b PGOBuild
		s PGOSummary
	}{{off, a}, {on, b}} {
		r.p("| %s (`%s`) | %s | %s ms | %s ms | %s µs | %d/s |\n", cell(x.b.Name), x.b.Flag, megabytes(x.b.BinaryBytes),
			ms(x.s.P50), ms(x.s.P99), num(float64(x.s.CPUPerCall)/1e3), x.s.Sustained/p.GatewayCPUs)
	}
	r.p("| change | %s | %s | %s | %s | %s |\n\n",
		change(float64(off.BinaryBytes), float64(on.BinaryBytes)), change(float64(a.P50), float64(b.P50)),
		change(float64(a.P99), float64(b.P99)), change(float64(a.CPUPerCall), float64(b.CPUPerCall)),
		change(float64(a.Sustained), float64(b.Sustained)))
	r.p("<details><summary>Every round</summary>\n\n")
	r.p("| Round | Build | p50 ms | p99 ms | CPU per call µs | sustained /s |\n| ---: | --- | ---: | ---: | ---: | ---: |\n")
	for i := range off.Rounds {
		for _, bd := range []PGOBuild{off, on} {
			x := bd.Rounds[i]
			r.p("| %d | %s | %s | %s | %s | %d |\n", i+1, cell(bd.Name), ms(x.P50), ms(x.P99), num(float64(x.CPUPerCall)/1e3), x.Sustained)
		}
	}
	r.p("\n</details>\n\nThe profile was recorded and the builds measured with:\n\n```\n")
	for _, c := range p.Commands {
		r.p("%s\n", c)
	}
	r.p("```\n\n")
}
