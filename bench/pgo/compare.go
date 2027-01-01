package pgo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/bench/report"
)

// Tree is one commit's checkout of authz, to build and measure as it is.
type Tree struct {
	Name   string // how the report names it: "before", "after"
	Commit string
	Dir    string // the module root
	// Env is added to the gateway's environment, NAME=VALUE each, after
	// the scenario's own, so a step can measure a setting.
	Env []string
}

// peakRSS is the process's peak resident set size (VmHWM in
// /proc/<pid>/status), in bytes.
func (p *proc) peakRSS() (int64, error) {
	return procPeakRSS(fmt.Sprintf("/proc/%d/status", p.cmd.Process.Pid))
}

func procPeakRSS(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return parseHWM(string(b))
}

// parseHWM reads the VmHWM line of /proc/<pid>/status, which the kernel
// gives in kB.
func parseHWM(s string) (int64, error) {
	for _, line := range strings.Split(s, "\n") {
		v, ok := strings.CutPrefix(line, "VmHWM:")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) != 2 || f[1] != "kB" {
			return 0, fmt.Errorf("status: VmHWM %q, want a size in kB", strings.TrimSpace(v))
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("status: VmHWM %q is not a positive size", f[0])
		}
		return n * 1024, nil
	}
	return 0, errors.New("status: no VmHWM line")
}

// upstream measures the fake alone at the fixed rate, on a fresh fake,
// as the round's baseline for the latency a gateway adds.
func (s Settings) upstream(ctx context.Context, fakeBin, dir string) (report.MCPLatency, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return report.MCPLatency{}, err
	}
	fake, url, err := s.startFake(ctx, fakeBin)
	if err != nil {
		return report.MCPLatency{}, err
	}
	l, err := s.benchURL(ctx, url, fakeTools, s.Rate, s.Warmup, s.Duration, filepath.Join(dir, "fixed.json"))
	if serr := fake.stop(10 * time.Second); serr != nil && err == nil {
		err = fmt.Errorf("mcpfake: %w", serr)
	}
	if err != nil {
		return report.MCPLatency{}, err
	}
	if !l.Pass || l.OK == 0 {
		return report.MCPLatency{}, fmt.Errorf("the fake alone did not pass at %d/s", s.Rate)
	}
	return report.MCPLatency{P50: l.P50, P99: l.P99}, nil
}

// Compare builds authz from two trees, before and after, with each
// tree's own `go build ./cmd/authz` (and so each tree's own default.pgo,
// if it has one), and measures both for rounds rounds, alternating which
// goes first. Every round starts with the fake alone at the fixed rate,
// the baseline the added latency is taken from. Both gateways get the
// scenario's configuration and policy from s.Tree, and the upstream, the
// load generator and the fake come from s.Tree too, so the gateway is the
// only thing that differs.
func Compare(ctx context.Context, s Settings, before, after Tree, rounds int) (*report.MCPPath, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if rounds <= 0 {
		return nil, errors.New("compare needs at least one round")
	}
	trees := []Tree{before, after}
	for _, t := range trees {
		if t.Name == "" || t.Commit == "" || t.Dir == "" {
			return nil, errors.New("each tree needs a name, a commit and a directory")
		}
		for _, kv := range t.Env {
			if k, _, ok := strings.Cut(kv, "="); !ok || !strings.HasPrefix(k, "AUTHZ_MCP_") {
				return nil, fmt.Errorf("%s: env %q, want AUTHZ_MCP_NAME=VALUE", t.Name, kv)
			}
		}
	}
	if err := s.buildBench(ctx); err != nil {
		return nil, err
	}
	res := &report.MCPPath{
		GatewayCPUs: s.gatewayCPUs(), Rate: s.Rate, Warmup: s.Warmup.String(), Duration: s.Duration.String(),
		SLO: float64(s.SLO) / float64(time.Millisecond),
	}
	bins := make([]string, 2)
	for i, t := range trees {
		bins[i] = filepath.Join(s.Work, "authz-"+t.Name)
		res.Builds = append(res.Builds, report.MCPBuild{Name: t.Name, Commit: t.Commit, Env: slices.Clone(t.Env)})
		s.logf("building %s at %s", t.Name, t.Commit)
		var err error
		if res.Builds[i].BinaryBytes, err = Build(ctx, t.Dir, bins[i], "auto"); err != nil {
			return nil, fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	// The fake, like the scenario, is the after tree's for both.
	fakeBin := filepath.Join(s.Work, "authz-fake")
	if _, err := Build(ctx, s.Tree, fakeBin, "off"); err != nil {
		return nil, err
	}
	s.logf("the load side alone")
	var err error
	if res.LoadCeiling, err = s.ceiling(ctx, fakeBin, filepath.Join(s.Work, "ceiling")); err != nil {
		return nil, fmt.Errorf("load ceiling: %w", err)
	}
	s.logf("the load side alone sustained %d/s", res.LoadCeiling)
	for n := range rounds {
		u, err := s.upstream(ctx, fakeBin, filepath.Join(s.Work, fmt.Sprintf("round-%d-upstream", n+1)))
		if err != nil {
			return nil, fmt.Errorf("round %d, upstream alone: %w", n+1, err)
		}
		s.logf("round %d, upstream alone: p50 %.3f ms, p99 %.3f ms", n+1, float64(u.P50)/1e6, float64(u.P99)/1e6)
		res.Upstream = append(res.Upstream, u)
		order := []int{0, 1}
		if n%2 == 1 {
			order = []int{1, 0}
		}
		for _, i := range order {
			r, err := s.measuredRound(ctx, bins[i], fakeBin, filepath.Join(s.Work, fmt.Sprintf("round-%d-%s", n+1, trees[i].Name)), trees[i].Env)
			if err != nil {
				return nil, fmt.Errorf("round %d, %s: %w", n+1, trees[i].Name, err)
			}
			s.logf("round %d, %s: p50 %.3f ms, p99 %.3f ms (added %.3f), %.1f µs CPU per call, %d/s sustained, peak %.1f MB",
				n+1, trees[i].Name, float64(r.P50)/1e6, float64(r.P99)/1e6, float64(r.P99-u.P99)/1e6,
				float64(r.CPUPerCall)/1e3, r.Sustained, float64(r.PeakRSS)/(1<<20))
			res.Builds[i].Rounds = append(res.Builds[i].Rounds, r)
		}
	}
	return res, nil
}

// measuredRound is round with the gateway's peak memory, read once the
// fixed-rate run is over and before the search pushes it further, and its
// stage timings over the fixed-rate run, read from its metrics before and
// after it.
func (s Settings) measuredRound(ctx context.Context, gwBin, fakeBin, dir string, env []string) (report.MCPRound, error) {
	var rss int64
	var before stageSnapshot
	var stages []report.MCPStage
	r, _, err := s.roundWith(ctx, gwBin, fakeBin, dir, env, func(st *stack) error {
		var err error
		before, err = scrapeStages(ctx, st.adminURL)
		return err
	}, func(st *stack) error {
		var err error
		if rss, err = st.gw.peakRSS(); err != nil {
			return err
		}
		after, err := scrapeStages(ctx, st.adminURL)
		if err != nil {
			return err
		}
		stages, err = stagesBetween(before, after)
		return err
	})
	if err != nil {
		return report.MCPRound{}, err
	}
	return report.MCPRound{P50: r.P50, P99: r.P99, CPUPerCall: r.CPUPerCall, Sustained: r.Sustained, PeakRSS: rss, Stages: stages}, nil
}
