package metrics

import (
	"fmt"
	"time"
)

// StageMetric is the histogram family of stage timings: how long each stage
// of a request took, by stage and outcome, for every request whether or not
// its trace is recorded. A stage is one of the spans of internal/platform/trace
// that does work worth timing on its own (authn.decide, authz.check,
// mcp.upstream, ...), and the family has the same names.
const StageMetric = "authz_stage_duration_seconds"

// StageHelp is StageMetric's help text.
const StageHelp = "Time spent in one stage of a request, by stage and outcome (ok, or error when the stage could not do its work)."

// StageLimit caps StageMetric's series: two per stage (ok and error). The
// stages are names in the code, never values from a request, so the cap
// only guards against a programming error; a stage past it folds into the
// overflow series like any other family's.
const StageLimit = 64

// StageBuckets are StageMetric's bucket bounds in seconds: from 10µs, for
// an in-process check or a forward-auth decision, to 30s, for an upstream
// tool call or a wait for approval.
var StageBuckets = []float64{
	0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005,
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
	0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
}

// Stage times one stage into StageMetric. Its methods may be called on a
// nil *Stage and do nothing then, for a component built without stage
// timing. Observing allocates nothing and takes no lock.
type Stage struct {
	ok, failed *Histogram
}

// Stage returns the timer of the stage called name, creating both of its
// series at zero, so a dashboard sees every stage the process has before
// the first request. name is a part and a stage joined by a dot, each
// lowercase letters, digits and underscores starting with a letter, such
// as "mcp.policy"; anything else panics, so a stage name cannot come from
// a request.
func (r *Registry) Stage(name string) *Stage {
	if !validStage(name) {
		panic(fmt.Sprintf("metrics: invalid stage name %q", name))
	}
	r.mu.Lock()
	f, ok := r.families[StageMetric]
	if !ok {
		f = &family{}
		r.families[StageMetric] = f
	}
	if f.limit == 0 {
		f.limit = StageLimit
	}
	r.mu.Unlock()
	return &Stage{
		ok:     r.HistogramBuckets(StageMetric, `stage="`+name+`",outcome="ok"`, StageHelp, StageBuckets),
		failed: r.HistogramBuckets(StageMetric, `stage="`+name+`",outcome="error"`, StageHelp, StageBuckets),
	}
}

// Observe records one run of the stage that took d, as failed or not.
func (s *Stage) Observe(d time.Duration, failed bool) {
	if s == nil {
		return
	}
	if failed {
		s.failed.Observe(d)
		return
	}
	s.ok.Observe(d)
}

// Since records one run of the stage that started at start (a reading of
// time.Now, so the monotonic clock measures it), as failed or not.
func (s *Stage) Since(start time.Time, failed bool) {
	if s == nil {
		return
	}
	s.Observe(time.Since(start), failed)
}

// Start returns the time a stage starts at, for Since: time.Now, or the
// zero time on a nil *Stage, which then reads no clock at all.
func (s *Stage) Start() time.Time {
	if s == nil {
		return time.Time{}
	}
	return time.Now()
}

// Count returns the runs of the stage recorded with this outcome.
func (s *Stage) Count(failed bool) uint64 {
	if s == nil {
		return 0
	}
	if failed {
		return s.failed.Count()
	}
	return s.ok.Count()
}

// validStage reports whether name is two identifiers of lowercase letters,
// digits and underscores, each starting with a letter, joined by one dot.
func validStage(name string) bool {
	part, start := 0, true
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '.':
			if start || part == 1 {
				return false
			}
			part, start = 1, true
		case c >= 'a' && c <= 'z':
			start = false
		case (c >= '0' && c <= '9') || c == '_':
			if start {
				return false
			}
		default:
			return false
		}
	}
	return part == 1 && !start && len(name) <= 64
}
