package password_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/password"
)

// model is a machine on which a hash costs fixed plus perGiB for every
// GiB-pass (memory times passes), whatever the lanes.
type model struct {
	fixed, perGiB time.Duration
	calls         int
}

func (m *model) measure(p password.Params) time.Duration {
	m.calls++
	return m.fixed + time.Duration(float64(m.perGiB)*float64(p.MemoryKiB)*float64(p.Time)/(1<<20))
}

func tune(t *testing.T, m *model, o password.TuneOptions) password.Tuning {
	t.Helper()
	tu, err := password.Tune(context.Background(), password.WithMeasure(o, m.measure))
	if err != nil {
		t.Fatal(err)
	}
	if err := tu.Params.Validate(); err != nil {
		t.Errorf("tuned parameters %s: %v", tu.Params, err)
	}
	if got := m.measure(tu.Params); got != tu.Took {
		t.Errorf("Took %s, the model says %s", tu.Took, got)
	}
	if last := tu.Trials[len(tu.Trials)-1]; !inTrials(tu) {
		t.Errorf("%s is not among the trials (last %s)", tu.Params, last.Params)
	}
	return tu
}

func inTrials(tu password.Tuning) bool {
	for _, tr := range tu.Trials {
		if tr.Params == tu.Params && tr.Took == tu.Took {
			return true
		}
	}
	return false
}

func TestTuneClosestToTarget(t *testing.T) {
	// 48 ms per pass over 64 MiB, as one lane takes on a 2.8 GHz Xeon.
	m := &model{fixed: 2 * time.Millisecond, perGiB: 768 * time.Millisecond}
	tu := tune(t, m, password.TuneOptions{})
	want := password.Params{Time: 5, MemoryKiB: 64 * 1024, Threads: 1}
	if tu.Params != want || tu.Target != password.DefaultTarget {
		t.Fatalf("Tune = %s (%s) for %s, want %s", tu.Params, tu.Took, tu.Target, want)
	}
	// Every pass count from 4 to 6 is further from the target.
	for _, n := range []uint32{4, 6} {
		p := want
		p.Time = n
		if d := m.measure(p); distance(d, tu.Target) < distance(tu.Took, tu.Target) {
			t.Errorf("t=%d takes %s, closer than %s", n, d, tu.Took)
		}
	}
	if tu.Short() {
		t.Error("Short with passes to spare")
	}

	// A different target, memory and lanes.
	// A different target, memory and lanes: 24 ms a pass, so 500 ms
	// needs 21 passes, beyond MaxTime.
	tu = tune(t, m, password.TuneOptions{Target: 500 * time.Millisecond, MemoryKiB: 32 * 1024, Threads: 2})
	if want := (password.Params{Time: password.MaxTime, MemoryKiB: 32 * 1024, Threads: 2}); tu.Params != want || !tu.Short() {
		t.Errorf("Tune = %s (%s), short %v; want %s", tu.Params, tu.Took, tu.Short(), want)
	}
}

func TestTuneWalksFromAPoorGuess(t *testing.T) {
	// The first hash after taking the memory is slow, which makes the
	// guess from one and two passes low; the walk corrects it.
	calls := 0
	measure := func(p password.Params) time.Duration {
		calls++
		d := time.Duration(p.Time) * 40 * time.Millisecond
		if p.Time == 1 {
			d += 30 * time.Millisecond
		}
		return d
	}
	tu, err := password.Tune(context.Background(), password.WithMeasure(password.TuneOptions{Samples: 3}, measure))
	if err != nil {
		t.Fatal(err)
	}
	if tu.Params.Time != 6 || tu.Took != 240*time.Millisecond {
		t.Fatalf("Tune = %s (%s), want t=6 (240ms); trials %v", tu.Params, tu.Took, tu.Trials)
	}
	// One warm-up, then three samples of each distinct candidate.
	if calls != 1+3*len(tu.Trials) {
		t.Errorf("%d hashes for %d trials", calls, len(tu.Trials))
	}
	seen := map[password.Params]bool{}
	for _, tr := range tu.Trials {
		if seen[tr.Params] {
			t.Errorf("%s timed twice", tr.Params)
		}
		seen[tr.Params] = true
	}
}

func TestTuneSlowMachine(t *testing.T) {
	// One pass over 64 MiB takes 800 ms: the memory halves until one pass
	// is under the target, and the passes rise to OWASP's floor for it
	// (16 MiB x 3).
	m := &model{perGiB: 12800 * time.Millisecond}
	tu := tune(t, m, password.TuneOptions{})
	if want := (password.Params{Time: 3, MemoryKiB: 16 * 1024, Threads: 1}); tu.Params != want {
		t.Fatalf("Tune = %s (%s), want %s; trials %v", tu.Params, tu.Took, want, tu.Trials)
	}

	// Slower still: the memory stops at the floor, with the passes that
	// make up the least work.
	m = &model{perGiB: 200 * time.Second}
	tu = tune(t, m, password.TuneOptions{})
	if want := (password.Params{Time: 5, MemoryKiB: 8 * 1024, Threads: 1}); tu.Params != want {
		t.Fatalf("Tune = %s, want %s", tu.Params, want)
	}
	if tu.Short() {
		t.Error("Short when over the target")
	}
}

func TestTuneFastMachine(t *testing.T) {
	m := &model{perGiB: 10 * time.Millisecond}
	tu := tune(t, m, password.TuneOptions{})
	if tu.Params.Time != password.MaxTime || tu.Params.MemoryKiB != 64*1024 || !tu.Short() {
		t.Fatalf("Tune = %s (%s), short %v; want the most passes over 64 MiB", tu.Params, tu.Took, tu.Short())
	}
}

func TestTuneOptions(t *testing.T) {
	m := &model{perGiB: time.Second}
	for _, o := range []password.TuneOptions{
		{Target: time.Millisecond},
		{Target: time.Minute},
		{MemoryKiB: 1024},
		{MemoryKiB: 2 << 20},
		{Threads: password.MaxThreads + 1},
		{Samples: -1},
		{Samples: password.MaxSamples + 1},
	} {
		if _, err := password.Tune(context.Background(), password.WithMeasure(o, m.measure)); !errors.Is(err, password.ErrInvalid) {
			t.Errorf("Tune(%+v) = %v, want ErrInvalid", o, err)
		}
	}
	if m.calls != 0 {
		t.Errorf("%d hashes for invalid options", m.calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := password.Tune(ctx, password.WithMeasure(password.TuneOptions{}, m.measure)); !errors.Is(err, context.Canceled) {
		t.Errorf("Tune after cancel = %v", err)
	}
	// Cancelled while timing.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	n := 0
	_, err := password.Tune(ctx, password.WithMeasure(password.TuneOptions{}, func(p password.Params) time.Duration {
		if n++; n == 4 {
			cancel()
		}
		return m.measure(p)
	}))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Tune cancelled midway = %v", err)
	}
}

func TestTuneArgon2id(t *testing.T) {
	// Real hashes at the least memory: whatever the machine, the answer
	// is a valid parameter set whose time was measured.
	tu, err := password.Tune(context.Background(), password.TuneOptions{Target: password.MinTarget, MemoryKiB: password.MinMemoryKiB, Samples: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := tu.Params.Validate(); err != nil || tu.Took <= 0 || tu.Params.Threads != password.DefaultParams.Threads {
		t.Fatalf("Tune = %+v, %v", tu, err)
	}
}

func distance(a, b time.Duration) time.Duration {
	if a > b {
		return a - b
	}
	return b - a
}
