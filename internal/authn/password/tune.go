package password

import (
	"context"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/argon2"
)

// Tuning argon2id.
//
// RFC 9106 (section 4) chooses parameters by fixing the lanes and the
// memory a deployment can afford, then raising the passes until one hash
// takes the time it can afford. Tune does that on the machine it runs on:
// it times one and two passes at the memory budget, halving the memory
// while even one pass is over the target, predicts the passes that reach
// the target from the difference, then times that number and its
// neighbours and keeps the one whose median is closest to the target.
//
// One lane is the default. Go's argon2 runs each lane on a goroutine, so
// more lanes make one idle sign-in faster but a busy server no faster: at
// p=4 a hash that takes 250 ms takes about a second of processor time,
// and a four-core node signs in four users a second instead of sixteen.

// DefaultTarget is the time one hash should take: 250 ms, short enough
// for a sign-in and long enough that each guess costs an attacker the
// same.
const DefaultTarget = 250 * time.Millisecond

// Bounds on TuneOptions.
const (
	MinTarget  = 10 * time.Millisecond
	MaxTarget  = 10 * time.Second
	MaxSamples = 101
)

// TuneOptions configures Tune. Zero members take the defaults.
type TuneOptions struct {
	// Target is the time one hash should take; zero is DefaultTarget.
	Target time.Duration
	// MemoryKiB is the memory budget of one hash; zero is
	// DefaultParams.MemoryKiB. Tune uses less only when one pass over
	// it is already slower than Target.
	MemoryKiB uint32
	// Threads is the number of lanes; zero is DefaultParams.Threads.
	Threads uint8
	// Samples is how many hashes are timed for each candidate, whose
	// median counts; zero is 5.
	Samples int
	// measure times one hash with p; nil hashes with argon2id. Tests
	// replace it with a cost model.
	measure func(Params) time.Duration
}

// Trial is one candidate Tune timed.
type Trial struct {
	Params Params
	// Took is the median time of a hash with Params.
	Took time.Duration
}

// Tuning is what Tune found.
type Tuning struct {
	// Params are the parameters whose median time is closest to Target,
	// within the bounds Validate holds tenants to.
	Params Params
	// Took is the median time of a hash with Params.
	Took time.Duration
	// Target is the target Tune aimed at.
	Target time.Duration
	// Trials are the candidates timed, in order, Params among them.
	Trials []Trial
}

// Short reports whether the best Tune could do is well under the target
// because the passes reached MaxTime: a budget of more memory would get
// closer.
func (t Tuning) Short() bool {
	return t.Params.Time == MaxTime && t.Took < t.Target*9/10
}

func (o *TuneOptions) defaults() error {
	if o.Target == 0 {
		o.Target = DefaultTarget
	}
	if o.MemoryKiB == 0 {
		o.MemoryKiB = DefaultParams.MemoryKiB
	}
	if o.Threads == 0 {
		o.Threads = DefaultParams.Threads
	}
	if o.Samples == 0 {
		o.Samples = 5
	}
	switch {
	case o.Target < MinTarget || o.Target > MaxTarget:
		return fmt.Errorf("%w: target %s not in %s..%s", ErrInvalid, o.Target, MinTarget, MaxTarget)
	case o.MemoryKiB < MinMemoryKiB || o.MemoryKiB > MaxMemoryKiB:
		return fmt.Errorf("%w: memory %d KiB not in %d..%d", ErrInvalid, o.MemoryKiB, MinMemoryKiB, MaxMemoryKiB)
	case o.Threads > MaxThreads:
		return fmt.Errorf("%w: threads %d not in 1..%d", ErrInvalid, o.Threads, MaxThreads)
	case o.Samples < 1 || o.Samples > MaxSamples:
		return fmt.Errorf("%w: samples %d not in 1..%d", ErrInvalid, o.Samples, MaxSamples)
	}
	if o.measure == nil {
		o.measure = timeArgon2id
	}
	return nil
}

// timeArgon2id times one argon2id hash with p.
func timeArgon2id(p Params) time.Duration {
	salt := make([]byte, SaltLen)
	start := time.Now()
	argon2.IDKey([]byte("correct horse battery staple"), salt, p.Time, p.MemoryKiB, p.Threads, KeyLen)
	return time.Since(start)
}

// minTime is the fewest passes that reach MinWorkKiB with memKiB.
func minTime(memKiB uint32) uint32 {
	return max(1, uint32((MinWorkKiB+uint64(memKiB)-1)/uint64(memKiB)))
}

// Tune finds the argon2id parameters whose hash takes closest to
// o.Target on this machine. It runs hashes one at a time for a few
// seconds; ctx stops it between them.
func Tune(ctx context.Context, o TuneOptions) (Tuning, error) {
	if err := o.defaults(); err != nil {
		return Tuning{}, err
	}
	tu := Tuning{Target: o.Target}
	trial := func(p Params) (time.Duration, error) {
		for _, t := range tu.Trials {
			if t.Params == p {
				return t.Took, nil
			}
		}
		took := make([]time.Duration, o.Samples)
		for i := range took {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			took[i] = o.measure(p)
		}
		slices.Sort(took)
		d := took[len(took)/2]
		tu.Trials = append(tu.Trials, Trial{Params: p, Took: d})
		return d, nil
	}
	// The first hash pays for the process taking the memory from the
	// system; it is not counted.
	if err := ctx.Err(); err != nil {
		return Tuning{}, err
	}
	o.measure(Params{Time: 1, MemoryKiB: o.MemoryKiB, Threads: o.Threads})

	mem := o.MemoryKiB
	var one time.Duration
	for {
		var err error
		if one, err = trial(Params{Time: 1, MemoryKiB: mem, Threads: o.Threads}); err != nil {
			return Tuning{}, err
		}
		if one <= o.Target || mem/2 < MinMemoryKiB {
			break
		}
		mem /= 2
	}
	lo := minTime(mem)
	at := func(t uint32) Params { return Params{Time: t, MemoryKiB: mem, Threads: o.Threads} }

	// One hash is a fixed cost (filling the first blocks, taking the
	// memory) plus a cost per pass.
	guess := lo
	if one < o.Target {
		two, err := trial(at(2))
		if err != nil {
			return Tuning{}, err
		}
		perPass := max(two-one, time.Microsecond)
		fixed := max(one-perPass, 0)
		n := (o.Target - fixed + perPass/2) / perPass
		guess = uint32(min(max(int64(n), int64(lo)), MaxTime))
	}

	// Walk from the guess towards the target while that gets closer.
	best := at(guess)
	took, err := trial(best)
	if err != nil {
		return Tuning{}, err
	}
	for _, step := range []int{1, -1} {
		for t := int(best.Time) + step; t >= int(lo) && t <= MaxTime; t += step {
			if (step > 0) != (took < o.Target) {
				break
			}
			d, err := trial(at(uint32(t)))
			if err != nil {
				return Tuning{}, err
			}
			if distance(d, o.Target) >= distance(took, o.Target) {
				break
			}
			best, took = at(uint32(t)), d
		}
	}
	tu.Params, tu.Took = best, took
	if err := best.Validate(); err != nil {
		return Tuning{}, err
	}
	return tu, nil
}

func distance(a, b time.Duration) time.Duration {
	if a > b {
		return a - b
	}
	return b - a
}
