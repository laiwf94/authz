package password

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Refusal pacing.
//
// A wrong password for a user whose hash is not argon2id with the
// tenant's current parameters (an imported bcrypt, scrypt or PBKDF2 hash,
// or an argon2id hash from before a parameter change) takes as long as
// that hash takes to check, while a name no user has takes as long as
// Decoy, which hashes with the current parameters. Without more, the
// difference tells an attacker which names are users with old hashes.
//
// So the Store times every check per tenant and per kind of hash (the
// algorithm and its cost parameters), smoothing each kind as RFC 6298
// smooths round-trip times, and Pace is the slowest kind seen in the last
// PaceMemory: its smoothed time plus four times its smoothed deviation.
// A sign-in refused for a wrong password waits until Pace has passed
// since it started (Wait), so every refusal takes about as long as the
// slowest check in the tenant, whichever hash, if any, it checked. Waiting
// sleeps; it holds no hashing slot.
//
// A kind is known once one check of it has been timed in this process:
// after a restart, the first wrong password for each old kind of hash
// takes its own time. Only the time spent hashing is counted, not the
// time spent waiting for a hashing slot, so a busy server does not raise
// the pace.

const (
	// PaceMemory is how long a kind of hash counts towards Pace after
	// its last check.
	PaceMemory = 24 * time.Hour
	// MaxPace bounds Pace: a refusal never waits longer than this from
	// its start. A kind slower than it (bcrypt above cost 14, say) still
	// shows.
	MaxPace = 5 * time.Second
	// maxPaceKinds is the most kinds of hash timed per tenant; past it,
	// the one checked least recently is forgotten.
	maxPaceKinds = 32
)

// paceKind is one kind of hash's smoothed check time.
type paceKind struct {
	mean, dev time.Duration
	seen      time.Time
}

// pace returns its kind's pace: mean plus four deviations.
func (k *paceKind) pace() time.Duration { return k.mean + 4*k.dev }

// observe folds one check time into k, as RFC 6298 (2.2, 2.3) does: the
// first sets the mean and half of it as the deviation, later ones move
// the deviation by a quarter and the mean by an eighth.
func (k *paceKind) observe(d time.Duration, now time.Time) {
	if k.seen.IsZero() {
		k.mean, k.dev = d, d/2
	} else {
		diff := k.mean - d
		if diff < 0 {
			diff = -diff
		}
		k.dev += (diff - k.dev) / 4
		k.mean += (d - k.mean) / 8
	}
	k.seen = now
}

// tenantPace is one tenant's kinds.
type tenantPace struct {
	mu    sync.Mutex
	kinds map[string]*paceKind
}

// kindOf names h's kind: its algorithm and every parameter that sets how
// long it takes to check.
func kindOf(h Hash) string {
	switch h.Algorithm {
	case Argon2id, Argon2i:
		return argon2Kind(h.Algorithm, h.Argon2, len(h.Key))
	case Scrypt:
		return fmt.Sprintf("scrypt ln=%d,r=%d,p=%d,k=%d", h.Cost, h.R, h.P, len(h.Key))
	case PBKDF2:
		return fmt.Sprintf("pbkdf2-%s i=%d,k=%d", h.Digest, h.Cost, len(h.Key))
	default:
		return fmt.Sprintf("%s %d", h.Algorithm, h.Cost)
	}
}

func argon2Kind(alg Algorithm, p Params, keyLen int) string {
	return fmt.Sprintf("%s %s,k=%d", alg, p, keyLen)
}

// currentKind is the kind of a hash New makes with p.
func currentKind(p Params) string { return argon2Kind(Argon2id, p, KeyLen) }

// observe records that checking a hash of kind in tenantID took d.
func (s *Store) observe(tenantID, kind string, d time.Duration) {
	v, ok := s.paces.Load(tenantID)
	if !ok {
		v, _ = s.paces.LoadOrStore(tenantID, &tenantPace{kinds: map[string]*paceKind{}})
	}
	tp := v.(*tenantPace)
	now := s.wall()
	tp.mu.Lock()
	defer tp.mu.Unlock()
	k := tp.kinds[kind]
	if k == nil {
		if len(tp.kinds) >= maxPaceKinds {
			var oldest string
			for name, x := range tp.kinds {
				if oldest == "" || x.seen.Before(tp.kinds[oldest].seen) {
					oldest = name
				}
			}
			delete(tp.kinds, oldest)
		}
		k = &paceKind{}
		tp.kinds[kind] = k
	}
	k.observe(d, now)
}

// Pace is how long a refused sign-in in tenantID should take from its
// start: the slowest kind of hash checked there in the last PaceMemory,
// at most MaxPace, or zero before any has been timed.
func (s *Store) Pace(tenantID string) time.Duration {
	v, ok := s.paces.Load(tenantID)
	if !ok {
		return 0
	}
	tp := v.(*tenantPace)
	now := s.wall()
	var pace time.Duration
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for name, k := range tp.kinds {
		if now.Sub(k.seen) >= PaceMemory {
			delete(tp.kinds, name)
			continue
		}
		pace = max(pace, k.pace())
	}
	return min(pace, MaxPace)
}

// Wait waits until Pace(tenantID) has passed since start, or for ctx. A
// sign-in calls it before answering a wrong password, with the time it
// started checking.
func (s *Store) Wait(ctx context.Context, tenantID string, start time.Time) error {
	d := s.Pace(tenantID) - s.wall().Sub(start)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// timed runs fn, which checks or makes a hash of kind in tenantID, and
// records how long it took.
func (s *Store) timed(tenantID, kind string, fn func()) {
	start := s.wall()
	fn()
	s.observe(tenantID, kind, s.wall().Sub(start))
}
