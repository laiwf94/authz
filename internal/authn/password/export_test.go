package password

import (
	"time"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// NewCheapStore is NewStore with the tenant parameter floors lowered to
// the 8 KiB per thread argon2 itself needs, so tests hash quickly.
func NewCheapStore(ts *tenant.Store, o Options) (*Store, error) { return newStore(ts, o, 8, 1) }

// SetBeforeRehash makes Verify call fn between computing a new hash and
// storing it.
func SetBeforeRehash(s *Store, fn func()) { s.beforeRehash = fn }

// HoldSlots takes every hashing slot and returns the function that gives
// them back.
func HoldSlots(s *Store) func() {
	for range cap(s.sem) {
		s.sem <- struct{}{}
	}
	return func() {
		for range cap(s.sem) {
			<-s.sem
		}
	}
}

// SetWall makes s measure check times and Pace with now.
func SetWall(s *Store, now func() time.Time) { s.wall = now }

// Observe records that checking a hash of kind in tenantID took d.
func Observe(s *Store, tenantID, kind string, d time.Duration) { s.observe(tenantID, kind, d) }

// KindOf and CurrentKind name kinds of hash for Pace.
var (
	KindOf      = kindOf
	CurrentKind = currentKind
)

// MaxPaceKinds is how many kinds a tenant times.
const MaxPaceKinds = maxPaceKinds

// WithMeasure is o timing hashes with measure instead of computing them.
func WithMeasure(o TuneOptions, measure func(Params) time.Duration) TuneOptions {
	o.measure = measure
	return o
}
