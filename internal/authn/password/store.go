package password

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Credential is a user's stored password hash.
type Credential struct {
	// Hash is the encoded hash, in one of the formats Parse reads.
	Hash string `json:"hash"`
	// Imported is set when the hash came from another system and has
	// not been replaced since.
	Imported bool `json:"imported,omitempty"`
	// Updated is when the hash was last written.
	Updated time.Time `json:"updated"`
}

// Options configures a Store.
type Options struct {
	// Defaults are the argon2id parameters of a tenant that has not set
	// its own. Zero is DefaultParams.
	Defaults Params
	// Limits bound the cost of checking a stored hash. Zero is
	// DefaultLimits.
	Limits Limits
	// MaxConcurrent is the most hashes computed at once; others wait.
	// It bounds memory: at most MaxConcurrent times a tenant's memory
	// parameter is in use for hashing. Zero is GOMAXPROCS.
	MaxConcurrent int
	// Policy is the password policy of a tenant that has not set its
	// own; Change holds passwords to it. Zero is a policy of the default
	// lengths that remembers no passwords.
	Policy Policy
	// Breach is the breached-password check Change applies. Nil checks
	// nothing.
	Breach *breach.Checker
	// Clock stamps credentials. Nil is the wall clock.
	Clock clock.Clock
	// Random is the source of salts. Nil is crypto/rand.
	Random io.Reader
}

// Store keeps the passwords of directory users in a tenant.Store that
// scopes storage.SpaceDirectory, next to the users themselves. It is safe
// for concurrent use.
type Store struct {
	ts       *tenant.Store
	defaults Params
	limits   Limits
	// policyDefault is Options.Policy, resolved.
	policyDefault Policy
	breach        *breach.Checker
	sem           chan struct{}
	clk           clock.Clock
	rand          io.Reader
	// minMem and minWork are the tenant parameter floors; tests lower
	// them to hash quickly.
	minMem, minWork uint64
	// beforeRehash, when set, runs in Verify between computing a new hash
	// and storing it, for tests.
	beforeRehash func()
	// paces holds each tenant's check times (tenant ID -> *tenantPace),
	// and wall tells the time they are measured with: the real clock,
	// whatever Clock is, since a refusal really waits.
	paces sync.Map
	wall  func() time.Time
}

// NewStore returns a Store over ts.
func NewStore(ts *tenant.Store, o Options) (*Store, error) {
	return newStore(ts, o, MinMemoryKiB, MinWorkKiB)
}

func newStore(ts *tenant.Store, o Options, minMem, minWork uint64) (*Store, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: nil tenant store", ErrInvalid)
	}
	if !ts.Scopes(storage.SpaceDirectory) {
		return nil, fmt.Errorf("%w: tenant store does not scope the directory", ErrInvalid)
	}
	s := &Store{ts: ts, defaults: o.Defaults, limits: o.Limits, clk: clock.Or(o.Clock), rand: o.Random,
		minMem: minMem, minWork: minWork, wall: time.Now, policyDefault: o.Policy.Resolved(), breach: o.Breach}
	if err := o.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("default password policy: %w", err)
	}
	if s.defaults == (Params{}) {
		s.defaults = DefaultParams
	}
	if err := s.defaults.validate(minMem, minWork); err != nil {
		return nil, fmt.Errorf("default parameters: %w", err)
	}
	if s.limits == (Limits{}) {
		s.limits = DefaultLimits
	}
	if uint64(s.defaults.MemoryKiB)*1024 > s.limits.MemoryBytes || s.defaults.Time > s.limits.Argon2Time {
		return nil, fmt.Errorf("%w: default parameters %s beyond the limits", ErrInvalid, s.defaults)
	}
	n := o.MaxConcurrent
	if n <= 0 {
		n = runtime.GOMAXPROCS(0)
	}
	s.sem = make(chan struct{}, n)
	if s.rand == nil {
		s.rand = rand.Reader
	}
	return s, nil
}

func scopeOf(tenantID string) (tenant.Scope, error) {
	if err := tenant.ValidID(tenantID); err != nil {
		return tenant.Scope{}, fmt.Errorf("%w: tenant %q", ErrInvalid, tenantID)
	}
	return tenant.In(tenantID), nil
}

func validUser(id string) error {
	if err := directory.ValidUserID(id); err != nil {
		return fmt.Errorf("%w: user %q", ErrInvalid, id)
	}
	return nil
}

// Params returns tenantID's argon2id parameters: its own, or the Store's
// defaults.
func (s *Store) Params(tenantID string) (Params, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Params{}, err
	}
	var p Params
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		p, err = s.params(tx)
		return err
	})
	return p, err
}

func (s *Store) params(tx *tenant.Tx) (Params, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordParamsRow)
	if err != nil || !ok {
		return s.defaults, err
	}
	var p Params
	if err := decodeJSON(b, &p); err != nil {
		return Params{}, fmt.Errorf("password parameters: %w", err)
	}
	return p, nil
}

// SetParams sets tenantID's argon2id parameters, which must pass
// Validate and fit the Store's limits. Existing hashes keep theirs until
// their users next sign in, when they are hashed again with p. The zero
// Params goes back to the Store's defaults.
func (s *Store) SetParams(tenantID string, p Params) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if p != (Params{}) {
		if err := p.validate(s.minMem, s.minWork); err != nil {
			return err
		}
		if uint64(p.MemoryKiB)*1024 > s.limits.MemoryBytes || p.Time > s.limits.Argon2Time {
			return fmt.Errorf("%w: parameters %s beyond the limits", ErrTooCostly, p)
		}
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		if p == (Params{}) {
			return tx.Delete(storage.SpaceDirectory, directory.PasswordParamsRow)
		}
		b, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return tx.Put(storage.SpaceDirectory, b, directory.PasswordParamsRow)
	})
	return err
}

// acquire waits for a hashing slot, or for ctx.
func (s *Store) acquire(ctx context.Context) error {
	select {
	case s.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Store) release() { <-s.sem }

// hash hashes password with tenantID's parameters p in a hashing slot,
// and times it for Pace.
func (s *Store) hash(ctx context.Context, tenantID, password string, p Params) (encoded string, err error) {
	if err := s.acquire(ctx); err != nil {
		return "", err
	}
	defer s.release()
	s.timed(tenantID, currentKind(p), func() { encoded, err = New(password, p, s.rand) })
	return encoded, err
}

// Set hashes password with tenantID's parameters and stores it as user
// id's password, replacing any it had. The user must exist in the
// directory (ErrNotFound). The password must be valid UTF-8 of 1 to
// MaxLen bytes. Set applies no password policy: it is for seeding, for
// tests and for a new user whose password CheckNew has passed (at
// registration); Change is what a flow that changes a password calls.
func (s *Store) Set(ctx context.Context, tenantID, id, password string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validUser(id); err != nil {
		return err
	}
	if password == "" || len(password) > MaxLen || !utf8.ValidString(password) {
		return fmt.Errorf("%w: a password is valid UTF-8 of 1 to %d bytes", ErrInvalid, MaxLen)
	}
	p, err := s.Params(tenantID)
	if err != nil {
		return err
	}
	encoded, err := s.hash(ctx, tenantID, password, p)
	if err != nil {
		return err
	}
	return s.put(sc, id, Credential{Hash: encoded}, nil)
}

// Import stores encoded, a hash from another system in one of the
// formats Parse reads, as user id's password, replacing any it had. It
// is checked as it is at the next sign-in and then replaced by an
// argon2id hash with the tenant's parameters.
func (s *Store) Import(tenantID, id, encoded string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validUser(id); err != nil {
		return err
	}
	if _, err := Parse(encoded, s.limits); err != nil {
		return err
	}
	return s.put(sc, id, Credential{Hash: encoded, Imported: true}, nil)
}

// put stores c as user id's credential, retiring the last into the
// history; also, when set, runs in the same commit and fails it.
func (s *Store) put(sc tenant.Scope, id string, c Credential, also func(*tenant.Tx) error) error {
	c.Updated = s.clk.Now().UTC()
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		ok, err := directory.HasUser(tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		old, had, err := getCredential(tx, id)
		if err != nil {
			return err
		}
		if had {
			if err := s.retire(tx, id, old.Hash); err != nil {
				return err
			}
		}
		if also != nil {
			if err := also(tx); err != nil {
				return err
			}
		}
		return tx.Put(storage.SpaceDirectory, b, directory.PasswordRow, id)
	})
	return err
}

// Credential returns user id's stored credential, or ErrNoPassword.
func (s *Store) Credential(tenantID, id string) (Credential, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Credential{}, err
	}
	if err := validUser(id); err != nil {
		return Credential{}, err
	}
	var c Credential
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		var ok bool
		c, ok, err = getCredential(tx, id)
		if err == nil && !ok {
			err = ErrNoPassword
		}
		return err
	})
	return c, err
}

// Status is what may be shown of a stored password: how it is hashed,
// never the hash.
type Status struct {
	Algorithm Algorithm
	// Digest is PBKDF2's hash function.
	Digest string
	// Imported is set when the hash came from another system and has
	// not been replaced since.
	Imported bool
	// Current is set when the hash is argon2id with the tenant's current
	// parameters; one that is not is replaced at the next sign-in.
	Current bool
	Updated time.Time
}

// Status returns how user id's password is stored, or ErrNoPassword.
func (s *Store) Status(tenantID, id string) (Status, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Status{}, err
	}
	if err := validUser(id); err != nil {
		return Status{}, err
	}
	var (
		c Credential
		p Params
	)
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		if p, err = s.params(tx); err != nil {
			return err
		}
		var ok bool
		c, ok, err = getCredential(tx, id)
		if err == nil && !ok {
			err = ErrNoPassword
		}
		return err
	})
	if err != nil {
		return Status{}, err
	}
	h, err := Parse(c.Hash, s.limits)
	if err != nil {
		return Status{}, fmt.Errorf("stored password of %s: %w", id, err)
	}
	return Status{Algorithm: h.Algorithm, Digest: h.Digest, Imported: c.Imported,
		Current: h.Current(p), Updated: c.Updated}, nil
}

// Remove deletes user id's password; its hash goes into the user's
// password history, so it still counts against a new one. Removing a
// password that is not set is not an error.
func (s *Store) Remove(tenantID, id string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validUser(id); err != nil {
		return err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		old, had, err := getCredential(tx, id)
		switch {
		case errors.Is(err, ErrInvalid):
			// A row that does not decode is removed all the same.
		case err != nil || !had:
			return err
		default:
			if err := s.retire(tx, id, old.Hash); err != nil {
				return err
			}
		}
		return tx.Delete(storage.SpaceDirectory, directory.PasswordRow, id)
	})
	return err
}

func getCredential(tx *tenant.Tx, id string) (Credential, bool, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordRow, id)
	if err != nil || !ok {
		return Credential{}, false, err
	}
	var c Credential
	if err := decodeJSON(b, &c); err != nil {
		return Credential{}, false, fmt.Errorf("password of %s: %w", id, err)
	}
	return c, true, nil
}

// Result is what a successful Verify did besides checking.
type Result struct {
	// Rehashed is set when the stored hash was replaced by an argon2id
	// hash with the tenant's current parameters.
	Rehashed bool
}

// Verify checks password against user id's stored password. It returns
// nil when it matches, ErrMismatch when it does not, and ErrNoPassword
// for a user without a password or no such user, after spending as long
// as checking a current hash takes, so the time taken does not tell
// those apart from a wrong password.
//
// When the password matches a hash that is not argon2id with the
// tenant's current parameters (an imported hash, or one written before
// the parameters changed), Verify hashes it again with them and stores
// the new hash, unless the password was changed meanwhile. A failure to
// store it is returned with the match as ErrRehash: errors.Is(err,
// ErrMismatch) is false, and the sign-in may go ahead.
//
// Every hash Verify checks or makes is timed for Pace, so that a caller
// that Waits before refusing takes as long for a user with an old kind of
// hash as for any other name.
func (s *Store) Verify(ctx context.Context, tenantID, id, password string) (Result, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Result{}, err
	}
	if err := validUser(id); err != nil {
		return Result{}, err
	}
	var (
		c     Credential
		found bool
		p     Params
	)
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		if p, err = s.params(tx); err != nil {
			return err
		}
		c, found, err = getCredential(tx, id)
		return err
	}); err != nil {
		return Result{}, err
	}
	if len(password) > MaxLen {
		// Refused without hashing; the length is no secret.
		return Result{}, fmt.Errorf("%w: password longer than %d bytes", ErrMismatch, MaxLen)
	}
	if !found {
		if _, err := s.hash(ctx, tenantID, password, p); err != nil {
			return Result{}, err
		}
		return Result{}, ErrNoPassword
	}
	h, err := Parse(c.Hash, s.limits)
	if err != nil {
		return Result{}, fmt.Errorf("stored password of %s: %w", id, err)
	}
	if err := s.acquire(ctx); err != nil {
		return Result{}, err
	}
	var ok bool
	s.timed(tenantID, kindOf(h), func() { ok, err = h.Matches(password) })
	s.release()
	if err != nil {
		return Result{}, fmt.Errorf("stored password of %s: %w", id, err)
	}
	if !ok {
		return Result{}, ErrMismatch
	}
	if h.Current(p) {
		return Result{}, nil
	}
	encoded, err := s.hash(ctx, tenantID, password, p)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRehash, err)
	}
	if s.beforeRehash != nil {
		s.beforeRehash()
	}
	rehashed := false
	now := s.clk.Now().UTC()
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		cur, ok, err := getCredential(tx, id)
		if err != nil || !ok || cur.Hash != c.Hash {
			// Changed or removed since it was read: the change wins.
			rehashed = false
			return err
		}
		b, err := json.Marshal(Credential{Hash: encoded, Updated: now})
		if err != nil {
			return err
		}
		rehashed = true
		return tx.Put(storage.SpaceDirectory, b, directory.PasswordRow, id)
	})
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrRehash, err)
	}
	return Result{Rehashed: rehashed}, nil
}

// Decoy spends as long as Verify takes to check a password against a
// current hash in tenant tenantID, and checks nothing. A sign-in calls it
// for a username no user has, or one that may not sign in, so the time
// it takes does not tell those apart from a wrong password; Wait then
// pads it to the slowest kind of hash in the tenant.
func (s *Store) Decoy(ctx context.Context, tenantID, password string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	var p Params
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		p, err = s.params(tx)
		return err
	}); err != nil {
		return err
	}
	if len(password) > MaxLen {
		return nil
	}
	_, err = s.hash(ctx, tenantID, password, p)
	return err
}

// decodeJSON reads one JSON value, refusing unknown members and anything
// after it.
func decodeJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if d.More() {
		return fmt.Errorf("%w: data after the value", ErrInvalid)
	}
	return nil
}
