// Package lockout counts failed password sign-ins per username and per
// client address, in the platform store next to the directory, and says
// when either has failed too often to be allowed another try for now.
//
// The counters follow NIST SP 800-63B (5.2.2): they throttle rather than
// lock for good, so an attacker who knows a username can slow its owner
// down but never shut them out until an administrator steps in. Every
// Policy.UserFailures failures of a username in a row lock it for a
// while, and each further lock is twice as long as the one before, up
// to Policy.MaxLock: with the defaults (10 failures, 1 minute doubling
// to 1 hour) a username gets at most about 250 guesses a day, while its
// owner, who gets it right within a few tries, never notices. A sign-in
// that succeeds clears the username's counter. The client address counter
// works the same way with its own threshold, but a success does not clear
// it, so one account an attacker controls cannot reset the count of the
// addresses spraying others. IPv6 addresses count per /64, the block one
// subscriber is usually given.
//
// Counters are keyed by an HMAC of the username or address, with a key
// kept in the tenant's own rows, so the store never holds what someone
// typed into the username field, which is sometimes their password.
// Usernames are counted whether or not a user has them, so the lockout
// behaves the same for names that exist and names that don't, and tells
// an attacker nothing about which is which. A name that belongs to a user
// is counted against the user's account instead (Attempt.Account), so the
// username and the email address of one user share a counter and an
// attacker cannot get twice the guesses by taking turns with them. The
// one thing that tells: someone who already knows both a username and an
// address, and locks the account through one, finds the other locked too.
//
// A counter with no failure for Policy.Window, and no lock running, is
// spent and is removed by Sweep; the Store sweeps a tenant by itself
// every SweepEvery failures there.
//
// Keys, in storage.SpaceDirectory under the tenant's scope:
//
//	"l" "k"       -> the tenant's 32-byte HMAC key
//	"l" "u" hash  -> a username's or an account's counter, as JSON
//	"l" "i" hash  -> a client address's counter, as JSON
package lockout

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Defaults and bounds of a Policy.
const (
	DefaultUserFailures = 10
	DefaultIPFailures   = 100
	DefaultWindow       = time.Hour
	DefaultBaseLock     = time.Minute
	DefaultMaxLock      = time.Hour
	// MaxUserFailures is NIST SP 800-63B's limit on consecutive failed
	// attempts on one account.
	MaxUserFailures = 100
	MaxIPFailures   = 100_000
	MinWindow       = time.Minute
	MaxWindow       = 7 * 24 * time.Hour
	MinLock         = time.Second
	MaxLock         = 24 * time.Hour
	// DefaultSweepEvery is how many failures in a tenant start a sweep
	// of its spent counters.
	DefaultSweepEvery = 1024
	// sweepBatch is the most counters one sweep transaction removes.
	sweepBatch = 1000
	// stripes is how many locks the counters are spread over.
	stripes = 256
)

// Which counter a Status is about.
const (
	ByUser = "user"
	ByAddr = "address"
)

// Kinds of counter row.
const (
	rowKey  = "k"
	rowUser = "u"
	rowAddr = "i"
	keySize = 32
	// account is the HMAC kind of an account's counter, kept in the
	// username rows: the kind keeps the two apart.
	account = "a"
)

// ErrInvalid is a tenant ID or policy that cannot be used.
var ErrInvalid = errors.New("lockout: invalid")

// Policy says how many failures lock a counter and for how long. Zero
// members take the defaults.
type Policy struct {
	// UserFailures is how many failures of a username in a row lock it.
	UserFailures int
	// AddrFailures is how many failures from one client address lock it.
	AddrFailures int
	// Window is how long a counter lasts with no failure: after it, the
	// next failure starts the count again from one, and lock lengths
	// from BaseLock.
	Window time.Duration
	// BaseLock is how long the first lock lasts. Each further lock of the
	// same counter lasts twice as long, up to MaxLock.
	BaseLock time.Duration
	MaxLock  time.Duration
}

// withDefaults returns p with zero members set to the defaults.
func (p Policy) withDefaults() Policy {
	if p.UserFailures == 0 {
		p.UserFailures = DefaultUserFailures
	}
	if p.AddrFailures == 0 {
		p.AddrFailures = DefaultIPFailures
	}
	if p.Window == 0 {
		p.Window = DefaultWindow
	}
	if p.BaseLock == 0 {
		p.BaseLock = DefaultBaseLock
	}
	if p.MaxLock == 0 {
		p.MaxLock = DefaultMaxLock
	}
	return p
}

// Validate reports the first member of p, with defaults applied, that is
// out of bounds.
func (p Policy) Validate() error {
	q := p.withDefaults()
	switch {
	case q.UserFailures < 1 || q.UserFailures > MaxUserFailures:
		return fmt.Errorf("%w: user failures must be between 1 and %d", ErrInvalid, MaxUserFailures)
	case q.AddrFailures < 1 || q.AddrFailures > MaxIPFailures:
		return fmt.Errorf("%w: address failures must be between 1 and %d", ErrInvalid, MaxIPFailures)
	case q.Window < MinWindow || q.Window > MaxWindow:
		return fmt.Errorf("%w: window must be between %s and %s", ErrInvalid, MinWindow, MaxWindow)
	case q.BaseLock < MinLock || q.BaseLock > MaxLock:
		return fmt.Errorf("%w: base lock must be between %s and %s", ErrInvalid, MinLock, MaxLock)
	case q.MaxLock < q.BaseLock || q.MaxLock > MaxLock:
		return fmt.Errorf("%w: max lock must be between the base lock and %s", ErrInvalid, MaxLock)
	}
	return nil
}

// lockFor is how long the n-th lock (from 1) of a counter lasts.
func (p Policy) lockFor(n int) time.Duration {
	d := p.BaseLock
	for i := 1; i < n && d < p.MaxLock; i++ {
		d *= 2
	}
	return min(d, p.MaxLock)
}

// Attempt names what a sign-in attempt is counted against.
type Attempt struct {
	// Username is the name the attempt signed in with, as typed: it is
	// compared without case and surrounding space.
	Username string
	// Account is the ID of the user Username names, when there is one.
	// The attempt is then counted against the account rather than the
	// name, so every name the user signs in with shares one counter.
	Account string
	// Addr is the client's address; empty counts no address.
	Addr string
}

// Status says whether an attempt may go ahead.
type Status struct {
	// Locked is set when the username or the address is locked.
	Locked bool
	// By is ByUser or ByAddr when Locked.
	By string
	// Until is when the lock ends, when Locked.
	Until time.Time
	// Failures is the username's failures since its last lock, success
	// or quiet window.
	Failures int
}

// counter is one row.
type counter struct {
	Failures int   `json:"f"`
	Locks    int   `json:"n,omitempty"`
	Last     int64 `json:"l"`           // unix seconds of the last failure
	Until    int64 `json:"u,omitempty"` // unix seconds when the lock ends
}

func (c counter) locked(now time.Time) bool { return now.Unix() < c.Until }

// spent says c has no failure within the window and no lock running.
func (c counter) spent(now time.Time, p Policy) bool {
	return !c.locked(now) && now.Sub(time.Unix(c.Last, 0)) >= p.Window
}

// fail counts one failure at now against a threshold.
func (c *counter) fail(now time.Time, p Policy, threshold int) {
	if c.spent(now, p) {
		*c = counter{}
	}
	c.Failures++
	c.Last = now.Unix()
	if c.Failures >= threshold {
		c.Locks++
		c.Failures = 0
		c.Until = now.Add(p.lockFor(c.Locks)).Unix()
		if c.Until <= now.Unix() {
			c.Until = now.Unix() + 1
		}
	}
}

// Options configures a Store.
type Options struct {
	// Clock tells the time. Nil is the wall clock.
	Clock clock.Clock
	// Random is the source of tenants' HMAC keys. Nil is crypto/rand.
	Random io.Reader
	// SweepEvery is how many failures in a tenant start a sweep of its
	// spent counters in the background: 0 is DefaultSweepEvery, and a
	// negative value never sweeps by itself.
	SweepEvery int
}

// Store keeps the counters in a tenant.Store that scopes
// storage.SpaceDirectory. It is safe for concurrent use.
type Store struct {
	ts         *tenant.Store
	clk        clock.Clock
	rand       io.Reader
	sweepEvery int64
	keys       sync.Map // tenant ID -> []byte
	tenants    sync.Map // tenant ID -> *tenantState
	sweeps     sync.WaitGroup
	// keyMu makes one tenant key at a time. stripe locks are held while
	// a failure is enqueued, so failures of one counter in this process
	// commit one after another instead of failing each other's
	// conditions until the store's retries run out; the commit is waited
	// for outside them.
	keyMu  sync.Mutex
	stripe [stripes]sync.Mutex
	// inflight counts, per stripe, the attempts Begin let through whose
	// outcome is not known yet, by tenant and row; stripe[i] guards
	// inflight[i].
	inflight [stripes]map[string]int
}

type tenantState struct {
	failures atomic.Int64
	sweeping atomic.Bool
}

// New returns a Store over ts.
func New(ts *tenant.Store, o Options) (*Store, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: nil tenant store", ErrInvalid)
	}
	if !ts.Scopes(storage.SpaceDirectory) {
		return nil, fmt.Errorf("%w: tenant store does not scope the directory", ErrInvalid)
	}
	s := &Store{ts: ts, clk: clock.Or(o.Clock), rand: o.Random, sweepEvery: int64(o.SweepEvery)}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	if s.sweepEvery == 0 {
		s.sweepEvery = DefaultSweepEvery
	}
	return s, nil
}

func scopeOf(tenantID string) (tenant.Scope, error) {
	if err := tenant.ValidID(tenantID); err != nil {
		return tenant.Scope{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return tenant.In(tenantID), nil
}

// NormalUsername is how a username is compared: without case and
// surrounding space.
func NormalUsername(u string) string { return strings.ToLower(strings.TrimSpace(u)) }

// NormalAddr is the part of a client address that is counted: the
// address itself for IPv4, its /64 for IPv6, and the text as it is for
// anything that is not an IP address.
func NormalAddr(a string) string {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return a
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// digest is the row name of value under key.
func digest(key []byte, kind, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// readKey returns the tenant's HMAC key from tx, or nil when it has none.
func (s *Store) readKey(tenantID string, tx *tenant.Tx) ([]byte, error) {
	if k, ok := s.keys.Load(tenantID); ok {
		return k.([]byte), nil
	}
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.LockoutRow, rowKey)
	if err != nil || !ok {
		return nil, err
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("lockout key of %s: %d bytes, want %d", tenantID, len(b), keySize)
	}
	k := bytes.Clone(b)
	s.keys.Store(tenantID, k)
	return k, nil
}

// rows are an attempt's counter rows under key: its account's, or else
// its username's, and its address's, empty without an address.
func rows(key []byte, a Attempt) (user, addr string) {
	if a.Account != "" {
		user = digest(key, account, a.Account)
	} else {
		user = digest(key, rowUser, NormalUsername(a.Username))
	}
	if a.Addr != "" {
		addr = digest(key, rowAddr, NormalAddr(a.Addr))
	}
	return user, addr
}

func getCounter(tx *tenant.Tx, kind, name string) (counter, bool, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.LockoutRow, kind, name)
	if err != nil || !ok {
		return counter{}, false, err
	}
	var c counter
	if err := json.Unmarshal(b, &c); err != nil {
		return counter{}, false, fmt.Errorf("lockout counter: %w", err)
	}
	return c, true, nil
}

func putCounter(tx *tenant.Tx, kind, name string, c counter) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceDirectory, b, directory.LockoutRow, kind, name)
}

// status is what the counters say at now.
func status(now time.Time, p Policy, user, addr counter) Status {
	st := Status{Failures: user.Failures}
	if user.spent(now, p) {
		st.Failures = 0
	}
	if user.locked(now) {
		st.Locked, st.By, st.Until = true, ByUser, time.Unix(user.Until, 0)
	}
	if addr.locked(now) && (!st.Locked || addr.Until > user.Until) {
		st.Locked, st.By, st.Until = true, ByAddr, time.Unix(addr.Until, 0)
	}
	return st
}

// Check says whether attempt a may go ahead in tenant tenantID under
// policy p. It writes nothing.
func (s *Store) Check(tenantID string, a Attempt, p Policy) (Status, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Status{}, err
	}
	p = p.withDefaults()
	now := s.clk.Now()
	var st Status
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		key, err := s.readKey(tenantID, tx)
		if err != nil || key == nil {
			// No key: nothing has failed in the tenant yet.
			return err
		}
		un, an := rows(key, a)
		user, _, err := getCounter(tx, rowUser, un)
		if err != nil {
			return err
		}
		var addr counter
		if an != "" {
			if addr, _, err = getCounter(tx, rowAddr, an); err != nil {
				return err
			}
		}
		st = status(now, p, user, addr)
		return nil
	})
	return st, err
}

// Begin is Check for an attempt about to be checked, counting the
// attempts already being checked as failures: while as many attempts as
// it would take to lock the account (or name) or the address are under
// way, another is refused as locked for a second. Without it, a burst of
// attempts sent at once would all pass Check before the first failure
// was counted, and get any number of guesses within one lock. When the
// attempt is let through, release must be called once its outcome has
// been counted with Fail or Succeed.
//
// Attempts are counted in this process only: a tenant's counters are
// written by one process, the store's leader.
func (s *Store) Begin(tenantID string, a Attempt, p Policy) (st Status, release func(), err error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Status{}, nil, err
	}
	p = p.withDefaults()
	key, err := s.makeKey(tenantID, sc)
	if err != nil {
		return Status{}, nil, err
	}
	un, an := rows(key, a)
	idx := stripesOf(tenantID, un, an)
	for _, i := range idx {
		s.stripe[i].Lock()
	}
	defer func() {
		for _, i := range idx {
			s.stripe[i].Unlock()
		}
	}()
	now := s.clk.Now()
	var user, addr counter
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		if user, _, err = getCounter(tx, rowUser, un); err != nil {
			return err
		}
		if an != "" {
			addr, _, err = getCounter(tx, rowAddr, an)
		}
		return err
	}); err != nil {
		return Status{}, nil, err
	}
	st = status(now, p, user, addr)
	if st.Locked {
		return st, nil, nil
	}
	uk, ak := tenantID+"\x00"+rowUser+un, tenantID+"\x00"+rowAddr+an
	ui, ai := stripeOf(tenantID, un), stripeOf(tenantID, an)
	pending := func(i int, k string) int { return s.inflight[i][k] }
	busy := Status{Locked: true, Failures: st.Failures, Until: now.Add(time.Second)}
	switch {
	case st.Failures+pending(ui, uk) >= p.UserFailures:
		busy.By = ByUser
		return busy, nil, nil
	case an != "" && live(addr, now, p)+pending(ai, ak) >= p.AddrFailures:
		busy.By = ByAddr
		return busy, nil, nil
	}
	s.add(ui, uk, 1)
	if an != "" {
		s.add(ai, ak, 1)
	}
	var once sync.Once
	return st, func() {
		once.Do(func() {
			for _, i := range idx {
				s.stripe[i].Lock()
			}
			s.add(ui, uk, -1)
			if an != "" {
				s.add(ai, ak, -1)
			}
			for _, i := range idx {
				s.stripe[i].Unlock()
			}
		})
	}, nil
}

// live is c's failures that still count at now.
func live(c counter, now time.Time, p Policy) int {
	if c.spent(now, p) {
		return 0
	}
	return c.Failures
}

// add moves row k's count of attempts under way in stripe i by d; the
// caller holds stripe i.
func (s *Store) add(i int, k string, d int) {
	m := s.inflight[i]
	if m == nil {
		m = map[string]int{}
		s.inflight[i] = m
	}
	if m[k] += d; m[k] <= 0 {
		delete(m, k)
	}
}

// InFlight is how many attempts Begin has let through and not yet
// released, across every tenant.
func (s *Store) InFlight() int {
	n := 0
	for i := range s.inflight {
		s.stripe[i].Lock()
		for _, c := range s.inflight[i] {
			n += c
		}
		s.stripe[i].Unlock()
	}
	return n
}

// Fail counts a failed attempt against its username and its address,
// and returns what the counters say after it: Locked when this failure
// locked either.
func (s *Store) Fail(tenantID string, a Attempt, p Policy) (Status, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Status{}, err
	}
	p = p.withDefaults()
	key, err := s.makeKey(tenantID, sc)
	if err != nil {
		return Status{}, err
	}
	un, an := rows(key, a)
	for _, i := range stripesOf(tenantID, un, an) {
		s.stripe[i].Lock()
		defer s.stripe[i].Unlock()
	}
	now := s.clk.Now()
	var st Status
	_, wait, err := s.ts.Enqueue(sc, func(tx *tenant.Tx) error {
		user, _, err := getCounter(tx, rowUser, un)
		if err != nil {
			return err
		}
		user.fail(now, p, p.UserFailures)
		if err := putCounter(tx, rowUser, un, user); err != nil {
			return err
		}
		var addr counter
		if an != "" {
			if addr, _, err = getCounter(tx, rowAddr, an); err != nil {
				return err
			}
			addr.fail(now, p, p.AddrFailures)
			if err := putCounter(tx, rowAddr, an, addr); err != nil {
				return err
			}
		}
		st = status(now, p, user, addr)
		return nil
	})
	if err == nil {
		err = wait()
	}
	if err != nil {
		return Status{}, err
	}
	s.counted(tenantID, p)
	return st, nil
}

// stripesOf are the stripe locks of a failure's rows, in order.
func stripesOf(tenantID, user, addr string) []int {
	i := stripeOf(tenantID, user)
	if addr == "" {
		return []int{i}
	}
	j := stripeOf(tenantID, addr)
	switch {
	case i == j:
		return []int{i}
	case i > j:
		i, j = j, i
	}
	return []int{i, j}
}

func stripeOf(tenantID, row string) int {
	// FNV-1a; the row is already a keyed hash.
	h := uint32(2166136261)
	for _, b := range []byte(tenantID + "\x00" + row) {
		h = (h ^ uint32(b)) * 16777619
	}
	return int(h % stripes)
}

// makeKey returns the tenant's HMAC key, making it on first use.
func (s *Store) makeKey(tenantID string, sc tenant.Scope) ([]byte, error) {
	var key []byte
	err := s.ts.View(sc, func(tx *tenant.Tx) (err error) {
		key, err = s.readKey(tenantID, tx)
		return err
	})
	if err != nil || key != nil {
		return key, err
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		if key, err = s.readKey(tenantID, tx); err != nil || key != nil {
			return err
		}
		key = make([]byte, keySize)
		if _, err := io.ReadFull(s.rand, key); err != nil {
			return fmt.Errorf("lockout key: %w", err)
		}
		return tx.Put(storage.SpaceDirectory, key, directory.LockoutRow, rowKey)
	})
	if err != nil {
		return nil, err
	}
	s.keys.Store(tenantID, key)
	return key, nil
}

// Succeed clears the counter of a's account (or username) after it
// signed in. The address's counter stays as it is.
func (s *Store) Succeed(tenantID string, a Attempt) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	var (
		key []byte
		un  string
	)
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		if key, err = s.readKey(tenantID, tx); err != nil || key == nil {
			return err
		}
		un, _ = rows(key, a)
		_, ok, err := getCounter(tx, rowUser, un)
		if !ok {
			un = ""
		}
		return err
	}); err != nil || un == "" {
		// Nothing counted: a success writes nothing.
		return err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceDirectory, directory.LockoutRow, rowUser, un)
	})
	return err
}

// counted notes one failure in tenantID and starts a sweep of it in the
// background every SweepEvery failures, unless one is running.
func (s *Store) counted(tenantID string, p Policy) {
	if s.sweepEvery < 0 {
		return
	}
	v, _ := s.tenants.LoadOrStore(tenantID, &tenantState{})
	ts := v.(*tenantState)
	if ts.failures.Add(1)%s.sweepEvery != 0 || !ts.sweeping.CompareAndSwap(false, true) {
		return
	}
	s.sweeps.Add(1)
	go func() {
		defer s.sweeps.Done()
		defer ts.sweeping.Store(false)
		_, _ = s.Sweep(tenantID, p)
	}()
}

// Wait waits for the sweeps the Store started by itself to finish.
func (s *Store) Wait() { s.sweeps.Wait() }

// Sweep removes the spent counters of tenantID under policy p, those
// with no failure for p.Window and no lock running, and returns how many
// it removed.
func (s *Store) Sweep(tenantID string, p Policy) (int, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return 0, err
	}
	p = p.withDefaults()
	removed := 0
	for _, kind := range []string{rowUser, rowAddr} {
		after := ""
		for {
			var spent []string
			last, more := "", false
			if err := s.ts.View(sc, func(tx *tenant.Tx) error {
				var bad error
				err := tx.ScanAfter(storage.SpaceDirectory, []string{directory.LockoutRow, kind}, after, func(parts []string, v []byte) bool {
					if len(parts) != 1 {
						return true
					}
					if len(spent) == sweepBatch {
						more = true
						return false
					}
					last = parts[0]
					var c counter
					if err := json.Unmarshal(v, &c); err != nil {
						bad = fmt.Errorf("lockout counter: %w", err)
						return false
					}
					if c.spent(s.clk.Now(), p) {
						spent = append(spent, parts[0])
					}
					return true
				})
				return errors.Join(err, bad)
			}); err != nil {
				return removed, err
			}
			if len(spent) > 0 {
				n := 0
				if _, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
					n = 0
					now := s.clk.Now()
					for _, name := range spent {
						// Read again: a failure since the scan keeps it.
						c, ok, err := getCounter(tx, kind, name)
						if err != nil {
							return err
						}
						if !ok || !c.spent(now, p) {
							continue
						}
						if err := tx.Delete(storage.SpaceDirectory, directory.LockoutRow, kind, name); err != nil {
							return err
						}
						n++
					}
					return nil
				}); err != nil {
					return removed, err
				}
				removed += n
			}
			if !more {
				break
			}
			after = last
		}
	}
	return removed, nil
}
