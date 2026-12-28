package lockout_test

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var t0 = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

func newStore(t testing.TB, m storage.MVCC, o lockout.Options) (*lockout.Store, *tenant.Store, *clock.Fake) {
	t.Helper()
	if m == nil {
		m = memstore.New()
	}
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(t0)
	if o.Clock == nil {
		o.Clock = clk
	}
	s, err := lockout.New(ts, o)
	if err != nil {
		t.Fatal(err)
	}
	return s, ts, clk
}

var small = lockout.Policy{UserFailures: 3, AddrFailures: 5, Window: time.Hour, BaseLock: time.Minute, MaxLock: 4 * time.Minute}

func fail(t *testing.T, s *lockout.Store, tn string, a lockout.Attempt, p lockout.Policy) lockout.Status {
	t.Helper()
	st, err := s.Fail(tn, a, p)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func check(t *testing.T, s *lockout.Store, tn string, a lockout.Attempt, p lockout.Policy) lockout.Status {
	t.Helper()
	st, err := s.Check(tn, a, p)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestNew(t *testing.T) {
	if _, err := lockout.New(nil, lockout.Options{}); !errors.Is(err, lockout.ErrInvalid) {
		t.Fatalf("nil store: %v", err)
	}
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockout.New(ts, lockout.Options{}); !errors.Is(err, lockout.ErrInvalid) {
		t.Fatalf("store without the directory space: %v", err)
	}
}

func TestUserLockDoublesToMax(t *testing.T) {
	s, _, clk := newStore(t, nil, lockout.Options{})
	a := lockout.Attempt{Username: "alice"}
	if st := check(t, s, "acme", a, small); st.Locked || st.Failures != 0 {
		t.Fatalf("fresh tenant: %+v", st)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 4 * time.Minute}
	for i, d := range want {
		for n := 1; n < small.UserFailures; n++ {
			if st := fail(t, s, "acme", a, small); st.Locked || st.Failures != n {
				t.Fatalf("lock %d, failure %d: %+v", i+1, n, st)
			}
		}
		st := fail(t, s, "acme", a, small)
		if !st.Locked || st.By != lockout.ByUser || !st.Until.Equal(clk.Now().Add(d)) {
			t.Fatalf("lock %d: %+v, want until %s", i+1, st, clk.Now().Add(d))
		}
		if c := check(t, s, "acme", a, small); !c.Locked || !c.Until.Equal(st.Until) {
			t.Fatalf("check during lock %d: %+v", i+1, c)
		}
		clk.Advance(d - time.Second)
		if c := check(t, s, "acme", a, small); !c.Locked {
			t.Fatalf("lock %d ended a second early", i+1)
		}
		clk.Advance(time.Second)
		if c := check(t, s, "acme", a, small); c.Locked {
			t.Fatalf("lock %d did not end: %+v", i+1, c)
		}
	}
}

func TestCaseAndSpaceCountTogether(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{})
	for _, u := range []string{"Alice", " alice", "ALICE "} {
		fail(t, s, "acme", lockout.Attempt{Username: u}, small)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "alice"}, small); !st.Locked {
		t.Fatalf("three spellings of one name did not lock it: %+v", st)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "alicia"}, small); st.Locked || st.Failures != 0 {
		t.Fatalf("another name is locked: %+v", st)
	}
}

func TestWindowForgets(t *testing.T) {
	s, _, clk := newStore(t, nil, lockout.Options{})
	a := lockout.Attempt{Username: "bob"}
	fail(t, s, "acme", a, small)
	fail(t, s, "acme", a, small)
	clk.Advance(small.Window)
	if st := check(t, s, "acme", a, small); st.Failures != 0 {
		t.Fatalf("after a quiet window: %+v", st)
	}
	if st := fail(t, s, "acme", a, small); st.Locked || st.Failures != 1 {
		t.Fatalf("first failure after a quiet window: %+v", st)
	}
	// Lock lengths start again too.
	fail(t, s, "acme", a, small)
	st := fail(t, s, "acme", a, small)
	if !st.Locked || !st.Until.Equal(clk.Now().Add(time.Minute)) {
		t.Fatalf("lock: %+v", st)
	}
	clk.Advance(time.Minute)
	for range 3 {
		st = fail(t, s, "acme", a, small)
	}
	if !st.Until.Equal(clk.Now().Add(2 * time.Minute)) {
		t.Fatalf("second lock inside the window: %+v", st)
	}
	clk.Advance(2*time.Minute + small.Window)
	for range 3 {
		st = fail(t, s, "acme", a, small)
	}
	if !st.Until.Equal(clk.Now().Add(time.Minute)) {
		t.Fatalf("lock after a quiet window: %+v", st)
	}
}

// TestAccountCountsEveryName: attempts that name one account through its
// username and its email address share the account's counter, which a
// success clears; a name with no account keeps its own, and an account
// ID never meets a username that is spelled the same.
func TestAccountCountsEveryName(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{})
	byName := lockout.Attempt{Username: "alice", Account: "u-alice"}
	byEmail := lockout.Attempt{Username: "Alice@Example.com", Account: "u-alice"}
	fail(t, s, "acme", byName, small)
	fail(t, s, "acme", byEmail, small)
	if st := check(t, s, "acme", byName, small); st.Locked || st.Failures != 2 {
		t.Fatalf("two failures through two names: %+v", st)
	}
	if st := fail(t, s, "acme", byName, small); !st.Locked || st.By != lockout.ByUser {
		t.Fatalf("third failure, by either name, locks the account: %+v", st)
	}
	if st := check(t, s, "acme", byEmail, small); !st.Locked {
		t.Fatalf("the address is a way round the lock: %+v", st)
	}
	// The bare names have no failures of their own, and a username
	// spelled like the account ID is another counter.
	for _, u := range []string{"alice", "alice@example.com", "u-alice"} {
		if st := check(t, s, "acme", lockout.Attempt{Username: u}, small); st.Locked || st.Failures != 0 {
			t.Fatalf("name %q: %+v", u, st)
		}
	}
	// Once the lock ends, a success through either name clears it.
	s2, _, clk := newStore(t, nil, lockout.Options{})
	fail(t, s2, "acme", byName, small)
	fail(t, s2, "acme", byEmail, small)
	if err := s2.Succeed("acme", byEmail); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	if st := check(t, s2, "acme", byName, small); st.Failures != 0 {
		t.Fatalf("after a success by address: %+v", st)
	}
}

func TestSuccessClearsUserNotAddress(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{})
	p := small
	p.AddrFailures = 4
	mallory := lockout.Attempt{Username: "mallory", Addr: "203.0.113.9"}
	for range 2 {
		fail(t, s, "acme", lockout.Attempt{Username: "victim", Addr: mallory.Addr}, p)
	}
	fail(t, s, "acme", mallory, p)
	if err := s.Succeed("acme", mallory); err != nil {
		t.Fatal(err)
	}
	if st := check(t, s, "acme", mallory, p); st.Locked || st.Failures != 0 {
		t.Fatalf("after success: %+v", st)
	}
	// The address has three failures; one more locks it for every name.
	st := fail(t, s, "acme", lockout.Attempt{Username: "victim2", Addr: mallory.Addr}, p)
	if !st.Locked || st.By != lockout.ByAddr {
		t.Fatalf("fourth failure from the address: %+v", st)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "anyone", Addr: mallory.Addr}, p); !st.Locked || st.By != lockout.ByAddr {
		t.Fatalf("locked address, another name: %+v", st)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "anyone", Addr: "203.0.113.10"}, p); st.Locked {
		t.Fatalf("another address is locked: %+v", st)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "anyone"}, p); st.Locked {
		t.Fatalf("an attempt with no address is locked: %+v", st)
	}
	// A success with nothing counted writes nothing.
	if err := s.Succeed("acme", lockout.Attempt{Username: "nobody"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Succeed("globex", lockout.Attempt{Username: "nobody"}); err != nil {
		t.Fatal(err)
	}
}

func TestLaterLockWins(t *testing.T) {
	s, _, clk := newStore(t, nil, lockout.Options{})
	p := lockout.Policy{UserFailures: 1, AddrFailures: 1, BaseLock: time.Minute, MaxLock: time.Hour}
	a := lockout.Attempt{Username: "carol", Addr: "198.51.100.1"}
	st := fail(t, s, "acme", a, p) // both lock for a minute
	if !st.Locked || st.By != lockout.ByUser {
		t.Fatalf("both locked together: %+v", st)
	}
	clk.Advance(time.Minute)
	// The address locks again for two minutes; a new name for one.
	st = fail(t, s, "acme", lockout.Attempt{Username: "dave", Addr: a.Addr}, p)
	if !st.Locked || st.By != lockout.ByAddr || !st.Until.Equal(clk.Now().Add(2*time.Minute)) {
		t.Fatalf("the longer lock: %+v", st)
	}
}

func TestIPv6CountsPer64(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:1:2:3:4:5:6":  "2001:db8:1:2::/64",
		"2001:db8:1:2::ffff":    "2001:db8:1:2::/64",
		"fe80::1%eth0":          "fe80::/64",
		"::ffff:192.0.2.7":      "192.0.2.7",
		"192.0.2.7":             "192.0.2.7",
		"not an address":        "not an address",
		"2001:db8:1:3:3:4:5:6":  "2001:db8:1:3::/64",
		"2001:DB8:1:2:0:0:0:99": "2001:db8:1:2::/64",
	} {
		if got := lockout.NormalAddr(in); got != want {
			t.Errorf("NormalAddr(%q) = %q, want %q", in, got, want)
		}
	}
	s, _, _ := newStore(t, nil, lockout.Options{})
	p := lockout.Policy{UserFailures: 100, AddrFailures: 3}
	for i, a := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"} {
		st := fail(t, s, "acme", lockout.Attempt{Username: "u" + string(rune('a'+i)), Addr: a}, p)
		if st.Locked != (i == 2) {
			t.Fatalf("failure %d from the /64: %+v", i+1, st)
		}
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "x", Addr: "2001:db8:1:3::1"}, p); st.Locked {
		t.Fatalf("the next /64 is locked: %+v", st)
	}
}

func TestTenantsApart(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{})
	a := lockout.Attempt{Username: "alice", Addr: "192.0.2.1"}
	for range 3 {
		fail(t, s, "acme", a, small)
	}
	if st := check(t, s, "acme", a, small); !st.Locked {
		t.Fatal("not locked in acme")
	}
	if st := check(t, s, "globex", a, small); st.Locked || st.Failures != 0 {
		t.Fatalf("acme's lock shows in globex: %+v", st)
	}
	for _, f := range []func() error{
		func() error { _, err := s.Check("", a, small); return err },
		func() error { _, err := s.Fail("Bad Tenant", a, small); return err },
		func() error { return s.Succeed("", a) },
		func() error { _, err := s.Sweep("", small); return err },
	} {
		if err := f(); !errors.Is(err, lockout.ErrInvalid) {
			t.Errorf("invalid tenant: %v", err)
		}
	}
	if _, err := s.Fail("initech", a, small); err == nil {
		t.Error("a tenant that does not exist took a failure")
	}
}

// The store holds neither the names typed nor the addresses, only keyed
// hashes of them, and the key differs per tenant.
func TestRowsAreKeyedHashes(t *testing.T) {
	s, ts, _ := newStore(t, nil, lockout.Options{})
	secret := "correct horse battery staple"
	for _, tn := range []string{"acme", "globex"} {
		fail(t, s, tn, lockout.Attempt{Username: secret, Addr: "192.0.2.55"}, small)
	}
	names := map[string][]string{}
	keys := map[string][]byte{}
	for _, tn := range []string{"acme", "globex"} {
		if err := ts.View(tenant.In(tn), func(tx *tenant.Tx) error {
			return tx.Scan(storage.SpaceDirectory, []string{directory.LockoutRow}, func(parts []string, v []byte) bool {
				if bytes.Contains(v, []byte("correct")) || bytes.Contains(v, []byte("192.0.2.55")) {
					t.Errorf("%s: row %q holds what was typed: %q", tn, parts, v)
				}
				for _, p := range parts {
					if strings.Contains(p, "correct") || strings.Contains(p, "192.0.2") {
						t.Errorf("%s: row name %q holds what was typed", tn, parts)
					}
				}
				if parts[0] == "k" {
					keys[tn] = bytes.Clone(v)
				} else {
					names[tn] = append(names[tn], strings.Join(parts, "/"))
				}
				return true
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(keys["acme"]) != 32 || bytes.Equal(keys["acme"], keys["globex"]) {
		t.Fatalf("keys: %x %x", keys["acme"], keys["globex"])
	}
	if len(names["acme"]) != 2 || names["acme"][0] == names["globex"][0] {
		t.Fatalf("rows: %v %v", names["acme"], names["globex"])
	}
}

func TestCorruptRows(t *testing.T) {
	s, ts, _ := newStore(t, nil, lockout.Options{})
	a := lockout.Attempt{Username: "alice", Addr: "192.0.2.1"}
	fail(t, s, "acme", a, small)
	// A corrupt counter is an error, never a clean slate.
	if _, err := ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.LockoutRow, "u"}, func(parts []string, _ []byte) bool {
			_ = tx.Put(storage.SpaceDirectory, []byte("{"), directory.LockoutRow, "u", parts[0])
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check("acme", a, small); err == nil {
		t.Error("check read a corrupt counter")
	}
	if _, err := s.Fail("acme", a, small); err == nil {
		t.Error("fail read a corrupt counter")
	}
	if err := s.Succeed("acme", a); err == nil {
		t.Error("succeed read a corrupt counter")
	}
	if _, err := s.Sweep("acme", small); err == nil {
		t.Error("sweep read a corrupt counter")
	}
	// A key of the wrong size is refused by a store that has not cached
	// the right one.
	s2, err := lockout.New(ts, lockout.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Update(tenant.In("globex"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte("short"), directory.LockoutRow, "k")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Check("globex", a, small); err == nil {
		t.Error("a short key was used")
	}
}

func TestRandomFailureWritesNothing(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{Random: bytes.NewReader(make([]byte, 10))})
	if _, err := s.Fail("acme", lockout.Attempt{Username: "a"}, small); err == nil {
		t.Fatal("a failure was counted under a short key")
	}
	if st, err := s.Check("acme", lockout.Attempt{Username: "a"}, small); err != nil || st.Failures != 0 {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestConcurrentFailuresAllCount(t *testing.T) {
	s, _, _ := newStore(t, nil, lockout.Options{})
	p := lockout.Policy{UserFailures: 100, AddrFailures: 100_000}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Fail("acme", lockout.Attempt{Username: "alice", Addr: "192.0.2." + string(rune('0'+i%10))}, p); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if st := check(t, s, "acme", lockout.Attempt{Username: "alice"}, p); st.Failures != 50 {
		t.Fatalf("50 concurrent failures counted as %d", st.Failures)
	}
}

func TestSweep(t *testing.T) {
	s, ts, clk := newStore(t, nil, lockout.Options{SweepEvery: -1})
	p := lockout.Policy{UserFailures: 2, AddrFailures: 100_000, Window: time.Hour, BaseLock: 3 * time.Hour, MaxLock: 3 * time.Hour}
	for i := range 2500 {
		fail(t, s, "acme", lockout.Attempt{Username: "user" + itoa(i), Addr: "192.0.2.1"}, p)
	}
	// One name is locked for three hours; a new one fails later.
	fail(t, s, "acme", lockout.Attempt{Username: "user0"}, p)
	clk.Advance(30 * time.Minute)
	fail(t, s, "acme", lockout.Attempt{Username: "late"}, p)
	if n, err := s.Sweep("acme", p); err != nil || n != 0 {
		t.Fatalf("sweep inside the window: %d %v", n, err)
	}
	clk.Advance(30 * time.Minute)
	n, err := s.Sweep("acme", p)
	// Spent: 2,499 names and the address (its last failure was an hour
	// ago). Kept: user0 (locked) and late (failed half an hour ago).
	if err != nil || n != 2500 {
		t.Fatalf("sweep: removed %d, %v", n, err)
	}
	rows := 0
	if err := ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.LockoutRow}, func([]string, []byte) bool { rows++; return true })
	}); err != nil {
		t.Fatal(err)
	}
	if rows != 3 { // the key and two counters
		t.Fatalf("%d rows left", rows)
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "user0"}, p); !st.Locked {
		t.Fatal("sweep removed a lock")
	}
	if st := check(t, s, "acme", lockout.Attempt{Username: "late"}, p); st.Failures != 1 {
		t.Fatalf("sweep removed a live counter: %+v", st)
	}
}

func TestSweepsByItself(t *testing.T) {
	s, ts, clk := newStore(t, nil, lockout.Options{SweepEvery: 10})
	p := lockout.Policy{Window: time.Minute}
	for i := range 9 {
		fail(t, s, "acme", lockout.Attempt{Username: "n" + itoa(i)}, p)
	}
	clk.Advance(time.Minute)
	fail(t, s, "acme", lockout.Attempt{Username: "last"}, p)
	s.Wait()
	rows := 0
	if err := ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.LockoutRow, "u"}, func([]string, []byte) bool { rows++; return true })
	}); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("after the tenth failure %d counters are left, want 1", rows)
	}
}

func TestOnDiskReopen(t *testing.T) {
	dir := t.TempDir()
	ds, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, _, clk := newStore(t, ds, lockout.Options{})
	a := lockout.Attempt{Username: "alice", Addr: "192.0.2.1"}
	for range 3 {
		fail(t, s, "acme", a, small)
	}
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}
	ds, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	ts, err := tenant.New(ds, tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := lockout.New(ts, lockout.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	if st := check(t, s2, "acme", a, small); !st.Locked {
		t.Fatalf("the lock did not survive a restart: %+v", st)
	}
}

func TestPolicyValidate(t *testing.T) {
	if err := (lockout.Policy{}).Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	for _, p := range []lockout.Policy{
		{UserFailures: -1},
		{UserFailures: lockout.MaxUserFailures + 1},
		{AddrFailures: -1},
		{AddrFailures: lockout.MaxIPFailures + 1},
		{Window: time.Second},
		{Window: lockout.MaxWindow + 1},
		{BaseLock: time.Millisecond},
		{BaseLock: 25 * time.Hour, MaxLock: 25 * time.Hour},
		{BaseLock: time.Hour, MaxLock: time.Minute},
		{MaxLock: lockout.MaxLock + 1},
	} {
		if err := p.Validate(); !errors.Is(err, lockout.ErrInvalid) {
			t.Errorf("%+v: %v", p, err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// TestBeginCountsAttemptsUnderWay: a burst of attempts at one account
// gets as many through as it takes to lock it, however many are sent at
// once; the rest are refused as locked for a second, until those under
// way are counted.
func TestBeginCountsAttemptsUnderWay(t *testing.T) {
	s, _, clk := newStore(t, nil, lockout.Options{})
	a := lockout.Attempt{Username: "alice", Account: "u-alice", Addr: "198.51.100.1"}
	const burst = 50
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		releases []func()
		busy     []lockout.Status
	)
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, release, err := s.Begin("acme", a, small)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if release == nil {
				busy = append(busy, st)
				return
			}
			releases = append(releases, release)
		}()
	}
	wg.Wait()
	if len(releases) != small.UserFailures || s.InFlight() != 2*small.UserFailures {
		t.Fatalf("%d of %d let through (%d rows under way), want %d", len(releases), burst, s.InFlight(), small.UserFailures)
	}
	for _, st := range busy {
		if !st.Locked || st.By != lockout.ByUser || !st.Until.Equal(t0.Add(time.Second)) {
			t.Fatalf("refused attempt: %+v", st)
		}
	}
	// Another account at the same address is not held up.
	if _, release, err := s.Begin("acme", lockout.Attempt{Username: "bob", Account: "u-bob", Addr: a.Addr}, small); err != nil || release == nil {
		t.Fatalf("another account: %v", err)
	} else {
		release()
	}
	// The attempts fail and are released: the account is locked for real.
	for _, release := range releases {
		fail(t, s, "acme", a, small)
		release()
		release() // a second call does nothing
	}
	if n := s.InFlight(); n != 0 {
		t.Fatalf("%d still under way", n)
	}
	st, release, err := s.Begin("acme", a, small)
	if err != nil || release != nil || !st.Locked || !st.Until.Equal(t0.Add(time.Minute)) {
		t.Fatalf("after the burst failed: %+v %v", st, err)
	}
	clk.Advance(time.Minute)
	if _, release, err := s.Begin("acme", a, small); err != nil || release == nil {
		t.Fatalf("after the lock: %v", err)
	} else {
		release()
	}
}

// TestBeginAddress: attempts under way count against the address too,
// with the address's failures in its window.
func TestBeginAddress(t *testing.T) {
	s, _, clk := newStore(t, nil, lockout.Options{})
	addr := "2001:db8:1:2::7"
	for i := range small.AddrFailures - 2 {
		fail(t, s, "acme", lockout.Attempt{Username: "n" + itoa(i), Addr: addr}, small)
	}
	_, r1, err := s.Begin("acme", lockout.Attempt{Username: "x", Addr: "2001:db8:1:2::8"}, small)
	if err != nil || r1 == nil {
		t.Fatalf("first: %v", err)
	}
	_, r2, err := s.Begin("acme", lockout.Attempt{Username: "y", Addr: addr}, small)
	if err != nil || r2 == nil {
		t.Fatalf("second: %v", err)
	}
	st, r3, err := s.Begin("acme", lockout.Attempt{Username: "z", Addr: addr}, small)
	if err != nil || r3 != nil || st.By != lockout.ByAddr {
		t.Fatalf("third under way from the /64: %+v %v", st, err)
	}
	r1()
	r2()
	// Once the address's failures are out of their window, only those
	// under way count.
	clk.Advance(small.Window)
	for i := range small.AddrFailures - 1 {
		if _, r, err := s.Begin("acme", lockout.Attempt{Username: "w" + itoa(i), Addr: addr}, small); err != nil || r == nil {
			t.Fatalf("attempt %d after the window: %v", i, err)
		}
	}
	if _, _, err := s.Begin("", lockout.Attempt{Username: "x"}, small); !errors.Is(err, lockout.ErrInvalid) {
		t.Fatalf("no tenant: %v", err)
	}
}
