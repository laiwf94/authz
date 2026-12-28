package password_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/password"
)

// wallClock is a settable wall clock for Pace.
type wallClock struct {
	mu  sync.Mutex
	now time.Time
}

func (w *wallClock) Now() time.Time         { w.mu.Lock(); defer w.mu.Unlock(); return w.now }
func (w *wallClock) Add(d time.Duration)    { w.mu.Lock(); w.now = w.now.Add(d); w.mu.Unlock() }
func newWall(e env) *wallClock              { w := &wallClock{now: t0}; password.SetWall(e.s, w.Now); return w }
func ms(n float64) time.Duration            { return time.Duration(n * float64(time.Millisecond)) }
func paceOf(mean, dev time.Duration) string { return (mean + 4*dev).String() }

// TestPaceKinds: every algorithm and cost is a kind of its own, and a
// hash New makes is the kind Decoy times.
func TestPaceKinds(t *testing.T) {
	bc10, _ := bcrypt.GenerateFromPassword([]byte(horse), 10)
	bc11, _ := bcrypt.GenerateFromPassword([]byte(horse), 11)
	cur, err := password.New(horse, cheap, randReader{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := password.New(horse, password.Params{Time: cheap.Time + 1, MemoryKiB: cheap.MemoryKiB, Threads: cheap.Threads}, randReader{})
	if err != nil {
		t.Fatal(err)
	}
	encoded := []string{
		cur, other, string(bc10), string(bc11),
		"$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA",
		"$scrypt$ln=10,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ",
		"pbkdf2_sha256$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=",
		"pbkdf2_sha1$1000$djsalt1234$2YvLtHnnueLyEUJlr7Ke+9C5O38=",
		"$pbkdf2-sha512$1000$AAECAwQFBgcICQoLDA0ODw$A6AmFIti7CKlYdoPiV9jf1d9llp37o27Wms8Zx8fwMJGCOigJzAthOW3Pg.XF5PnNiYnsQsIz1N5NtynrEm78w",
	}
	seen := map[string]string{}
	for _, enc := range encoded {
		h, err := password.Parse(enc, password.DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
		k := password.KindOf(h)
		if prev, ok := seen[k]; ok {
			t.Errorf("%s and %s are both kind %q", prev, enc, k)
		}
		seen[k] = enc
	}
	h, _ := password.Parse(cur, password.DefaultLimits)
	if password.KindOf(h) != password.CurrentKind(cheap) {
		t.Errorf("a new hash is %q, the decoy times %q", password.KindOf(h), password.CurrentKind(cheap))
	}
}

type randReader struct{}

func (randReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i)
	}
	return len(p), nil
}

// TestPaceSmoothing: each kind is smoothed as RFC 6298 smooths round
// trips, the pace is the slowest kind, and it is capped.
func TestPaceSmoothing(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	newWall(e)
	if p := e.s.Pace("acme"); p != 0 {
		t.Fatalf("nothing timed: %s", p)
	}
	// First sample: mean 40ms, deviation 20ms.
	password.Observe(e.s, "acme", "a", ms(40))
	if p, want := e.s.Pace("acme"), paceOf(ms(40), ms(20)); p.String() != want {
		t.Fatalf("after one: %s, want %s", p, want)
	}
	// Second, 48ms: deviation 20 + (8-20)/4 = 17, mean 40 + 8/8 = 41.
	password.Observe(e.s, "acme", "a", ms(48))
	if p, want := e.s.Pace("acme"), paceOf(ms(41), ms(17)); p.String() != want {
		t.Fatalf("after two: %s, want %s", p, want)
	}
	// A spike moves it an eighth of the way, not all of it.
	password.Observe(e.s, "acme", "a", ms(441))
	// Deviation 17 + (400-17)/4 = 112.75, mean 41 + 400/8 = 91.
	if p := e.s.Pace("acme"); p != ms(91+4*112.75) {
		t.Fatalf("after a spike: %s", p)
	}
	for range 200 {
		password.Observe(e.s, "acme", "a", ms(40))
	}
	if p := e.s.Pace("acme"); p < ms(40) || p > ms(41) {
		t.Fatalf("settled at 40ms: %s", p)
	}
	// A slower kind sets the pace; the other tenant is untouched.
	for range 200 {
		password.Observe(e.s, "acme", "b", ms(100))
	}
	if p := e.s.Pace("acme"); p < ms(100) || p > ms(101) {
		t.Fatalf("slowest kind 100ms: %s", p)
	}
	if p := e.s.Pace("globex"); p != 0 {
		t.Fatalf("another tenant: %s", p)
	}
	password.Observe(e.s, "acme", "slow", time.Minute)
	if p := e.s.Pace("acme"); p != password.MaxPace {
		t.Fatalf("capped: %s", p)
	}
}

// TestPaceMemory: a kind not checked for PaceMemory stops counting, and a
// tenant forgets the least recently checked kind past its limit.
func TestPaceMemory(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	w := newWall(e)
	password.Observe(e.s, "acme", "slow", ms(200))
	w.Add(time.Hour)
	password.Observe(e.s, "acme", "fast", ms(10))
	if p := e.s.Pace("acme"); p.String() != paceOf(ms(200), ms(100)) {
		t.Fatalf("both kinds: %s", p)
	}
	w.Add(password.PaceMemory - time.Hour)
	if p := e.s.Pace("acme"); p.String() != paceOf(ms(10), ms(5)) {
		t.Fatalf("the slow kind is a day old: %s", p)
	}
	// Checking it again brings it back.
	password.Observe(e.s, "acme", "slow", ms(200))
	if p := e.s.Pace("acme"); p.String() != paceOf(ms(200), ms(100)) {
		t.Fatalf("checked again: %s", p)
	}
	// Fill the tenant: the fast kind, checked longest ago, goes first,
	// then the slow one.
	for i := range password.MaxPaceKinds - 1 {
		w.Add(time.Second)
		password.Observe(e.s, "acme", fmt.Sprintf("k%d", i), ms(1))
	}
	if p := e.s.Pace("acme"); p.String() != paceOf(ms(200), ms(100)) {
		t.Fatalf("full: %s", p)
	}
	password.Observe(e.s, "acme", "one-more", ms(1))
	if p := e.s.Pace("acme"); p.String() != paceOf(ms(1), ms(0.5)) {
		t.Fatalf("past the limit, the oldest kind is forgotten: %s", p)
	}
}

// TestWait: a refusal waits out the pace from its start, not again on top
// of the time it already took, and gives up with its context.
func TestWait(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	start := time.Now()
	if err := e.s.Wait(ctx, "acme", start); err != nil || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("nothing timed: %v after %s", err, time.Since(start))
	}
	password.Observe(e.s, "acme", "k", ms(20)) // pace 60ms
	start = time.Now()
	if err := e.s.Wait(ctx, "acme", start); err != nil || time.Since(start) < ms(60) {
		t.Fatalf("waited %s, %v", time.Since(start), err)
	}
	start = time.Now()
	if err := e.s.Wait(ctx, "acme", start.Add(-time.Second)); err != nil || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("a refusal already slower than the pace waited %s, %v", time.Since(start), err)
	}
	password.Observe(e.s, "acme", "slow", time.Hour)
	c, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := e.s.Wait(c, "acme", time.Now()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled: %v", err)
	}
}

// TestPaceTimesChecks: Verify and Decoy time the hashes they check, under
// their own kinds, and an imported hash's kind sets the pace of a tenant
// once a wrong password has been checked against it.
func TestPaceTimesChecks(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	if err := e.s.Decoy(ctx, "acme", horse); err != nil {
		t.Fatal(err)
	}
	decoy := e.s.Pace("acme")
	if decoy <= 0 {
		t.Fatal("the decoy was not timed")
	}
	enc, err := bcrypt.GenerateFromPassword([]byte(horse), 12)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Import("acme", "bob", string(enc)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := e.s.Verify(ctx, "acme", "bob", "wrong"); !errors.Is(err, password.ErrMismatch) {
		t.Fatal(err)
	}
	took := time.Since(start)
	if p := e.s.Pace("acme"); p < took/2 || p <= decoy {
		t.Fatalf("bcrypt cost 12 took %s; pace %s (decoy alone %s)", took, p, decoy)
	}
	if p := e.s.Pace("globex"); p != 0 {
		t.Fatalf("another tenant: %s", p)
	}
}
