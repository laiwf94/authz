package approval

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Identical calls arriving at once open one request between them, and
// callers for many bindings at once never open more than the limits allow.
func TestBeginUnderConcurrency(t *testing.T) {
	for round := range 50 {
		s, _ := newStore()
		var (
			wg     sync.WaitGroup
			start  = make(chan struct{})
			opened atomic.Int32
			ids    sync.Map
		)
		for range 32 {
			wg.Go(func() {
				<-start
				r, out, err := s.Begin(bindN("alice", "same", 1+round%2))
				switch {
				case err != nil:
					t.Errorf("round %d: %v", round, err)
				case out == OutcomeOpened:
					opened.Add(1)
				case out != OutcomePending:
					t.Errorf("round %d: outcome %v", round, out)
				}
				ids.Store(r.ID, true)
			})
		}
		close(start)
		wg.Wait()
		n := 0
		ids.Range(func(any, any) bool { n++; return true })
		if opened.Load() != 1 || n != 1 || len(s.List()) != 1 {
			t.Fatalf("round %d: %d opened, %d distinct ids, %d listed", round, opened.Load(), n, len(s.List()))
		}
	}

	// newStore allows 8 open requests, 3 per agent.
	for round := range 50 {
		s, _ := newStore()
		var (
			wg      sync.WaitGroup
			start   = make(chan struct{})
			mu      sync.Mutex
			byAgent = map[string]int{}
		)
		for i := range 64 {
			agent := fmt.Sprint("agent", i%5)
			wg.Go(func() {
				<-start
				_, out, err := s.Begin(bind(agent, fmt.Sprint(i)))
				switch {
				case errors.Is(err, ErrTooMany):
				case err != nil || out != OutcomeOpened:
					t.Errorf("round %d: %v %v", round, out, err)
				default:
					mu.Lock()
					byAgent[agent]++
					mu.Unlock()
				}
			})
		}
		close(start)
		wg.Wait()
		total := 0
		for agent, n := range byAgent {
			if n > 3 {
				t.Errorf("round %d: %s opened %d requests, over its limit of 3", round, agent, n)
			}
			total += n
		}
		// Five agents at three each could open 15; the store stops at 8.
		if total != 8 || len(s.List()) != 8 {
			t.Fatalf("round %d: %d opened, %d listed, want the store's limit of 8", round, total, len(s.List()))
		}
	}
}

// decision is one DecideAs call in TestExpiryRacesDecisionsAndUse: the
// clock read just before it, what it asked and what came back.
type decision struct {
	by      string
	approve bool
	before  time.Time
	q       Request
	err     error
}

// Approvals, a denial, identical calls using the grant and waiters race on
// one request while the clock runs past the request's pending TTL and the
// grant's TTL. The clock only moves forward and the store reads it under
// its lock, so a call that succeeded must have started before the deadline
// it was held to. Whatever the interleaving: nothing is decided after the
// request lapsed, nothing is used after the grant lapsed or after a
// denial, the grant is used at most once, and once every deadline has
// passed the request is gone and the same call opens a new one.
func TestExpiryRacesDecisionsAndUse(t *testing.T) {
	const (
		pendingTTL = 2 * time.Second
		maxGrant   = 3 * time.Second
		tick       = 250 * time.Millisecond
		ticks      = 24 // 6s: past the pending TTL and the longest grant after it
		rounds     = 270
	)
	var kinds [4]int // used, approved but lapsed, denied, lapsed while pending
	for round := range rounds {
		c := &clock{t: time.Unix(1000, 0)}
		s := New(Config{PendingTTL: pendingTTL, MaxGrantTTL: maxGrant, MaxOpen: 8, MaxOpenByAgent: 8, Now: c.now})
		required := 1 + round%2
		deny := round%3 == 0
		b := bindN("alice", "deploy", required)
		r, _, err := s.Begin(b)
		if err != nil {
			t.Fatal(err)
		}
		pendingEnd := r.ExpiresAt
		// Start the race anywhere from the moment the request opened to
		// the moment it lapses.
		c.add(time.Duration(round%9) * tick)

		var (
			wg        sync.WaitGroup
			start     = make(chan struct{})
			stop      atomic.Bool
			mu        sync.Mutex
			decisions []decision
			consumed  []time.Time
			waits     []Outcome
		)
		yield := func(n int) {
			for range n {
				runtime.Gosched()
			}
		}
		wg.Go(func() {
			<-start
			for range ticks {
				yield(15)
				c.add(tick)
			}
			stop.Store(true)
		})
		decide := func(by string, approve bool) {
			<-start
			yield(rand.IntN(60))
			ttl := time.Duration(1+rand.IntN(3)) * time.Second
			before := c.now()
			q, err := s.DecideAs(r.ID, by, approve, ttl, "")
			mu.Lock()
			decisions = append(decisions, decision{by, approve, before, q, err})
			mu.Unlock()
		}
		wg.Go(func() { decide("carol", true) })
		wg.Go(func() { decide("dave", true) })
		if deny {
			wg.Go(func() { decide("erin", false) })
		}
		for range 3 {
			wg.Go(func() {
				<-start
				for !stop.Load() {
					before := c.now()
					if s.Consume(r.ID) {
						mu.Lock()
						consumed = append(consumed, before)
						mu.Unlock()
					}
					runtime.Gosched()
				}
			})
		}
		for range 2 {
			wg.Go(func() {
				<-start
				out := s.Wait(context.Background(), r.ID, 5*time.Millisecond)
				mu.Lock()
				waits = append(waits, out)
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()

		var (
			denied, approved bool
			grantEnd         time.Time
			votes            = map[string]bool{}
		)
		for _, d := range decisions {
			switch {
			case d.err == nil:
				if !d.before.Before(pendingEnd) {
					t.Errorf("round %d: %s decided at %v, after the request lapsed at %v", round, d.by, d.before, pendingEnd)
				}
				if votes[d.by] {
					t.Errorf("round %d: %s counted twice", round, d.by)
				}
				votes[d.by] = true
				switch {
				case !d.approve:
					denied = true
				case d.q.Status == Approved:
					approved, grantEnd = true, d.q.ExpiresAt
				case d.q.Status != Pending || required == 1:
					t.Errorf("round %d: %s's approval left %+v", round, d.by, d.q)
				}
			case errors.Is(d.err, ErrNotFound), errors.Is(d.err, ErrNotPending):
			default:
				t.Errorf("round %d: %s: %v", round, d.by, d.err)
			}
		}
		if denied && approved {
			t.Errorf("round %d: both a denial and the final approval were accepted", round)
		}
		switch {
		case len(consumed) > 1:
			t.Errorf("round %d: the grant was used %d times", round, len(consumed))
		case len(consumed) == 1 && (!approved || denied):
			t.Errorf("round %d: used without an approval (approved %v, denied %v)", round, approved, denied)
		case len(consumed) == 1 && !consumed[0].Before(grantEnd):
			t.Errorf("round %d: used at %v, after the grant lapsed at %v", round, consumed[0], grantEnd)
		}
		for _, out := range waits {
			if out == OutcomeProceed && !approved || out == OutcomeDenied && !denied {
				t.Errorf("round %d: a waiter was told %v (approved %v, denied %v)", round, out, approved, denied)
			}
		}

		// Every deadline has passed.
		if q, ok := s.Get(r.ID); ok || len(s.List()) != 0 || s.PendingCount() != 0 || s.Consume(r.ID) {
			t.Errorf("round %d: request outlived every deadline: %+v", round, q)
		}
		if _, err := s.DecideAs(r.ID, "frank", true, time.Second, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("round %d: decided a lapsed request: %v", round, err)
		}
		if again, out, err := s.Begin(b); err != nil || out != OutcomeOpened || again.ID == r.ID {
			t.Errorf("round %d: the same call after every deadline: %+v %v %v", round, again, out, err)
		}
		switch {
		case len(consumed) == 1:
			kinds[0]++
		case approved:
			kinds[1]++
		case denied:
			kinds[2]++
		default:
			kinds[3]++
		}
	}
	t.Logf("%d used, %d approved but lapsed, %d denied, %d lapsed while pending", kinds[0], kinds[1], kinds[2], kinds[3])
}

// Many agents open requests while administrators approve (some needing
// several approvals), deny and leave some half-approved, callers race in
// pairs to use each grant, and the log compacts underneath them. After a
// restart the store holds exactly what memory held: no grant used before
// the restart is usable after it, an unused grant is usable once, a denial
// stands and a half-approved request keeps its approvals.
func TestConcurrentLogRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.wal")
	c := &clock{t: time.Unix(1000, 0)}
	cfg := logConfig(c)
	cfg.MaxOpen, cfg.MaxOpenByAgent = 1024, 256
	s, err := Open(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	const workers, perWorker = 8, 48
	type want struct {
		status    Status
		approvals int
		used      bool
	}
	var (
		mu       sync.Mutex
		expected = map[string]want{}
		opened   = make(chan Request, workers*perWorker)
		granted  = make(chan string, workers*perWorker)
		usedBy   sync.Map // id -> *atomic.Int32
		openers  sync.WaitGroup
		deciders sync.WaitGroup
		callers  sync.WaitGroup
		stop     = make(chan struct{})
		ticker   sync.WaitGroup
	)
	// The clock moves while everything runs, 20s at most: well inside
	// every TTL, so nothing lapses.
	ticker.Go(func() {
		for range 2000 {
			select {
			case <-stop:
				return
			default:
				c.add(10 * time.Millisecond)
				runtime.Gosched()
			}
		}
	})
	for w := range workers {
		openers.Go(func() {
			for i := range perWorker {
				r, out, err := s.Begin(bindN(fmt.Sprint("agent", w), fmt.Sprint(i), 1+i%3))
				if err != nil || out != OutcomeOpened {
					t.Errorf("begin: %v %v", out, err)
					return
				}
				opened <- r
			}
		})
	}
	for range 4 {
		deciders.Go(func() {
			for r := range opened {
				var final Request
				var err error
				w := want{status: Pending}
				switch k := rand.IntN(4); {
				case k == 0: // left alone
				case k == 1: // denied, after an approval if it needs several
					if r.ApprovalsRequired > 1 {
						if _, err = s.DecideAs(r.ID, "carol", true, time.Minute, ""); err != nil {
							break
						}
						w.approvals = 1
					}
					final, err = s.DecideAs(r.ID, "dave", false, 0, "no")
					w.status = Denied
				case k == 2 && r.ApprovalsRequired > 1: // half approved
					final, err = s.DecideAs(r.ID, "carol", true, time.Minute, "")
					w.approvals = 1
				default: // approved by as many as it needs
					for i := range max(1, r.ApprovalsRequired) {
						if final, err = s.DecideAs(r.ID, fmt.Sprint("admin", i), true, time.Minute, ""); err != nil {
							break
						}
					}
					w.status, w.approvals = Approved, r.ApprovalsRequired
				}
				if err != nil || w.status != Pending && final.Status != w.status {
					t.Errorf("decide %s: %+v %v", r.ID, final, err)
					continue
				}
				mu.Lock()
				expected[r.ID] = w
				mu.Unlock()
				if w.status == Approved {
					granted <- r.ID
				}
			}
		})
	}
	// Two callers race for every other grant; the rest stay unused.
	n := 0
	var pairs sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			for id := range granted {
				mu.Lock()
				n++
				use := n%2 == 0
				mu.Unlock()
				if !use {
					continue
				}
				var won atomic.Int32
				usedBy.Store(id, &won)
				for range 2 {
					pairs.Go(func() {
						if s.Consume(id) {
							won.Add(1)
						}
					})
				}
			}
		})
	}
	openers.Wait()
	close(opened)
	deciders.Wait()
	close(granted)
	callers.Wait()
	pairs.Wait()
	close(stop)
	ticker.Wait()

	usedBy.Range(func(k, v any) bool {
		id := k.(string)
		if got := v.(*atomic.Int32).Load(); got != 1 {
			t.Errorf("grant %s used %d times by two racing callers", id, got)
		}
		w := expected[id]
		w.used = true
		expected[id] = w
		return true
	})
	before := s.List()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := openLog(t, path, c)
	after := s2.List()
	if len(after) != len(before) {
		t.Fatalf("%d requests after the restart, %d before", len(after), len(before))
	}
	for i := range before {
		b, a := before[i], after[i]
		if a.ID != b.ID || a.Status != b.Status || !a.ExpiresAt.Equal(b.ExpiresAt) || len(a.Approvals) != len(b.Approvals) {
			t.Fatalf("request %d after the restart:\n %+v\nbefore:\n %+v", i, a, b)
		}
	}
	counts := map[string]int{}
	for id, w := range expected {
		got, ok := s2.Get(id)
		switch {
		case w.used:
			counts["used"]++
			if ok || s2.Consume(id) {
				t.Errorf("%s was used before the restart and is back: %+v", id, got)
			}
		case !ok:
			t.Errorf("%s (%v) is missing after the restart", id, w.status)
		case got.Status != w.status || len(got.Approvals) != w.approvals:
			t.Errorf("%s after the restart: %+v, want %v with %d approvals", id, got, w.status, w.approvals)
		case w.status == Approved:
			counts["unused"]++
			if !s2.Consume(id) || s2.Consume(id) {
				t.Errorf("an unused grant %s must be usable exactly once after the restart", id)
			}
		case w.status == Denied:
			counts["denied"]++
			if _, err := s2.DecideAs(id, "admin0", true, time.Minute, ""); !errors.Is(err, ErrNotPending) {
				t.Errorf("approved %s after its denial: %v", id, err)
			}
		case w.approvals == 1:
			counts["half"]++
			if !slices.ContainsFunc(got.Approvals, func(v Vote) bool { return v.By == "carol" }) {
				t.Errorf("%s lost carol's approval: %+v", id, got)
			}
			if _, err := s2.DecideAs(id, "carol", true, time.Minute, ""); !errors.Is(err, ErrAlreadyApproved) {
				t.Errorf("carol approved %s again after the restart: %v", id, err)
			}
		default:
			counts["pending"]++
		}
	}
	if len(expected) != workers*perWorker {
		t.Fatalf("%d requests decided, want %d", len(expected), workers*perWorker)
	}
	for _, k := range []string{"used", "unused", "denied", "half", "pending"} {
		if counts[k] == 0 {
			t.Errorf("no %s requests: %v", k, counts)
		}
	}
	t.Logf("%v", counts)
}
