package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func bindN(agent, args string, n int) Binding {
	b := bind(agent, args)
	b.Required = n
	return b
}

// A request needing two approvals waits for two different administrators;
// the grant lasts as long as the shorter TTL they gave, and is used once.
func TestTwoPersonApproval(t *testing.T) {
	s, c := newStore()
	r, out, err := s.Begin(bindN("alice", "deploy", 2))
	if err != nil || out != OutcomeOpened || r.ApprovalsRequired != 2 {
		t.Fatalf("begin: %+v %v %v", r, out, err)
	}
	if _, err := s.DecideAs(r.ID, "", true, time.Minute, ""); !errors.Is(err, ErrUnnamed) {
		t.Fatalf("an unnamed approval counted: %v", err)
	}
	first, err := s.DecideAs(r.ID, "carol", true, 8*time.Minute, "looks right")
	if err != nil || first.Status != Pending || len(first.Approvals) != 1 || !first.DecidedAt.IsZero() {
		t.Fatalf("first approval: %+v %v", first, err)
	}
	if v := first.Approvals[0]; v.By != "carol" || v.TTLSeconds != 480 || v.Note != "looks right" || !v.At.Equal(c.now()) {
		t.Fatalf("vote: %+v", v)
	}
	if _, out, _ := s.Begin(bindN("alice", "deploy", 2)); out != OutcomePending {
		t.Fatalf("one of two approvals let the call run: %v", out)
	}
	if s.Consume(r.ID) {
		t.Fatal("consumed a half-approved request")
	}
	if _, err := s.DecideAs(r.ID, "carol", true, time.Minute, ""); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("carol approved twice: %v", err)
	}
	// A wait in progress is not woken by the first approval.
	if s.Wait(context.Background(), r.ID, 5*time.Millisecond) != OutcomePending {
		t.Fatal("waiter woke on a partial approval")
	}
	c.add(30 * time.Second)
	done, err := s.DecideAs(r.ID, "dave", true, 0, "ok")
	if err != nil || done.Status != Approved || len(done.Approvals) != 2 || done.DecidedBy != "dave" {
		t.Fatalf("second approval: %+v %v", done, err)
	}
	// dave gave 0, which the store raises to its one-second floor.
	if got := done.ExpiresAt.Sub(done.DecidedAt); got != time.Second {
		t.Fatalf("grant lasts %v, want the shortest TTL given", got)
	}
	// The earlier snapshot did not change underneath its holder.
	if len(first.Approvals) != 1 {
		t.Fatal("a snapshot changed")
	}
	if _, err := s.DecideAs(r.ID, "erin", false, 0, ""); !errors.Is(err, ErrNotPending) {
		t.Fatalf("decided after the quorum: %v", err)
	}
	if !s.Consume(r.ID) || s.Consume(r.ID) {
		t.Fatal("Consume must succeed exactly once")
	}

	// The grant TTL is the shortest any approver gave, from the last
	// approval.
	r2, _, _ := s.Begin(bindN("alice", "ttl", 3))
	for i, ttl := range []time.Duration{9 * time.Minute, 2 * time.Minute, time.Hour} {
		c.add(time.Second)
		if _, err := s.DecideAs(r2.ID, fmt.Sprint("a", i), true, ttl, ""); err != nil {
			t.Fatal(err)
		}
	}
	g, _ := s.Get(r2.ID)
	if g.Status != Approved || g.ExpiresAt.Sub(g.DecidedAt) != 2*time.Minute {
		t.Fatalf("grant: %s for %v", g.Status, g.ExpiresAt.Sub(g.DecidedAt))
	}
	if g.Approvals[2].TTLSeconds != 600 {
		t.Fatalf("a TTL above the cap was recorded as %d s", g.Approvals[2].TTLSeconds)
	}

	// One approval is the old behaviour: no votes are recorded.
	one, _, _ := s.Begin(bindN("bob", "one", 1))
	d, err := s.DecideAs(one.ID, "carol", true, time.Minute, "")
	if err != nil || d.Status != Approved || d.ApprovalsRequired != 0 || d.Approvals != nil {
		t.Fatalf("single approval: %+v %v", d, err)
	}
	if _, _, err := s.Begin(bindN("bob", "many", MaxRequired+1)); err == nil {
		t.Fatal("opened a request needing more than MaxRequired approvals")
	}
	if _, _, err := s.Begin(bindN("bob", "neg", -1)); err == nil {
		t.Fatal("opened a request needing a negative number of approvals")
	}
}

// A denial before the last approval denies the request, whoever gives it;
// later approvals do not revive it.
func TestDenyWinsOverPartialApprovals(t *testing.T) {
	s, _ := newStore()
	r, _, _ := s.Begin(bindN("alice", "x", 3))
	for _, by := range []string{"carol", "dave"} {
		if _, err := s.DecideAs(r.ID, by, true, time.Minute, ""); err != nil {
			t.Fatal(err)
		}
	}
	waited := make(chan Outcome)
	go func() { waited <- s.Wait(context.Background(), r.ID, 5*time.Second) }()
	// carol approved, and then changed her mind.
	d, err := s.DecideAs(r.ID, "carol", false, 0, "wrong branch")
	if err != nil || d.Status != Denied || d.DecidedBy != "carol" || len(d.Approvals) != 2 {
		t.Fatalf("deny: %+v %v", d, err)
	}
	if got := <-waited; got != OutcomeDenied {
		t.Fatalf("waiter saw %v", got)
	}
	if _, err := s.DecideAs(r.ID, "erin", true, time.Minute, ""); !errors.Is(err, ErrNotPending) {
		t.Fatalf("approved after a denial: %v", err)
	}
	if _, out, _ := s.Begin(bindN("alice", "x", 3)); out != OutcomeDenied {
		t.Fatalf("denial not remembered: %v", out)
	}
	if s.Consume(r.ID) {
		t.Fatal("consumed a denied request")
	}
}

// Partial approvals survive a restart, and a log record that breaks the
// rules of several approvals is refused.
func TestQuorumSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.wal")
	c := &clock{t: time.Unix(1000, 0)}
	s := openLog(t, path, c)
	r, _, _ := s.Begin(bindN("alice", "deploy", 2))
	if _, err := s.DecideAs(r.ID, "carol", true, 5*time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := openLog(t, path, c)
	got, ok := s2.Get(r.ID)
	if !ok || got.Status != Pending || got.ApprovalsRequired != 2 || len(got.Approvals) != 1 || got.Approvals[0].By != "carol" {
		t.Fatalf("after restart: %+v %v", got, ok)
	}
	if _, err := s2.DecideAs(r.ID, "carol", true, time.Minute, ""); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("carol's approval was forgotten: %v", err)
	}
	waited := make(chan Outcome)
	go func() { waited <- s2.Wait(context.Background(), r.ID, 5*time.Second) }()
	if d, err := s2.DecideAs(r.ID, "dave", true, time.Minute, ""); err != nil || d.Status != Approved {
		t.Fatalf("second approval after restart: %+v %v", d, err)
	}
	if got := <-waited; got != OutcomeProceed || !s2.Consume(r.ID) {
		t.Fatalf("waiter after restart: %v", got)
	}
}

func TestValidVotes(t *testing.T) {
	at := time.Unix(1000, 0)
	v := func(by string) Vote { return Vote{By: by, At: at, TTLSeconds: 60} }
	for _, tc := range []struct {
		name string
		q    Request
		ok   bool
	}{
		{"one approval", Request{Status: Approved}, true},
		{"votes on a single approval", Request{Status: Approved, Approvals: []Vote{v("a")}}, false},
		{"required of one", Request{Status: Pending, ApprovalsRequired: 1}, false},
		{"too many required", Request{Status: Pending, ApprovalsRequired: MaxRequired + 1}, false},
		{"pending, partly approved", Request{Status: Pending, ApprovalsRequired: 2, Approvals: []Vote{v("a")}}, true},
		{"pending with the quorum", Request{Status: Pending, ApprovalsRequired: 2, Approvals: []Vote{v("a"), v("b")}}, false},
		{"approved with the quorum", Request{Status: Approved, ApprovalsRequired: 2, Approvals: []Vote{v("a"), v("b")}}, true},
		{"approved short of it", Request{Status: Approved, ApprovalsRequired: 2, Approvals: []Vote{v("a")}}, false},
		{"denied, partly approved", Request{Status: Denied, ApprovalsRequired: 3, Approvals: []Vote{v("a"), v("b")}}, true},
		{"one approver twice", Request{Status: Pending, ApprovalsRequired: 3, Approvals: []Vote{v("a"), v("a")}}, false},
		{"unnamed approver", Request{Status: Pending, ApprovalsRequired: 3, Approvals: []Vote{v("")}}, false},
		{"no ttl", Request{Status: Pending, ApprovalsRequired: 3, Approvals: []Vote{{By: "a", At: at}}}, false},
	} {
		q := tc.q
		q.ID = "apr_x"
		if err := validRecord(record{Op: opPut, Request: &q}); (err == nil) != tc.ok {
			t.Errorf("%s: valid = %v, want %v", tc.name, err == nil, tc.ok)
		}
	}
	// What the store writes round-trips through its own check.
	raw, _ := json.Marshal(Request{ID: "apr_x", Status: Pending, ApprovalsRequired: 2, Approvals: []Vote{v("a")}})
	var back Request
	if err := json.Unmarshal(raw, &back); err != nil || validRecord(record{Op: opPut, Request: &back}) != nil {
		t.Fatalf("round trip: %s %v", raw, err)
	}
}

// Approvers, a denier and the call itself race on one request, many times
// over. Whatever the interleaving: an accepted denial is never followed by
// an approval or a call, an approval is never counted twice, the request
// is approved only with exactly the approvals it needs, and the grant is
// used at most once.
func TestQuorumUnderConcurrency(t *testing.T) {
	const need, approvers, rounds = 3, 5, 300
	for round := range rounds {
		s, _ := newStore()
		r, _, _ := s.Begin(bindN("alice", fmt.Sprint(round), need))
		deny := round%2 == 0
		var (
			start                   = make(chan struct{})
			wg                      sync.WaitGroup
			accepted, final, denied atomic.Int32
			proceeded               atomic.Int32
			mu                      sync.Mutex
			votes                   = map[string]int{}
		)
		decide := func(by string, approve bool) {
			<-start
			// Each approver tries twice: the second must never count.
			for range 2 {
				q, err := s.DecideAs(r.ID, by, approve, time.Minute, "")
				switch {
				case err == nil && !approve:
					denied.Add(1)
				case err == nil:
					accepted.Add(1)
					mu.Lock()
					votes[by]++
					mu.Unlock()
					if q.Status == Approved {
						final.Add(1)
						if denied.Load() != 0 {
							t.Errorf("round %d: approved after a denial was accepted", round)
						}
					}
				case errors.Is(err, ErrAlreadyApproved), errors.Is(err, ErrNotPending), errors.Is(err, ErrNotFound):
					// Counted already, decided already, or used up.
				default:
					t.Errorf("round %d: %s: %v", round, by, err)
				}
			}
		}
		for i := range approvers {
			wg.Go(func() { decide(fmt.Sprint("approver", i), true) })
		}
		if deny {
			wg.Go(func() { decide("approver0", false) })
		}
		for range 4 {
			wg.Go(func() {
				<-start
				if s.Wait(context.Background(), r.ID, 5*time.Second) == OutcomeProceed && s.Consume(r.ID) {
					proceeded.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()

		for by, n := range votes {
			if n != 1 {
				t.Errorf("round %d: %s counted %d times", round, by, n)
			}
		}
		got, ok := s.Get(r.ID)
		switch {
		case denied.Load() > 1:
			t.Errorf("round %d: %d denials accepted", round, denied.Load())
		case denied.Load() == 1:
			if final.Load() != 0 || proceeded.Load() != 0 || !ok || got.Status != Denied ||
				int(accepted.Load()) != len(got.Approvals) || len(got.Approvals) >= need {
				t.Errorf("round %d: denied request ended %+v (ok %v), %d accepted, %d final, %d calls",
					round, got, ok, accepted.Load(), final.Load(), proceeded.Load())
			}
		default:
			// Approved (a denial that came too late was refused); the
			// one call that ran used the grant up.
			if accepted.Load() != need || final.Load() != 1 || proceeded.Load() != 1 || ok {
				t.Errorf("round %d: %d accepted, %d final, %d calls, still listed %v",
					round, accepted.Load(), final.Load(), proceeded.Load(), ok)
			}
		}
	}
}
