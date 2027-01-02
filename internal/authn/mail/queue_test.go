package mail_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// transport records deliveries and fails them as told.
type transport struct {
	mu   sync.Mutex
	sent []delivery
	fail func(n int, to string) error // n counts attempts from 1
	n    int
	hook func()
}

type delivery struct {
	from, to string
	raw      []byte
}

func (tr *transport) Deliver(ctx context.Context, from, to string, raw []byte) error {
	tr.mu.Lock()
	tr.n++
	n, fail, hook := tr.n, tr.fail, tr.hook
	tr.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail != nil {
		if err := fail(n, to); err != nil {
			return err
		}
	}
	tr.mu.Lock()
	tr.sent = append(tr.sent, delivery{from, to, raw})
	tr.mu.Unlock()
	return nil
}

func (tr *transport) delivered() []delivery {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return append([]delivery(nil), tr.sent...)
}

func newTenants(t *testing.T, m storage.MVCC, ids ...string) *tenant.Store {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	return ts
}

type outcomes struct {
	mu  sync.Mutex
	got []mail.Outcome
}

func (o *outcomes) add(x mail.Outcome) { o.mu.Lock(); o.got = append(o.got, x); o.mu.Unlock() }
func (o *outcomes) results() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for _, x := range o.got {
		out = append(out, fmt.Sprintf("%s/%s/%d", x.Tenant, x.Result, x.Attempts))
	}
	return out
}

func pending(t *testing.T, q *mail.Queue, tid string) int {
	t.Helper()
	n, err := q.Pending(tid)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestQueueDelivers: a queued message is signed and kept in its tenant's
// rows until a pass delivers it, and survives a restart in between.
func TestQueueDelivers(t *testing.T) {
	m := memstore.New()
	ts := newTenants(t, m, tenant.Default, "acme")
	clk := clock.NewFake(t0)
	tr := &transport{}
	var obs outcomes
	d := &mail.DKIM{Domain: "example.com", Selector: "s1", Key: rfcEd25519(t)}
	q, err := mail.NewQueue(ts, tr, mail.QueueOptions{Clock: clk, DKIM: d, Observe: obs.add})
	if err != nil {
		t.Fatal(err)
	}
	m1 := msg()
	m2 := msg()
	m2.Tenant, m2.To = "", "bob@example.org"
	for _, x := range []mail.Message{m1, m2} {
		if err := q.Send(context.Background(), x); err != nil {
			t.Fatal(err)
		}
	}
	if pending(t, q, "acme") != 1 || pending(t, q, tenant.Default) != 1 || len(tr.delivered()) != 0 {
		t.Fatal("not queued")
	}
	// The row sits in the tenant's directory space, under the queue row.
	var rows int
	if err := ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.MailQueueRow}, func(parts []string, v []byte) bool {
			rows++
			if len(parts) != 2 || !bytes.Contains(v, []byte(`"to":"zoe@example.org"`)) {
				t.Errorf("row %v %s", parts, v)
			}
			return true
		})
	}); err != nil || rows != 1 {
		t.Fatalf("rows %d %v", rows, err)
	}
	// A new queue on the same store, as after a restart, delivers them.
	q2, err := mail.NewQueue(newTenants(t, m), tr, mail.QueueOptions{Clock: clk, Observe: obs.add})
	if err != nil {
		t.Fatal(err)
	}
	next, err := q2.Flush(context.Background())
	if err != nil || !next.IsZero() {
		t.Fatalf("flush: %v %v", next, err)
	}
	got := tr.delivered()
	if len(got) != 2 || pending(t, q, "acme") != 0 || pending(t, q, tenant.Default) != 0 {
		t.Fatalf("delivered %d", len(got))
	}
	tos := map[string]bool{}
	for _, g := range got {
		tos[g.to] = true
		if g.from != "no-reply@example.com" {
			t.Errorf("from %q", g.from)
		}
		if err := mail.VerifyDKIM(g.raw, rfcEd25519(t).Public()); err != nil {
			t.Errorf("dkim: %v", err)
		}
	}
	if !tos["zoe@example.org"] || !tos["bob@example.org"] {
		t.Fatalf("to %v", tos)
	}
	if r := obs.results(); len(r) != 2 || r[0] != "acme/delivered/1" || r[1] != "default/delivered/1" {
		t.Fatalf("outcomes %v", r)
	}
}

// TestQueueRetries: a failed delivery is tried again after 1, 2, 4...
// minutes, up to the cap, and dropped at MaxAge; a 5xx refusal drops it
// at once.
func TestQueueRetries(t *testing.T) {
	ts := newTenants(t, memstore.New(), tenant.Default, "acme")
	clk := clock.NewFake(t0)
	down := errors.New("connection refused")
	tr := &transport{fail: func(n int, to string) error {
		if to == "rejected@example.org" {
			return fmt.Errorf("%w: 550 no such user", mail.ErrRejected)
		}
		return down
	}}
	var obs outcomes
	var logged bytes.Buffer
	q, err := mail.NewQueue(ts, tr, mail.QueueOptions{Clock: clk, Observe: obs.add, Log: slog.New(slog.NewTextHandler(&logged, nil)), Retry: time.Minute,
		MaxRetry: 4 * time.Minute, MaxAge: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	rejected := msg()
	rejected.To, rejected.Tenant = "rejected@example.org", tenant.Default
	for _, x := range []mail.Message{msg(), rejected} {
		if err := q.Send(context.Background(), x); err != nil {
			t.Fatal(err)
		}
	}
	next, err := q.Flush(context.Background())
	if err != nil || !next.Equal(t0.Add(time.Minute)) {
		t.Fatalf("first pass: %v %v", next, err)
	}
	if pending(t, q, "acme") != 1 || pending(t, q, tenant.Default) != 0 {
		t.Fatal("the rejected message is kept")
	}
	// Not due yet: nothing is tried.
	clk.Advance(30 * time.Second)
	if next, err := q.Flush(context.Background()); err != nil || !next.Equal(t0.Add(time.Minute)) || tr.n != 2 {
		t.Fatalf("early pass: %v %v %d", next, err, tr.n)
	}
	// Due at 1m, then 1+2=3m, 3+4=7m, then capped at 4m but no later
	// than MaxAge: 10m, where it expires.
	for _, at := range []time.Duration{time.Minute, 3 * time.Minute, 7 * time.Minute, 10 * time.Minute} {
		clk.Set(t0.Add(at))
		if _, err := q.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if pending(t, q, "acme") != 0 {
		t.Fatal("expired message kept")
	}
	want := []string{"acme/retry/1", "default/rejected/1", "acme/retry/2", "acme/retry/3", "acme/retry/4", "acme/expired/5"}
	if got := obs.results(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("outcomes %v, want %v", got, want)
	}
	if n := bytes.Count(logged.Bytes(), []byte("mail not delivered")); n != 6 || !bytes.Contains(logged.Bytes(), []byte("result=expired")) {
		t.Fatalf("logged %d:\n%s", n, logged.String())
	}
	// The last error is kept with the message while it waits.
	if err := q.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := false
	if err := ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.MailQueueRow}, func(_ []string, v []byte) bool {
			found = bytes.Contains(v, []byte(`"last_error":"connection refused"`)) && bytes.Contains(v, []byte(`"attempts":1`))
			return true
		})
	}); err != nil || !found {
		t.Fatalf("last error not kept: %v", err)
	}
	// Once the server is back, the next pass delivers it.
	tr.mu.Lock()
	tr.fail = nil
	tr.mu.Unlock()
	clk.Advance(time.Minute)
	if next, err := q.Flush(context.Background()); err != nil || !next.IsZero() || len(tr.delivered()) != 1 {
		t.Fatalf("recovered: %v %v %d", next, err, len(tr.delivered()))
	}
}

// TestQueueRun: Run delivers at once when a message is queued, retries on
// its timer, and stops with its context, leaving an interrupted delivery
// queued.
func TestQueueRun(t *testing.T) {
	ts := newTenants(t, memstore.New(), "acme")
	clk := clock.NewFake(t0)
	attempts := make(chan int, 10)
	tr := &transport{}
	tr.fail = func(n int, _ string) error {
		attempts <- n
		if n == 1 {
			return errors.New("try later")
		}
		return nil
	}
	q, err := mail.NewQueue(ts, tr, mail.QueueOptions{Clock: clk, Retry: time.Minute, Poll: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	if err := q.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	wait := func(want int) {
		t.Helper()
		select {
		case n := <-attempts:
			if n != want {
				t.Fatalf("attempt %d, want %d", n, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d never came", want)
		}
	}
	wait(1)
	// The retry timer is set for a minute on: moving the clock fires it.
	if err := clk.BlockUntil(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); len(tr.delivered()) == 0 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		clk.Advance(time.Minute)
		select {
		case n := <-attempts:
			if n != 2 {
				t.Fatalf("attempt %d", n)
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
	if len(tr.delivered()) != 1 {
		t.Fatal("retry not delivered")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}

	// A delivery cut short by stopping stays queued, untouched.
	ctx, cancel = context.WithCancel(context.Background())
	blocked := &transport{}
	blocked.fail = func(int, string) error { cancel(); return context.Canceled }
	q2, err := mail.NewQueue(ts, blocked, mail.QueueOptions{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	if err := q2.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	q2.Run(ctx)
	if pending(t, q2, "acme") != 1 {
		t.Fatal("interrupted message dropped")
	}
	if _, err := q2.Flush(ctx); err != nil {
		t.Fatalf("flush after stop: %v", err)
	}
}

func TestQueueRefusals(t *testing.T) {
	ts := newTenants(t, memstore.New(), "acme")
	tr := &transport{}
	if _, err := mail.NewQueue(nil, tr, mail.QueueOptions{}); err == nil {
		t.Fatal("no store")
	}
	if _, err := mail.NewQueue(ts, nil, mail.QueueOptions{}); err == nil {
		t.Fatal("no transport")
	}
	if _, err := mail.NewQueue(ts, tr, mail.QueueOptions{DKIM: &mail.DKIM{Domain: "example.com"}}); !errors.Is(err, mail.ErrDKIM) {
		t.Fatalf("bad dkim: %v", err)
	}
	q, err := mail.NewQueue(ts, tr, mail.QueueOptions{Retry: time.Hour, MaxRetry: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := q.Send(ctx, msg()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	bad := msg()
	bad.Tenant = "Not A Tenant!"
	if err := q.Send(context.Background(), bad); !errors.Is(err, mail.ErrInvalid) {
		t.Fatalf("bad tenant: %v", err)
	}
	bad = msg()
	bad.Subject = "a\nb"
	if err := q.Send(context.Background(), bad); !errors.Is(err, mail.ErrInvalid) {
		t.Fatalf("bad message: %v", err)
	}
	unknown := msg()
	unknown.Tenant = "nobody"
	if err := q.Send(context.Background(), unknown); err == nil {
		t.Fatal("unknown tenant")
	}
	if n := pending(t, q, "acme"); n != 0 {
		t.Fatalf("%d queued", n)
	}
	noRandom, err := mail.NewQueue(ts, tr, mail.QueueOptions{Random: bytes.NewReader(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if err := noRandom.Send(context.Background(), msg()); err == nil {
		t.Fatal("no randomness")
	}
	// A disabled tenant's mail waits; an unreadable row is reported and
	// skipped while the others are delivered.
	if err := q.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte("{"), directory.MailQueueRow, "0000000000000000", "junk")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.UpdateTenant("acme", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Flush(context.Background()); err != nil || len(tr.delivered()) != 0 {
		t.Fatalf("disabled: %v %d", err, len(tr.delivered()))
	}
	if _, err := ts.UpdateTenant("acme", func(tn *tenant.Tenant) error { tn.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Flush(context.Background()); err == nil || len(tr.delivered()) != 1 {
		t.Fatalf("junk: %v %d", err, len(tr.delivered()))
	}
}

// TestQueueConcurrentSends: sends from many requests at once are each
// queued and delivered exactly once.
func TestQueueConcurrentSends(t *testing.T) {
	ts := newTenants(t, memstore.New(), "acme")
	tr := &transport{}
	q, err := mail.NewQueue(ts, tr, mail.QueueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			m := msg()
			m.To = fmt.Sprintf("u%d@example.org", i)
			if err := q.Send(context.Background(), m); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := q.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, d := range tr.delivered() {
		seen[d.to]++
	}
	if len(seen) != 32 {
		t.Fatalf("%d recipients", len(seen))
	}
	for to, n := range seen {
		if n != 1 {
			t.Errorf("%s got %d", to, n)
		}
	}
}
