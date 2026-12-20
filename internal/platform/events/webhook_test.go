package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

var testMaster = bytes.Repeat([]byte{7}, 32)

func TestSignAndVerifyWebhook(t *testing.T) {
	cur, old := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	body := []byte(`{"subscription":"s","sequence":1,"event":{}}`)
	now := time.Unix(1_800_000_000, 0)
	h := http.Header{}
	h.Set(HeaderWebhookID, "evt_1")
	h.Set(HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
	h.Set(HeaderWebhookSignature, SignWebhook([][]byte{cur, old}, "evt_1", now, body))
	if n := len(strings.Fields(h.Get(HeaderWebhookSignature))); n != 2 {
		t.Fatalf("%d signatures, want one per secret", n)
	}
	// A receiver holding either secret accepts it, during a rotation.
	for _, s := range [][]byte{cur, old} {
		if err := VerifyWebhook([][]byte{s}, h, body, now.Add(time.Minute), 0); err != nil {
			t.Fatalf("Verify = %v", err)
		}
	}
	if err := VerifyWebhook([][]byte{bytes.Repeat([]byte{3}, 32)}, h, body, now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong secret = %v", err)
	}
	if err := VerifyWebhook([][]byte{cur}, h, append(bytes.Clone(body), ' '), now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed body = %v", err)
	}
	if err := VerifyWebhook([][]byte{cur}, h, body, now.Add(6*time.Minute), 0); !errors.Is(err, ErrStale) {
		t.Fatalf("late = %v", err)
	}
	if err := VerifyWebhook([][]byte{cur}, h, body, now.Add(-time.Minute), 30*time.Second); !errors.Is(err, ErrStale) {
		t.Fatalf("early beyond tolerance = %v", err)
	}
	for name, edit := range map[string]func(http.Header){
		"no id":          func(h http.Header) { h.Del(HeaderWebhookID) },
		"other id":       func(h http.Header) { h.Set(HeaderWebhookID, "evt_2") },
		"no timestamp":   func(h http.Header) { h.Del(HeaderWebhookTimestamp) },
		"plus timestamp": func(h http.Header) { h.Set(HeaderWebhookTimestamp, "+"+h.Get(HeaderWebhookTimestamp)) },
		"no signature":   func(h http.Header) { h.Del(HeaderWebhookSignature) },
		"other version": func(h http.Header) {
			h.Set(HeaderWebhookSignature, strings.ReplaceAll(h.Get(HeaderWebhookSignature), "v1,", "v2,"))
		},
		"not base64": func(h http.Header) { h.Set(HeaderWebhookSignature, "v1,!!! nocomma") },
	} {
		c := h.Clone()
		edit(c)
		if err := VerifyWebhook([][]byte{cur}, c, body, now, 0); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func TestDeriveSecrets(t *testing.T) {
	if _, err := DeriveSecrets(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no master = %v", err)
	}
	if _, err := DeriveSecrets([][]byte{make([]byte, 31)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short master = %v", err)
	}
	other := bytes.Repeat([]byte{8}, 32)
	masters := [][]byte{testMaster, other}
	fn, err := DeriveSecrets(masters)
	if err != nil {
		t.Fatal(err)
	}
	masters[0][0] ^= 0xff // the function keeps its own copy
	defer func() { masters[0][0] ^= 0xff }()
	a, _ := fn(sub("a"))
	b, _ := fn(sub("b"))
	if len(a) != 2 || len(a[0]) != 32 || bytes.Equal(a[0], b[0]) || bytes.Equal(a[0], a[1]) {
		t.Fatalf("secrets are not one per subscription and key: %x %x", a, b)
	}
	masters[0][0] ^= 0xff
	if !bytes.Equal(a[0], DeriveSecret(testMaster, "a")) || !bytes.Equal(a[1], DeriveSecret(other, "a")) {
		t.Fatal("DeriveSecrets disagrees with DeriveSecret")
	}
	masters[0][0] ^= 0xff
}

func TestNewSenderChecksConfig(t *testing.T) {
	b := openBus(t, memstore.New())
	secrets, _ := DeriveSecrets([][]byte{testMaster})
	for name, cfg := range map[string]SenderConfig{
		"no bus":     {Secrets: secrets, Guard: egress.New()},
		"no secrets": {Bus: b, Guard: egress.New()},
		"no guard":   {Bus: b, Secrets: secrets},
	} {
		if _, err := NewSender(cfg); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: NewSender = %v, want ErrInvalid", name, err)
		}
	}
	s, err := NewSender(SenderConfig{Bus: b, Secrets: secrets, Guard: egress.New(), MinBackoff: time.Hour, MaxBackoff: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.MaxBackoff != time.Hour || s.cfg.MaxAttempts != 8 || s.cfg.Batch != 64 || s.cfg.Timeout != 10*time.Second {
		t.Fatalf("defaults = %+v", s.cfg)
	}
}

func TestBackoffAndRetryAfter(t *testing.T) {
	s := &Sender{cfg: SenderConfig{MinBackoff: time.Second, MaxBackoff: time.Minute}}
	for attempt, want := range map[int]time.Duration{1: time.Second, 3: 4 * time.Second, 10: time.Minute, 64: time.Minute} {
		for range 20 {
			if d := s.backoff(attempt); d < want/2 || d > want {
				t.Fatalf("backoff(%d) = %v, want %v to %v", attempt, d, want/2, want)
			}
		}
	}
	s.cfg.MinBackoff = time.Duration(1) << 62
	s.cfg.MaxBackoff = s.cfg.MinBackoff
	if d := s.backoff(5); d <= 0 {
		t.Fatalf("overflowing backoff = %v", d)
	}
	now := time.Unix(1_800_000_000, 0)
	for v, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, "0": 0, "-3": 0, "999999": 86400 * time.Second, "soon": 0,
		now.Add(90 * time.Second).UTC().Format(http.TimeFormat): 90 * time.Second,
		now.Add(-time.Hour).UTC().Format(http.TimeFormat):       0,
	} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}

// receiver is a webhook endpoint that verifies every delivery over its raw
// body and records what it accepted.
type receiver struct {
	t       testing.TB
	secrets [][]byte
	srv     *httptest.Server

	mu       sync.Mutex
	accepted []WebhookBody
	ids      []string // webhook-id of every request, accepted or not
	reply    func(b WebhookBody, try int) (int, http.Header)
	tries    map[string]int
}

func newReceiver(t testing.TB, id string) *receiver {
	r := &receiver{t: t, secrets: [][]byte{DeriveSecret(testMaster, id)}, tries: map[string]int{}}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	if err := VerifyWebhook(r.secrets, req.Header, raw, time.Now(), 0); err != nil {
		r.t.Errorf("receiver: %v", err)
		http.Error(w, "signature", http.StatusUnauthorized)
		return
	}
	var b WebhookBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		r.t.Errorf("receiver: body %s: %v", raw, err)
		http.Error(w, "body", http.StatusBadRequest)
		return
	}
	if got := req.Header.Get(HeaderWebhookID); got != b.Event.ID {
		r.t.Errorf("receiver: webhook-id %q for event %q", got, b.Event.ID)
	}
	r.mu.Lock()
	r.ids = append(r.ids, b.Event.ID)
	r.tries[b.Event.ID]++
	try, reply := r.tries[b.Event.ID], r.reply
	r.mu.Unlock()
	status := http.StatusNoContent
	if reply != nil {
		var h http.Header
		status, h = reply(b, try)
		for k, v := range h {
			w.Header()[k] = v
		}
	}
	if status < 300 {
		r.mu.Lock()
		r.accepted = append(r.accepted, b)
		r.mu.Unlock()
	}
	w.WriteHeader(status)
}

func (r *receiver) setReply(fn func(b WebhookBody, try int) (int, http.Header)) {
	r.mu.Lock()
	r.reply = fn
	r.mu.Unlock()
}

func (r *receiver) got() []WebhookBody {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.accepted)
}

func (r *receiver) subjects() []string {
	var out []string
	for _, b := range r.got() {
		out = append(out, b.Event.Subject)
	}
	return out
}

func loopback() *egress.Guard {
	return egress.New(netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))
}

type results struct {
	mu sync.Mutex
	n  map[string]int
}

func (r *results) add(_, res string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n == nil {
		r.n = map[string]int{}
	}
	r.n[res]++
}

func (r *results) get(res string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[res]
}

func testSender(t testing.TB, b *Bus, res *results, edit func(*SenderConfig)) *Sender {
	t.Helper()
	secrets, err := DeriveSecrets([][]byte{testMaster})
	if err != nil {
		t.Fatal(err)
	}
	cfg := SenderConfig{Bus: b, Secrets: secrets, Guard: loopback(), MaxAttempts: 4,
		MinBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond, Refresh: 10 * time.Millisecond, Batch: 7}
	if res != nil {
		cfg.OnResult = res.add
	}
	if edit != nil {
		edit(&cfg)
	}
	s, err := NewSender(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// run starts s and returns a function that stops it and waits for it.
func run(s *Sender) (stop func()) {
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(c)
	}()
	return func() {
		cancel()
		<-done
	}
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func hookSub(id, endpoint string) Subscription {
	return Subscription{ID: id, Endpoint: endpoint}
}

func publishN(t testing.TB, b *Bus, from, to int) {
	t.Helper()
	for i := from; i <= to; i++ {
		if _, err := b.Publish(ctx, relEvent(i, "")); err != nil {
			t.Fatal(err)
		}
	}
}

func seqSubjects(from, to int) string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("doc:%d", i))
	}
	return strings.Join(out, ",")
}

func TestSenderDeliversInOrder(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		r1, r2 := newReceiver(t, "one"), newReceiver(t, "two")
		if err := b.Create(ctx, hookSub("one", r1.srv.URL+"/hook")); err != nil {
			t.Fatal(err)
		}
		two := hookSub("two", r2.srv.URL)
		two.Types = []string{"relationship.deleted"}
		if err := b.Create(ctx, two); err != nil {
			t.Fatal(err)
		}
		publishN(t, b, 1, 20) // queued before the sender starts
		res := &results{}
		stop := run(testSender(t, b, res, nil))
		publishN(t, b, 21, 40)
		waitFor(t, "40 deliveries", func() bool { st, _ := b.Stats("one"); return len(r1.got()) == 40 && st.Acked == 40 })
		stop()
		if got := strings.Join(r1.subjects(), ","); got != seqSubjects(1, 40) {
			t.Fatalf("delivered out of order: %s", got)
		}
		for i, d := range r1.got() {
			if d.Subscription != "one" || d.Sequence != uint64(i+1) || d.Event.Track != TrackAuthz {
				t.Fatalf("delivery %d = %+v", i, d)
			}
		}
		if len(r2.got()) != 0 {
			t.Fatalf("subscription two got %d events it does not select", len(r2.got()))
		}
		if st, _ := b.Stats("one"); st.Acked != 40 || st.Pending != 0 || st.DeadLetters != 0 {
			t.Fatalf("stats = %+v", st)
		}
		if res.get(ResultDelivered) != 40 || res.get(ResultRetried) != 0 {
			t.Fatalf("results = %v", res.n)
		}
		// Acknowledged deliveries are not made again after a restart.
		m = reopen()
		b = openBus(t, m)
		stop = run(testSender(t, b, nil, nil))
		publishN(t, b, 41, 41)
		waitFor(t, "the 41st delivery", func() bool { return len(r1.got()) == 41 })
		stop()
		if got := r1.got()[40]; got.Sequence != 41 {
			t.Fatalf("after restart got %+v", got)
		}
	})
}

func TestSenderRetriesThenDelivers(t *testing.T) {
	b := openBus(t, memstore.New())
	r := newReceiver(t, "s")
	r.setReply(func(w WebhookBody, try int) (int, http.Header) {
		switch {
		case w.Sequence == 1 && try == 1:
			return http.StatusServiceUnavailable, http.Header{"Retry-After": {"0"}}
		case w.Sequence == 1 && try == 2:
			return http.StatusTooManyRequests, nil
		case w.Sequence == 2 && try == 1:
			return http.StatusRequestTimeout, nil
		}
		return http.StatusOK, nil
	})
	if err := b.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 3)
	res := &results{}
	stop := run(testSender(t, b, res, nil))
	waitFor(t, "3 deliveries", func() bool { return res.get(ResultDelivered) == 3 })
	stop()
	if got := strings.Join(r.subjects(), ","); got != seqSubjects(1, 3) {
		t.Fatalf("order = %s", got)
	}
	r.mu.Lock()
	ids := slices.Clone(r.ids)
	r.mu.Unlock()
	// The same webhook-id on every try of an event.
	if len(ids) != 6 || ids[0] != ids[1] || ids[1] != ids[2] || ids[3] != ids[4] || ids[2] == ids[3] {
		t.Fatalf("webhook-ids of the tries = %v", ids)
	}
	if res.get(ResultRetried) != 3 || res.get(ResultDelivered) != 3 {
		t.Fatalf("results = %v", res.n)
	}
}

func TestSenderDeadLettersAndGoesOn(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		r := newReceiver(t, "s")
		var fixed atomic.Bool
		r.setReply(func(w WebhookBody, try int) (int, http.Header) {
			if fixed.Load() {
				return http.StatusOK, nil
			}
			switch w.Event.Subject {
			case "doc:2":
				return http.StatusBadRequest, nil // not retried
			case "doc:4":
				return http.StatusBadGateway, nil // retried until attempts run out
			}
			return http.StatusOK, nil
		})
		if err := b.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
			t.Fatal(err)
		}
		publishN(t, b, 1, 6)
		res := &results{}
		stop := run(testSender(t, b, res, nil))
		waitFor(t, "4 deliveries and 2 dead letters", func() bool { st, _ := b.Stats("s"); return st.Acked == 6 })
		stop()
		if got := strings.Join(r.subjects(), ","); got != "doc:1,doc:3,doc:5,doc:6" {
			t.Fatalf("delivered = %s", got)
		}
		m = reopen()
		b = openBus(t, m)
		ds, err := b.DeadLetters("s", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(ds) != 2 || ds[0].Event.Subject != "doc:2" || ds[0].Attempts != 1 || ds[0].Status != 400 ||
			!strings.Contains(ds[0].Error, "400") {
			t.Fatalf("dead letters = %+v", ds)
		}
		if ds[1].Event.Subject != "doc:4" || ds[1].Attempts != 4 || ds[1].Status != 502 {
			t.Fatalf("dead letter 2 = %+v", ds[1])
		}
		if res.get(ResultDeadLettered) != 2 || res.get(ResultRetried) != 3 {
			t.Fatalf("results = %v", res.n)
		}
		// The receiver is fixed and the operator replays: the events
		// arrive again with their IDs and new sequence numbers.
		fixed.Store(true)
		if n, err := b.ReplayAll(ctx, "s"); err != nil || n != 2 {
			t.Fatalf("ReplayAll = %d, %v", n, err)
		}
		stop = run(testSender(t, b, nil, nil))
		waitFor(t, "the replayed deliveries", func() bool { st, _ := b.Stats("s"); return len(r.got()) == 6 && st.Acked == 8 })
		stop()
		got := r.got()[4:]
		if got[0].Event.ID != ds[0].Event.ID || got[0].Sequence != 7 || got[1].Event.ID != ds[1].Event.ID || got[1].Sequence != 8 {
			t.Fatalf("replayed = %+v", got)
		}
		if st, _ := b.Stats("s"); st.DeadLetters != 0 || st.Pending != 0 {
			t.Fatalf("stats = %+v", st)
		}
	})
}

func TestSenderDoesNotFollowRedirects(t *testing.T) {
	var hit atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, hookSub("s", redirect.URL)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 1)
	stop := run(testSender(t, b, nil, nil))
	waitFor(t, "the dead letter", func() bool { st, _ := b.Stats("s"); return st.DeadLetters == 1 })
	stop()
	ds, _ := b.DeadLetters("s", 0, 1)
	if hit.Load() != 0 || ds[0].Status != http.StatusTemporaryRedirect || ds[0].Attempts != 1 || !strings.Contains(ds[0].Error, "redirect") {
		t.Fatalf("redirect target hit %d times; dead letter %+v", hit.Load(), ds[0])
	}
}

func TestSenderEgressGuard(t *testing.T) {
	r := newReceiver(t, "s")
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 2)
	// The default guard refuses the loopback interface: the event is
	// dead-lettered at once, never retried, and nothing reaches it.
	stop := run(testSender(t, b, nil, func(c *SenderConfig) { c.Guard = egress.New() }))
	waitFor(t, "the dead letters", func() bool { st, _ := b.Stats("s"); return st.DeadLetters == 2 })
	stop()
	ds, _ := b.DeadLetters("s", 0, 2)
	if len(r.got()) != 0 || ds[0].Attempts != 1 || ds[0].Status != 0 || !strings.Contains(ds[0].Error, "not a public address") {
		t.Fatalf("receiver got %d; dead letter %+v", len(r.got()), ds[0])
	}
}

func TestSenderNetworkErrorsAreRetried(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens: connection refused
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, hookSub("s", url)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 1)
	res := &results{}
	stop := run(testSender(t, b, res, func(c *SenderConfig) { c.MaxAttempts = 3 }))
	waitFor(t, "the dead letter", func() bool { st, _ := b.Stats("s"); return st.DeadLetters == 1 })
	stop()
	ds, _ := b.DeadLetters("s", 0, 1)
	if ds[0].Attempts != 3 || ds[0].Status != 0 || res.get(ResultRetried) != 2 {
		t.Fatalf("dead letter %+v, results %v", ds[0], res.n)
	}
}

func TestSenderRedeliversWhatWasNotAcknowledged(t *testing.T) {
	b := openBus(t, memstore.New())
	r := newReceiver(t, "s")
	if err := b.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 3)
	// The sender stops while the receiver handles event 2: the receiver
	// accepts it, but the sender never learns so and does not acknowledge
	// it. The next sender delivers it again, with the same webhook-id.
	c, cancel := context.WithCancel(ctx)
	r.setReply(func(w WebhookBody, try int) (int, http.Header) {
		if w.Sequence == 2 && try == 1 {
			cancel()
			time.Sleep(20 * time.Millisecond)
		}
		return http.StatusOK, nil
	})
	s := testSender(t, b, nil, nil)
	done := make(chan struct{})
	go func() { defer close(done); s.Run(c) }()
	<-done
	if st, _ := b.Stats("s"); st.Acked != 1 {
		t.Fatalf("acknowledged after the stop = %+v", st)
	}
	stop := run(testSender(t, b, nil, nil))
	waitFor(t, "every event", func() bool { st, _ := b.Stats("s"); return st.Acked == 3 })
	stop()
	// The first try of event 2 is still in the receiver's handler.
	waitFor(t, "both tries of event 2", func() bool { return len(r.got()) == 4 })
	got := r.got()
	slices.SortStableFunc(got, func(a, b WebhookBody) int { return int(a.Sequence) - int(b.Sequence) })
	if len(got) != 4 || got[1].Sequence != 2 || got[2].Sequence != 2 || got[1].Event.ID != got[2].Event.ID || got[3].Sequence != 3 {
		t.Fatalf("deliveries = %+v", got)
	}
}

func TestSenderFollowsSubscriptionChanges(t *testing.T) {
	b := openBus(t, memstore.New())
	r1, r2 := newReceiver(t, "s"), newReceiver(t, "s")
	s := hookSub("s", r1.srv.URL)
	if err := b.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	snd := testSender(t, b, nil, nil)
	stop := run(snd)
	defer stop()
	publishN(t, b, 1, 2)
	waitFor(t, "2 deliveries", func() bool { return len(r1.got()) == 2 })

	// Disabled: the worker stops and the queue waits.
	s.Disabled = true
	if err := b.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the worker to stop", func() bool { return len(snd.Workers()) == 0 })
	// Events published while it is disabled are not queued.
	publishN(t, b, 3, 3)
	if st, _ := b.Stats("s"); st.Pending != 0 {
		t.Fatalf("a disabled subscription queued: %+v", st)
	}

	// Enabled with a new endpoint: a new worker delivers there.
	s.Disabled = false
	s.Endpoint = r2.srv.URL + "/v2"
	if err := b.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a worker", func() bool { return len(snd.Workers()) == 1 })
	publishN(t, b, 4, 4)
	waitFor(t, "the delivery to the new endpoint", func() bool { return len(r2.got()) == 1 })
	if len(r1.got()) != 2 || r2.got()[0].Event.Subject != "doc:4" {
		t.Fatalf("old endpoint %v, new %v", r1.subjects(), r2.subjects())
	}

	// Deleted: the worker goes.
	if err := b.Delete(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the worker to go", func() bool { return len(snd.Workers()) == 0 })
}

func TestSenderWaitsForSecrets(t *testing.T) {
	b := openBus(t, memstore.New())
	r := newReceiver(t, "s")
	if err := b.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
		t.Fatal(err)
	}
	publishN(t, b, 1, 1)
	var calls atomic.Int32
	derive, _ := DeriveSecrets([][]byte{testMaster})
	stop := run(testSender(t, b, nil, func(c *SenderConfig) {
		c.Secrets = func(s Subscription) ([][]byte, error) {
			switch calls.Add(1) {
			case 1:
				return nil, errors.New("key store unavailable")
			case 2:
				return nil, nil
			case 3:
				return [][]byte{[]byte("short")}, nil
			}
			return derive(s)
		}
	}))
	waitFor(t, "the delivery", func() bool { return len(r.got()) == 1 })
	stop()
	if calls.Load() < 4 {
		t.Fatalf("delivered after %d secret lookups, want 4", calls.Load())
	}
}

func TestSenderAcrossTwoBuses(t *testing.T) {
	// Two senders, each on its own bus over one store (an old leader and
	// a new one), deliver one queue: every event arrives, in order, at
	// least once; a repeat is always the event just delivered again.
	m := memstore.New()
	b1, b2 := openBus(t, m), openBus(t, m)
	r := newReceiver(t, "s")
	if err := b1.Create(ctx, hookSub("s", r.srv.URL)); err != nil {
		t.Fatal(err)
	}
	stop1 := run(testSender(t, b1, nil, nil))
	stop2 := run(testSender(t, b2, nil, nil))
	const n = 60
	for i := 1; i <= n; i++ {
		bus := b1
		if i%2 == 0 {
			bus = b2
		}
		if _, err := bus.Publish(ctx, relEvent(i, "")); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "every event acknowledged", func() bool { st, _ := b1.Stats("s"); return st.Acked == n })
	stop1()
	stop2()
	var last uint64
	seen := map[uint64]bool{}
	for _, d := range r.got() {
		if d.Sequence < last {
			// Another sender delivered an older event again: it must be
			// one already seen.
			if !seen[d.Sequence] {
				t.Fatalf("sequence %d first seen after %d", d.Sequence, last)
			}
			continue
		}
		if d.Sequence > last+1 {
			t.Fatalf("gap: %d after %d", d.Sequence, last)
		}
		seen[d.Sequence] = true
		last = d.Sequence
	}
	if last != n {
		t.Fatalf("last sequence %d, want %d", last, n)
	}
}

func TestSenderBadEndpointRequest(t *testing.T) {
	// An endpoint that passes validation but cannot make a request (a
	// control character in the path is refused by net/http) is a
	// permanent failure.
	b := openBus(t, memstore.New())
	s := &Sender{cfg: SenderConfig{Clock: b.clk}, client: http.DefaultClient}
	_, _, err := s.try(ctx, "http://127.0.0.1/\x7f%zz", [][]byte{testMaster}, "evt_1", nil)
	if !errors.Is(err, errPermanent) {
		t.Fatalf("try = %v, want a permanent failure", err)
	}
}
