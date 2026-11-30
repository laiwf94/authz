package approval

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
)

var (
	secretA = bytes.Repeat([]byte("a"), MinSecretBytes)
	secretB = bytes.Repeat([]byte("b"), MinSecretBytes)
)

func TestSignVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"id":"evt_1"}`)
	h := http.Header{}
	h.Set(HeaderID, "evt_1")
	h.Set(HeaderTimestamp, strconv.FormatInt(now.Unix(), 10))
	h.Set(HeaderSignature, Sign([][]byte{secretA}, "evt_1", now, body))
	if err := Verify([][]byte{secretA}, h, body, now, 0); err != nil {
		t.Fatalf("a good delivery: %v", err)
	}
	if !strings.HasPrefix(h.Get(HeaderSignature), "v1,") || strings.Contains(h.Get(HeaderSignature), " ") {
		t.Fatalf("one secret, one v1 signature: %q", h.Get(HeaderSignature))
	}
	for name, tc := range map[string]struct {
		mut  func(h http.Header) []byte
		at   time.Time
		want error
	}{
		"body changed":       {mut: func(http.Header) []byte { return []byte(`{"id":"evt_2"}`) }, at: now, want: ErrBadSignature},
		"id changed":         {mut: func(h http.Header) []byte { h.Set(HeaderID, "evt_2"); return body }, at: now, want: ErrBadSignature},
		"timestamp moved":    {mut: func(h http.Header) []byte { h.Set(HeaderTimestamp, strconv.FormatInt(now.Unix()+1, 10)); return body }, at: now, want: ErrBadSignature},
		"timestamp text":     {mut: func(h http.Header) []byte { h.Set(HeaderTimestamp, "+"+h.Get(HeaderTimestamp)); return body }, at: now, want: ErrBadSignature},
		"no signature":       {mut: func(h http.Header) []byte { h.Del(HeaderSignature); return body }, at: now, want: ErrBadSignature},
		"no id":              {mut: func(h http.Header) []byte { h.Del(HeaderID); return body }, at: now, want: ErrBadSignature},
		"other version":      {mut: func(h http.Header) []byte { h.Set(HeaderSignature, "v2"+h.Get(HeaderSignature)[2:]); return body }, at: now, want: ErrBadSignature},
		"not base64":         {mut: func(h http.Header) []byte { h.Set(HeaderSignature, "v1,!!!"); return body }, at: now, want: ErrBadSignature},
		"replayed later":     {mut: func(http.Header) []byte { return body }, at: now.Add(DefaultTolerance + time.Second), want: ErrStale},
		"from the future":    {mut: func(http.Header) []byte { return body }, at: now.Add(-DefaultTolerance - time.Second), want: ErrStale},
		"within tolerance":   {mut: func(http.Header) []byte { return body }, at: now.Add(DefaultTolerance), want: nil},
		"signature appended": {mut: func(h http.Header) []byte { h.Set(HeaderSignature, "v1,AAAA "+h.Get(HeaderSignature)); return body }, at: now, want: nil},
	} {
		t.Run(name, func(t *testing.T) {
			h2 := h.Clone()
			b := tc.mut(h2)
			err := Verify([][]byte{secretA}, h2, b, tc.at, 0)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if err := Verify([][]byte{secretB}, h, body, now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("another secret: %v", err)
	}
	// While a secret is rotated the sender signs with both; a receiver
	// that has either accepts the delivery.
	h.Set(HeaderSignature, Sign([][]byte{secretB, secretA}, "evt_1", now, body))
	if n := strings.Count(h.Get(HeaderSignature), "v1,"); n != 2 {
		t.Fatalf("two secrets, %d signatures", n)
	}
	for _, s := range [][]byte{secretA, secretB} {
		if err := Verify([][]byte{s}, h, body, now, 0); err != nil {
			t.Fatalf("rotation: %v", err)
		}
	}
	if err := Verify([][]byte{secretA}, h, body, now.Add(2*time.Second), time.Second); !errors.Is(err, ErrStale) {
		t.Fatalf("a tolerance of one second: %v", err)
	}
}

// receiver is a webhook endpoint that checks every delivery's signature.
type receiver struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	got    []Event
	ids    []string
	status func(n int) (int, http.Header) // reply to delivery n, from 1
	n      atomic.Int32
	bad    atomic.Int32
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{t: t, status: func(int) (int, http.Header) { return http.StatusNoContent, nil }}
	rc.srv = httptest.NewTLSServer(http.HandlerFunc(rc.serve))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *receiver) serve(w http.ResponseWriter, r *http.Request) {
	n := int(rc.n.Add(1))
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		Verify([][]byte{secretA}, r.Header, body, time.Now(), 0) != nil {
		rc.bad.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var e Event
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || e.ID != r.Header.Get(HeaderID) {
		rc.bad.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	status, h := rc.status(n)
	for k, v := range h {
		w.Header()[k] = v
	}
	if status/100 == 2 {
		rc.mu.Lock()
		rc.got = append(rc.got, e)
		rc.mu.Unlock()
	}
	rc.mu.Lock()
	rc.ids = append(rc.ids, e.ID)
	rc.mu.Unlock()
	w.WriteHeader(status)
}

func (rc *receiver) events() []Event {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]Event(nil), rc.got...)
}

func (rc *receiver) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(rc.srv.Certificate())
	return p
}

// results counts what a notifier reports.
type results struct {
	mu sync.Mutex
	m  map[string]int
	ch chan string
}

func newResults() *results { return &results{m: map[string]int{}, ch: make(chan string, 1024)} }

func (r *results) on(s string) {
	r.mu.Lock()
	r.m[s]++
	r.mu.Unlock()
	r.ch <- s
}

func (r *results) get(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[s]
}

// await waits for n final results (delivered, failed or dropped).
func (r *results) await(t *testing.T, n int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for n > 0 {
		select {
		case s := <-r.ch:
			if s != ResultRetried {
				n--
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %d more results; have %v", n, r.m)
		}
	}
}

var loopback = egress.New(netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))

func notifier(t *testing.T, rc *receiver, res *results, mod func(*NotifierConfig)) *Notifier {
	t.Helper()
	cfg := NotifierConfig{URL: rc.srv.URL + "/hook", Secrets: [][]byte{secretA}, Guard: loopback, RootCAs: rc.roots(),
		MinBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond, OnResult: res.on}
	if mod != nil {
		mod(&cfg)
	}
	n, err := NewNotifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(context.Background()) })
	return n
}

func sampleRequest() Request {
	at := time.Unix(1_800_000_000, 0).UTC()
	return Request{ID: "apr_1", Status: Pending, AgentID: "deployer", Owner: "alice", Tool: "ci.deploy",
		ArgsHash: strings.Repeat("ab", 32), Arguments: json.RawMessage(`{"env":"prod"}`), RuleID: "deploys",
		ApprovalsRequired: 2, CreatedAt: at, ExpiresAt: at.Add(10 * time.Minute)}
}

func TestNotifierDeliversSignedEvents(t *testing.T) {
	rc := newReceiver(t)
	res := newResults()
	n := notifier(t, rc, res, nil)
	q := sampleRequest()
	at := time.Now()
	evs := []Event{NewEvent(EventRequested, q, "", at)}
	q.Approvals = []Vote{{By: "carol", At: at, TTLSeconds: 300}}
	evs = append(evs, NewEvent(DecisionEvent(q), q, "carol", at))
	q.Status = Approved
	q.Approvals = append(q.Approvals, Vote{By: "dave", At: at, TTLSeconds: 60})
	evs = append(evs, NewEvent(DecisionEvent(q), q, "dave", at))
	for _, e := range evs {
		if !n.Enqueue(e) {
			t.Fatal("queued nothing")
		}
	}
	res.await(t, 3)
	got := rc.events()
	if len(got) != 3 || rc.bad.Load() != 0 || res.get(ResultDelivered) != 3 {
		t.Fatalf("got %d events, %d bad, %v", len(got), rc.bad.Load(), res.m)
	}
	for i, want := range []EventType{EventRequested, EventPartiallyApproved, EventApproved} {
		e := got[i]
		if e.Type != want || e.ID != evs[i].ID || !strings.HasPrefix(e.ID, "evt_") || e.Request.ID != "apr_1" {
			t.Fatalf("event %d: %+v", i, e)
		}
		if string(e.Request.Arguments) != "null" || e.Request.ArgsHash != q.ArgsHash {
			t.Fatalf("arguments are sent only when asked: %s", e.Request.Arguments)
		}
	}
	if got[1].Actor != "carol" || len(got[2].Request.Approvals) != 2 || got[0].Actor != "" {
		t.Fatalf("actors and approvals: %+v", got)
	}
	if DecisionEvent(Request{Status: Denied}) != EventDenied {
		t.Fatal("a denial")
	}
}

func TestNotifierIncludeArgumentsAndEvents(t *testing.T) {
	rc := newReceiver(t)
	res := newResults()
	n := notifier(t, rc, res, func(c *NotifierConfig) {
		c.IncludeArguments = true
		c.Events = []EventType{EventRequested, EventDenied}
	})
	q := sampleRequest()
	for _, typ := range EventTypes {
		if !n.Enqueue(NewEvent(typ, q, "", time.Now())) {
			t.Fatal("not queued")
		}
	}
	res.await(t, 2)
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := rc.events()
	if len(got) != 2 || got[0].Type != EventRequested || got[1].Type != EventDenied {
		t.Fatalf("only the chosen types: %+v", got)
	}
	if string(got[0].Request.Arguments) != `{"env":"prod"}` {
		t.Fatalf("arguments: %s", got[0].Request.Arguments)
	}
}

func TestNotifierRetriesWithTheSameID(t *testing.T) {
	rc := newReceiver(t)
	rc.status = func(n int) (int, http.Header) {
		switch n {
		case 1:
			return http.StatusServiceUnavailable, nil
		case 2:
			return http.StatusTooManyRequests, http.Header{"Retry-After": {"0"}}
		case 3:
			return http.StatusBadGateway, nil
		}
		return http.StatusOK, nil
	}
	res := newResults()
	n := notifier(t, rc, res, nil)
	e := NewEvent(EventRequested, sampleRequest(), "", time.Now())
	n.Enqueue(e)
	res.await(t, 1)
	if res.get(ResultRetried) != 3 || res.get(ResultDelivered) != 1 || rc.bad.Load() != 0 {
		t.Fatalf("results %v, bad %d", res.m, rc.bad.Load())
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.ids) != 4 {
		t.Fatalf("%d tries", len(rc.ids))
	}
	for _, id := range rc.ids {
		if id != e.ID {
			t.Fatalf("a retry changed the id: %v", rc.ids)
		}
	}
}

func TestNotifierGivesUp(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		tries  int32
	}{
		"bad request":  {http.StatusBadRequest, 1},
		"unauthorized": {http.StatusUnauthorized, 1},
		"gone":         {http.StatusGone, 1},
		"server error": {http.StatusInternalServerError, 4},
		"timeout":      {http.StatusRequestTimeout, 4},
		"too early":    {http.StatusTooEarly, 4},
	} {
		t.Run(name, func(t *testing.T) {
			rc := newReceiver(t)
			rc.status = func(int) (int, http.Header) { return tc.status, nil }
			res := newResults()
			n := notifier(t, rc, res, func(c *NotifierConfig) { c.MaxAttempts = 4 })
			n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
			res.await(t, 1)
			if res.get(ResultFailed) != 1 || rc.n.Load() != tc.tries || res.get(ResultRetried) != int(tc.tries-1) {
				t.Fatalf("results %v after %d tries, want %d", res.m, rc.n.Load(), tc.tries)
			}
		})
	}
}

func TestNotifierFollowsNoRedirect(t *testing.T) {
	var hit atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Add(1) }))
	defer elsewhere.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		rc := newReceiver(t)
		rc.status = func(int) (int, http.Header) { return status, http.Header{"Location": {elsewhere.URL}} }
		res := newResults()
		n := notifier(t, rc, res, nil)
		n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
		res.await(t, 1)
		if res.get(ResultFailed) != 1 || rc.n.Load() != 1 {
			t.Fatalf("%d: results %v after %d tries", status, res.m, rc.n.Load())
		}
	}
	if hit.Load() != 0 {
		t.Fatalf("a redirect was followed %d times", hit.Load())
	}
}

func TestNotifierThroughTheEgressGuard(t *testing.T) {
	rc := newReceiver(t)
	res := newResults()
	// The receiver listens on loopback, which a guard without an allowed
	// range refuses: no connection is made and the event is not retried.
	n := notifier(t, rc, res, func(c *NotifierConfig) { c.Guard = egress.New() })
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	res.await(t, 1)
	if res.get(ResultFailed) != 1 || res.get(ResultRetried) != 0 || rc.n.Load() != 0 {
		t.Fatalf("results %v, %d deliveries", res.m, rc.n.Load())
	}
	// Nor does a name that resolves to loopback get through.
	res = newResults()
	u := strings.Replace(rc.srv.URL, "127.0.0.1", "localhost", 1)
	n = notifier(t, rc, res, func(c *NotifierConfig) { c.Guard = egress.New(); c.URL = u })
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	res.await(t, 1)
	if res.get(ResultFailed) != 1 || rc.n.Load() != 0 {
		t.Fatalf("by name: results %v, %d deliveries", res.m, rc.n.Load())
	}
}

func TestNotifierTimeout(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	p := x509.NewCertPool()
	p.AddCert(slow.Certificate())
	res := newResults()
	n, err := NewNotifier(NotifierConfig{URL: slow.URL, Secrets: [][]byte{secretA}, Guard: loopback, RootCAs: p,
		MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond, Timeout: 50 * time.Millisecond, MaxAttempts: 2, OnResult: res.on})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close(context.Background())
	start := time.Now()
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	res.await(t, 1)
	if res.get(ResultFailed) != 1 || res.get(ResultRetried) != 1 {
		t.Fatalf("results %v", res.m)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("two tries of 50 ms took %v", d)
	}
}

// blockingReceiver holds every delivery until released.
func blockingReceiver(t *testing.T) (*receiver, chan struct{}, chan struct{}) {
	rc := newReceiver(t)
	entered, release := make(chan struct{}, 64), make(chan struct{})
	rc.status = func(int) (int, http.Header) {
		entered <- struct{}{}
		<-release
		return http.StatusOK, nil
	}
	return rc, entered, release
}

func TestNotifierQueueBounded(t *testing.T) {
	rc, entered, release := blockingReceiver(t)
	res := newResults()
	n := notifier(t, rc, res, func(c *NotifierConfig) { c.QueueSize = 2 })
	q := sampleRequest()
	if !n.Enqueue(NewEvent(EventRequested, q, "", time.Now())) {
		t.Fatal("first")
	}
	<-entered // the worker holds the first; the queue is empty
	for i := range 2 {
		if !n.Enqueue(NewEvent(EventRequested, q, "", time.Now())) {
			t.Fatalf("event %d fits in the queue", i+2)
		}
	}
	if n.Queued() != 2 {
		t.Fatalf("queued %d", n.Queued())
	}
	start := time.Now()
	if n.Enqueue(NewEvent(EventRequested, q, "", time.Now())) {
		t.Fatal("a full queue took an event")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Enqueue blocked for %v", d)
	}
	close(release)
	res.await(t, 4)
	if res.get(ResultDelivered) != 3 || res.get(ResultDropped) != 1 {
		t.Fatalf("results %v", res.m)
	}
}

func TestNotifierCloseDrainsTheQueue(t *testing.T) {
	rc := newReceiver(t)
	res := newResults()
	n := notifier(t, rc, res, nil)
	for range 20 {
		n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	}
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(rc.events()); got != 20 {
		t.Fatalf("Close delivered %d of 20", got)
	}
	if n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now())) {
		t.Fatal("a closed notifier took an event")
	}
	if err := n.Close(context.Background()); err != nil {
		t.Fatal("a second Close:", err)
	}
}

func TestNotifierCloseAbandonsAStuckDelivery(t *testing.T) {
	rc := newReceiver(t)
	rc.status = func(int) (int, http.Header) { return http.StatusServiceUnavailable, nil }
	res := newResults()
	n := notifier(t, rc, res, func(c *NotifierConfig) { c.MinBackoff, c.MaxBackoff = time.Hour, time.Hour })
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	for <-res.ch != ResultRetried {
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := n.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Close took %v", d)
	}
	res.await(t, 2)
	if res.get(ResultFailed) != 2 || rc.n.Load() != 1 {
		t.Fatalf("results %v after %d tries", res.m, rc.n.Load())
	}
}

func TestNotifierConcurrentEnqueueAndClose(t *testing.T) {
	rc := newReceiver(t)
	res := newResults()
	n := notifier(t, rc, res, func(c *NotifierConfig) { c.QueueSize = 8 })
	var wg sync.WaitGroup
	var queued atomic.Int32
	for range 8 {
		wg.Go(func() {
			for range 50 {
				if n.Enqueue(NewEvent(EventDenied, sampleRequest(), "x", time.Now())) {
					queued.Add(1)
				}
			}
		})
	}
	time.Sleep(time.Millisecond)
	if err := n.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	res.mu.Lock()
	defer res.mu.Unlock()
	if d := res.m[ResultDelivered]; int32(d) != queued.Load() || d+res.m[ResultDropped] != 400 || len(rc.events()) != d {
		t.Fatalf("queued %d, results %v, received %d", queued.Load(), res.m, len(rc.events()))
	}
}

func TestNotifierConfig(t *testing.T) {
	good := NotifierConfig{URL: "https://hooks.example.com/x", Secrets: [][]byte{secretA}, Guard: egress.New()}
	for name, mod := range map[string]func(*NotifierConfig){
		"no url":        func(c *NotifierConfig) { c.URL = "" },
		"relative":      func(c *NotifierConfig) { c.URL = "/hook" },
		"ftp":           func(c *NotifierConfig) { c.URL = "ftp://hooks.example.com/" },
		"user info":     func(c *NotifierConfig) { c.URL = "https://u:p@hooks.example.com/" },
		"fragment":      func(c *NotifierConfig) { c.URL = "https://hooks.example.com/#x" },
		"no guard":      func(c *NotifierConfig) { c.Guard = nil },
		"no secret":     func(c *NotifierConfig) { c.Secrets = nil },
		"short secret":  func(c *NotifierConfig) { c.Secrets = [][]byte{secretA, []byte("short")} },
		"unknown event": func(c *NotifierConfig) { c.Events = []EventType{"approval.expired"} },
	} {
		c := good
		mod(&c)
		if n, err := NewNotifier(c); err == nil {
			_ = n.Close(context.Background())
			t.Errorf("%s: accepted", name)
		}
	}
	n, err := NewNotifier(good)
	if err != nil {
		t.Fatal(err)
	}
	if n.URL() != good.URL {
		t.Fatal(n.URL())
	}
	_ = n.Close(context.Background())
	for _, u := range []string{"http://hooks.example.com/", "https://", "https://hooks.example.com/#f", "https://u@hooks.example.com/", "::"} {
		if CheckWebhookURL(u) == nil {
			t.Errorf("CheckWebhookURL(%q) accepted", u)
		}
	}
	if err := CheckWebhookURL(good.URL); err != nil {
		t.Fatal(err)
	}
}

func TestBackoffAndRetryAfter(t *testing.T) {
	n := &Notifier{cfg: NotifierConfig{MinBackoff: time.Second, MaxBackoff: time.Minute}}
	for attempt := 1; attempt < 70; attempt++ {
		ceil := min(time.Second<<min(attempt-1, 30), time.Minute)
		for range 20 {
			if d := n.backoff(attempt); d < ceil/2 || d > ceil {
				t.Fatalf("attempt %d: %v outside [%v, %v]", attempt, d, ceil/2, ceil)
			}
		}
	}
	now := time.Unix(1_800_000_000, 0)
	for v, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, "0": 0, "-3": 0, "soon": 0, "999999": 86400 * time.Second,
		now.Add(30 * time.Second).UTC().Format(http.TimeFormat): 30 * time.Second,
		now.Add(-time.Minute).UTC().Format(http.TimeFormat):     0,
	} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}

// A Retry-After longer than the backoff is waited for, up to MaxBackoff.
func TestNotifierHonoursRetryAfter(t *testing.T) {
	rc := newReceiver(t)
	var first atomic.Int64
	var gap atomic.Int64
	rc.status = func(n int) (int, http.Header) {
		if n == 1 {
			first.Store(time.Now().UnixNano())
			return http.StatusTooManyRequests, http.Header{"Retry-After": {"1"}}
		}
		gap.Store(time.Now().UnixNano() - first.Load())
		return http.StatusOK, nil
	}
	res := newResults()
	n := notifier(t, rc, res, func(c *NotifierConfig) { c.MaxBackoff = 300 * time.Millisecond })
	n.Enqueue(NewEvent(EventRequested, sampleRequest(), "", time.Now()))
	res.await(t, 1)
	// The receiver asked for a second; the ceiling is 300 ms.
	if g := time.Duration(gap.Load()); g < 250*time.Millisecond || g > 900*time.Millisecond || res.get(ResultDelivered) != 1 {
		t.Fatalf("waited %v; results %v", g, res.m)
	}
}

func ExampleVerify() {
	secret := bytes.Repeat([]byte("s"), 32)
	body := []byte(`{"id":"evt_x","type":"approval.requested"}`)
	at := time.Unix(1_800_000_000, 0)
	h := http.Header{}
	h.Set(HeaderID, "evt_x")
	h.Set(HeaderTimestamp, strconv.FormatInt(at.Unix(), 10))
	h.Set(HeaderSignature, Sign([][]byte{secret}, "evt_x", at, body))
	fmt.Println(Verify([][]byte{secret}, h, body, at.Add(time.Minute), 0))
	fmt.Println(Verify([][]byte{secret}, h, append(body, ' '), at, 0))
	// Output:
	// <nil>
	// approval: webhook signature does not match
}
