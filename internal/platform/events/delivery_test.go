package events

// Delivery guarantees of the webhook sender, tested end to end: at least
// once across leader changes, order per subscription, and receivers that
// verify the signature over the raw body.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// handlerTransport hands each request to a handler in the caller's
// goroutine, so a request never outlives the sender that made it: when a
// leader's Run returns, every delivery it made has reached the receiver
// and been answered, and nothing it sent can arrive after its successor's
// first delivery. Each request carries the leader's epoch.
type handlerTransport struct {
	h     http.Handler
	epoch int
}

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	in := req.Clone(req.Context())
	in.Header.Set("X-Test-Epoch", strconv.Itoa(t.epoch))
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, in)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// verifyRaw is a receiver's check of a delivery written from the Standard
// Webhooks scheme with the standard library alone, not with VerifyWebhook:
// an HMAC-SHA256 under the secret of "id.timestamp.body" over the bytes
// exactly as they arrived, compared in constant time with each v1
// signature, and a timestamp within five minutes.
func verifyRaw(secret []byte, h http.Header, raw []byte, now time.Time) error {
	id, ts, sigs := h.Get("webhook-id"), h.Get("webhook-timestamp"), h.Get("webhook-signature")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if id == "" || err != nil {
		return errors.New("missing or malformed headers")
	}
	if d := now.Sub(time.Unix(sec, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("stale")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(raw)
	want := mac.Sum(nil)
	for _, s := range strings.Split(sigs, " ") {
		if v, ok := strings.CutPrefix(s, "v1,"); ok {
			if got, err := base64.StdEncoding.DecodeString(v); err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
	}
	return errors.New("no signature matches")
}

// arrival is one request a hookLog received.
type arrival struct {
	sub    string
	epoch  int
	seq    uint64
	n      int // the event's data.n
	id     string
	raw    []byte
	status int
	killed bool // its leader was stopped while the receiver held it
}

// hookLog is the receivers of every subscription, one path each: it
// verifies each request over its raw body, decides the answer and records
// the arrival in order.
type hookLog struct {
	t     testing.TB
	reply func(sub string, n, try int) int
	// held, when set, is called with each arrival before it is answered;
	// it reports whether it stopped the arrival's leader.
	held func(a arrival) bool

	mu       sync.Mutex
	arrivals []arrival
	tries    map[string]int // by subscription and event ID
}

func (l *hookLog) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	sub := strings.TrimPrefix(req.URL.Path, "/")
	raw, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := verifyRaw(DeriveSecret(testMaster, sub), req.Header, raw, time.Now()); err != nil {
		l.t.Errorf("%s: %v", sub, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var b WebhookBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var data struct {
		N int `json:"n"`
	}
	if err := dec.Decode(&b); err != nil || json.Unmarshal(b.Event.Data, &data) != nil {
		l.t.Errorf("%s: body %s: %v", sub, raw, err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if b.Subscription != sub || req.Header.Get(HeaderWebhookID) != b.Event.ID {
		l.t.Errorf("%s: delivery for %q with webhook-id %q, event %q", sub, b.Subscription, req.Header.Get(HeaderWebhookID), b.Event.ID)
	}
	epoch, _ := strconv.Atoi(req.Header.Get("X-Test-Epoch"))
	l.mu.Lock()
	l.tries[sub+" "+b.Event.ID]++
	try := l.tries[sub+" "+b.Event.ID]
	l.mu.Unlock()
	a := arrival{sub: sub, epoch: epoch, seq: b.Sequence, n: data.N, id: b.Event.ID, raw: raw, status: http.StatusNoContent}
	if l.reply != nil {
		a.status = l.reply(sub, data.N, try)
	}
	if l.held != nil {
		a.killed = l.held(a)
	}
	l.mu.Lock()
	l.arrivals = append(l.arrivals, a)
	l.mu.Unlock()
	w.WriteHeader(a.status)
}

func (l *hookLog) of(sub string) []arrival {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []arrival
	for _, a := range l.arrivals {
		if a.sub == sub {
			out = append(out, a)
		}
	}
	return out
}

// Ways a leader is stopped.
const (
	stopInHandler = "while the receiver holds a delivery"
	stopAfterAck  = "just after an acknowledgement"
	stopInBackoff = "while waiting to retry"
)

// leaders runs one sender at a time over a store, as successive leaders:
// a stop ends the current one at a chosen point, and the test then starts
// the next, on a reopened store for a disk store (a node restart).
type leaders struct {
	mu       sync.Mutex
	epoch    int
	cancel   context.CancelFunc
	stopped  bool
	stops    map[string]int
	armed    string
	stopped1 chan struct{}
}

// stop ends the leader of epoch when kind is the point armed.
func (l *leaders) stop(epoch int, kind string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if epoch != l.epoch || l.stopped || l.armed != kind {
		return false
	}
	l.stopped, l.armed = true, ""
	l.stops[kind]++
	l.cancel()
	l.stopped1 <- struct{}{}
	return true
}

// arm makes kind the next point to stop the current leader at, in place
// of any armed before.
func (l *leaders) arm(kind string) {
	l.mu.Lock()
	if !l.stopped {
		l.armed = kind
	}
	l.mu.Unlock()
}

func TestAtLeastOnceAcrossLeaderChanges(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		const (
			publishers, each = 3, 80
			maxStops         = 15
			armEvery         = 13
		)
		// picky refuses every seventh event for good and every fifth the
		// first time it is offered.
		hooks := &hookLog{t: t, tries: map[string]int{}, reply: func(sub string, n, try int) int {
			switch {
			case sub != "picky":
				return http.StatusNoContent
			case n%7 == 0:
				return http.StatusBadRequest
			case n%5 == 0 && try == 1:
				return http.StatusServiceUnavailable
			}
			return http.StatusOK
		}}
		subs := []Subscription{
			hookSub("all", "https://hooks.test/all"),
			{ID: "even", Endpoint: "https://hooks.test/even", Filter: `data.even`},
			{ID: "acme", Endpoint: "https://hooks.test/acme", Tenants: []string{"acme"}},
			hookSub("picky", "https://hooks.test/picky"),
		}
		matches := func(sub string, n int) bool {
			switch sub {
			case "even":
				return n%2 == 0
			case "acme":
				return n%3 == 0
			}
			return true
		}
		event := func(n int) Event {
			e := Event{Track: TrackAuthz, Type: "relationship.written", Subject: fmt.Sprintf("doc:%d", n),
				Data: json.RawMessage(fmt.Sprintf(`{"n":%d,"even":%t}`, n, n%2 == 0))}
			if n%3 == 0 {
				e.Tenant = "acme"
			}
			return e
		}

		l := &leaders{stops: map[string]int{}, stopped1: make(chan struct{}, 1)}
		var arrived atomic.Int64
		kinds := []string{stopInHandler, stopAfterAck, stopInBackoff}
		// Every armEvery arrivals the kind of stop made least so far is
		// armed, until maxStops leaders have been stopped.
		hooks.held = func(a arrival) bool {
			if arrived.Add(1)%armEvery == 0 {
				l.mu.Lock()
				total, next := 0, kinds[0]
				for _, k := range kinds {
					total += l.stops[k]
					if l.stops[k] < l.stops[next] {
						next = k
					}
				}
				l.mu.Unlock()
				if total < maxStops {
					l.arm(next)
				}
			}
			return l.stop(a.epoch, stopInHandler)
		}

		var pubMu sync.RWMutex // held for writing while one leader hands over to the next
		bus := openBus(t, m)
		for _, s := range subs {
			if err := bus.Create(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		var done chan struct{}
		start := func() {
			c, cancel := context.WithCancel(ctx)
			l.mu.Lock()
			l.epoch++
			epoch := l.epoch
			l.cancel, l.stopped = cancel, false
			l.mu.Unlock()
			snd := testSender(t, bus, nil, func(c *SenderConfig) {
				c.Guard = nil
				c.transport = handlerTransport{h: hooks, epoch: epoch}
				c.OnResult = func(_, res string) {
					switch res {
					case ResultDelivered:
						l.stop(epoch, stopAfterAck)
					case ResultRetried:
						l.stop(epoch, stopInBackoff)
					}
				}
			})
			done = make(chan struct{})
			go func(done chan struct{}) {
				defer close(done)
				snd.Run(c)
			}(done)
		}
		start()

		var pubs sync.WaitGroup
		for p := range publishers {
			pubs.Add(1)
			go func() {
				defer pubs.Done()
				for i := 0; i < each; {
					var evs []Event
					for k := 0; k < i%3+1 && i < each; k++ {
						evs = append(evs, event(1+p+publishers*i))
						i++
					}
					pubMu.RLock()
					_, err := bus.Publish(ctx, evs...)
					pubMu.RUnlock()
					if err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		published := make(chan struct{})
		go func() { pubs.Wait(); close(published) }()

		drained := func() bool {
			pubMu.RLock()
			defer pubMu.RUnlock()
			for _, s := range subs {
				if st, err := bus.Stats(s.ID); err != nil || st.Pending != 0 {
					return false
				}
			}
			return true
		}
		deadline := time.Now().Add(30 * time.Second)
		finished := false
		for !finished {
			if time.Now().After(deadline) {
				t.Fatalf("not drained after %d leaders", l.epoch)
			}
			select {
			case <-l.stopped1:
				// The next leader takes over once the last one has stopped.
				pubMu.Lock()
				<-done
				m = reopen()
				bus = openBus(t, m)
				start()
				pubMu.Unlock()
			case <-time.After(5 * time.Millisecond):
				select {
				case <-published:
					finished = drained()
				default:
				}
			}
		}
		l.mu.Lock()
		l.stopped = true // no stop while the last leader is ended
		l.cancel()
		l.mu.Unlock()
		<-done

		handovers := l.epoch - 1
		for _, k := range kinds {
			if l.stops[k] == 0 {
				t.Errorf("no leader was stopped %s (stops %v)", k, l.stops)
			}
		}
		for _, s := range subs {
			got := hooks.of(s.ID)
			want := map[int]bool{}
			for n := 1; n <= publishers*each; n++ {
				if matches(s.ID, n) {
					want[n] = true
				}
			}
			// Arrivals come in queue order: each is the event before it
			// again (a retry, or a redelivery after a leader change) or the
			// next one.
			var last uint64
			bySeq := map[uint64]arrival{}
			accepted := map[uint64]int{}
			lastOf := map[int]int{} // publisher -> its last n
			extraMin := 0
			for _, a := range got {
				switch {
				case a.seq == last:
					if first := bySeq[a.seq]; first.id != a.id || !bytes.Equal(first.raw, a.raw) {
						t.Fatalf("%s: sequence %d again as another delivery:\n%s\n%s", s.ID, a.seq, first.raw, a.raw)
					}
				case a.seq == last+1:
					if !want[a.n] {
						t.Fatalf("%s: delivered n=%d, which it does not select", s.ID, a.n)
					}
					delete(want, a.n)
					p := (a.n - 1) % publishers
					if prev, ok := lastOf[p]; ok && a.n <= prev {
						t.Fatalf("%s: publisher %d's n=%d after n=%d", s.ID, p, a.n, prev)
					}
					lastOf[p] = a.n
					bySeq[a.seq] = a
					last = a.seq
				default:
					t.Fatalf("%s: sequence %d arrived after %d", s.ID, a.seq, last)
				}
				if a.status < 300 {
					accepted[a.seq]++
					if a.killed {
						extraMin++ // accepted, never acknowledged: delivered again
					}
				}
			}
			if len(want) != 0 {
				t.Fatalf("%s: %d events never delivered", s.ID, len(want))
			}
			dead := deadSeqs(t, bus, s.ID)
			var wantDead []uint64
			extra := 0
			for seq := uint64(1); seq <= last; seq++ {
				a := bySeq[seq]
				if s.ID == "picky" && a.n%7 == 0 {
					wantDead = append(wantDead, seq)
					if accepted[seq] != 0 {
						t.Fatalf("%s: refused event %d accepted", s.ID, seq)
					}
					continue
				}
				if accepted[seq] == 0 {
					t.Fatalf("%s: event %d (n=%d) arrived but was never accepted", s.ID, seq, a.n)
				}
				extra += accepted[seq] - 1
			}
			if !eqSeqs(dead, wantDead) {
				t.Fatalf("%s: dead letters %v, want %v", s.ID, dead, wantDead)
			}
			for _, d := range mustDeadLetters(t, bus, s.ID) {
				if d.Status != http.StatusBadRequest || d.Event.ID != bySeq[d.Seq].id {
					t.Fatalf("%s: dead letter %+v", s.ID, d)
				}
			}
			// A leader has at most one delivery of each queue in flight, so
			// each handover repeats at most one event per subscription; one
			// stopped while the receiver held an accepted delivery repeats
			// that one for certain.
			if extra < extraMin || extra > handovers {
				t.Fatalf("%s: %d repeated acceptances, want %d to %d over %d handovers", s.ID, extra, extraMin, handovers, handovers)
			}
			st, err := bus.Stats(s.ID)
			if err != nil || st.Acked != last || st.Pending != 0 || st.DeadLetters != uint64(len(wantDead)) || st.Dropped != 0 {
				t.Fatalf("%s: stats %+v, %v; want %d acknowledged", s.ID, st, err, last)
			}
			t.Logf("%s: %d events, %d arrivals, %d repeated acceptances, %d dead letters", s.ID, last, len(got), extra, len(dead))
		}
		t.Logf("%d handovers: %v", handovers, l.stops)
	})
}

func mustDeadLetters(t testing.TB, b *Bus, id string) []DeadLetter {
	t.Helper()
	d, err := b.DeadLetters(id, 0, MaxMaxPending)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A receiver that stalls or keeps failing holds up only its own
// subscription: the others are delivered in order meanwhile, and the
// stalled one resumes in order where it stopped.
func TestSubscriptionsDoNotHoldEachOtherUp(t *testing.T) {
	b := newBusForHooks(t)
	release := make(chan struct{})
	var stalled atomic.Bool
	hooks := &hookLog{t: t, tries: map[string]int{}, reply: func(sub string, n, try int) int {
		switch sub {
		case "stalled":
			if n == 3 && !stalled.Swap(true) {
				<-release
			}
		case "failing":
			if n == 2 && try < 6 {
				return http.StatusServiceUnavailable
			}
		}
		return http.StatusNoContent
	}}
	for _, id := range []string{"fast", "stalled", "failing"} {
		if err := b.Create(ctx, hookSub(id, "https://hooks.test/"+id)); err != nil {
			t.Fatal(err)
		}
	}
	stop := run(testSender(t, b, nil, func(c *SenderConfig) {
		c.Guard, c.transport, c.MaxAttempts = nil, handlerTransport{h: hooks}, 8
		c.MinBackoff, c.MaxBackoff = 5*time.Millisecond, 5*time.Millisecond
	}))
	defer stop()
	var once sync.Once
	unstall := func() { once.Do(func() { close(release) }) }
	defer unstall() // before stop, should the test fail while it stalls
	publishNumbered(t, b, 1, 50)
	waitFor(t, "fast to be delivered", func() bool { st, _ := b.Stats("fast"); return st.Acked == 50 })
	if st, _ := b.Stats("stalled"); st.Acked != 2 {
		t.Fatalf("stalled subscription acknowledged %d, want 2", st.Acked)
	}
	unstall()
	waitFor(t, "every queue to drain", func() bool {
		for _, id := range []string{"stalled", "failing"} {
			if st, _ := b.Stats(id); st.Acked != 50 {
				return false
			}
		}
		return true
	})
	for _, id := range []string{"fast", "stalled", "failing"} {
		var ns []int
		for _, a := range hooks.of(id) {
			if a.status < 300 {
				ns = append(ns, a.n)
			}
		}
		if len(ns) != 50 {
			t.Fatalf("%s: %d accepted, want 50", id, len(ns))
		}
		for i, n := range ns {
			if n != i+1 {
				t.Fatalf("%s: accepted %v", id, ns)
			}
		}
	}
	if n := len(hooks.of("failing")); n != 55 {
		t.Fatalf("failing: %d arrivals, want 55 (five refusals of event 2)", n)
	}
}

func newBusForHooks(t testing.TB) *Bus {
	t.Helper()
	return openBus(t, memstore.New())
}

func publishNumbered(t testing.TB, b *Bus, from, to int) {
	t.Helper()
	for n := from; n <= to; n++ {
		e := Event{Track: TrackAgents, Type: "call.done", Subject: fmt.Sprintf("call:%d", n), Data: json.RawMessage(fmt.Sprintf(`{"n":%d}`, n))}
		if _, err := b.Publish(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
}

// The Standard Webhooks reference vector: SignWebhook and VerifyWebhook
// produce and accept the signature every Standard Webhooks library does.
func TestWebhookSignatureVector(t *testing.T) {
	secret, err := base64.StdEncoding.DecodeString("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	const id, want = "msg_p5jXN8AQM9LWM0D4loKWxJek", "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	ts := time.Unix(1614265330, 0)
	body := []byte(`{"test": 2432232314}`)
	if got := SignWebhook([][]byte{secret}, id, ts, body); got != want {
		t.Fatalf("SignWebhook = %s, want %s", got, want)
	}
	h := http.Header{}
	h.Set(HeaderWebhookID, id)
	h.Set(HeaderWebhookTimestamp, "1614265330")
	h.Set(HeaderWebhookSignature, "v1,bm9wZQ== "+want)
	if err := VerifyWebhook([][]byte{secret}, h, body, ts.Add(time.Minute), 0); err != nil {
		t.Fatalf("VerifyWebhook = %v", err)
	}
	if err := verifyRaw(secret, h, body, ts); err != nil {
		t.Fatalf("verifyRaw = %v", err)
	}
	// The same JSON with its whitespace changed is another body.
	if err := VerifyWebhook([][]byte{secret}, h, []byte(`{"test":2432232314}`), ts, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("compacted body = %v", err)
	}
}

// A receiver over TLS, reached through the egress guard, verifies every
// delivery over the raw body. The same body decoded and encoded again does
// not verify; a body changed in transit, a delivery replayed later or
// replayed to another subscription's endpoint is refused, and the sender
// dead-letters a refused delivery rather than retrying it.
func TestReceiverVerifiesTheRawBody(t *testing.T) {
	b := newBusForHooks(t)
	old := bytes.Repeat([]byte{9}, 32)
	type got struct {
		header http.Header
		raw    []byte
		err    error
	}
	var mu sync.Mutex
	var deliveries []got
	var rejected atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		sub := strings.TrimPrefix(req.URL.Path, "/")
		// The receiver was given the secret under the old master key; the
		// sender signs under the new one and the old one while it rotates.
		err := VerifyWebhook([][]byte{DeriveSecret(old, sub)}, req.Header, raw, time.Now(), 0)
		if err == nil {
			err = verifyRaw(DeriveSecret(old, sub), req.Header, raw, time.Now())
		}
		mu.Lock()
		deliveries = append(deliveries, got{req.Header.Clone(), raw, err})
		mu.Unlock()
		if err != nil {
			rejected.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	for _, id := range []string{"siem", "tampered"} {
		if err := b.Create(ctx, hookSub(id, srv.URL+"/"+id)); err != nil {
			t.Fatal(err)
		}
	}
	secrets, err := DeriveSecrets([][]byte{testMaster, old})
	if err != nil {
		t.Fatal(err)
	}
	guard := loopback()
	stop := run(testSender(t, b, nil, func(c *SenderConfig) {
		c.Secrets, c.RootCAs = secrets, pool
		// Bodies to "tampered" have one byte changed after signing, as by
		// something on the path.
		c.transport = tamper{base: guard.Transport(pool), path: "/tampered"}
	}))
	// Data whose bytes a decode and encode would change: key order, an
	// exponent, an escaped character.
	e := Event{Track: TrackPlatform, Type: "audit.record", Subject: "log:main",
		Data: json.RawMessage(`{"z":1,"a":"<é>","f":1.5e2,"s":"\u00e9"}`)}
	if _, err := b.Publish(ctx, e); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both deliveries settled", func() bool {
		a, _ := b.Stats("siem")
		d, _ := b.Stats("tampered")
		return a.Acked == 1 && d.DeadLetters == 1
	})
	stop()

	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) != 2 || rejected.Load() != 1 {
		t.Fatalf("%d deliveries, %d refused; want 2 and 1 (a refusal is not retried)", len(deliveries), rejected.Load())
	}
	var good got
	for _, d := range deliveries {
		if d.err == nil {
			good = d
		}
	}
	if good.raw == nil {
		t.Fatal("no delivery verified")
	}
	if dl := mustDeadLetters(t, b, "tampered"); len(dl) != 1 || dl[0].Status != http.StatusUnauthorized {
		t.Fatalf("tampered dead letters = %+v", dl)
	}
	if n := len(strings.Fields(good.header.Get(HeaderWebhookSignature))); n != 2 {
		t.Fatalf("%d signatures during the rotation, want 2", n)
	}
	var body WebhookBody
	if err := json.Unmarshal(good.raw, &body); err != nil || body.Event.Subject != "log:main" {
		t.Fatalf("body %s: %v", good.raw, err)
	}
	// Decoded and encoded again, the body is other bytes and the
	// signature no longer matches: a receiver must verify what arrived.
	var generic any
	if err := json.Unmarshal(good.raw, &generic); err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(generic)
	if bytes.Equal(again, good.raw) {
		t.Fatalf("re-encoding kept the bytes: %s", again)
	}
	secret := [][]byte{DeriveSecret(old, "siem")}
	at := time.Now()
	if err := VerifyWebhook(secret, good.header, again, at, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("re-encoded body = %v, want ErrBadSignature", err)
	}
	// Replayed later than the tolerance, or to another subscription's
	// endpoint (whose secret differs), the captured delivery is refused.
	if err := VerifyWebhook(secret, good.header, good.raw, at.Add(DefaultTolerance+time.Minute), 0); !errors.Is(err, ErrStale) {
		t.Fatalf("late replay = %v, want ErrStale", err)
	}
	if err := VerifyWebhook([][]byte{DeriveSecret(old, "tampered")}, good.header, good.raw, at, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replay to another subscription = %v, want ErrBadSignature", err)
	}
	if err := verifyRaw(DeriveSecret(old, "tampered"), good.header, good.raw, at); err == nil {
		t.Fatal("verifyRaw accepted a replay to another subscription")
	}
}

// tamper flips one byte of the body of requests to path after they are
// signed.
type tamper struct {
	base http.RoundTripper
	path string
}

func (t tamper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != t.path {
		return t.base.RoundTrip(req)
	}
	raw, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	raw[len(raw)/2] ^= 0x01
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(raw))
	out.ContentLength = int64(len(raw))
	return t.base.RoundTrip(out)
}
