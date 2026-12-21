package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// exposition is a registry's samples, as "name{labels}" -> value.
func exposition(t testing.TB, r *metrics.Registry) map[string]float64 {
	t.Helper()
	var buf bytes.Buffer
	if err := r.Write(&buf); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, l := range strings.Split(buf.String(), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		i := strings.LastIndexByte(l, ' ')
		v, err := strconv.ParseFloat(l[i+1:], 64)
		if err != nil {
			t.Fatalf("sample %q: %v", l, err)
		}
		out[l[:i]] = v
	}
	return out
}

// subSeries returns the value of a per-subscription family's series, and
// whether it is there.
func subSeries(m map[string]float64, family, id string) (float64, bool) {
	v, ok := m[fmt.Sprintf(`%s{subscription=%q}`, family, id)]
	return v, ok
}

type lagLog struct {
	mu      sync.Mutex
	changes []LagChange
}

func (l *lagLog) add(c LagChange) { l.mu.Lock(); l.changes = append(l.changes, c); l.mu.Unlock() }

func (l *lagLog) take() []LagChange {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.changes
	l.changes = nil
	return out
}

func newMonitor(t testing.TB, b *Bus, clk clock.Clock, edit func(*MonitorConfig)) (*Monitor, *metrics.Registry, *lagLog, *bytes.Buffer) {
	t.Helper()
	reg, lags, logs := metrics.New(), &lagLog{}, &bytes.Buffer{}
	cfg := MonitorConfig{Bus: b, Registry: reg, Clock: clk, MaxLag: time.Minute, OnLag: lags.add,
		Log: slog.New(slog.NewTextHandler(logs, nil))}
	if edit != nil {
		edit(&cfg)
	}
	m, err := NewMonitor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m, reg, lags, logs
}

func timedEvent(n int, at time.Time) Event {
	e := relEvent(n, "")
	e.Time = at
	return e
}

func TestMonitorLag(t *testing.T) {
	clk := clock.NewFake(t0)
	b := openBus(t, memstore.New())
	for _, s := range []Subscription{
		sub("fast"), // the monitor's bound: 1 minute
		{ID: "slow", Endpoint: "https://hooks.example.com/slow", MaxLagSeconds: 600},
		{ID: "off", Endpoint: "https://hooks.example.com/off", Disabled: true},
		{ID: "none", Endpoint: "https://hooks.example.com/none", Types: []string{"approval.*"}},
	} {
		if err := b.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	m, reg, lags, logs := newMonitor(t, b, clk, nil)
	if got := exposition(t, reg); len(got) != 0 {
		// Nothing of the queues is reported before the first read; the
		// counters and the histogram have no series yet either.
		for k := range got {
			if strings.HasPrefix(k, "authz_events_") && !strings.HasPrefix(k, "authz_events_delivery_duration") &&
				!strings.HasPrefix(k, "authz_events_monitor_failures") {
				t.Fatalf("before the first sample: %s", k)
			}
		}
	}

	// Ten events that happened at t0, queued for fast, slow and off (a
	// disabled subscription keeps matching nothing new, but it held these
	// before it was disabled: publish first, then disable).
	if err := b.Update(ctx, Subscription{ID: "off", Endpoint: "https://hooks.example.com/off"}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10; i++ {
		if _, err := b.Publish(ctx, timedEvent(i, t0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Update(ctx, Subscription{ID: "off", Endpoint: "https://hooks.example.com/off", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	got := exposition(t, reg)
	if got["authz_events_subscriptions"] != 4 {
		t.Fatalf("subscriptions = %v", got["authz_events_subscriptions"])
	}
	for _, id := range []string{"fast", "slow", "off"} {
		for fam, want := range map[string]float64{"authz_events_pending": 10, "authz_events_queued": 10,
			"authz_events_dropped": 0, "authz_events_dead_letters": 0, "authz_events_lag_seconds": 0, "authz_events_lag_exceeded": 0} {
			if v, ok := subSeries(got, fam, id); !ok || v != want {
				t.Errorf("%s %s = %v (%v), want %v", fam, id, v, ok, want)
			}
		}
	}
	for id, want := range map[string]float64{"fast": 60, "slow": 600, "off": 60, "none": 60} {
		if v, _ := subSeries(got, "authz_events_lag_bound_seconds", id); v != want {
			t.Errorf("bound of %s = %v, want %v", id, v, want)
		}
	}
	if c := lags.take(); len(c) != 0 {
		t.Fatalf("lag changes at t0: %+v", c)
	}

	// Two minutes on: fast is over its minute; slow is inside its ten; off
	// is as old but is not delivered on purpose; none has nothing waiting.
	// Between samples the lag still grows at each scrape.
	clk.Advance(90 * time.Second)
	if v, _ := subSeries(exposition(t, reg), "authz_events_lag_seconds", "fast"); v != 90 {
		t.Fatalf("lag between samples = %v, want 90", v)
	}
	clk.Advance(30 * time.Second)
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	want := []LagChange{{Subscription: "fast", Exceeded: true, Lag: 2 * time.Minute, Bound: time.Minute, Pending: 10}}
	if c := lags.take(); !slices.Equal(c, want) {
		t.Fatalf("lag changes = %+v, want %+v", c, want)
	}
	if l := m.Lagging(); !slices.Equal(l, []string{"fast"}) {
		t.Fatalf("Lagging = %v", l)
	}
	got = exposition(t, reg)
	for id, want := range map[string][2]float64{"fast": {120, 1}, "slow": {120, 0}, "off": {120, 0}, "none": {0, 0}} {
		lag, _ := subSeries(got, "authz_events_lag_seconds", id)
		ex, _ := subSeries(got, "authz_events_lag_exceeded", id)
		if lag != want[0] || ex != want[1] {
			t.Errorf("%s: lag %v exceeded %v, want %v", id, lag, ex, want)
		}
	}
	if !strings.Contains(logs.String(), "event subscription is lagging") || !strings.Contains(logs.String(), "subscription=fast") {
		t.Fatalf("log:\n%s", logs)
	}
	// A sample that changes nothing reports nothing again.
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 0 {
		t.Fatalf("repeated: %+v", c)
	}

	// fast takes six events: the oldest waiting is now event 7, published
	// later, so its lag is measured from its own time.
	if _, err := b.Publish(ctx, timedEvent(11, t0.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	if err := b.Ack(ctx, "fast", 10); err != nil {
		t.Fatal(err)
	}
	clk.Advance(30 * time.Second)
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	want = []LagChange{{Subscription: "fast", Lag: 30 * time.Second, Bound: time.Minute, Pending: 1}}
	if c := lags.take(); !slices.Equal(c, want) {
		t.Fatalf("lag changes = %+v, want %+v", c, want)
	}
	if !strings.Contains(logs.String(), "event subscription caught up") {
		t.Fatalf("log:\n%s", logs)
	}
	got = exposition(t, reg)
	if v, _ := subSeries(got, "authz_events_pending", "fast"); v != 1 {
		t.Fatalf("pending = %v", v)
	}
	if v, _ := subSeries(got, "authz_events_queued", "fast"); v != 11 {
		t.Fatalf("queued = %v", v)
	}
	// An emptied queue has no lag however old its last event was.
	if err := b.Ack(ctx, "fast", 11); err != nil {
		t.Fatal(err)
	}
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if v, _ := subSeries(exposition(t, reg), "authz_events_lag_seconds", "fast"); v != 0 {
		t.Fatalf("lag of an empty queue = %v", v)
	}

	// Past ten minutes, slow lags too; then it is deleted while lagging:
	// its series go, nothing reports it caught up, and a new subscription
	// with its ID starts afresh.
	clk.Advance(8 * time.Minute)
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 1 || c[0].Subscription != "slow" || !c[0].Exceeded || c[0].Bound != 10*time.Minute {
		t.Fatalf("lag changes = %+v", c)
	}
	if err := b.Delete(ctx, "slow"); err != nil {
		t.Fatal(err)
	}
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 0 {
		t.Fatalf("after deleting: %+v", c)
	}
	got = exposition(t, reg)
	for k := range got {
		if strings.Contains(k, `"slow"`) {
			t.Fatalf("deleted subscription still reported: %s", k)
		}
	}
	if got["authz_events_subscriptions"] != 3 {
		t.Fatalf("subscriptions = %v", got["authz_events_subscriptions"])
	}
	if err := b.Create(ctx, Subscription{ID: "slow", Endpoint: "https://hooks.example.com/slow", MaxLagSeconds: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(ctx, timedEvent(12, clk.Now().Add(-2*time.Second))); err != nil {
		t.Fatal(err)
	}
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 1 || c[0].Subscription != "slow" || !c[0].Exceeded || c[0].Lag != 2*time.Second {
		t.Fatalf("recreated: %+v", c)
	}

	// An event stamped ahead of the monitor's clock has no lag yet.
	if err := b.Ack(ctx, "slow", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(ctx, timedEvent(13, clk.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if v, _ := subSeries(exposition(t, reg), "authz_events_lag_seconds", "slow"); v != 0 {
		t.Fatalf("lag of a future event = %v", v)
	}
}

// failingMVCC fails every snapshot while fail is set.
type failingMVCC struct {
	storage.MVCC
	mu   sync.Mutex
	fail bool
}

var errInjected = errors.New("injected read failure")

func (f *failingMVCC) set(v bool) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }

func (f *failingMVCC) Snapshot(rev storage.Revision) (storage.Reader, error) {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return nil, errInjected
	}
	return f.MVCC.Snapshot(rev)
}

func TestMonitorReadFailure(t *testing.T) {
	clk := clock.NewFake(t0)
	fm := &failingMVCC{MVCC: memstore.New()}
	b := openBus(t, fm)
	if err := b.Create(ctx, sub("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(ctx, timedEvent(1, t0.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	m, reg, lags, logs := newMonitor(t, b, clk, nil)
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 1 || !c[0].Exceeded {
		t.Fatalf("changes = %+v", c)
	}
	fm.set(true)
	if err := m.Sample(); !errors.Is(err, errInjected) {
		t.Fatalf("Sample = %v", err)
	}
	got := exposition(t, reg)
	if got["authz_events_monitor_failures_total"] != 1 {
		t.Fatalf("failures = %v", got["authz_events_monitor_failures_total"])
	}
	for k := range got {
		if strings.HasPrefix(k, "authz_events_lag") || strings.HasPrefix(k, "authz_events_pending") || k == "authz_events_subscriptions" {
			t.Fatalf("old figures reported after a failed read: %s", k)
		}
	}
	if !strings.Contains(logs.String(), "cannot read the subscriptions' queues") {
		t.Fatalf("log:\n%s", logs)
	}
	// A failed read is not a change of lag: once reads work again the
	// subscription is still lagging and nothing is reported twice.
	fm.set(false)
	if err := m.Sample(); err != nil {
		t.Fatal(err)
	}
	if c := lags.take(); len(c) != 0 {
		t.Fatalf("changes after recovery = %+v", c)
	}
	if v, _ := subSeries(exposition(t, reg), "authz_events_lag_exceeded", "one"); v != 1 {
		t.Fatalf("exceeded after recovery = %v", v)
	}
}

func TestMonitorConfig(t *testing.T) {
	b := openBus(t, memstore.New())
	for name, cfg := range map[string]MonitorConfig{
		"no bus":            {Registry: metrics.New()},
		"no registry":       {Bus: b},
		"negative bound":    {Bus: b, Registry: metrics.New(), MaxLag: -time.Second},
		"negative interval": {Bus: b, Registry: metrics.New(), Interval: -time.Second},
	} {
		if _, err := NewMonitor(cfg); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: NewMonitor = %v", name, err)
		}
	}
	m, err := NewMonitor(MonitorConfig{Bus: b, Registry: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	if m.cfg.MaxLag != DefaultMaxLag || m.cfg.Interval != 15*time.Second {
		t.Fatalf("defaults: %v %v", m.cfg.MaxLag, m.cfg.Interval)
	}
	if err := m.Sample(); err != nil { // no OnLag, no Log: the defaults take them
		t.Fatal(err)
	}
}

func TestMonitorRun(t *testing.T) {
	clk := clock.NewFake(t0)
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, sub("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(ctx, timedEvent(1, t0)); err != nil {
		t.Fatal(err)
	}
	m, _, lags, _ := newMonitor(t, b, clk, func(c *MonitorConfig) { c.Interval = 10 * time.Second })
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); m.Run(c) }()
	if err := clk.BlockUntil(ctx, 1); err != nil { // the ticker
		t.Fatal(err)
	}
	for range 7 { // 70 s: the minute passes at the sixth tick
		clk.Advance(10 * time.Second)
	}
	waitFor(t, "the lag to be seen", func() bool { return len(m.Lagging()) == 1 })
	cancel()
	<-done
	if c := lags.take(); len(c) != 1 || c[0].Subscription != "one" || !c[0].Exceeded || c[0].Lag <= time.Minute {
		t.Fatalf("changes = %+v", c)
	}
}

// TestMonitorWithSender wires a monitor to a webhook sender and checks the
// delivery counters and try timings against what the receivers saw, and
// the queue figures across a restart of the store.
func TestMonitorWithSender(t *testing.T) {
	stores(t, func(t *testing.T, mv storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, mv)
		good, flaky, bad := newReceiver(t, "good"), newReceiver(t, "flaky"), newReceiver(t, "bad")
		flaky.setReply(func(_ WebhookBody, try int) (int, http.Header) {
			if try < 3 {
				return http.StatusServiceUnavailable, nil
			}
			return http.StatusOK, nil
		})
		bad.setReply(func(b WebhookBody, _ int) (int, http.Header) {
			if b.Sequence%2 == 0 {
				return http.StatusBadRequest, nil
			}
			return http.StatusOK, nil
		})
		for _, s := range []Subscription{hookSub("good", good.srv.URL), hookSub("flaky", flaky.srv.URL), hookSub("bad", bad.srv.URL)} {
			if err := b.Create(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		m, reg, _, _ := newMonitor(t, b, nil, nil)
		var tries sync.Map // subscription -> *int, counted by OnTry
		count := func(id string) int {
			v, _ := tries.Load(id)
			if v == nil {
				return 0
			}
			return int(v.(*countVal).n.Load())
		}
		s := testSender(t, b, nil, func(c *SenderConfig) {
			c.OnResult = m.OnResult
			c.OnTry = func(id string, status int, took time.Duration) {
				v, _ := tries.LoadOrStore(id, &countVal{})
				v.(*countVal).n.Add(1)
				if status == 0 || took < 0 {
					t.Errorf("try of %s: status %d took %v", id, status, took)
				}
				m.OnTry(id, status, took)
			}
		})
		stop := run(s)
		publishN(t, b, 1, 10)
		waitFor(t, "every queue delivered", func() bool {
			for _, id := range []string{"good", "flaky", "bad"} {
				if st, _ := b.Stats(id); st.Acked != 10 {
					return false
				}
			}
			return true
		})
		stop()
		if err := m.Sample(); err != nil {
			t.Fatal(err)
		}
		got := exposition(t, reg)
		for k, want := range map[string]float64{
			`authz_events_deliveries_total{subscription="good",result="delivered"}`:    10,
			`authz_events_deliveries_total{subscription="flaky",result="delivered"}`:   10,
			`authz_events_deliveries_total{subscription="flaky",result="retried"}`:     20,
			`authz_events_deliveries_total{subscription="bad",result="delivered"}`:     5,
			`authz_events_deliveries_total{subscription="bad",result="dead_lettered"}`: 5,
			`authz_events_dead_letters{subscription="bad"}`:                            5,
			`authz_events_pending{subscription="flaky"}`:                               0,
			`authz_events_queued{subscription="good"}`:                                 10,
			`authz_events_delivery_duration_seconds_count`:                             50,
		} {
			if got[k] != want {
				t.Errorf("%s = %v, want %v", k, got[k], want)
			}
		}
		if count("good") != 10 || count("flaky") != 30 || count("bad") != 10 {
			t.Errorf("tries: good %d flaky %d bad %d", count("good"), count("flaky"), count("bad"))
		}
		if _, ok := got[`authz_events_deliveries_total{subscription="good",result="retried"}`]; ok {
			t.Error("a result that never happened has a series")
		}

		// The queue figures come from the store: a new monitor over the
		// store after a restart reports the same, its counters from zero.
		b = openBus(t, reopen())
		if _, err := b.Publish(ctx, timedEvent(11, t0)); err != nil {
			t.Fatal(err)
		}
		m2, reg2, _, _ := newMonitor(t, b, clock.NewFake(t0.Add(time.Hour)), nil)
		if err := m2.Sample(); err != nil {
			t.Fatal(err)
		}
		got = exposition(t, reg2)
		for k, want := range map[string]float64{
			`authz_events_queued{subscription="good"}`:       11,
			`authz_events_pending{subscription="good"}`:      1,
			`authz_events_dead_letters{subscription="bad"}`:  5,
			`authz_events_lag_seconds{subscription="good"}`:  3600,
			`authz_events_lag_exceeded{subscription="good"}`: 1,
		} {
			if got[k] != want {
				t.Errorf("after the restart %s = %v, want %v", k, got[k], want)
			}
		}
		if _, ok := got[`authz_events_deliveries_total{subscription="good",result="delivered"}`]; ok {
			t.Error("the new process counts deliveries it did not make")
		}
	})
}

type countVal struct{ n atomic.Int64 }

// TestBacklogsOneRevision checks Backlogs against Stats and Peek, and that
// it reads every queue at one revision.
func TestBacklogsOneRevision(t *testing.T) {
	b := openBus(t, memstore.New())
	for i := range 5 {
		s := sub(fmt.Sprintf("s%d", i))
		s.MaxPending = 3
		if err := b.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 5; i++ {
		if _, err := b.Publish(ctx, timedEvent(i, t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Ack(ctx, "s1", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeadLetter(ctx, "s2", 1, DeadLetterInfo{Attempts: 1, Error: "refused"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Ack(ctx, "s3", 3); err != nil {
		t.Fatal(err)
	}
	bls, err := b.Backlogs()
	if err != nil {
		t.Fatal(err)
	}
	if len(bls) != 5 {
		t.Fatalf("%d backlogs", len(bls))
	}
	for i, bl := range bls {
		id := fmt.Sprintf("s%d", i)
		st, err := b.Stats(id)
		if err != nil {
			t.Fatal(err)
		}
		if bl.Subscription.ID != id || bl.QueueStats != st || bl.Revision != bls[0].Revision {
			t.Fatalf("%s: backlog %+v, stats %+v", id, bl, st)
		}
		ds := peekAll(t, b, id)
		switch {
		case len(ds) == 0 && !bl.Oldest.IsZero():
			t.Fatalf("%s: empty queue with oldest %v", id, bl.Oldest)
		case len(ds) > 0 && !bl.Oldest.Equal(ds[0].Event.Time):
			t.Fatalf("%s: oldest %v, head of the queue %v", id, bl.Oldest, ds[0].Event.Time)
		}
	}
	// s0 dropped two of five (its bound is three); s1 has two acknowledged.
	if bls[0].Dropped != 2 || bls[0].Pending != 3 || !bls[0].Oldest.Equal(t0.Add(time.Second)) {
		t.Fatalf("s0 = %+v", bls[0])
	}
	if bls[1].Pending != 1 || !bls[1].Oldest.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("s1 = %+v", bls[1])
	}
	if bls[2].DeadLetters != 1 || bls[2].Pending != 2 {
		t.Fatalf("s2 = %+v", bls[2])
	}
	if bls[3].Pending != 0 || !bls[3].Oldest.IsZero() {
		t.Fatalf("s3 = %+v", bls[3])
	}
}

// TestBacklogsCorrupt checks that a queue whose head entry is missing or
// does not decode is reported, not taken for an empty queue.
func TestBacklogsCorrupt(t *testing.T) {
	for name, damage := range map[string]func(*storage.Batch){
		"missing":   func(bt *storage.Batch) { bt.Delete(queueKey("one", 1)) },
		"undecodes": func(bt *storage.Batch) { bt.Put(queueKey("one", 1), []byte("{")) },
		"counters":  func(bt *storage.Batch) { bt.Put(nextKey("one"), []byte("short")) },
	} {
		t.Run(name, func(t *testing.T) {
			mv := memstore.New()
			b := openBus(t, mv)
			if err := b.Create(ctx, sub("one")); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Publish(ctx, timedEvent(1, t0)); err != nil {
				t.Fatal(err)
			}
			var bt storage.Batch
			damage(&bt)
			if _, err := mv.Commit(&bt); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Backlogs(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Backlogs = %v, want ErrCorrupt", err)
			}
			m, reg, _, _ := newMonitor(t, b, clock.NewFake(t0), nil)
			if err := m.Sample(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Sample = %v", err)
			}
			if got := exposition(t, reg); got["authz_events_monitor_failures_total"] != 1 {
				t.Fatalf("failures = %v", got["authz_events_monitor_failures_total"])
			}
		})
	}
}
