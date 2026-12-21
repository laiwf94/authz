package events

// Delivery metrics and the lag of each subscription.
//
// A Monitor reads every subscription's queue at one revision every
// Interval and keeps what it read: how many events wait, how many were
// ever queued, dropped and dead-lettered, and the time of the oldest
// event still waiting. A subscription's lag is how long ago that oldest
// event happened (its Time: for a relationship change, the commit that
// made it), so it is the age of the freshest news the receiver is still
// missing, and it grows while the head of the queue is retried. An empty
// queue has no lag.
//
// A subscription lags when its lag exceeds its bound: its MaxLagSeconds,
// or the Monitor's MaxLag. A disabled subscription is not delivered on
// purpose and never lags. The Monitor logs each subscription that starts
// or stops lagging, calls OnLag, and reports authz_events_lag_exceeded,
// which the shipped alert rule watches.
//
// The counters of what the Sender did (deliveries by result and the time
// each try took) count from the process start, as every other counter
// does; the queue figures come from the store, so they hold across
// restarts and whichever node delivers.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// Backlog is one subscription's queue as read at one revision.
type Backlog struct {
	Subscription Subscription
	QueueStats
	// Oldest is the Time of the oldest event waiting; zero when none is.
	Oldest time.Time
}

// Backlogs returns every subscription's backlog, by ID, all read at one
// revision.
func (b *Bus) Backlogs() ([]Backlog, error) {
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	rt, err := b.current(r)
	if err != nil {
		return nil, err
	}
	out := make([]Backlog, 0, len(rt.matchers))
	for _, m := range rt.matchers {
		bl, err := backlog(r, m.sub.ID)
		if err != nil {
			return nil, err
		}
		bl.Subscription = m.Subscription()
		out = append(out, bl)
	}
	return out, nil
}

func backlog(r storage.Reader, id string) (Backlog, error) {
	q, err := readQueue(r, id)
	if err != nil {
		return Backlog{}, err
	}
	dc, err := readDeadCount(r, id)
	if err != nil {
		return Backlog{}, err
	}
	bl := Backlog{QueueStats: QueueStats{Queued: q.next - 1, Acked: q.acked, Pending: q.pending(), Dropped: q.dropped,
		DeadLetters: dc.held, DeadDiscarded: dc.discarded, Revision: r.Revision()}}
	if bl.Pending == 0 {
		return bl, nil
	}
	it, ok, err := r.Get(queueKey(id, q.acked+1))
	if err != nil {
		return Backlog{}, err
	}
	if !ok {
		return Backlog{}, fmt.Errorf("%w: subscription %s: entry %d is missing", ErrCorrupt, id, q.acked+1)
	}
	e, err := decode(it.Value)
	if err != nil {
		return Backlog{}, fmt.Errorf("subscription %s entry %d: %w", id, q.acked+1, err)
	}
	bl.Oldest = e.Time
	return bl, nil
}

// DefaultMaxLag is a Monitor's lag bound when MonitorConfig.MaxLag is 0.
const DefaultMaxLag = 5 * time.Minute

// MonitorConfig configures a Monitor.
type MonitorConfig struct {
	// Bus holds the subscriptions and their queues; required.
	Bus *Bus
	// Registry receives the metrics; required.
	Registry *metrics.Registry
	// MaxLag is the lag bound of a subscription that sets none; 0 is
	// DefaultMaxLag.
	MaxLag time.Duration
	// Interval is how often Run reads the queues; 0 is 15 s.
	Interval time.Duration
	// OnLag, when set, is called from Sample each time a subscription
	// starts or stops lagging.
	OnLag func(LagChange)
	Log   *slog.Logger
	Clock clock.Clock
}

// LagChange is a subscription starting (Exceeded) or stopping to lag.
type LagChange struct {
	Subscription string
	Exceeded     bool
	// Lag is the subscription's lag when the change was seen, Bound its
	// bound, and Pending how many events were waiting.
	Lag, Bound time.Duration
	Pending    uint64
}

// Monitor keeps the event stream's delivery metrics. Pass OnResult and
// OnTry to the Sender, and run Run (or call Sample) to read the queues.
type Monitor struct {
	cfg      MonitorConfig
	tries    *metrics.Histogram
	failures *metrics.Counter

	mu      sync.Mutex
	sampled bool
	at      time.Time // when the queues were read
	subs    []subSample
	lagging map[string]bool
}

type subSample struct {
	Backlog
	bound    time.Duration
	exceeded bool
}

// Metric families a Monitor reports.
const (
	metricDeliveries = "authz_events_deliveries_total"
	metricTries      = "authz_events_delivery_duration_seconds"
	metricFailures   = "authz_events_monitor_failures_total"
)

// NewMonitor checks cfg and registers the metrics.
func NewMonitor(cfg MonitorConfig) (*Monitor, error) {
	if cfg.Bus == nil {
		return nil, fmt.Errorf("%w: a monitor needs a bus", ErrInvalid)
	}
	if cfg.Registry == nil {
		return nil, fmt.Errorf("%w: a monitor needs a metrics registry", ErrInvalid)
	}
	if cfg.MaxLag < 0 || cfg.Interval < 0 {
		return nil, fmt.Errorf("%w: a monitor's bound and interval cannot be negative", ErrInvalid)
	}
	if cfg.MaxLag == 0 {
		cfg.MaxLag = DefaultMaxLag
	}
	if cfg.Interval == 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.OnLag == nil {
		cfg.OnLag = func(LagChange) {}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cfg.Clock = clock.Or(cfg.Clock)
	m := &Monitor{cfg: cfg, lagging: map[string]bool{}}
	r := cfg.Registry
	// Three results per subscription, and the subscriptions a store holds.
	r.LimitFamily(metricDeliveries, 3*MaxSubscriptions)
	m.tries = r.Histogram(metricTries, "", "Time each webhook delivery try took, from the request to the receiver's reply.")
	m.failures = r.Counter(metricFailures, "", "Times the event monitor could not read the subscriptions' queues.")
	r.Collect([]metrics.GaugeFamily{
		{Name: "authz_events_subscriptions", Help: "Event subscriptions in the store."},
		{Name: "authz_events_pending", Help: "Events queued for a subscription and not yet delivered."},
		{Name: "authz_events_queued", Help: "Events ever queued for a subscription."},
		{Name: "authz_events_dropped", Help: "Events not queued for a subscription because its queue was full."},
		{Name: "authz_events_dead_letters", Help: "Dead letters a subscription holds."},
		{Name: "authz_events_lag_seconds", Help: "Age of the oldest event waiting for delivery to a subscription; 0 when none waits."},
		{Name: "authz_events_lag_bound_seconds", Help: "The lag a subscription may reach before it counts as lagging."},
		{Name: "authz_events_lag_exceeded", Help: "1 while an enabled subscription's lag is over its bound, else 0."},
	}, m.collect)
	return m, nil
}

// OnResult counts a Sender's delivery results; pass it as
// SenderConfig.OnResult.
func (m *Monitor) OnResult(subscription, result string) {
	m.cfg.Registry.Counter(metricDeliveries, metrics.Labels("subscription", subscription, "result", result),
		"Webhook deliveries by subscription and result: delivered, retried (a failed try that will be tried again) or dead_lettered.").Inc()
}

// OnTry times a Sender's tries; pass it as SenderConfig.OnTry.
func (m *Monitor) OnTry(_ string, _ int, took time.Duration) { m.tries.Observe(took) }

// Run reads the queues every Interval until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := m.cfg.Clock.NewTicker(m.cfg.Interval)
	defer t.Stop()
	for {
		_ = m.Sample() // logged and counted
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// Sample reads every subscription's queue once, updates the metrics, and
// logs and reports each subscription that started or stopped lagging. On
// an error the queue metrics are withdrawn until a read succeeds, so a
// dashboard shows a gap rather than old figures, and
// authz_events_monitor_failures_total counts it.
func (m *Monitor) Sample() error {
	bls, err := m.cfg.Bus.Backlogs()
	now := m.cfg.Clock.Now()
	m.mu.Lock()
	if err != nil {
		m.sampled, m.subs = false, nil
		m.mu.Unlock()
		m.failures.Inc()
		m.cfg.Log.Error("event monitor cannot read the subscriptions' queues", "error", err.Error())
		return err
	}
	subs := make([]subSample, len(bls))
	var changes []LagChange
	live := make(map[string]bool, len(bls))
	for i, bl := range bls {
		s := subSample{Backlog: bl, bound: m.cfg.MaxLag}
		if bl.Subscription.MaxLagSeconds > 0 {
			s.bound = time.Duration(bl.Subscription.MaxLagSeconds) * time.Second
		}
		lag := lagAt(bl, now)
		s.exceeded = !bl.Subscription.Disabled && lag > s.bound
		id := bl.Subscription.ID
		live[id] = true
		if s.exceeded != m.lagging[id] {
			changes = append(changes, LagChange{Subscription: id, Exceeded: s.exceeded, Lag: lag, Bound: s.bound, Pending: bl.Pending})
			m.lagging[id] = s.exceeded
		}
		subs[i] = s
	}
	for id := range m.lagging {
		if !live[id] {
			delete(m.lagging, id) // deleted: nothing left to stop lagging
		}
	}
	m.sampled, m.at, m.subs = true, now, subs
	m.mu.Unlock()
	for _, c := range changes {
		if c.Exceeded {
			m.cfg.Log.Warn("event subscription is lagging", "subscription", c.Subscription,
				"lag", c.Lag.Round(time.Second).String(), "bound", c.Bound.String(), "pending", c.Pending)
		} else {
			m.cfg.Log.Info("event subscription caught up", "subscription", c.Subscription,
				"lag", c.Lag.Round(time.Second).String(), "bound", c.Bound.String(), "pending", c.Pending)
		}
		m.cfg.OnLag(c)
	}
	return nil
}

// Lagging lists the subscriptions lagging at the last Sample, by ID.
func (m *Monitor) Lagging() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, s := range m.subs {
		if s.exceeded {
			out = append(out, s.Subscription.ID)
		}
	}
	return out
}

// lagAt is a backlog's lag at now: the age of its oldest waiting event,
// never negative (a producer's clock may run ahead), 0 with none waiting.
func lagAt(bl Backlog, now time.Time) time.Duration {
	if bl.Pending == 0 || bl.Oldest.IsZero() {
		return 0
	}
	return max(now.Sub(bl.Oldest), 0)
}

// collect reports the last sample. The lag is the age of the oldest
// waiting event at the scrape, so it keeps growing between samples while
// the queue's head stays; whether it is over its bound is as Sample saw
// it, the same as the log and OnLag.
func (m *Monitor) collect(emit func(name, labels string, v float64)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.sampled {
		return
	}
	now := m.cfg.Clock.Now()
	emit("authz_events_subscriptions", "", float64(len(m.subs)))
	for _, s := range m.subs {
		l := metrics.Labels("subscription", s.Subscription.ID)
		emit("authz_events_pending", l, float64(s.Pending))
		emit("authz_events_queued", l, float64(s.Queued))
		emit("authz_events_dropped", l, float64(s.Dropped))
		emit("authz_events_dead_letters", l, float64(s.DeadLetters))
		emit("authz_events_lag_seconds", l, lagAt(s.Backlog, now).Seconds())
		emit("authz_events_lag_bound_seconds", l, s.bound.Seconds())
		emit("authz_events_lag_exceeded", l, b2f(s.exceeded))
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
