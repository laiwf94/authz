package gateway

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// A circuit breaker per upstream stops the gateway from sending requests to
// an upstream that keeps failing: after FailureThreshold failures in a row
// it opens, and for OpenSeconds every call, read and prompt get is refused
// at once with 503 -31013 and a Retry-After, and list refreshes keep the
// last good list instead of waiting on a timeout. Then one request is let
// through as a probe (half-open): if it succeeds the breaker closes, and if
// it fails the breaker opens again for twice as long, up to
// MaxOpenSeconds.
//
// A failure is the upstream not answering: a timeout, a refused or broken
// connection, an HTTP error status without a JSON-RPC answer (or a
// JSON-RPC error sent with 502, 503 or 504, as a proxy in front of the
// upstream would), a broken answer, a stdio process that exited. An answer
// is a success even when it is a JSON-RPC error, a tool error, a response
// over the size limit or a request for input, since the upstream is
// working. A request the agent abandoned (its context ended) counts as
// neither.

// breakerState is a breaker's state.
type breakerState int

const (
	breakerClosed breakerState = iota
	breakerHalfOpen
	breakerOpen
)

func (s breakerState) String() string {
	switch s {
	case breakerHalfOpen:
		return "half_open"
	case breakerOpen:
		return "open"
	default:
		return "closed"
	}
}

// probeHold is how long the breaker waits for a probe's result before it
// lets another request probe. A probe's result normally arrives within the
// upstream's timeout; this covers one whose caller never reported it.
const probeHold = 3 * time.Minute

// halfOpenRetry is the Retry-After given to requests refused while a probe
// is in flight.
const halfOpenRetry = time.Second

// breakerResult is what one request tells the breaker.
type breakerResult int

const (
	resultNeutral breakerResult = iota // abandoned or never sent: says nothing about the upstream
	resultSuccess
	resultFailure
)

// breakerTicket is what allow hands a request it lets through, to be given
// back to done with the request's result.
type breakerTicket struct {
	gen   uint64
	probe bool
}

// breakerChange is a change of state waiting to be reported to onChange.
type breakerChange struct {
	from, to breakerState
	failures int
	openFor  time.Duration
}

// breaker is one upstream's circuit breaker. Its clock is the gateway's.
type breaker struct {
	now       func() time.Time
	threshold int
	base, max time.Duration
	// onChange is called, without mu held, once for each change of state,
	// in the order the changes happened.
	onChange func(from, to breakerState, failures int, openFor time.Duration)

	// Changes are queued under mu and delivered under notifyMu, which
	// whoever delivers holds while it drains the queue, so a change that
	// happened later is never reported before one that happened earlier.
	notifyMu sync.Mutex
	pending  []breakerChange

	mu        sync.Mutex
	state     breakerState
	gen       uint64 // incremented on every change of state
	failures  int    // failures in a row while closed
	openFor   time.Duration
	openUntil time.Time
	probing   bool
	probeAt   time.Time
	// Totals for /readyz.
	opened   uint64
	lastFail time.Time
}

func newBreaker(now func() time.Time, bc BreakerConfig, onChange func(from, to breakerState, failures int, openFor time.Duration)) *breaker {
	_ = bc.validate() // defaults for a config that was not validated; a validated one is unchanged
	return &breaker{now: now, threshold: bc.FailureThreshold,
		base: time.Duration(bc.OpenSeconds) * time.Second, max: time.Duration(bc.MaxOpenSeconds) * time.Second,
		onChange: onChange}
}

// allow reports whether a request may go to the upstream now. When it may
// not, retry is how long until it is worth asking again. A request let
// through must call done with the ticket, once.
func (b *breaker) allow() (t breakerTicket, ok bool, retry time.Duration) {
	b.mu.Lock()
	now := b.now()
	switch b.state {
	case breakerClosed:
		t = breakerTicket{gen: b.gen}
		b.mu.Unlock()
		return t, true, 0
	case breakerOpen:
		if now.Before(b.openUntil) {
			retry = b.openUntil.Sub(now)
			b.mu.Unlock()
			return t, false, retry
		}
		from := b.state
		b.setLocked(breakerHalfOpen)
		b.probing, b.probeAt = true, now
		t = breakerTicket{gen: b.gen, probe: true}
		b.queueLocked(from)
		b.mu.Unlock()
		b.deliver()
		return t, true, 0
	default: // half-open
		if b.probing && now.Sub(b.probeAt) < probeHold {
			b.mu.Unlock()
			return t, false, halfOpenRetry
		}
		b.probing, b.probeAt = true, now
		t = breakerTicket{gen: b.gen, probe: true}
		b.mu.Unlock()
		return t, true, 0
	}
}

// done records the result of a request allow let through. A result from a
// request let through before the last change of state is ignored: it
// describes the upstream as it was then.
func (b *breaker) done(t breakerTicket, r breakerResult) {
	b.mu.Lock()
	if r == resultFailure {
		b.lastFail = b.now()
	}
	if t.gen != b.gen {
		b.mu.Unlock()
		return
	}
	from := b.state
	switch b.state {
	case breakerClosed:
		switch r {
		case resultSuccess:
			b.failures = 0
		case resultFailure:
			b.failures++
			if b.failures >= b.threshold {
				b.openFor = b.base
				b.openLocked()
			}
		}
	case breakerHalfOpen:
		if !t.probe {
			break
		}
		b.probing = false
		switch r {
		case resultSuccess:
			b.failures, b.openFor = 0, 0
			b.setLocked(breakerClosed)
		case resultFailure:
			b.openFor = min(2*b.openFor, b.max)
			b.openLocked()
		}
	}
	if b.state != from {
		b.queueLocked(from)
	}
	b.mu.Unlock()
	b.deliver()
}

func (b *breaker) openLocked() {
	b.openUntil = b.now().Add(b.openFor)
	b.opened++
	b.setLocked(breakerOpen)
}

func (b *breaker) setLocked(s breakerState) {
	b.state = s
	b.gen++
}

// queueLocked records that the state changed from from to the current one.
func (b *breaker) queueLocked(from breakerState) {
	if b.onChange != nil {
		b.pending = append(b.pending, breakerChange{from, b.state, b.failures, b.openFor})
	}
}

// deliver reports the queued changes to onChange in order. It runs without
// mu held, so a slow observer never blocks allow and done.
func (b *breaker) deliver() {
	b.notifyMu.Lock()
	defer b.notifyMu.Unlock()
	for {
		b.mu.Lock()
		if len(b.pending) == 0 {
			b.mu.Unlock()
			return
		}
		c := b.pending[0]
		b.pending = b.pending[1:]
		b.mu.Unlock()
		b.onChange(c.from, c.to, c.failures, c.openFor)
	}
}

// breakerView is one upstream in /readyz.
type breakerView struct {
	State string `json:"state"`
	// Failures is the failures in a row: counting towards the threshold
	// while closed, the ones that opened it otherwise.
	Failures int `json:"failures"`
	// RetryAfterSeconds is, while open, how long until a probe is let
	// through.
	RetryAfterSeconds int64 `json:"retry_after_seconds,omitempty"`
	// OpenSeconds is, while open or half-open, how long it is (or was)
	// open for this time.
	OpenSeconds int64 `json:"open_seconds,omitempty"`
	// Opened is how many times it has opened since the upstream was
	// configured.
	Opened uint64 `json:"opened"`
	// LastFailure is when the last request failed, if one has.
	LastFailure *time.Time `json:"last_failure,omitempty"`
}

func (b *breaker) view() breakerView {
	b.mu.Lock()
	defer b.mu.Unlock()
	v := breakerView{State: b.state.String(), Failures: b.failures, Opened: b.opened}
	if b.state != breakerClosed {
		v.OpenSeconds = int64(b.openFor / time.Second)
	}
	if b.state == breakerOpen {
		v.RetryAfterSeconds = int64((b.openUntil.Sub(b.now()) + time.Second - 1) / time.Second)
	}
	if !b.lastFail.IsZero() {
		t := b.lastFail.UTC()
		v.LastFailure = &t
	}
	return v
}

func (b *breaker) current() breakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// resultOf classifies the outcome of an upstream request made under ctx
// (the caller's context, not the one with the upstream timeout).
func resultOf(ctx context.Context, err error) breakerResult {
	if err == nil {
		return resultSuccess
	}
	if ctx.Err() != nil {
		return resultNeutral // the agent went away; the upstream's timeout is on a child context
	}
	var re *mcp.RPCError
	switch {
	case errors.As(err, &re):
		switch re.Status {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return resultFailure // a proxy in front of the upstream says it is unavailable
		}
		return resultSuccess // the upstream answered, with an error
	case errors.Is(err, mcp.ErrResponseTooLarge), errors.Is(err, mcp.ErrInputRequired):
		return resultSuccess // the upstream answered
	default:
		return resultFailure
	}
}

// breakerOpenErr is the error a request refused by an open breaker gets.
func breakerOpenErr(up string, retry time.Duration) *mcp.Error {
	e := rpcErr(http.StatusServiceUnavailable, mcp.CodeUpstreamOpen, nil,
		"upstream %s is failing, so requests to it are paused", up)
	e.RetryAfter = max(retry, time.Second)
	return e
}

// errBreakerOpen is the error a list refresh skipped by an open breaker
// returns when there is no earlier list to fall back on.
type errBreakerOpen struct{ up string }

func (e errBreakerOpen) Error() string {
	return "upstream " + e.up + " is failing, so requests to it are paused"
}

// breakerFamilies are the gauges collected from the breakers at each
// scrape.
var breakerFamilies = []metrics.GaugeFamily{
	{Name: "toolgate_upstream_breaker_state", Help: "Each upstream's circuit breaker: 0 closed, 1 half-open (a probe is let through), 2 open (requests refused)."},
}

// collectBreakers reports breakerFamilies for the upstreams in force.
func (g *Gateway) collectBreakers() {
	g.m.Collect(breakerFamilies, func(emit func(name, labels string, v float64)) {
		set := g.upstreams()
		for _, name := range set.names {
			emit("toolgate_upstream_breaker_state", metrics.Labels("upstream", name), float64(set.get(name).br.current()))
		}
	})
}

// newUpstreamBreaker builds the breaker of the upstream named name, which
// logs and counts its changes of state.
func (g *Gateway) newUpstreamBreaker(name string, bc BreakerConfig) *breaker {
	return newBreaker(g.now, bc, func(from, to breakerState, failures int, openFor time.Duration) {
		g.count("toolgate_upstream_breaker_transitions_total", metrics.Labels("upstream", name, "state", to.String()),
			"Changes of state of the upstreams' circuit breakers, by the state entered.")
		switch to {
		case breakerOpen:
			g.log.Warn("upstream circuit opened", "upstream", name, "from", from.String(), "failures", failures, "open_for", openFor.String())
		case breakerHalfOpen:
			g.log.Info("upstream circuit half-open, probing", "upstream", name)
		default:
			g.log.Info("upstream circuit closed", "upstream", name)
		}
	})
}

// readyView is the body of the admin /readyz.
type readyView struct {
	Status    string                 `json:"status"`
	Upstreams map[string]breakerView `json:"upstreams"`
}

// ReadyHandler answers the admin readiness probe while the gateway is not
// draining: 200 with each upstream's breaker. An open breaker does not
// make the gateway unready: every replica shares the upstream, so taking
// them all out of the load balancer would turn one upstream's outage into
// an outage of every tool. The detail is for operators and dashboards.
func (g *Gateway) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := g.upstreams()
		v := readyView{Status: "ready", Upstreams: make(map[string]breakerView, len(set.names))}
		for _, name := range set.names {
			v.Upstreams[name] = set.get(name).br.view()
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, v)
	})
}
