package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
)

type transition struct {
	from, to breakerState
	failures int
	openFor  time.Duration
}

func testBreaker(threshold, open, maxOpen int) (*breaker, *clock, *[]transition) {
	clk := &clock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	var log []transition
	b := newBreaker(clk.now, BreakerConfig{FailureThreshold: threshold, OpenSeconds: open, MaxOpenSeconds: maxOpen},
		func(from, to breakerState, failures int, openFor time.Duration) {
			mu.Lock()
			log = append(log, transition{from, to, failures, openFor})
			mu.Unlock()
		})
	return b, clk, &log
}

// pass runs one request through b with result r, failing the test when b
// refuses it.
func pass(t *testing.T, b *breaker, r breakerResult) {
	t.Helper()
	tk, ok, retry := b.allow()
	if !ok {
		t.Fatalf("refused (retry %s) in state %s", retry, b.current())
	}
	b.done(tk, r)
}

func refused(t *testing.T, b *breaker, wantRetry time.Duration) {
	t.Helper()
	if _, ok, retry := b.allow(); ok || retry != wantRetry {
		t.Fatalf("allow: ok %v retry %s, want refused with retry %s", ok, retry, wantRetry)
	}
}

// The breaker opens after the threshold of failures in a row, and only in
// a row: a success starts the count again; an abandoned request does not
// count either way.
func TestBreakerOpensAfterFailuresInARow(t *testing.T) {
	b, _, log := testBreaker(3, 10, 40)
	pass(t, b, resultFailure)
	pass(t, b, resultFailure)
	pass(t, b, resultSuccess)
	pass(t, b, resultFailure)
	pass(t, b, resultNeutral)
	pass(t, b, resultFailure)
	if b.current() != breakerClosed || b.view().Failures != 2 {
		t.Fatalf("after 2 failures in a row: %+v", b.view())
	}
	pass(t, b, resultFailure)
	if b.current() != breakerOpen {
		t.Fatalf("after 3 failures in a row: %s", b.current())
	}
	refused(t, b, 10*time.Second)
	if want := []transition{{breakerClosed, breakerOpen, 3, 10 * time.Second}}; fmt.Sprint(*log) != fmt.Sprint(want) {
		t.Fatalf("transitions %v, want %v", *log, want)
	}
	v := b.view()
	if v.State != "open" || v.Failures != 3 || v.RetryAfterSeconds != 10 || v.OpenSeconds != 10 || v.Opened != 1 || v.LastFailure == nil {
		t.Fatalf("view %+v", v)
	}
}

// Open, then one probe after the open time; while it is out, everything
// else is refused for a second. A failed probe opens it again for twice
// as long, up to the maximum; a successful one closes it and the next
// opening starts from the base time again.
func TestBreakerProbeAndBackoff(t *testing.T) {
	b, clk, log := testBreaker(1, 10, 25)
	pass(t, b, resultFailure)
	for i, want := range []time.Duration{10, 20, 25, 25} {
		want *= time.Second
		clk.add(want - time.Millisecond)
		refused(t, b, time.Millisecond)
		clk.add(time.Millisecond)
		tk, ok, _ := b.allow()
		if !ok || !tk.probe || b.current() != breakerHalfOpen {
			t.Fatalf("round %d: no probe after %s: %v %+v %s", i, want, ok, tk, b.current())
		}
		refused(t, b, halfOpenRetry)
		b.done(tk, resultFailure)
		if v := b.view(); v.State != "open" {
			t.Fatalf("round %d: failed probe left %+v", i, v)
		}
		if i < 3 {
			next := min(2*want, 25*time.Second)
			refused(t, b, next)
		}
	}
	clk.add(25 * time.Second)
	pass(t, b, resultSuccess)
	if v := b.view(); v.State != "closed" || v.Failures != 0 || v.Opened != 5 || v.OpenSeconds != 0 {
		t.Fatalf("after a good probe: %+v", v)
	}
	pass(t, b, resultFailure)
	refused(t, b, 10*time.Second)
	var states []string
	for _, tr := range *log {
		states = append(states, tr.to.String())
	}
	want := "open half_open open half_open open half_open open half_open open half_open closed open"
	if got := strings.Join(states, " "); got != want {
		t.Fatalf("transitions\n%s\nwant\n%s", got, want)
	}
}

// A probe that says nothing about the upstream (its caller went away, or
// it never reached the upstream) frees the probe for the next request; one
// whose result never comes is given up after probeHold.
func TestBreakerProbeLost(t *testing.T) {
	b, clk, _ := testBreaker(1, 5, 5)
	pass(t, b, resultFailure)
	clk.add(5 * time.Second)
	pass(t, b, resultNeutral)
	if b.current() != breakerHalfOpen {
		t.Fatalf("neutral probe: %s", b.current())
	}
	tk, ok, _ := b.allow()
	if !ok || !tk.probe {
		t.Fatal("no second probe after a neutral one")
	}
	clk.add(probeHold - time.Second)
	refused(t, b, halfOpenRetry)
	clk.add(time.Second)
	tk2, ok, _ := b.allow()
	if !ok || !tk2.probe {
		t.Fatal("no new probe after probeHold")
	}
	// Both are probes of this half-open period; the first result decides.
	b.done(tk2, resultSuccess)
	b.done(tk, resultFailure)
	if b.current() != breakerClosed {
		t.Fatalf("late result of the lost probe changed the state: %s", b.current())
	}
}

// Results of requests let through before the last change of state are
// ignored: failures of calls started before the breaker opened do not
// extend it, and a slow success from before does not close it.
func TestBreakerStaleResults(t *testing.T) {
	b, clk, _ := testBreaker(2, 10, 10)
	var old []breakerTicket
	for range 4 {
		tk, ok, _ := b.allow()
		if !ok {
			t.Fatal("refused while closed")
		}
		old = append(old, tk)
	}
	b.done(old[0], resultFailure)
	b.done(old[1], resultFailure) // opens
	b.done(old[2], resultFailure)
	if v := b.view(); v.State != "open" || v.Opened != 1 || v.RetryAfterSeconds != 10 {
		t.Fatalf("after stale failures: %+v", v)
	}
	clk.add(10 * time.Second)
	probe, ok, _ := b.allow()
	if !ok {
		t.Fatal("no probe")
	}
	b.done(old[3], resultSuccess)
	if b.current() != breakerHalfOpen {
		t.Fatalf("a success from before it opened closed it: %s", b.current())
	}
	// A request that is not the probe (one let through while closed, in
	// the same generation) cannot exist in half-open, but a non-probe
	// ticket of this generation is ignored too.
	b.done(breakerTicket{gen: probe.gen}, resultSuccess)
	if b.current() != breakerHalfOpen {
		t.Fatalf("a non-probe result closed it: %s", b.current())
	}
	b.done(probe, resultSuccess)
	if b.current() != breakerClosed {
		t.Fatalf("probe: %s", b.current())
	}
}

// A change of state is reported after the one before it even when the
// observer is slow: the later change waits for the earlier to be delivered.
func TestBreakerReportsChangesInOrder(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	entered := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var seen []breakerState
	b := newBreaker(clk.now, BreakerConfig{FailureThreshold: 1, OpenSeconds: 1, MaxOpenSeconds: 4},
		func(from, to breakerState, failures int, openFor time.Duration) {
			mu.Lock()
			first := len(seen) == 0
			seen = append(seen, to)
			mu.Unlock()
			if first {
				close(entered)
				<-release
			}
		})
	tk, ok, _ := b.allow()
	if !ok {
		t.Fatal("a closed breaker refused a request")
	}
	opened := make(chan struct{})
	go func() {
		b.done(tk, resultFailure)
		close(opened)
	}()
	<-entered // the opening is being reported, and the observer is held

	clk.add(2 * time.Second)
	probed := make(chan struct{})
	go func() {
		if _, ok, _ := b.allow(); !ok {
			t.Error("the probe was refused after the open time")
		}
		close(probed)
	}()
	select {
	case <-probed:
		t.Fatal("the half-open change was reported while the opening was still being delivered")
	case <-time.After(50 * time.Millisecond):
	}
	if b.current() != breakerHalfOpen {
		t.Fatalf("state %s, want half_open: the state must not wait for the observer", b.current())
	}
	close(release)
	<-opened
	<-probed
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != breakerOpen || seen[1] != breakerHalfOpen {
		t.Fatalf("reported %v, want [open half_open]", seen)
	}
}

// Under concurrent requests, at most one probe is out at a time, every
// change of state is reported once and in an order the state machine
// allows, and the breaker ends where the last results put it.
func TestBreakerConcurrent(t *testing.T) {
	b, clk, log := testBreaker(4, 1, 4)
	var probes, maxProbes atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				tk, ok, _ := b.allow()
				if !ok {
					continue
				}
				if tk.probe {
					n := probes.Add(1)
					for {
						m := maxProbes.Load()
						if n <= m || maxProbes.CompareAndSwap(m, n) {
							break
						}
					}
				}
				r := resultSuccess
				switch {
				case failing.Load():
					r = resultFailure
				case (i+w)%7 == 0:
					r = resultNeutral
				}
				if tk.probe {
					probes.Add(-1)
				}
				b.done(tk, r)
			}
		})
	}
	for i := range 400 {
		clk.add(500 * time.Millisecond)
		if i == 300 {
			failing.Store(false)
		}
		time.Sleep(50 * time.Microsecond)
	}
	// Let a probe through on a clock past any open time, and stop.
	clk.add(5 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for b.current() != breakerClosed && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if m := maxProbes.Load(); m > 1 {
		t.Fatalf("%d probes out at once", m)
	}
	if b.current() != breakerClosed {
		t.Fatalf("ended %+v after the upstream recovered", b.view())
	}
	allowed := map[breakerState][]breakerState{
		breakerClosed:   {breakerOpen},
		breakerOpen:     {breakerHalfOpen},
		breakerHalfOpen: {breakerOpen, breakerClosed},
	}
	state := breakerClosed
	opens := 0
	for _, tr := range *log {
		if tr.from != state || !containsState(allowed[state], tr.to) {
			t.Fatalf("transition %s -> %s from state %s", tr.from, tr.to, state)
		}
		if tr.to == breakerOpen {
			opens++
		}
		state = tr.to
	}
	if opens < 2 || uint64(opens) != b.view().Opened {
		t.Fatalf("%d openings reported, %d counted", opens, b.view().Opened)
	}
}

func containsState(s []breakerState, x breakerState) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

type timeoutErr struct{}

func (timeoutErr) Error() string { return "i/o timeout" }
func (timeoutErr) Timeout() bool { return true }

// What counts as the upstream failing.
func TestResultOf(t *testing.T) {
	live := context.Background()
	gone, cancel := context.WithCancel(live)
	cancel()
	rpc := func(status int) error {
		return fmt.Errorf("call: %w", &mcp.RPCError{Status: status, Err: jsonrpc.NewError(-32603, "boom")})
	}
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want breakerResult
	}{
		{"answer", live, nil, resultSuccess},
		{"JSON-RPC error", live, rpc(200), resultSuccess},
		{"JSON-RPC error with 500", live, rpc(500), resultSuccess},
		{"JSON-RPC error from a proxy, 502", live, rpc(502), resultFailure},
		{"JSON-RPC error from a proxy, 503", live, rpc(503), resultFailure},
		{"JSON-RPC error from a proxy, 504", live, rpc(504), resultFailure},
		{"too large", live, mcp.ErrResponseTooLarge, resultSuccess},
		{"input required", live, mcp.ErrInputRequired, resultSuccess},
		{"upstream timeout", live, context.DeadlineExceeded, resultFailure},
		{"network timeout", live, &net.OpError{Op: "dial", Err: timeoutErr{}}, resultFailure},
		{"HTTP status", live, errors.New("upstream answered HTTP 500"), resultFailure},
		{"protocol", live, fmt.Errorf("%w: expected a response", mcp.ErrProtocol), resultFailure},
		{"refused", live, &net.OpError{Op: "dial", Err: errors.New("connection refused")}, resultFailure},
		{"agent went away", gone, context.Canceled, resultNeutral},
		{"agent went away during a timeout", gone, context.DeadlineExceeded, resultNeutral},
	} {
		if got := resultOf(c.ctx, c.err); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestBreakerConfig(t *testing.T) {
	var d BreakerConfig
	if err := d.validate(); err != nil || d != (BreakerConfig{5, 30, 300}) {
		t.Fatalf("defaults %+v %v", d, err)
	}
	long := BreakerConfig{OpenSeconds: 600}
	if err := long.validate(); err != nil || long.MaxOpenSeconds != 600 {
		t.Fatalf("max follows a long open time: %+v %v", long, err)
	}
	for _, c := range []struct {
		b    BreakerConfig
		want string
	}{
		{BreakerConfig{FailureThreshold: -1}, "failure_threshold"},
		{BreakerConfig{FailureThreshold: 1001}, "failure_threshold"},
		{BreakerConfig{OpenSeconds: -1}, "open_seconds"},
		{BreakerConfig{OpenSeconds: 3601}, "open_seconds"},
		{BreakerConfig{OpenSeconds: 60, MaxOpenSeconds: 30}, "max_open_seconds"},
		{BreakerConfig{MaxOpenSeconds: 3601}, "max_open_seconds"},
	} {
		if err := c.b.validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want an error about %s", c.b, err, c.want)
		}
	}
	src := `{"agents":[{"id":"a","owner":"o","token_sha256":"` + strings.Repeat("ab", 32) + `"}],
	  "upstreams":[{"name":"u","url":"http://127.0.0.1:1/mcp","breaker":{"failure_threshold":2,"open_seconds":0,"max_open_seconds":9999}}]}`
	if _, err := ParseConfig([]byte(src), nil); err == nil || !strings.Contains(err.Error(), "breaker.max_open_seconds") {
		t.Fatalf("ParseConfig: %v", err)
	}
	c, err := ParseConfig([]byte(strings.Replace(src, "9999", "60", 1)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Upstreams[0].Breaker; got != (BreakerConfig{2, 30, 60}) {
		t.Fatalf("parsed %+v", got)
	}
}

// flakyUpstream is a fake server behind a switch that makes it
// unreachable: the connection is cut, as a crashed server's would be.
// Every request is counted by JSON-RPC method, whether it got through or
// not.
type flakyUpstream struct {
	url  string
	down atomic.Bool
	mu   sync.Mutex
	hits map[string]int
}

func newFlakyUpstream(t *testing.T) *flakyUpstream {
	t.Helper()
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: t.TempDir(), Token: upstreamKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	f := &flakyUpstream{hits: map[string]int{}}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &m)
		f.mu.Lock()
		f.hits[m.Method]++
		f.mu.Unlock()
		if f.down.Load() {
			panic(http.ErrAbortHandler)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	f.url = ts.URL + "/mcp"
	return f
}

func (f *flakyUpstream) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[method]
}

func (e *env) ready(t *testing.T) readyView {
	t.Helper()
	rec := httptest.NewRecorder()
	e.gw.ReadyHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("readyz %d %v", rec.Code, rec.Header())
	}
	var v readyView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	head := httptest.NewRecorder()
	e.gw.ReadyHandler().ServeHTTP(head, httptest.NewRequest("HEAD", "/readyz", nil))
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Fatalf("HEAD readyz %d %q", head.Code, head.Body.String())
	}
	return v
}

// An upstream that goes away trips its breaker after the threshold:
// calls are then refused at once with 503 -31013 and a Retry-After,
// without reaching it, and an approved call keeps its grant; list
// refreshes keep the last good list; /readyz, the metrics and the audit
// log show it, and the other upstream is not affected. After the open
// time one request probes: a failed probe doubles the time open, a good
// one closes the breaker and the approved call runs once.
func TestBreakerThroughGateway(t *testing.T) {
	flaky := newFlakyUpstream(t)
	e := newEnv(t, func(c *Config) {
		u := c.Upstreams[0]
		u.Name, u.URL, u.ToolsTTLSeconds = "flaky", flaky.url, 1
		u.Breaker = BreakerConfig{FailureThreshold: 3, OpenSeconds: 10, MaxOpenSeconds: 40}
		c.Upstreams = append(c.Upstreams, u)
	})
	writePolicy(t, e, `{"version":1,"rules":[
	 {"id":"approve-translate","effect":"allow","agents":["bob-bot"],"upstreams":["flaky"],"tools":["translate"],"requires_approval":true},
	 {"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"tools":["*"]}]}`)
	if r := e.call(bobKey, "flaky.echo", map[string]any{"text": "up"}); r.text() != "up" {
		t.Fatalf("call while up: %s", r.raw)
	}
	if v := e.ready(t); v.Status != "ready" || v.Upstreams["flaky"].State != "closed" || v.Upstreams["fake"].State != "closed" || len(v.Upstreams) != 2 {
		t.Fatalf("readyz while up: %+v", v)
	}

	flaky.down.Store(true)
	for i := range 3 {
		if r := e.call(bobKey, "flaky.echo", map[string]any{"text": "x"}); r.errCode() != mcp.CodeUpstreamError {
			t.Fatalf("failing call %d: %s", i, r.raw)
		}
	}
	calls := flaky.count("tools/call")
	r := e.call(bobKey, "flaky.echo", map[string]any{"text": "x"})
	if r.status != 503 || r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "10" ||
		!strings.Contains(r.raw, "upstream flaky is failing") {
		t.Fatalf("call with the breaker open: %d %v %s", r.status, r.header, r.raw)
	}
	if flaky.count("tools/call") != calls {
		t.Fatal("a call reached the upstream with the breaker open")
	}
	if r := e.call(bobKey, "fake.echo", map[string]any{"text": "other"}); r.text() != "other" {
		t.Fatalf("the other upstream: %s", r.raw)
	}
	v := e.ready(t).Upstreams["flaky"]
	if v.State != "open" || v.Failures != 3 || v.RetryAfterSeconds != 10 || v.OpenSeconds != 10 || v.Opened != 1 ||
		v.LastFailure == nil || !v.LastFailure.Equal(e.clk.now()) {
		t.Fatalf("readyz with the breaker open: %+v", v)
	}

	// The tool list goes stale; the refresh is skipped and the last good
	// list stays.
	e.clk.add(2 * time.Second)
	lists := flaky.count("tools/list")
	names := strings.Join(toolNames(e.rpc(bobKey, "tools/list", nil, nil)), ",")
	if !strings.Contains(names, "flaky.echo") || !strings.Contains(names, "fake.echo") {
		t.Fatalf("tools/list with the breaker open: %s", names)
	}
	if flaky.count("tools/list") != lists {
		t.Fatal("a list refresh reached the upstream with the breaker open")
	}

	// An approved call refused by the breaker keeps its grant.
	args := map[string]any{"text": "hello", "language": "de"}
	r = e.call(bobKey, "flaky.translate", args, lang("de"))
	id, _ := r.errData()["approval_id"].(string)
	if r.errCode() != mcp.CodeApprovalPending || id == "" {
		t.Fatalf("call needing approval: %s", r.raw)
	}
	if r := e.admin("POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":600}`); r.status != 200 {
		t.Fatalf("approve: %s", r.raw)
	}
	if r := e.call(bobKey, "flaky.translate", args, lang("de")); r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "8" {
		t.Fatalf("approved call with the breaker open: %v %s", r.header, r.raw)
	}
	if r := e.admin("GET", "/admin/approvals/"+id, ""); r.body["status"] != "approved" {
		t.Fatalf("the grant after a refused call: %s", r.raw)
	}

	// After the open time the stale list's refresh is the probe; it fails
	// and the breaker opens for twice as long.
	e.clk.add(8 * time.Second)
	lists = flaky.count("tools/list")
	if r := e.call(bobKey, "flaky.translate", args, lang("de")); r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "20" {
		t.Fatalf("call after a failed probe: %v %s", r.header, r.raw)
	}
	if flaky.count("tools/list") != lists+1 {
		t.Fatalf("probe: %d list requests, want 1", flaky.count("tools/list")-lists)
	}
	if v := e.ready(t).Upstreams["flaky"]; v.State != "open" || v.OpenSeconds != 20 || v.Opened != 2 {
		t.Fatalf("readyz after a failed probe: %+v", v)
	}
	if !e.metric(`toolgate_upstream_breaker_state{upstream="flaky"} 2`) || !e.metric(`toolgate_upstream_breaker_state{upstream="fake"} 0`) {
		t.Fatal("breaker state gauges")
	}

	// The upstream comes back; the probe succeeds, the breaker closes and
	// the approved call runs, once.
	flaky.down.Store(false)
	e.clk.add(20 * time.Second)
	calls = flaky.count("tools/call")
	if r := e.call(bobKey, "flaky.translate", args, lang("de")); r.errCode() != 0 || r.text() == "" {
		t.Fatalf("approved call after recovery: %s", r.raw)
	}
	if flaky.count("tools/call") != calls+1 {
		t.Fatalf("%d calls reached the upstream, want 1", flaky.count("tools/call")-calls)
	}
	if r := e.call(bobKey, "flaky.translate", args, lang("de")); r.errCode() != mcp.CodeApprovalPending {
		t.Fatalf("the grant was not used: %s", r.raw)
	}
	if v := e.ready(t).Upstreams["flaky"]; v.State != "closed" || v.Failures != 0 || v.Opened != 2 || v.RetryAfterSeconds != 0 {
		t.Fatalf("readyz after recovery: %+v", v)
	}
	for _, m := range []string{
		`toolgate_upstream_breaker_state{upstream="flaky"} 0`,
		`toolgate_upstream_breaker_transitions_total{upstream="flaky",state="open"} 2`,
		`toolgate_upstream_breaker_transitions_total{upstream="flaky",state="half_open"} 2`,
		`toolgate_upstream_breaker_transitions_total{upstream="flaky",state="closed"} 1`,
		`toolgate_tool_calls_total{upstream="flaky",tool="echo",outcome="upstream_open"} 1`,
		`toolgate_tool_calls_total{upstream="flaky",tool="translate",outcome="upstream_open"} 2`,
	} {
		if !e.metric(m) {
			t.Errorf("metrics lack %s", m)
		}
	}
	open := 0
	for _, rec := range e.auditRecords() {
		var d struct {
			Outcome string `json:"outcome"`
		}
		_ = json.Unmarshal(rec.Data, &d)
		if rec.Event == "tool_call" && d.Outcome == "upstream_open" {
			open++
		}
	}
	if open != 3 {
		t.Fatalf("%d audit records with outcome upstream_open, want 3", open)
	}
}

// downSwitch puts a reverse proxy in front of target that cuts every
// connection while down is set, and counts the requests that got through.
func downSwitch(t *testing.T, target string) (proxyURL string, down *atomic.Bool, through *atomic.Int64) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	down, through = new(atomic.Bool), new(atomic.Int64)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			panic(http.ErrAbortHandler)
		}
		through.Add(1)
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts.URL + u.Path, down, through
}

// switchWiki puts the wiki upstream behind a down switch, with a one
// second list TTL and a breaker that opens on the first failure.
func switchWiki(t *testing.T, down **atomic.Bool, through **atomic.Int64) func(*Config) {
	return func(c *Config) {
		for i := range c.Upstreams {
			if u := &c.Upstreams[i]; u.Name == "wiki" {
				u.URL, *down, *through = downSwitch(t, u.URL)
				u.ToolsTTLSeconds = 1
				u.Breaker = BreakerConfig{FailureThreshold: 1, OpenSeconds: 30, MaxOpenSeconds: 30}
			}
		}
	}
}

// Resource reads are held by the breaker as calls are, and the resource
// list refresh keeps the last good list.
func TestBreakerResourceReads(t *testing.T) {
	var down *atomic.Bool
	var through *atomic.Int64
	e := newResEnv(t, noToolLimit, switchWiki(t, &down, &through))
	if got := strings.Join(resourceURIs(e.rpc(bobKey, mcp.MethodResourcesList, nil, nil)), ","); got != "wiki://pages/home,wiki://pages/leak" {
		t.Fatalf("resources while up: %s", got)
	}
	if c := contents(e.read(bobKey, "wiki://pages/home")); len(c) != 1 || c[0]["text"] != "Welcome" {
		t.Fatal("read while up")
	}
	down.Store(true)
	if r := e.read(bobKey, "wiki://pages/home"); r.errCode() != mcp.CodeUpstreamError {
		t.Fatalf("read while down: %s", r.raw)
	}
	r := e.read(bobKey, "wiki://pages/home")
	if r.status != 503 || r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "30" {
		t.Fatalf("read with the breaker open: %d %v %s", r.status, r.header, r.raw)
	}
	down.Store(false) // nothing may reach it while the breaker is open
	n := through.Load()
	e.clk.add(2 * time.Second)
	if got := strings.Join(resourceURIs(e.rpc(bobKey, mcp.MethodResourcesList, nil, nil)), ","); got != "wiki://pages/home,wiki://pages/leak" {
		t.Fatalf("resources with the breaker open: %s", got)
	}
	if r := e.read(bobKey, "wiki://pages/home"); r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "28" {
		t.Fatalf("read with the breaker open: %v %s", r.header, r.raw)
	}
	if through.Load() != n {
		t.Fatalf("%d requests reached the upstream with the breaker open", through.Load()-n)
	}
	e.clk.add(28 * time.Second)
	if c := contents(e.read(bobKey, "wiki://pages/home")); len(c) != 1 || c[0]["text"] != "Welcome" {
		t.Fatal("read after recovery")
	}
	if !e.metric(`toolgate_resource_reads_total{upstream="wiki",outcome="upstream_open"} 2`) {
		t.Fatal("upstream_open reads not counted")
	}
	if v := e.ready(t).Upstreams["wiki"]; v.State != "closed" || v.Opened != 1 {
		t.Fatalf("readyz after recovery: %+v", v)
	}
}

// Prompt gets are held by the breaker as calls are, and the prompt list
// refresh keeps the last good list.
func TestBreakerPromptGets(t *testing.T) {
	var down *atomic.Bool
	var through *atomic.Int64
	e := newPromptEnv(t, noToolLimit, switchWiki(t, &down, &through))
	if got := strings.Join(promptNames(e.rpc(bobKey, mcp.MethodPromptsList, nil, nil)), ","); !strings.Contains(got, "wiki.summary") {
		t.Fatalf("prompts while up: %s", got)
	}
	if got := messageTexts(e.getPrompt(bobKey, "wiki.summary", nil)); len(got) == 0 || got[0] != "Summarize the wiki" {
		t.Fatalf("get while up: %v", got)
	}
	down.Store(true)
	if r := e.getPrompt(bobKey, "wiki.summary", nil); r.errCode() != mcp.CodeUpstreamError {
		t.Fatalf("get while down: %s", r.raw)
	}
	r := e.getPrompt(bobKey, "wiki.summary", nil)
	if r.status != 503 || r.errCode() != mcp.CodeUpstreamOpen || r.header.Get("Retry-After") != "30" {
		t.Fatalf("get with the breaker open: %d %v %s", r.status, r.header, r.raw)
	}
	down.Store(false)
	n := through.Load()
	e.clk.add(2 * time.Second)
	if got := strings.Join(promptNames(e.rpc(bobKey, mcp.MethodPromptsList, nil, nil)), ","); !strings.Contains(got, "wiki.summary") {
		t.Fatalf("prompts with the breaker open: %s", got)
	}
	if through.Load() != n {
		t.Fatalf("%d requests reached the upstream with the breaker open", through.Load()-n)
	}
	e.clk.add(28 * time.Second)
	if got := messageTexts(e.getPrompt(bobKey, "wiki.summary", nil)); len(got) == 0 || got[0] != "Summarize the wiki" {
		t.Fatalf("get after recovery: %v", got)
	}
	if !e.metric(`toolgate_prompt_gets_total{upstream="wiki",prompt="summary",outcome="upstream_open"} 1`) {
		t.Fatal("upstream_open gets not counted")
	}
}
