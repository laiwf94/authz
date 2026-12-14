package gateway

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
)

// switchedUpstream is a fake upstream behind a switch. Each tools/call
// is decided once, when it arrives: served while the switch is up, cut
// (the connection dropped, as a crashed server's would be) while it is
// down. Both are counted, so a test can match what reached the upstream
// with what the agents were told.
type switchedUpstream struct {
	url         string
	down        atomic.Bool
	served, cut atomic.Int64 // tools/call requests
	alternate   atomic.Bool  // cut every other tools/call instead
	n           atomic.Int64
}

func newSwitchedUpstream(t *testing.T) *switchedUpstream {
	t.Helper()
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: t.TempDir(), Token: upstreamKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	s := &switchedUpstream{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"tools/call"`)) {
				down := s.down.Load()
				if s.alternate.Load() {
					down = s.n.Add(1)%2 == 0
				}
				if down {
					s.cut.Add(1)
					panic(http.ErrAbortHandler)
				}
				s.served.Add(1)
			}
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	s.url = ts.URL + "/mcp"
	return s
}

func (s *switchedUpstream) hits() int64 { return s.served.Load() + s.cut.Load() }

// outcomes counts what agents were told about calls to one upstream.
type outcomes struct {
	ok, failed, open atomic.Int64
}

// record classifies r, a call whose result should be text: the result,
// the upstream failing (502 -31002), or the breaker refusing it (503
// -31013 with a Retry-After of at least a second). Anything else fails
// the test.
func (o *outcomes) record(t *testing.T, r reply, text string) {
	switch {
	case r.text() == text:
		o.ok.Add(1)
	case r.status == http.StatusBadGateway && r.errCode() == mcp.CodeUpstreamError:
		o.failed.Add(1)
	case r.status == http.StatusServiceUnavailable && r.errCode() == mcp.CodeUpstreamOpen:
		if s, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || s < 1 {
			t.Errorf("refused without a Retry-After: %v", r.header)
		}
		o.open.Add(1)
	default:
		t.Errorf("unexpected answer: %d %s", r.status, r.raw)
	}
}

// metricValue is the value of one series on the admin /metrics, 0 when
// it is absent.
func (e *env) metricValue(t *testing.T, series string) float64 {
	t.Helper()
	return seriesValue(t, e.admin("GET", "/metrics", "").raw, series)
}

// seriesValue is the value of one series in text, in the Prometheus text
// format; 0 when it is absent.
func seriesValue(t *testing.T, text, series string) float64 {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), series+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatalf("%s: %v", series, err)
			}
			return f
		}
	}
	return 0
}

// halting returns a stop channel for traffic and the function that
// closes it and waits for the agents, which also runs at cleanup, before
// the servers close, when the test ends early.
func halting(t *testing.T) (<-chan struct{}, *sync.WaitGroup, func()) {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var once sync.Once
	halt := func() { once.Do(func() { close(stop); wg.Wait() }) }
	t.Cleanup(halt)
	return stop, &wg, halt
}

// traffic runs n agents calling tool in a loop until stop is closed,
// recording what they are told. A refused call is retried after a
// millisecond rather than at once.
func (e *env) traffic(t *testing.T, wg *sync.WaitGroup, stop <-chan struct{}, n int, tool string, o *outcomes) {
	for range n {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				before := o.open.Load()
				o.record(t, e.call(bobKey, tool, map[string]any{"text": "f"}), "f")
				if o.open.Load() != before {
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
}

// checkAccounts matches what reached the upstream with what the agents
// were told: every call answered reached it once and was served, every
// failure reached it once and was cut, and no call the breaker refused
// reached it at all. The metrics agree.
func (e *env) checkAccounts(t *testing.T, up *switchedUpstream, name string, o *outcomes) {
	t.Helper()
	if up.served.Load() != o.ok.Load() || up.cut.Load() != o.failed.Load() {
		t.Errorf("upstream served %d and cut %d calls; agents were told %d ran, %d failed, %d refused",
			up.served.Load(), up.cut.Load(), o.ok.Load(), o.failed.Load(), o.open.Load())
	}
	for outcome, want := range map[string]int64{"ok": o.ok.Load(), "upstream_error": o.failed.Load(), "upstream_open": o.open.Load()} {
		series := `toolgate_tool_calls_total{upstream="` + name + `",tool="echo",outcome="` + outcome + `"}`
		if got := e.metricValue(t, series); got != float64(want) {
			t.Errorf("%s = %v, want %d", series, got, want)
		}
	}
	t.Logf("%s: %d ran, %d failed, %d refused by the breaker", name, o.ok.Load(), o.failed.Load(), o.open.Load())
}

// checkTransitions checks the breaker's transition counters against its
// state: every half-open follows an open, every close follows a
// half-open, and /readyz counts the opens.
func (e *env) checkTransitions(t *testing.T, name string) {
	t.Helper()
	tr := func(state string) float64 {
		return e.metricValue(t, `toolgate_upstream_breaker_transitions_total{upstream="`+name+`",state="`+state+`"}`)
	}
	opened, half, closed := tr("open"), tr("half_open"), tr("closed")
	v := e.ready(t).Upstreams[name]
	want := opened
	if v.State == "open" {
		want-- // the last open has not been probed yet
	}
	if half != want || closed > half || float64(v.Opened) != opened {
		t.Errorf("transitions: %v open, %v half-open, %v closed; readyz %+v", opened, half, closed, v)
	}
	t.Logf("%s: opened %v times, closed %v times", name, opened, closed)
}

// flappingEnv is a gateway with up as the upstream flaky, behind bc, and
// the outcomes of the first call to it, made while it is up.
func flappingEnv(t *testing.T, up *switchedUpstream, bc BreakerConfig) (*env, *outcomes) {
	t.Helper()
	e := newEnv(t, func(c *Config) {
		u := c.Upstreams[0]
		// A list that stays fresh, so every probe is a call.
		u.Name, u.URL, u.ToolsTTLSeconds, u.Breaker = "flaky", up.url, 3600, bc
		c.Upstreams = append(c.Upstreams, u)
	})
	writePolicy(t, e, allowAll)
	o := &outcomes{}
	if r := e.call(bobKey, "flaky.echo", map[string]any{"text": "f"}); r.text() != "f" {
		t.Fatalf("call while up: %s", r.raw)
	}
	o.ok.Add(1)
	return e, o
}

// An upstream that goes down and comes back again and again under
// concurrent traffic: each time it opens after the threshold with the
// base open time, each failed probe doubles the time open up to the cap,
// and the first good probe closes it with the backoff reset. While open,
// no more calls reach it than were already in flight. Then it flaps
// faster than the breaker's open time, with the clock running, and the
// transitions stay legal. Throughout, the upstream's count of calls
// matches what the agents were told, call for call, and the other
// upstream never fails.
func TestBreakerFlappingUpstream(t *testing.T) {
	up := newSwitchedUpstream(t)
	e, flaky := flappingEnv(t, up, BreakerConfig{FailureThreshold: 3, OpenSeconds: 5, MaxOpenSeconds: 20})
	br := func() breakerView { return e.gw.upstreams().get("flaky").br.view() }

	stop, wg, halt := halting(t)
	var other outcomes
	const callers = 6
	e.traffic(t, wg, stop, callers, "flaky.echo", flaky)
	e.traffic(t, wg, stop, 2, "fake.echo", &other)

	var opened uint64
	for cycle := range 3 {
		up.down.Store(true)
		opened++
		waitUntil(t, "the breaker to open", func() bool { v := br(); return v.State == "open" && v.Opened == opened })
		if v := br(); v.OpenSeconds != 5 || v.Failures != 3 {
			t.Fatalf("cycle %d: first open %+v, want 5 s after 3 failures", cycle, v)
		}
		// Only calls let through before it opened may still arrive.
		hits, refused := up.hits(), flaky.open.Load()
		waitUntil(t, "calls to be refused", func() bool { return flaky.open.Load() > refused+20 })
		if n := up.hits() - hits; n > callers {
			t.Fatalf("cycle %d: %d calls reached the upstream with the breaker open", cycle, n)
		}

		openFor := 5 * time.Second
		for range cycle + 1 {
			e.clk.add(openFor) // a call probes, and fails
			openFor = min(2*openFor, 20*time.Second)
			opened++
			waitUntil(t, "the failed probe", func() bool { v := br(); return v.State == "open" && v.Opened == opened })
			if v := br(); v.OpenSeconds != int64(openFor/time.Second) {
				t.Fatalf("cycle %d: after a failed probe open for %d s, want %s", cycle, v.OpenSeconds, openFor)
			}
		}

		up.down.Store(false)
		e.clk.add(openFor)
		waitUntil(t, "the breaker to close", func() bool { return br().State == "closed" })
		if v := br(); v.Failures != 0 || v.OpenSeconds != 0 || v.RetryAfterSeconds != 0 {
			t.Fatalf("cycle %d: closed %+v", cycle, v)
		}
		ran := flaky.ok.Load()
		waitUntil(t, "calls to run again", func() bool { return flaky.ok.Load() > ran+20 })
	}

	// Faster than the breaker: the upstream flips every two milliseconds
	// while the clock moves a second every three.
	flipping := make(chan struct{})
	var fwg sync.WaitGroup
	fwg.Go(func() {
		for {
			select {
			case <-flipping:
				return
			case <-time.After(2 * time.Millisecond):
				up.down.Store(!up.down.Load())
			}
		}
	})
	for range 300 {
		time.Sleep(3 * time.Millisecond)
		e.clk.add(time.Second)
	}
	close(flipping)
	fwg.Wait()
	up.down.Store(false)
	// A probe let through while it was down may fail after any one move
	// of the clock and open the breaker again, so the clock keeps moving
	// until a good probe closes it.
	waitUntil(t, "the breaker to close after the flapping", func() bool {
		e.clk.add(time.Second)
		return br().State == "closed"
	})

	halt()
	if br().Opened <= opened {
		t.Errorf("the breaker never opened while the upstream flapped: %+v", br())
	}
	if other.failed.Load()+other.open.Load() != 0 {
		t.Errorf("the other upstream: %d failed, %d refused", other.failed.Load(), other.open.Load())
	}
	e.checkAccounts(t, up, "flaky", flaky)
	e.checkTransitions(t, "flaky")
}

// An upstream that fails every other call never trips the breaker: a
// success starts the count of failures in a row again.
func TestBreakerIntermittentFailures(t *testing.T) {
	up := newSwitchedUpstream(t)
	e, o := flappingEnv(t, up, BreakerConfig{FailureThreshold: 2, OpenSeconds: 5, MaxOpenSeconds: 20})
	up.alternate.Store(true)
	for range 100 {
		o.record(t, e.call(bobKey, "flaky.echo", map[string]any{"text": "f"}), "f")
	}
	if o.ok.Load() != 51 || o.failed.Load() != 50 || o.open.Load() != 0 {
		t.Fatalf("%d ran, %d failed, %d refused; want 51 (with the first), 50, 0", o.ok.Load(), o.failed.Load(), o.open.Load())
	}
	if v := e.ready(t).Upstreams["flaky"]; v.State != "closed" || v.Opened != 0 || v.Failures > 1 {
		t.Fatalf("readyz %+v", v)
	}
	e.checkAccounts(t, up, "flaky", o)
}

// Reloads applied while agents call an upstream that keeps going down
// and coming back: a config that keeps the upstream keeps its breaker,
// open or closed, one that changes it starts a new breaker, and an
// upstream added and removed under the traffic answers or is unknown.
// Calls to the steady upstream never fail, and the flapping one's
// calls are accounted for exactly across every replacement.
func TestReloadDuringFlappingTraffic(t *testing.T) {
	up := newSwitchedUpstream(t)
	bc := BreakerConfig{FailureThreshold: 2, OpenSeconds: 5, MaxOpenSeconds: 20}
	e, flaky := flappingEnv(t, up, bc)
	fakeURL := e.gw.upstreams().get("fake").cfg.URL
	steady := newHoldingUpstream(t)
	close(steady.release)

	flakyCfg := func(timeoutMS int) UpstreamConfig {
		u := upstreamConfig("flaky", up.url)
		u.ToolsTTLSeconds, u.TimeoutMS, u.Breaker = 3600, timeoutMS, bc
		return u
	}
	type version struct {
		c    *Config
		auth *identity.Authenticator
	}
	build := func(ups ...UpstreamConfig) version {
		c, auth := e.withUpstreams(t, ups...)
		return version{c, auth}
	}
	keep := build(upstreamConfig("fake", fakeURL), flakyCfg(2000))
	added := build(upstreamConfig("fake", fakeURL), flakyCfg(2000), upstreamConfig("steady", steady.url))
	changed := build(upstreamConfig("fake", fakeURL), flakyCfg(3000))
	versions := []version{keep, added, keep, changed, added, changed}

	stop, wg, halt := halting(t)
	var fake outcomes
	var steadyOK, steadyUnknown atomic.Int64
	e.traffic(t, wg, stop, 4, "flaky.echo", flaky)
	e.traffic(t, wg, stop, 2, "fake.echo", &fake)
	for range 2 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				switch r := e.call(bobKey, "steady.echo", map[string]any{"text": "s"}); {
				case r.text() == "s":
					steadyOK.Add(1)
				case r.errCode() == jsonrpc.CodeInvalidParams:
					steadyUnknown.Add(1)
				default:
					t.Errorf("the upstream that comes and goes: %d %s", r.status, r.raw)
					return
				}
			}
		})
	}
	var replaced int
	for i := range 120 {
		down := i%5 < 2
		up.down.Store(down)
		v := versions[i%len(versions)]
		ch, err := e.gw.Apply(v.c, v.auth)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(ch.UpstreamsChanged, "flaky") {
			replaced++
		}
		if down {
			// The breaker in force opens under the traffic and refuses
			// calls before the next reload.
			br := e.gw.upstreams().get("flaky").br
			refused := flaky.open.Load()
			waitUntil(t, "the breaker to open", func() bool { return br.current() == breakerOpen && flaky.open.Load() > refused })
		}
		e.clk.add(2 * time.Second)
		time.Sleep(time.Millisecond)
	}
	up.down.Store(false)
	halt()
	if fake.failed.Load()+fake.open.Load() != 0 || fake.ok.Load() == 0 {
		t.Errorf("the steady upstream: %d ran, %d failed, %d refused", fake.ok.Load(), fake.failed.Load(), fake.open.Load())
	}
	if replaced == 0 || flaky.open.Load() == 0 || steadyOK.Load() == 0 {
		t.Errorf("flaky replaced %d times, refused %d calls; the added upstream answered %d", replaced, flaky.open.Load(), steadyOK.Load())
	}
	e.checkAccounts(t, up, "flaky", flaky)
	t.Logf("the added upstream answered %d calls and was unknown to %d", steadyOK.Load(), steadyUnknown.Load())

	// Now one step at a time, from a new breaker. Open it.
	for _, v := range []version{changed, keep} {
		if _, err := e.gw.Apply(v.c, v.auth); err != nil {
			t.Fatal(err)
		}
	}
	up.down.Store(true)
	for range 2 {
		if r := e.call(bobKey, "flaky.echo", map[string]any{"text": "f"}); r.errCode() != mcp.CodeUpstreamError {
			t.Fatalf("call while down: %s", r.raw)
		}
	}
	before := e.gw.upstreams().get("flaky")
	if v := before.br.view(); v.State != "open" || v.Opened != 1 {
		t.Fatalf("breaker after two failures: %+v", v)
	}
	// A reload that adds an upstream, and one that changes nothing, keep
	// the flaky upstream and its open breaker: calls are still refused
	// without reaching it.
	for _, v := range []version{added, added, keep} {
		ch, err := e.gw.Apply(v.c, v.auth)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(ch.UpstreamsChanged, "flaky") || e.gw.upstreams().get("flaky") != before {
			t.Fatalf("a reload that keeps flaky replaced it: %+v", ch)
		}
		hits := up.hits()
		r := e.call(bobKey, "flaky.echo", map[string]any{"text": "f"})
		if r.errCode() != mcp.CodeUpstreamOpen || up.hits() != hits {
			t.Fatalf("call after a reload that kept the open breaker: %s (%d hits)", r.raw, up.hits()-hits)
		}
		if rv := e.ready(t).Upstreams["flaky"]; rv.State != "open" || rv.Opened != 1 {
			t.Fatalf("readyz after a reload that kept the breaker: %+v", rv)
		}
	}
	// A reload that changes the upstream builds it again with a closed
	// breaker, and the next call goes to it.
	ch, err := e.gw.Apply(changed.c, changed.auth)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ch.UpstreamsChanged, "flaky") || e.gw.upstreams().get("flaky") == before {
		t.Fatalf("a reload that changes flaky kept it: %+v", ch)
	}
	if v := e.ready(t).Upstreams["flaky"]; v.State != "closed" || v.Opened != 0 || v.Failures != 0 {
		t.Fatalf("readyz after a reload that replaced the breaker: %+v", v)
	}
	hits := up.hits()
	if r := e.call(bobKey, "flaky.echo", map[string]any{"text": "f"}); r.errCode() != mcp.CodeUpstreamError || up.hits() != hits+1 {
		t.Fatalf("call on the new breaker: %s (%d hits)", r.raw, up.hits()-hits)
	}
	if err := e.gw.Close(); err != nil {
		t.Fatal(err)
	}
}
