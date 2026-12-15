package gateway

import (
	"bytes"
	"context"
	"io"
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
	"github.com/laiwf94/authz/internal/agents/mcp"
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e *env) metric(line string) bool {
	return strings.Contains(e.admin("GET", "/metrics", "").raw, line)
}

// countingUpstream is a fake upstream behind a proxy that counts the
// list requests, and can hold or fail tools/list.
type countingUpstream struct {
	fake    *fakeserver.Server
	url     string
	mu      sync.Mutex
	counts  map[string]int
	hold    chan struct{} // tools/list waits on it while set
	failing atomic.Bool   // tools/list answers 500
}

func newCountingUpstream(t *testing.T, cfg fakeserver.Config) *countingUpstream {
	t.Helper()
	cfg.Sandbox = t.TempDir()
	cfg.Token = upstreamKey
	fake, err := fakeserver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	backend := httptest.NewServer(fake)
	t.Cleanup(backend.Close)
	target, _ := url.Parse(backend.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	cu := &countingUpstream{fake: fake, counts: map[string]int{}}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			for _, m := range []string{"tools/list", "prompts/list", "resources/list"} {
				if bytes.Contains(body, []byte(`"method":"`+m+`"`)) {
					cu.mu.Lock()
					cu.counts[m]++
					hold := cu.hold
					cu.mu.Unlock()
					if m == "tools/list" {
						if hold != nil {
							<-hold
						}
						if cu.failing.Load() {
							http.Error(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"down"}}`, http.StatusInternalServerError)
							return
						}
					}
				}
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	cu.url = front.URL + "/mcp"
	return cu
}

func (cu *countingUpstream) count(method string) int {
	cu.mu.Lock()
	defer cu.mu.Unlock()
	return cu.counts[method]
}

func (cu *countingUpstream) setHold(ch chan struct{}) {
	cu.mu.Lock()
	cu.hold = ch
	cu.mu.Unlock()
}

func useUpstream(u string) func(*Config) {
	return func(c *Config) { c.Upstreams[0].URL = u }
}

// A legacy upstream announces a changed tool on its notification stream:
// the gateway fetches the list again at once, without waiting for the
// TTL, so the change is quarantined before any agent asks.
func TestListChangedQuarantinesAtOnce(t *testing.T) {
	cu := newCountingUpstream(t, fakeserver.Config{ListChanged: true, LegacyOnly: true})
	e := newEnv(t, useUpstream(cu.url))
	t.Cleanup(func() { e.gw.Close() })

	names := strings.Join(toolNames(e.rpc(aliceKey, "tools/list", nil, nil)), ",")
	if !strings.Contains(names, "fake.translate") {
		t.Fatalf("tools %s", names)
	}
	waitUntil(t, "the notification stream", func() bool { return cu.fake.StreamCount() == 1 })
	before := cu.count("tools/list") // the refused modern request and the legacy one
	cu.fake.SetRugPull(true)         // no clock change: the TTL has not run out
	// The quarantine is counted inside the refresh, and the refresh once
	// it has finished, so both are waited for (#279).
	waitUntil(t, "the quarantine", func() bool {
		return e.metric("toolgate_tools_quarantined_total 1") &&
			e.metric(`toolgate_list_refreshes_total{upstream="fake",list="tools"} 1`)
	})
	if !e.metric(`toolgate_list_changes_total{upstream="fake",list="tools"} 1`) {
		t.Fatalf("metrics:\n%s", e.admin("GET", "/metrics", "").raw)
	}
	if n := cu.count("tools/list") - before; n != 1 {
		t.Fatalf("%d tools/list requests after the change", n)
	}
	names = strings.Join(toolNames(e.rpc(aliceKey, "tools/list", nil, nil)), ",")
	if strings.Contains(names, "translate") {
		t.Fatalf("changed tool still listed: %s", names)
	}
	quarantined := false
	for _, r := range e.auditRecords() {
		quarantined = quarantined || r.Event == "tool_quarantined"
	}
	if !quarantined {
		t.Fatal("quarantine not audited")
	}
	// Close ends the stream.
	if err := e.gw.Close(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the stream to end", func() bool { return cu.fake.StreamCount() == 0 })
}

// Announcements are coalesced: a burst gives one refresh, a flood at most
// one per gap, and a list nobody fetched yet is not fetched.
func TestListChangedCoalesces(t *testing.T) {
	cu := newCountingUpstream(t, fakeserver.Config{})
	e := newEnv(t, useUpstream(cu.url))
	g := e.gw
	t.Cleanup(func() { g.Close() })
	g.listDelay, g.listGap = 20*time.Millisecond, 100*time.Millisecond
	u := g.upstreams().get("fake")

	e.rpc(aliceKey, "tools/list", nil, nil)
	if cu.count("tools/list") != 1 {
		t.Fatalf("%d tools/list", cu.count("tools/list"))
	}
	for range 50 {
		g.listChanged(u, mcp.MethodToolsListChanged)
	}
	g.listChanged(u, mcp.MethodPromptsListChanged) // never fetched: only marked
	g.listChanged(u, "notifications/message")      // not a list change
	waitUntil(t, "the refresh", func() bool { return cu.count("tools/list") == 2 })
	time.Sleep(150 * time.Millisecond)
	if n := cu.count("tools/list"); n != 2 {
		t.Fatalf("a burst of 50 gave %d refreshes", n-1)
	}
	if cu.count("prompts/list") != 0 {
		t.Fatal("an uncached list was fetched")
	}
	if !e.metric(`toolgate_list_changes_total{upstream="fake",list="tools"} 50`) ||
		!e.metric(`toolgate_list_changes_total{upstream="fake",list="prompts"} 1`) ||
		!e.metric(`toolgate_list_refreshes_total{upstream="fake",list="tools"} 1`) {
		t.Fatalf("metrics:\n%s", e.admin("GET", "/metrics", "").raw)
	}
	// The cached list is fresh again: a call does not fetch.
	e.rpc(aliceKey, "tools/list", nil, nil)
	if n := cu.count("tools/list"); n != 2 {
		t.Fatalf("fetched again after the refresh: %d", n)
	}

	// A flood for 450 ms: refreshes start at least 100 ms apart.
	start := time.Now()
	stop := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(stop) {
		g.listChanged(u, mcp.MethodToolsListChanged)
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	waitUntil(t, "the flood to settle", func() bool {
		u.watch.mu.Lock()
		defer u.watch.mu.Unlock()
		return !u.watch.running
	})
	if n := cu.count("tools/list") - 2; n < 2 || n > int(elapsed/(100*time.Millisecond))+2 {
		t.Fatalf("a flood of %s gave %d refreshes", elapsed, n)
	}
}

// A refresh that began before a change was announced does not make the
// list current: the background refresh waits for it and fetches again.
func TestListChangedDuringFetch(t *testing.T) {
	cu := newCountingUpstream(t, fakeserver.Config{})
	e := newEnv(t, useUpstream(cu.url))
	g := e.gw
	t.Cleanup(func() { g.Close() })
	g.listDelay = time.Millisecond
	u := g.upstreams().get("fake")
	e.rpc(aliceKey, "tools/list", nil, nil)

	e.clk.add(31 * time.Second) // past the TTL
	hold := make(chan struct{})
	cu.setHold(hold)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := g.toolsOf(context.Background(), u); err != nil {
			t.Error(err)
		}
	}()
	waitUntil(t, "the caller's refresh", func() bool { return cu.count("tools/list") == 2 })
	g.listChanged(u, mcp.MethodToolsListChanged)
	time.Sleep(30 * time.Millisecond) // the background refresh now waits for the caller's
	cu.setHold(nil)
	close(hold)
	<-done
	waitUntil(t, "the background refresh", func() bool { return cu.count("tools/list") == 3 })
	waitUntil(t, "the refresher to end", func() bool {
		u.watch.mu.Lock()
		defer u.watch.mu.Unlock()
		return !u.watch.running
	})
	if _, err := g.toolsOf(context.Background(), u); err != nil || cu.count("tools/list") != 3 {
		t.Fatalf("not current after the refresh: %v, %d", err, cu.count("tools/list"))
	}
}

// A background refresh obeys the failure backoff: a failing upstream that
// keeps announcing changes is not asked again within it, and agents keep
// the last good list.
func TestListChangedObeysFailureBackoff(t *testing.T) {
	cu := newCountingUpstream(t, fakeserver.Config{})
	e := newEnv(t, useUpstream(cu.url))
	g := e.gw
	t.Cleanup(func() { g.Close() })
	g.listDelay, g.listGap = time.Millisecond, 10*time.Millisecond
	u := g.upstreams().get("fake")
	e.rpc(aliceKey, "tools/list", nil, nil)

	cu.failing.Store(true)
	g.listChanged(u, mcp.MethodToolsListChanged)
	waitUntil(t, "the failed refresh", func() bool { return cu.count("tools/list") == 2 })
	for range 5 {
		g.listChanged(u, mcp.MethodToolsListChanged)
		time.Sleep(20 * time.Millisecond)
	}
	if n := cu.count("tools/list"); n != 2 {
		t.Fatalf("%d tools/list within the backoff", n)
	}
	if names := toolNames(e.rpc(aliceKey, "tools/list", nil, nil)); len(names) == 0 {
		t.Fatal("the last good list was dropped")
	}
	// After the backoff the stale list is fetched again.
	cu.failing.Store(false)
	e.clk.add(refreshBackoff)
	e.rpc(aliceKey, "tools/list", nil, nil)
	if n := cu.count("tools/list"); n != 3 {
		t.Fatalf("%d tools/list after the backoff", n)
	}
}

// After Close, announcements start nothing.
func TestListChangedAfterClose(t *testing.T) {
	e := newEnv(t)
	g := e.gw
	u := g.upstreams().get("fake")
	e.rpc(aliceKey, "tools/list", nil, nil)
	g.listDelay = time.Hour
	g.listChanged(u, mcp.MethodToolsListChanged) // waits for its delay
	closed := make(chan error, 1)
	go func() { closed <- g.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for a pending refresh")
	}
	g.listChanged(u, mcp.MethodToolsListChanged)
	u.watch.mu.Lock()
	defer u.watch.mu.Unlock()
	if u.watch.running {
		t.Fatal("a refresher runs after Close")
	}
}

func TestListStamp(t *testing.T) {
	now := time.Now()
	var s listStamp
	if s.fresh(now, time.Minute) {
		t.Fatal("never fetched is fresh")
	}
	s.fetchedAt(now, s.gen)
	if !s.fresh(now.Add(59*time.Second), time.Minute) || s.fresh(now.Add(time.Minute), time.Minute) {
		t.Fatal("TTL")
	}
	gen := s.gen
	s.gen++ // announced while a fetch that began at gen runs
	s.fetchedAt(now, gen)
	if s.fresh(now, time.Minute) {
		t.Fatal("a fetch older than the announcement is fresh")
	}
	s.fetchedAt(now, s.gen)
	if !s.fresh(now, time.Minute) {
		t.Fatal("a fetch after the announcement is stale")
	}
}

// A stdio upstream's announcement adds its new tool to the list at once.
func TestStdioListChanged(t *testing.T) {
	up := stdioUpstream(t, map[string]string{"GATEWAY_STDIO_FAKE": "1", "GORACE": "atexit_sleep_ms=0"})
	e := newEnv(t, func(c *Config) {
		c.Upstreams = append(c.Upstreams, up)
		c.Limits.ToolRPS = 0
		c.Agents[0].Limits.ToolRPS = 0
	})
	writePolicy(t, e, stdioPolicy)
	g := e.gw
	t.Cleanup(func() { g.Close() })
	g.listDelay = time.Millisecond

	if names := strings.Join(toolNames(e.rpc(aliceKey, "tools/list", nil, nil)), ","); strings.Contains(names, "local.added") {
		t.Fatalf("tools %s", names)
	}
	if r := e.call(aliceKey, "local.announce", nil); r.text() != "announced" {
		t.Fatal(r.raw)
	}
	waitUntil(t, "the new tool", func() bool {
		return strings.Contains(strings.Join(toolNames(e.rpc(aliceKey, "tools/list", nil, nil)), ","), "local.added")
	})
	if !e.metric(`toolgate_list_changes_total{upstream="local",list="tools"} 1`) {
		t.Fatal("announcement not counted")
	}
	// A restarted process counts as a change to every list.
	if r := e.call(aliceKey, "local.exit", nil); r.errCode() != -31007 {
		t.Fatal(r.raw)
	}
	e.call(aliceKey, "local.pid", nil)
	waitUntil(t, "the restart's announcement", func() bool {
		return e.metric(`toolgate_list_changes_total{upstream="local",list="tools"} 2`) &&
			e.metric(`toolgate_list_changes_total{upstream="local",list="prompts"} 1`) &&
			e.metric(`toolgate_list_changes_total{upstream="local",list="resources"} 1`)
	})
	// The new process has not added its tool: the refreshed list says so.
	waitUntil(t, "the refreshed list", func() bool {
		return !strings.Contains(strings.Join(toolNames(e.rpc(aliceKey, "tools/list", nil, nil)), ","), "local.added")
	})
}
