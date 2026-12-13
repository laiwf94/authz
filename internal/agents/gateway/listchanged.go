package gateway

import (
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// List changes. An upstream announces that its tools, prompts or
// resources changed with a notifications/*/list_changed: on a stdio
// process's output, inside the event stream answering a request, or on
// the notification stream of a legacy session (mcp.ClientConfig
// OnListChanged). A stdio process started after another, and a
// notification stream opened again after a drop, count as changes to
// every list, since announcements may have been lost.
//
// Each announcement marks the cached list stale at once, so the next
// caller fetches it again whatever its TTL. A list that was cached is
// also fetched again in the background, so that a changed definition is
// pinned (and quarantined) when it changes rather than when an agent next
// asks. Background refreshes are coalesced per upstream: the first
// announcement waits listChangeDelay for others to join it, and refreshes
// of one upstream start at least listChangeGap apart, so an upstream that
// floods announcements gets at most one refresh of each list per gap. A
// refresh obeys the failure backoff of toolsOf.
const (
	listChangeDelay = 100 * time.Millisecond
	listChangeGap   = time.Second
)

// listStamp records when a cached list was fetched and the list changes
// it may predate. Its owner's mutex guards it.
type listStamp struct {
	fetched    time.Time
	gen        uint64 // changes announced
	fetchedGen uint64 // changes announced when the cached list's fetch began
}

// fresh reports whether the cached list is younger than ttl and no change
// was announced since its fetch began.
func (s *listStamp) fresh(now time.Time, ttl time.Duration) bool {
	return s.gen == s.fetchedGen && now.Sub(s.fetched) < ttl
}

// fetchedAt records a fetch that began when gen changes were announced.
func (s *listStamp) fetchedAt(now time.Time, gen uint64) {
	s.fetched, s.fetchedGen = now, gen
}

// The lists, as indexed in listWatch.due and named in metrics.
const (
	listTools = iota
	listPrompts
	listResources
)

var listNames = [3]string{"tools", "prompts", "resources"}

func listIndex(method string) int {
	switch method {
	case mcp.MethodToolsListChanged:
		return listTools
	case mcp.MethodPromptsListChanged:
		return listPrompts
	case mcp.MethodResourcesListChanged:
		return listResources
	}
	return -1
}

// listWatch coalesces the background refreshes of one upstream.
type listWatch struct {
	mu      sync.Mutex
	due     [3]bool   // lists announced changed and not yet refreshed
	running bool      // a refresher goroutine owns due
	last    time.Time // when its last refresh began
}

// listChanged handles one list change announcement from upstream u.
func (g *Gateway) listChanged(u *upstream, method string) {
	i := listIndex(method)
	if i < 0 {
		return
	}
	g.count("toolgate_list_changes_total", metrics.Labels("upstream", u.cfg.Name, "list", listNames[i]),
		"List change announcements from upstreams, counting stdio restarts and notification streams opened again.")
	cached := false
	switch i {
	case listTools:
		u.mu.Lock()
		u.stamp.gen++
		cached = u.tools != nil
		u.mu.Unlock()
	case listPrompts:
		c := &u.prompts
		c.mu.Lock()
		c.stamp.gen++
		cached = c.prompts != nil
		c.mu.Unlock()
	case listResources:
		c := &u.res
		c.mu.Lock()
		c.stamp.gen++
		cached = c.byURI != nil
		c.mu.Unlock()
	}
	if !cached {
		return // nobody asked for it yet; the first caller fetches it
	}
	w := &u.watch
	w.mu.Lock()
	w.due[i] = true
	start := !w.running
	w.running = true
	w.mu.Unlock()
	if !start {
		return
	}
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	if g.bgClosed {
		w.mu.Lock()
		w.running = false
		w.mu.Unlock()
		return
	}
	g.bg.Add(1)
	go g.refreshLists(u)
}

// refreshLists refreshes the lists of u announced changed until none is
// left, then ends; listChanged starts it again on the next announcement.
func (g *Gateway) refreshLists(u *upstream) {
	defer g.bg.Done()
	w := &u.watch
	for {
		w.mu.Lock()
		wait := g.listDelay
		if gap := time.Until(w.last.Add(g.listGap)); gap > wait {
			wait = gap
		}
		w.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-g.bgCtx.Done():
			t.Stop()
			w.mu.Lock()
			w.running = false
			w.mu.Unlock()
			return
		case <-t.C:
		}
		w.mu.Lock()
		due := w.due
		w.due = [3]bool{}
		w.last = time.Now()
		w.mu.Unlock()
		if !u.enter() {
			// Replaced or removed by Apply: its lists are nobody's now.
			w.mu.Lock()
			w.running = false
			w.mu.Unlock()
			return
		}
		for i, ok := range due {
			if !ok {
				continue
			}
			switch i {
			case listTools:
				_, _ = g.loadTools(g.bgCtx, u, true)
			case listPrompts:
				_, _ = g.loadPrompts(g.bgCtx, u, true)
			case listResources:
				_, _, _ = g.loadResources(g.bgCtx, u, true)
			}
			g.count("toolgate_list_refreshes_total", metrics.Labels("upstream", u.cfg.Name, "list", listNames[i]),
				"Upstream lists fetched again in the background after a list change.")
		}
		u.leave()
		w.mu.Lock()
		if w.due == [3]bool{} {
			w.running = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
	}
}

// stopRefreshes ends the background refreshes and waits for them.
func (g *Gateway) stopRefreshes() {
	g.bgMu.Lock()
	g.bgClosed = true
	g.bgMu.Unlock()
	g.bgCancel()
	g.bg.Wait()
}
