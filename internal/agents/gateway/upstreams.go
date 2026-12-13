package gateway

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/agents/ratelimit"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// retireWait bounds how long a replaced or removed upstream keeps its
// connection for the calls that were using it: the longest approval wait
// (60 s), the longest upstream timeout (120 s) and the concurrency slot
// wait fit inside it. A call still running then is cut off.
const retireWait = 3 * time.Minute

// upstreamSet is the set of upstreams in force. It is replaced whole by
// Apply and read without a lock: a request loads it once.
type upstreamSet struct {
	byName map[string]*upstream
	names  []string // sorted
}

func (s *upstreamSet) get(name string) *upstream { return s.byName[name] }

// upstreams is the set in force.
func (g *Gateway) upstreams() *upstreamSet { return g.upset.Load() }

// newUpstream builds the upstream of uc. Nothing is dialled or started:
// a URL upstream connects, and a stdio upstream starts its process, on
// first use.
func (g *Gateway) newUpstream(uc UpstreamConfig) *upstream {
	h := http.Header{}
	switch {
	case uc.credential == "":
	case uc.CredentialHeader != "":
		h.Set(uc.CredentialHeader, uc.credential)
	default:
		h.Set("Authorization", "Bearer "+uc.credential)
	}
	u := &upstream{cfg: uc, sem: ratelimit.NewSemaphore(uc.MaxConcurrency), br: g.newUpstreamBreaker(uc.Name, uc.Breaker)}
	cc := mcp.ClientConfig{URL: uc.URL, Header: h, MaxResponseBytes: uc.MaxResponseBytes,
		Info:          mcp.Implementation{Name: "toolgate", Version: Version},
		HTTP:          &http.Client{Transport: trace.Transport(g.opt.Transport), CheckRedirect: mcp.NoRedirects},
		Log:           g.log.With("upstream", uc.Name),
		OnListChanged: func(method string) { g.listChanged(u, method) }}
	if uc.Command != "" {
		name := uc.Name
		cc.Stdio = &mcp.StdioConfig{Command: uc.Command, Args: uc.Args, Env: uc.env,
			Log: g.log.With("upstream", name),
			OnExit: func(error) {
				g.count("toolgate_stdio_exits_total", metrics.Labels("upstream", name), "Stdio upstream processes that ended other than at shutdown.")
			}}
	}
	u.client = mcp.NewClient(cc)
	return u
}

// enter counts a request that is about to use u. It fails once u has been
// replaced or removed.
func (u *upstream) enter() bool {
	u.useMu.Lock()
	defer u.useMu.Unlock()
	if u.retired != nil {
		return false
	}
	u.active++
	return true
}

func (u *upstream) leave() {
	u.useMu.Lock()
	defer u.useMu.Unlock()
	u.active--
	if u.active == 0 && u.retired != nil {
		close(u.retired)
	}
}

// retire stops new requests from using u. The channel is closed once the
// requests already using it are done.
func (u *upstream) retire() <-chan struct{} {
	u.useMu.Lock()
	defer u.useMu.Unlock()
	if u.retired == nil {
		u.retired = make(chan struct{})
		if u.active == 0 {
			close(u.retired)
		}
	}
	return u.retired
}

// acquire returns the upstream in force named name, counted as in use
// until release is called; nil when there is none. A request that loaded
// the set just before Apply replaced the upstream finds the new one.
func (g *Gateway) acquire(name string) (u *upstream, release func()) {
	for {
		u = g.upstreams().get(name)
		if u == nil {
			return nil, func() {}
		}
		if u.enter() {
			return u, u.leave
		}
		// Retired after the set we loaded was replaced: the next load
		// sees its successor, or that it is gone.
	}
}

// eachUpstreamOf calls f, in parallel, for every upstream of set, each
// counted as in use while f runs, and returns set's names. f is given the
// upstream's index in them. An upstream Apply has replaced since set was
// loaded is used in its successor's place; one it removed is skipped.
func (g *Gateway) eachUpstreamOf(set *upstreamSet, f func(i int, u *upstream)) []string {
	done := make(chan struct{}, len(set.names))
	for i, name := range set.names {
		go func() {
			defer func() { done <- struct{}{} }()
			u, release := g.acquire(name)
			if u == nil {
				return // removed since the set was loaded
			}
			defer release()
			f(i, u)
		}()
	}
	for range set.names {
		<-done
	}
	return set.names
}

// retireUpstream closes u's client once the requests using it are done,
// or after retireWait, or at once when the gateway closes.
func (g *Gateway) retireUpstream(u *upstream) {
	idle := u.retire()
	g.bgMu.Lock()
	defer g.bgMu.Unlock()
	if g.bgClosed {
		_ = u.client.Close()
		return
	}
	g.bg.Add(1)
	go func() {
		defer g.bg.Done()
		t := time.NewTimer(retireWait)
		defer t.Stop()
		select {
		case <-idle:
		case <-t.C:
			g.log.Warn("closing a replaced upstream with requests still running", "upstream", u.cfg.Name)
		case <-g.bgCtx.Done():
		}
		_ = u.client.Close()
	}()
}

// Change is what applying one agents config over another changes. Every
// list is sorted.
type Change struct {
	AgentsAdded, AgentsRemoved, AgentsChanged          []string
	UpstreamsAdded, UpstreamsRemoved, UpstreamsChanged []string
	// Settings are the other members that changed and apply at once:
	// admins, tokens, limits, issuers and resource.
	Settings []string
	// Restart are the members that changed and apply only when the
	// gateway is built again: approvals.
	Restart []string
}

// Empty reports whether nothing changed.
func (c Change) Empty() bool { return reflect.DeepEqual(c, Change{}) }

// Diff compares two validated agents configs. An upstream counts as
// changed when anything about it differs, its resolved credential and
// environment included.
func Diff(old, cur *Config) Change {
	var ch Change
	oldAgents, curAgents := map[string]AgentConfig{}, map[string]AgentConfig{}
	for _, a := range old.Agents {
		oldAgents[a.ID] = a
	}
	for _, a := range cur.Agents {
		curAgents[a.ID] = a
	}
	ch.AgentsAdded, ch.AgentsRemoved, ch.AgentsChanged = diffByName(oldAgents, curAgents)
	oldUps, curUps := map[string]UpstreamConfig{}, map[string]UpstreamConfig{}
	for _, u := range old.Upstreams {
		oldUps[u.Name] = u
	}
	for _, u := range cur.Upstreams {
		curUps[u.Name] = u
	}
	ch.UpstreamsAdded, ch.UpstreamsRemoved, ch.UpstreamsChanged = diffByName(oldUps, curUps)
	add := func(changed bool, name string, to *[]string) {
		if changed {
			*to = append(*to, name)
		}
	}
	add(!reflect.DeepEqual(old.Admins, cur.Admins), "admins", &ch.Settings)
	add(!reflect.DeepEqual(old.Issuers, cur.Issuers), "issuers", &ch.Settings)
	add(old.Limits != cur.Limits, "limits", &ch.Settings)
	add(!reflect.DeepEqual(old.Resource, cur.Resource), "resource", &ch.Settings)
	add(!reflect.DeepEqual(old.Tokens, cur.Tokens), "tokens", &ch.Settings)
	add(!reflect.DeepEqual(old.Approvals, cur.Approvals), "approvals", &ch.Restart)
	return ch
}

func diffByName[T any](old, cur map[string]T) (added, removed, changed []string) {
	for name, c := range cur {
		o, ok := old[name]
		switch {
		case !ok:
			added = append(added, name)
		case !reflect.DeepEqual(o, c):
			changed = append(changed, name)
		}
	}
	for name := range old {
		if _, ok := cur[name]; !ok {
			removed = append(removed, name)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	slices.Sort(changed)
	return added, removed, changed
}

// Apply puts the agents config c in force, with auth the authenticator
// built from it (and the signing keys), and returns what changed. It is
// SetAgents plus the upstreams: an added upstream is served at once, a
// removed one is no longer listed or called, and a changed one (address,
// command, credential, timeout, limits, list TTL) is replaced by a new
// connection. An upstream that did not change keeps its connection, its
// cached lists and its concurrency slots. Calls already using a replaced
// or removed upstream finish on it; its connection closes when the last
// one is done. The approval settings are fixed when the gateway is built
// and are only reported in Change.Restart.
//
// Applies are serialized by the gateway's config lock, and requests see
// either the old agents and upstreams or the new ones. c must have been
// validated by ParseConfig (or Validate).
func (g *Gateway) Apply(c *Config, auth *identity.Authenticator) (Change, error) {
	if c == nil || auth == nil {
		return Change{}, errors.New("gateway: Apply needs a config and an authenticator")
	}
	if len(c.Upstreams) == 0 {
		return Change{}, errors.New("gateway: at least one upstream is required")
	}
	res, err := c.NewResource()
	if err != nil {
		return Change{}, err
	}
	g.cfgMu.Lock()
	defer g.cfgMu.Unlock()
	ch := Diff(g.applied, c)
	old := g.upstreams()
	next := &upstreamSet{byName: make(map[string]*upstream, len(c.Upstreams))}
	replaced := map[string]bool{}
	for _, n := range ch.UpstreamsChanged {
		replaced[n] = true
	}
	for _, uc := range c.Upstreams {
		if u := old.get(uc.Name); u != nil && !replaced[uc.Name] {
			next.byName[uc.Name] = u
		} else {
			next.byName[uc.Name] = g.newUpstream(uc)
		}
		next.names = append(next.names, uc.Name)
	}
	sort.Strings(next.names)
	g.agents.Store(g.newAgentSet(c, auth))
	g.server.SetResource(res)
	g.upset.Store(next)
	g.applied = c
	for _, name := range old.names {
		if u := old.get(name); next.get(name) != u {
			g.retireUpstream(u)
		}
	}
	if len(ch.UpstreamsAdded)+len(ch.UpstreamsRemoved)+len(ch.UpstreamsChanged) > 0 {
		g.log.Info("upstreams changed", "added", ch.UpstreamsAdded, "removed", ch.UpstreamsRemoved, "changed", ch.UpstreamsChanged)
	}
	return ch, nil
}
