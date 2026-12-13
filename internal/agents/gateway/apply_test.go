package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

const allowAll = `{"version":1,"rules":[{"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"tools":["*"]}]}`

// holdingUpstream is a fake upstream whose echo calls with the text
// "hold" wait until release is closed, so a test can keep a call in
// flight. It counts the calls it holds.
type holdingUpstream struct {
	url     string
	release chan struct{}
	held    atomic.Int32
}

func newHoldingUpstream(t *testing.T) *holdingUpstream {
	t.Helper()
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: t.TempDir(), Token: upstreamKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	h := &holdingUpstream{release: make(chan struct{})}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"tools/call"`)) && bytes.Contains(body, []byte(`"hold"`)) {
				h.held.Add(1)
				<-h.release
			}
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() {
		select {
		case <-h.release:
		default:
			close(h.release)
		}
	})
	h.url = ts.URL + "/mcp"
	return h
}

// withUpstreams is a copy of the gateway's config with ups for upstreams,
// validated as a reload validates it, and its authenticator.
func (e *env) withUpstreams(t *testing.T, ups ...UpstreamConfig) (*Config, *identity.Authenticator) {
	t.Helper()
	return e.replaced(t, func(c *Config) {
		c.Upstreams = slices.Clone(ups)
		if err := c.Validate(func(k string) string {
			if k == "FAKE_TOKEN" {
				return upstreamKey
			}
			return ""
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func upstreamConfig(name, url string) UpstreamConfig {
	return UpstreamConfig{Name: name, URL: url, CredentialEnv: "FAKE_TOKEN", TimeoutMS: 2000, ToolsTTLSeconds: 30}
}

func TestDiff(t *testing.T) {
	base := &Config{
		Agents:    []AgentConfig{{ID: "a", Owner: "x"}, {ID: "b", Owner: "y"}},
		Upstreams: []UpstreamConfig{{Name: "u1", URL: "http://one/mcp"}, {Name: "u2", URL: "http://two/mcp"}},
	}
	if ch := Diff(base, base); !ch.Empty() {
		t.Fatalf("no change: %+v", ch)
	}
	cur := &Config{
		Agents: []AgentConfig{{ID: "b", Owner: "z"}, {ID: "c", Owner: "x"}},
		Upstreams: []UpstreamConfig{{Name: "u2", URL: "http://two/mcp", credential: "rotated"},
			{Name: "u3", URL: "http://three/mcp"}, {Name: "u0", URL: "http://zero/mcp"}},
		Limits:    Limits{AgentRPS: 1},
		Admins:    []AdminConfig{{ID: "root"}},
		Tokens:    &TokenConfig{Issuer: "i", Audience: "a"},
		Approvals: ApprovalConfig{WaitSeconds: 5},
	}
	want := Change{
		AgentsAdded: []string{"c"}, AgentsRemoved: []string{"a"}, AgentsChanged: []string{"b"},
		// A rotated credential alone changes an upstream.
		UpstreamsAdded: []string{"u0", "u3"}, UpstreamsRemoved: []string{"u1"}, UpstreamsChanged: []string{"u2"},
		Settings: []string{"admins", "limits", "tokens"},
		Restart:  []string{"approvals"},
	}
	if ch := Diff(base, cur); !reflect.DeepEqual(ch, want) || ch.Empty() {
		t.Fatalf("diff:\n got %+v\nwant %+v", ch, want)
	}
	// Order does not matter.
	swapped := *base
	swapped.Upstreams = []UpstreamConfig{base.Upstreams[1], base.Upstreams[0]}
	swapped.Agents = []AgentConfig{base.Agents[1], base.Agents[0]}
	if ch := Diff(base, &swapped); !ch.Empty() {
		t.Fatalf("reordered: %+v", ch)
	}
}

func TestApplyUpstreams(t *testing.T) {
	e := newEnv(t)
	writePolicy(t, e, allowAll)
	fakeURL := e.gw.upstreams().get("fake").cfg.URL
	if _, err := e.gw.Apply(nil, e.auth); err == nil {
		t.Fatal("Apply(nil config) succeeded")
	}
	if _, err := e.gw.Apply(e.gw.cfg, nil); err == nil {
		t.Fatal("Apply(nil authenticator) succeeded")
	}
	empty, auth := e.replaced(t, func(c *Config) { c.Upstreams = nil })
	if _, err := e.gw.Apply(empty, auth); err == nil {
		t.Fatal("Apply without upstreams succeeded")
	}
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "one"}); r.text() != "one" {
		t.Fatalf("before: %s", r.raw)
	}
	before := e.gw.upstreams().get("fake")

	// Add a second upstream: it is listed and called at once, and the
	// first keeps its connection and cached list.
	second := newHoldingUpstream(t)
	c, auth := e.withUpstreams(t, upstreamConfig("fake", fakeURL), upstreamConfig("second", second.url))
	ch, err := e.gw.Apply(c, auth)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ch.UpstreamsAdded, []string{"second"}) || len(ch.UpstreamsRemoved)+len(ch.UpstreamsChanged) != 0 {
		t.Fatalf("change: %+v", ch)
	}
	if e.gw.upstreams().get("fake") != before {
		t.Fatal("an unchanged upstream was replaced")
	}
	if names := toolNames(e.rpc(aliceKey, "tools/list", nil, nil)); !slices.Contains(names, "second.echo") || !slices.Contains(names, "fake.echo") {
		t.Fatalf("tools after adding: %v", names)
	}
	if r := e.call(aliceKey, "second.echo", map[string]any{"text": "two"}); r.text() != "two" {
		t.Fatalf("call to the added upstream: %s", r.raw)
	}

	// Change the first: a new connection with the new settings.
	changed := upstreamConfig("fake", fakeURL)
	changed.TimeoutMS = 3000
	c, auth = e.withUpstreams(t, changed, upstreamConfig("second", second.url))
	if ch, err = e.gw.Apply(c, auth); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ch.UpstreamsChanged, []string{"fake"}) || len(ch.UpstreamsAdded)+len(ch.UpstreamsRemoved) != 0 {
		t.Fatalf("change: %+v", ch)
	}
	after := e.gw.upstreams().get("fake")
	if after == before || after.cfg.TimeoutMS != 3000 {
		t.Fatalf("changed upstream not replaced: %+v", after.cfg)
	}
	if before.enter() {
		t.Fatal("the replaced upstream still takes requests")
	}
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "three"}); r.text() != "three" {
		t.Fatalf("call to the changed upstream: %s", r.raw)
	}

	// Remove the second: no longer listed, and an unknown tool.
	c, auth = e.withUpstreams(t, changed)
	if ch, err = e.gw.Apply(c, auth); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ch.UpstreamsRemoved, []string{"second"}) {
		t.Fatalf("change: %+v", ch)
	}
	if names := toolNames(e.rpc(aliceKey, "tools/list", nil, nil)); slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "second.") }) {
		t.Fatalf("tools after removing: %v", names)
	}
	if r := e.call(aliceKey, "second.echo", map[string]any{"text": "x"}); r.errCode() != jsonrpc.CodeInvalidParams {
		t.Fatalf("call to the removed upstream: %s", r.raw)
	}

	// Applying the same config again changes nothing.
	if ch, err = e.gw.Apply(c, auth); err != nil || !ch.Empty() {
		t.Fatalf("same config: %+v, %v", ch, err)
	}
	if e.gw.upstreams().get("fake") != after {
		t.Fatal("same config replaced the upstream")
	}
}

// A call already on an upstream that is removed finishes on it; the
// upstream's connection closes only after it.
func TestApplyKeepsCallsInFlight(t *testing.T) {
	e := newEnv(t)
	writePolicy(t, e, allowAll)
	fakeURL := e.gw.upstreams().get("fake").cfg.URL
	slow := newHoldingUpstream(t)
	c, auth := e.withUpstreams(t, upstreamConfig("fake", fakeURL), upstreamConfig("slow", slow.url))
	if _, err := e.gw.Apply(c, auth); err != nil {
		t.Fatal(err)
	}
	old := e.gw.upstreams().get("slow")
	got := make(chan reply, 1)
	go func() { got <- e.call(aliceKey, "slow.echo", map[string]any{"text": "hold"}) }()
	deadline := time.Now().Add(5 * time.Second)
	for slow.held.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the call never reached the upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}

	c, auth = e.withUpstreams(t, upstreamConfig("fake", fakeURL))
	if _, err := e.gw.Apply(c, auth); err != nil {
		t.Fatal(err)
	}
	if r := e.call(aliceKey, "slow.echo", map[string]any{"text": "new"}); r.errCode() != jsonrpc.CodeInvalidParams {
		t.Fatalf("new call to the removed upstream: %s", r.raw)
	}
	old.useMu.Lock()
	active, retired := old.active, old.retired
	old.useMu.Unlock()
	if active != 1 || retired == nil {
		t.Fatalf("removed upstream: active %d, retired %v", active, retired != nil)
	}
	select {
	case <-retired:
		t.Fatal("retired before its call finished")
	default:
	}
	close(slow.release)
	if r := <-got; r.text() != "hold" {
		t.Fatalf("call in flight across the removal: %s", r.raw)
	}
	select {
	case <-retired:
	case <-time.After(5 * time.Second):
		t.Fatal("not idle after its call finished")
	}
}

// Calls to an upstream every config keeps never fail while configs that
// add, change and remove others are applied under them, and calls racing
// a replacement find the new upstream. Run with -race.
func TestApplyUnderLoad(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Agents[0].Limits = &Limits{} })
	writePolicy(t, e, allowAll)
	fakeURL := e.gw.upstreams().get("fake").cfg.URL
	other := newHoldingUpstream(t)
	close(other.release)
	slower := upstreamConfig("other", other.url)
	slower.TimeoutMS = 4000
	configs := [][]UpstreamConfig{
		{upstreamConfig("fake", fakeURL)},
		{upstreamConfig("fake", fakeURL), upstreamConfig("other", other.url)},
		{upstreamConfig("fake", fakeURL), slower},
	}
	type applied struct {
		c    *Config
		auth *identity.Authenticator
	}
	var versions []applied
	for _, ups := range configs {
		c, auth := e.withUpstreams(t, ups...)
		versions = append(versions, applied{c, auth})
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var failures, otherOK atomic.Int64
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "k"}); r.text() != "k" {
					failures.Add(1)
					t.Errorf("kept upstream failed during reloads: %s", r.raw)
					return
				}
				// The other upstream comes and goes: it answers, or is
				// unknown, never anything else.
				switch r := e.call(aliceKey, "other.echo", map[string]any{"text": "o"}); {
				case r.text() == "o":
					otherOK.Add(1)
				case r.errCode() == jsonrpc.CodeInvalidParams:
				default:
					failures.Add(1)
					t.Errorf("other upstream: %s", r.raw)
					return
				}
			}
		})
	}
	for i := range 60 {
		v := versions[i%len(versions)]
		if _, err := e.gw.Apply(v.c, v.auth); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if failures.Load() > 0 {
		t.Fatalf("%d failures", failures.Load())
	}
	t.Logf("other upstream answered %d calls", otherOK.Load())
	if err := e.gw.Close(); err != nil {
		t.Fatal(err)
	}
}
