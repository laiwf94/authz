package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/metrics"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

// limitsPolicy allows read_file, and echo under a rule rate of two calls
// for the agent across every gateway.
const limitsPolicy = `{"version":1,"rules":[
 {"id":"files","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["read_file"]},
 {"id":"echo","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["echo"],
  "limits":{"rate":0.001,"burst":2}}]}`

// A leader and its follower share one set of limits: the agent's daily
// quota and a rule's rate run out across both gateways together, the
// leader's /admin/limits counts the follower's calls, and a follower
// whose leader is gone goes on counting in its own memory.
func TestFollowersShareLimits(t *testing.T) {
	s := newSetup(t)
	cfgPath := filepath.Join(s.dir, "config.json")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	withQuota := strings.Replace(string(cfg), `"scopes":["files:read"],`, `"scopes":["files:read"],"limits":{"daily_quota":5},`, 1)
	if withQuota == string(cfg) {
		t.Fatal("the setup's agent config changed shape")
	}
	if err := os.WriteFile(cfgPath, []byte(withQuota), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.policy, []byte(limitsPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	delete(s.env, "TOOLGATE_STATE_DIR")
	s.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(s.dir, "data")
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	lead := s.start(t)
	leadStopped := false
	defer func() {
		if !leadStopped {
			lead.stop(t)
		}
	}()
	f := followerOf(s, lead.gw).start(t)
	defer f.stop(t)

	read := func(gw string) map[string]any {
		return mcpCall(t, gw, agentKey, "tools/call", map[string]any{"name": "fake.read_file", "arguments": map[string]any{"path": "notes/a.txt"}})
	}
	ok := func(res map[string]any) bool { return res["error"] == nil && res["result"] != nil }
	code := func(res map[string]any) int {
		e, _ := res["error"].(map[string]any)
		c, _ := e["code"].(float64)
		return int(c)
	}

	// The rule's two echoes: one on each gateway, then neither.
	if res := echo(t, f.gw, "a"); !ok(res) {
		t.Fatalf("first echo on the follower: %v", res)
	}
	if res := echo(t, lead.gw, "b"); !ok(res) {
		t.Fatalf("second echo on the leader: %v", res)
	}
	for _, gw := range []string{f.gw, lead.gw} {
		res := echo(t, gw, "c")
		if code(res) != mcp.CodeRateLimited || errData(res)["scope"] != "rule" || errData(res)["rule_id"] != "echo" {
			t.Fatalf("third echo on %s: %v", gw, res)
		}
	}
	// The leader's view of the rule's limits counts both gateways' calls.
	rules, _ := adminGet(t, lead.admin, "/admin/limits")["rules"].([]any)
	if len(rules) != 1 || !strings.Contains(fmt.Sprint(rules[0]), "exhausted:1") || !strings.Contains(fmt.Sprint(rules[0]), "agent:demo-bot") {
		t.Fatalf("the leader's limits: %v", rules)
	}

	// The agent's daily quota of five: two echoes counted, so three
	// reads, split across the gateways, and then none anywhere.
	for i, gw := range []string{f.gw, lead.gw, f.gw} {
		if res := read(gw); !ok(res) {
			t.Fatalf("read %d: %v", i, res)
		}
	}
	for _, gw := range []string{f.gw, lead.gw} {
		res := read(gw)
		if code(res) != mcp.CodeQuotaExceeded || errData(res)["limit"] != float64(5) {
			t.Fatalf("a sixth call on %s: %v", gw, res)
		}
	}
	if strings.Contains(f.logs.String(), "counting them in this gateway") {
		t.Fatalf("the follower fell back with its leader up:\n%s", f.logs.String())
	}

	// Without its leader the follower counts in its own memory, where the
	// day is still empty, and says so.
	lead.stop(t)
	leadStopped = true
	if res := read(f.gw); !ok(res) {
		t.Fatalf("a call on the follower without its leader: %v", res)
	}
	waitFor(t, "the follower's warning", func() bool {
		return strings.Contains(f.logs.String(), "counting them in this gateway until it answers")
	})
}

// takeServer is a leader answering with answer, counting the requests.
type takeServer struct {
	srv    *httptest.Server
	answer atomic.Pointer[string]
	status atomic.Int32
	hits   atomic.Int32
	last   atomic.Pointer[limitsRequest]
}

func newTakeServer(t *testing.T) *takeServer {
	ts := &takeServer{}
	ts.status.Store(http.StatusOK)
	ts.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.hits.Add(1)
		var req limitsRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ts.last.Store(&req)
		w.WriteHeader(int(ts.status.Load()))
		fmt.Fprint(w, *ts.answer.Load())
	}))
	t.Cleanup(ts.srv.Close)
	return ts
}

func (ts *takeServer) set(status int, answer string) {
	ts.status.Store(int32(status))
	ts.answer.Store(&answer)
}

// A follower's counters send only the takes that can refuse, map the
// leader's answer back onto the gateway's takes, and count in the
// gateway's memory whenever the leader's answer cannot be used.
func TestSharedCounters(t *testing.T) {
	ts := newTakeServer(t)
	var logs bytes.Buffer
	reg := metrics.New()
	local := gateway.NewLocalCounters(nil)
	fl := &followed{client: &leaderClient{base: ts.srv.URL, key: replKey, client: ts.srv.Client()}}
	c := fl.counters(reg, slog.New(slog.NewJSONHandler(&logs, nil)))(local).(*sharedCounters)
	ctx := context.Background()
	rate := gateway.Take{Kind: gateway.TakeRate, Key: "r", Rate: platformlimit.Limit{Rate: 1, Burst: 1}}
	free := gateway.Take{Kind: gateway.TakeRate, Key: "free"}
	quota := gateway.Take{Kind: gateway.TakeQuota, Key: "a", Limit: 1}
	berlin, _ := time.LoadLocation("Europe/Berlin")
	daily := gateway.Take{Kind: gateway.TakeDaily, Key: "d", Limit: 4, Zone: berlin}
	fallbacks := func(op string) uint64 {
		return reg.Counter("toolgate_shared_limits_fallbacks_total", metrics.Labels("op", op), fallbacksHelp).Value()
	}

	// Takes that cannot refuse never reach the leader.
	if i, _ := c.Take(ctx, free, gateway.Take{Kind: gateway.TakeQuota, Key: "a"}); i != -1 || ts.hits.Load() != 0 {
		t.Fatalf("unlimited takes: %d, %d requests", i, ts.hits.Load())
	}
	c.Refund(ctx, rate, free)
	if ts.hits.Load() != 0 {
		t.Fatal("a refund of rate takes reached the leader")
	}

	// The leader refuses its second take, which is the gateway's third.
	ts.set(http.StatusOK, `{"refused":1,"wait_ns":2500000000}`)
	if i, wait := c.Take(ctx, free, rate, daily); i != 2 || wait != 2500*time.Millisecond {
		t.Fatalf("refused %d after %v, want 2 after 2.5s", i, wait)
	}
	got, _ := json.Marshal(ts.last.Load())
	if want := `{"takes":[{"kind":"rate","key":"r","rate":1,"burst":1},{"kind":"daily","key":"d","limit":4,"zone":"Europe/Berlin"}]}`; string(got) != want {
		t.Fatalf("sent %s\nwant %s", got, want)
	}
	ts.set(http.StatusOK, `{"refused":-1,"wait_ns":0}`)
	if i, _ := c.Take(ctx, quota); i != -1 {
		t.Fatalf("admitted take answered %d", i)
	}
	ts.set(http.StatusOK, `{}`)
	c.Refund(ctx, rate, quota, daily)
	got, _ = json.Marshal(ts.last.Load())
	if want := `{"takes":[{"kind":"quota","key":"a","limit":1},{"kind":"daily","key":"d","limit":4,"zone":"Europe/Berlin"}]}`; string(got) != want {
		t.Fatalf("refund sent %s\nwant %s", got, want)
	}
	if fallbacks("take")+fallbacks("refund") != 0 || logs.Len() != 0 {
		t.Fatalf("fell back with a leader answering: %s", logs.String())
	}

	// Answers that cannot be used are counted locally: the local bucket
	// holds one token, so the first is admitted and the rest refused.
	bad := []struct {
		status int
		answer string
	}{
		{http.StatusOK, `{}`},
		{http.StatusOK, `{"refused":1,"wait_ns":0}`},
		{http.StatusOK, `{"refused":-2,"wait_ns":0}`},
		{http.StatusOK, `{"refused":0,"wait_ns":-1}`},
		{http.StatusOK, `not json`},
		{http.StatusServiceUnavailable, `{"error":{"code":"unavailable"}}`},
	}
	for n, b := range bad {
		ts.set(b.status, b.answer)
		i, _ := c.Take(ctx, rate)
		if want := map[bool]int{true: -1, false: 0}[n == 0]; i != want {
			t.Fatalf("answer %s: refused %d, want %d", b.answer, i, want)
		}
	}
	if n := fallbacks("take"); n != uint64(len(bad)) {
		t.Fatalf("%d fallbacks, want %d", n, len(bad))
	}
	if strings.Count(logs.String(), "counting them in this gateway") != 1 {
		t.Fatalf("want one warning:\n%s", logs.String())
	}
	// A refund the leader does not take is given back locally.
	if i, _ := local.Take(ctx, quota); i != -1 {
		t.Fatal("the local quota was used")
	}
	c.Refund(ctx, quota)
	if i, _ := local.Take(ctx, quota); i != -1 || fallbacks("refund") != 1 {
		t.Fatalf("refund not given back locally: %d, %d fallbacks", i, fallbacks("refund"))
	}
	// The leader answering again is logged once.
	ts.set(http.StatusOK, `{"refused":-1,"wait_ns":0}`)
	for range 2 {
		if i, _ := c.Take(ctx, rate); i != -1 {
			t.Fatal("the leader's admission was not used")
		}
	}
	if strings.Count(logs.String(), "through the leader again") != 1 {
		t.Fatalf("want one recovery line:\n%s", logs.String())
	}
	// A leader slower than the bound is not waited for.
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	c.leader = &leaderClient{base: slow.URL, key: replKey, client: slow.Client()}
	c.timeout = 50 * time.Millisecond
	start := time.Now()
	c.Take(ctx, daily)
	if took := time.Since(start); took > 2*time.Second || fallbacks("take") != uint64(len(bad))+1 {
		t.Fatalf("a slow leader: took %v, %d fallbacks", took, fallbacks("take"))
	}
}

// The leader's limits endpoints count a follower's well-formed batches in
// the leader's counts and refuse anything else.
func TestLeaderLimitsEndpoints(t *testing.T) {
	local := gateway.NewLocalCounters(nil)
	z := &zones{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaderLimits(w, r, local, z)
	}))
	defer srv.Close()
	post := func(path, body string) (int, string) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, strings.TrimSpace(b.String())
	}
	daily := `{"kind":"daily","key":"d","limit":1,"zone":"Europe/Berlin"}`
	quota := `{"kind":"quota","key":"a","limit":2}`
	for _, c := range []struct{ body, want string }{
		{`{"takes":[` + quota + `,` + daily + `]}`, `{"refused":-1,"wait_ns":0}`},
		{`{"takes":[` + quota + `,` + daily + `]}`, `{"refused":1,`},
		// The refused batch gave the agent's quota back: one left.
		{`{"takes":[` + quota + `]}`, `{"refused":-1,"wait_ns":0}`},
		{`{"takes":[` + quota + `]}`, `{"refused":0,`},
		{`{"takes":[{"kind":"rate","key":"r","rate":1,"burst":1},{"kind":"rate","key":"r","rate":1,"burst":1}]}`, `{"refused":1,"wait_ns":`},
		{`{"takes":[{"kind":"daily","key":"u","limit":1},{"kind":"daily","key":"u","limit":1,"zone":"UTC"}]}`, `{"refused":1,`},
	} {
		if code, got := post(LimitsTakePath, c.body); code != http.StatusOK || !strings.HasPrefix(got, c.want) {
			t.Fatalf("%s: %d %s, want %s", c.body, code, got, c.want)
		}
	}
	if code, got := post(LimitsRefundPath, `{"takes":[`+quota+`,`+daily+`]}`); code != http.StatusOK || got != "{}" {
		t.Fatalf("refund: %d %s", code, got)
	}
	if code, got := post(LimitsTakePath, `{"takes":[`+quota+`,`+daily+`]}`); code != http.StatusOK || got != `{"refused":-1,"wait_ns":0}` {
		t.Fatalf("after the refund: %d %s", code, got)
	}
	tooMany := `{"takes":[` + strings.TrimSuffix(strings.Repeat(quota+",", maxLimitTakes+1), ",") + `]}`
	for _, body := range []string{
		``, `{}`, `{"takes":[]}`, tooMany, `{"takes":[` + quota + `]} {}`, `{"takes":[` + quota + `],"x":1}`,
		`{"takes":[{"kind":"bucket","key":"a","limit":1}]}`,
		`{"takes":[{"kind":"quota","key":"","limit":1}]}`,
		`{"takes":[{"kind":"quota","key":"` + strings.Repeat("k", maxLimitKey+1) + `","limit":1}]}`,
		`{"takes":[{"kind":"quota","key":"a","limit":-1}]}`,
		`{"takes":[{"kind":"quota","key":"a","limit":1,"zone":"UTC"}]}`,
		`{"takes":[{"kind":"quota","key":"a","limit":1,"rate":1}]}`,
		`{"takes":[{"kind":"rate","key":"a","rate":-1}]}`,
		`{"takes":[{"kind":"rate","key":"a","rate":1,"burst":2000000}]}`,
		`{"takes":[{"kind":"rate","key":"a","rate":1,"zone":"UTC"}]}`,
		`{"takes":[{"kind":"rate","key":"a","rate":1,"limit":1}]}`,
		`{"takes":[{"kind":"daily","key":"a","limit":1,"zone":"Local"}]}`,
		`{"takes":[{"kind":"daily","key":"a","limit":1,"zone":"Mars/Olympus"}]}`,
		`{"takes":[{"kind":"daily","key":"a","limit":1,"zone":"` + strings.Repeat("z", 65) + `"}]}`,
	} {
		if code, got := post(LimitsTakePath, body); code != http.StatusBadRequest || !strings.Contains(got, `"invalid"`) {
			t.Fatalf("%.80s: %d %s", body, code, got)
		}
	}
	// Zones are cached, up to a bound.
	for i := range maxZones + 2 {
		name := []string{"Europe/Berlin", "America/New_York", "Asia/Tokyo"}[i%3]
		if _, err := z.load(name); err != nil {
			t.Fatal(err)
		}
	}
	if len(z.byID) != 3 {
		t.Fatalf("%d zones cached, want 3", len(z.byID))
	}
	full := &zones{byID: map[string]*time.Location{}}
	for i := range maxZones {
		full.byID[fmt.Sprint(i)] = time.UTC
	}
	if loc, err := full.load("Asia/Tokyo"); err != nil || loc.String() != "Asia/Tokyo" || len(full.byID) != maxZones {
		t.Fatalf("a full cache: %v %v %d", loc, err, len(full.byID))
	}
}
