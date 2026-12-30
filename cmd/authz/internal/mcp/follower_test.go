package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// approvalPolicy allows read_file and makes echo need a human's approval.
const approvalPolicy = `{"version":1,"rules":[
 {"id":"files","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["read_file"]},
 {"id":"echo","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["echo"],"requires_approval":true}]}`

// adminPost POSTs body to path on the admin API and returns the status
// and the decoded answer.
func adminPost(t *testing.T, url, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// followerOf is a setup for a follower of the leader at gw: the leader's
// agents, policy and upstream, its own audit log, and no state.
func followerOf(s *setup, gw string) *setup {
	env := map[string]string{}
	for k, v := range s.env {
		env[k] = v
	}
	delete(env, "TOOLGATE_STATE_DIR")
	delete(env, "AUTHZ_MCP_DATA_DIR")
	env["TOOLGATE_AUDIT_LOG"] = filepath.Join(s.dir, "follower-audit.jsonl")
	env["AUTHZ_MCP_FOLLOW"] = gw + "/"
	env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	env["TOOLGATE_LOG_LEVEL"] = "info"
	return &setup{dir: s.dir, env: env, fake: s.fake, policy: s.policy}
}

// echo calls fake.echo with text on gw.
func echo(t *testing.T, gw, text string) map[string]any {
	t.Helper()
	return mcpCall(t, gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": text}})
}

// errData is the data of a JSON-RPC error answer.
func errData(res map[string]any) map[string]any {
	e, _ := res["error"].(map[string]any)
	d, _ := e["data"].(map[string]any)
	return d
}

// A follower of an mcp leader serves agents from the leader's pins and
// approvals: its call needing approval opens the request on the leader,
// is refused a decision on its own admin API, runs once the leader's
// administrator approves, and uses the grant on the leader, so the grant
// is not used again anywhere. A definition that changed while the
// follower was down is quarantined on the leader by the follower's
// report or the leader's, and an approval on the leader lifts it on the
// follower.
func TestFollowerServesTheLeadersPinsAndApprovals(t *testing.T) {
	s := newSetup(t)
	if err := os.WriteFile(s.policy, []byte(approvalPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	delete(s.env, "TOOLGATE_STATE_DIR")
	s.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(s.dir, "data")
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	lead := s.start(t)
	defer lead.stop(t)

	fs := followerOf(s, lead.gw)
	f := fs.start(t)
	for _, want := range []string{`"msg":"caught up with the leader"`, `"role":"follower"`, `"leader":"` + lead.gw + `"`} {
		if !strings.Contains(f.logs.String(), want) {
			t.Fatalf("the follower's log lacks %s:\n%s", want, f.logs.String())
		}
	}
	if strings.Contains(f.logs.String(), "STATE_DIR not set") {
		t.Fatalf("a follower warned about its state directory:\n%s", f.logs.String())
	}
	res := mcpCall(t, f.gw, agentKey, "tools/call", map[string]any{"name": "fake.read_file", "arguments": map[string]any{"path": "notes/a.txt"}})
	if !strings.Contains(fmt.Sprint(res["result"]), "hello") {
		t.Fatalf("call through the follower: %v", res)
	}
	if tools := fmt.Sprint(adminGet(t, f.admin, "/admin/tools")); !strings.Contains(tools, "fake.translate") {
		t.Fatalf("the follower's pins: %v", tools)
	}

	// A call needing approval, on the follower.
	res = echo(t, f.gw, "hi")
	id, _ := errData(res)["approval_id"].(string)
	if id == "" {
		t.Fatalf("no approval requested: %v", res)
	}
	if got := fmt.Sprint(adminGet(t, lead.admin, "/admin/approvals")); !strings.Contains(got, id) {
		t.Fatalf("the leader does not hold the follower's request %s: %v", id, got)
	}
	if got := fmt.Sprint(adminGet(t, f.admin, "/admin/approvals")); !strings.Contains(got, id) {
		t.Fatalf("the follower does not list its request: %v", got)
	}
	// The same call on the leader finds the same request.
	if again, _ := errData(echo(t, lead.gw, "hi"))["approval_id"].(string); again != id {
		t.Fatalf("the leader opened %s for the same call, want %s", again, id)
	}
	code, body := adminPost(t, f.admin, "/admin/approvals/"+id+"/approve", map[string]any{})
	if code != http.StatusConflict || !strings.Contains(fmt.Sprint(body), "follower") {
		t.Fatalf("approve on the follower: %d %v", code, body)
	}
	if code, body := adminPost(t, lead.admin, "/admin/approvals/"+id+"/approve", map[string]any{"ttl_seconds": 300}); code != http.StatusOK {
		t.Fatalf("approve on the leader: %d %v", code, body)
	}
	waitFor(t, "the decision on the follower", func() bool {
		return strings.Contains(fmt.Sprint(adminGet(t, f.admin, "/admin/approvals/"+id)), "approved")
	})
	if res := echo(t, f.gw, "hi"); !strings.Contains(fmt.Sprint(res["result"]), "hi") {
		t.Fatalf("approved call through the follower: %v", res)
	}
	if got := fmt.Sprint(adminGet(t, lead.admin, "/admin/approvals")); strings.Contains(got, id) {
		t.Fatalf("the leader still holds the used grant: %v", got)
	}
	// The grant is used up for every gateway.
	for _, gw := range []string{lead.gw, f.gw} {
		if next, _ := errData(echo(t, gw, "hi"))["approval_id"].(string); next == "" || next == id {
			t.Fatalf("a call after the grant was used: approval %q", next)
		}
	}
	f.stop(t)

	// The upstream changes a definition while the follower is down; the
	// follower's report on restart, or the leader's own refresh, whichever
	// comes first, quarantines it on the leader, for both.
	s.fake.SetRugPull(true)
	f = fs.start(t)
	defer f.stop(t)
	var pending string
	waitFor(t, "the quarantine on the leader", func() bool {
		for _, p := range adminGet(t, lead.admin, "/admin/tools")["tools"].([]any) {
			m := p.(map[string]any)
			if m["tool"] == "fake.translate" {
				pending, _ = m["pending_hash"].(string)
			}
		}
		return pending != ""
	})
	waitFor(t, "the quarantine on the follower", func() bool {
		return strings.Contains(fmt.Sprint(adminGet(t, f.admin, "/admin/tools")), pending)
	})
	code, body = adminPost(t, f.admin, "/admin/tools/fake.translate/approve", map[string]any{"hash": pending})
	if code != http.StatusConflict {
		t.Fatalf("approve a tool on the follower: %d %v", code, body)
	}
	if code, body := adminPost(t, lead.admin, "/admin/tools/fake.translate/approve", map[string]any{"hash": pending}); code != http.StatusOK {
		t.Fatalf("approve a tool on the leader: %d %v", code, body)
	}
	waitFor(t, "the approved definition on the follower", func() bool {
		return !strings.Contains(fmt.Sprint(adminGet(t, f.admin, "/admin/tools")), "pending_hash")
	})
	// Reads and the rest of the admin API stay the follower's own.
	if code, _ := adminPost(t, f.admin, "/admin/explain", map[string]any{}); code == http.StatusConflict {
		t.Fatal("explain refused on a follower")
	}
}

// The leader's write endpoints need a replication key and a well-formed
// body, and answer over-limit requests with too_many.
func TestLeaderWriteEndpoints(t *testing.T) {
	s := newSetup(t)
	delete(s.env, "TOOLGATE_STATE_DIR")
	s.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(s.dir, "data")
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	r := s.start(t)
	defer r.stop(t)
	post := func(path, key, body string) (int, string) {
		req, _ := http.NewRequest("POST", r.gw+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String()
	}
	for _, path := range []string{ApprovalsBeginPath, ApprovalsConsumePath, PinsObservePath, LimitsTakePath, LimitsRefundPath} {
		if code, _ := post(path, "", "{}"); code != http.StatusUnauthorized {
			t.Errorf("%s without a key: %d", path, code)
		}
		if code, _ := post(path, "wrong-replication-key-0000", "{}"); code != http.StatusUnauthorized {
			t.Errorf("%s with a wrong key: %d", path, code)
		}
		if code, _ := post(path, replKey, `{"unknown":1}`); code != http.StatusBadRequest {
			t.Errorf("%s with a bad body: %d", path, code)
		}
		req, _ := http.NewRequest("GET", r.gw+path, nil)
		req.Header.Set("Authorization", "Bearer "+replKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
	}
	if code, body := post(PinsObservePath, replKey, `{"kind":"widget","name":"x","definition":"e30="}`); code != http.StatusBadRequest {
		t.Errorf("observe of an unknown kind: %d %s", code, body)
	}

	c := &leaderClient{base: r.gw, key: replKey, client: http.DefaultClient}
	ctx := t.Context()
	trusted, newly, rev, err := c.Observe(ctx, pins.KindPrompt, "fake.p", []byte(`{"name":"p"}`))
	if err != nil || !trusted || newly || rev == 0 {
		t.Fatalf("observe: %v %v %d %v", trusted, newly, rev, err)
	}
	b := approval.Binding{AgentID: "demo-bot", Tool: "fake.echo", ArgsHash: "h", Arguments: json.RawMessage(`{"text":"<b>"}`), RuleID: "echo", Required: 2}
	q, out, rev2, err := c.Begin(ctx, b)
	if err != nil || out != approval.OutcomeOpened || rev2 <= rev || q.ApprovalsRequired != 2 || string(q.Arguments) == "" {
		t.Fatalf("begin: %+v %v %d %v", q, out, rev2, err)
	}
	if _, out, _, err := c.Begin(ctx, b); err != nil || out != approval.OutcomePending {
		t.Fatalf("begin again: %v %v", out, err)
	}
	if ok, _, err := c.Consume(ctx, q.ID); ok || err != nil {
		t.Fatalf("consume of a pending request: %v %v", ok, err)
	}
	b.Required = approval.MaxRequired + 1
	b.ArgsHash = "other"
	if _, _, _, err := c.Begin(ctx, b); err == nil {
		t.Fatal("a binding the leader refuses was accepted")
	}
	// The agent's open requests are bounded (16 by default).
	b.Required = 0
	var tooMany error
	for i := range 20 {
		b.ArgsHash = fmt.Sprintf("n%d", i)
		if _, _, _, err := c.Begin(ctx, b); err != nil {
			tooMany = err
			break
		}
	}
	if tooMany == nil || !strings.Contains(tooMany.Error(), "too many") {
		t.Fatalf("over the limit: %v", tooMany)
	}
	if _, _, _, err := (&leaderClient{base: r.gw, key: "wrong-replication-key-0000", client: http.DefaultClient}).Observe(ctx, pins.KindTool, "x", []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("a wrong key: %v", err)
	}
}

// A leader that answers what a follower does not understand is an error,
// never a call let through.
func TestLeaderClientBadAnswers(t *testing.T) {
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	c := &leaderClient{base: srv.URL, key: replKey, client: srv.Client()}
	ctx := t.Context()
	for _, a := range []string{`{"request":{"id":"apr_1"},"outcome":"maybe","revision":1}`, `not json`} {
		answer = a
		if _, _, _, err := c.Begin(ctx, approval.Binding{}); err == nil {
			t.Errorf("begin accepted %s", a)
		}
	}
	answer = `not json`
	if ok, _, err := c.Consume(ctx, "apr_1"); ok || err == nil {
		t.Errorf("consume accepted %s", answer)
	}
	if _, _, _, err := c.Observe(ctx, pins.KindTool, "t", nil); err == nil {
		t.Errorf("observe accepted %s", answer)
	}
	srv.Close()
	if _, _, _, err := c.Begin(ctx, approval.Binding{}); err == nil {
		t.Error("begin with the leader gone")
	}
}

// The follower's settings, from the environment and the section alike.
func TestFollowerSettings(t *testing.T) {
	s := newSetup(t)
	load := func(kv ...string) error {
		env := map[string]string{}
		for k, v := range s.env {
			env[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			env[kv[i]] = kv[i+1]
		}
		_, err := loadConfig(func(k string) string { return env[k] })
		return err
	}
	if err := load("AUTHZ_MCP_FOLLOW", "https://leader.example:8080/", "AUTHZ_MCP_REPLICATION_KEYS", replKey); err != nil {
		t.Fatalf("a follower: %v", err)
	}
	// A follower may keep its copy on disk.
	if err := load("AUTHZ_MCP_FOLLOW", "http://leader", "AUTHZ_MCP_REPLICATION_KEYS", replKey, "AUTHZ_MCP_DATA_DIR", filepath.Join(s.dir, "data")); err != nil {
		t.Fatalf("a follower on disk: %v", err)
	}
	for want, kv := range map[string][]string{
		"AUTHZ_MCP_REPLICATION_KEYS: is required with AUTHZ_MCP_FOLLOW":   {"AUTHZ_MCP_FOLLOW", "http://leader:8080"},
		"AUTHZ_MCP_FOLLOW: \"ftp://leader\" must be an http or https URL": {"AUTHZ_MCP_FOLLOW", "ftp://leader", "AUTHZ_MCP_REPLICATION_KEYS", replKey},
		"must not carry credentials":                                      {"AUTHZ_MCP_FOLLOW", "http://u:p@leader", "AUTHZ_MCP_REPLICATION_KEYS", replKey},
		"must not have a query":                                           {"AUTHZ_MCP_FOLLOW", "http://leader/?x=1", "AUTHZ_MCP_REPLICATION_KEYS", replKey},
		"has no host":                                                     {"AUTHZ_MCP_FOLLOW", "http:///x", "AUTHZ_MCP_REPLICATION_KEYS", replKey},
		"is not a URL":                                                    {"AUTHZ_MCP_FOLLOW", "http://[::1", "AUTHZ_MCP_REPLICATION_KEYS", replKey},
		"AUTHZ_MCP_FOLLOW_MAX_LAG: must be 0s (no limit) or at least 2s": {"AUTHZ_MCP_FOLLOW", "http://leader", "AUTHZ_MCP_REPLICATION_KEYS", replKey,
			"AUTHZ_MCP_FOLLOW_MAX_LAG", "1500ms"},
		"AUTHZ_MCP_FOLLOW_MAX_LAG: only a follower lags behind a leader; it needs AUTHZ_MCP_FOLLOW": {"AUTHZ_MCP_FOLLOW_MAX_LAG", "30s"},
		"AUTHZ_MCP_FOLLOW_MAX_LAG must be a duration":                                               {"AUTHZ_MCP_FOLLOW_MAX_LAG", "-1s"},
		"AUTHZ_MCP_FOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least 2s":              {"AUTHZ_MCP_FOLLOW_MAX_LAG", "later"},
	} {
		if err := load(kv...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", kv, err, want)
		}
	}
	for _, v := range []string{"0s", "2s", "1m"} {
		if err := load("AUTHZ_MCP_FOLLOW", "http://leader", "AUTHZ_MCP_REPLICATION_KEYS", replKey, "AUTHZ_MCP_FOLLOW_MAX_LAG", v); err != nil {
			t.Errorf("AUTHZ_MCP_FOLLOW_MAX_LAG=%s: %v", v, err)
		}
	}
	if got := envNames("follow_max_lag needs follow"); got != "AUTHZ_MCP_FOLLOW_MAX_LAG needs AUTHZ_MCP_FOLLOW" {
		t.Fatalf("envNames: %s", got)
	}
	if got := envNames("follow and data_dir, not a follower's replication_keys"); got !=
		"AUTHZ_MCP_FOLLOW and AUTHZ_MCP_DATA_DIR, not a follower's AUTHZ_MCP_REPLICATION_KEYS" {
		t.Fatalf("envNames: %s", got)
	}
	for path, want := range map[string]bool{
		"/admin/approvals/apr_1/approve": true, "/admin/approvals/apr_1/deny": true,
		"/admin/tools/fake.x/approve": true, "/admin/prompts/fake.p/approve": true,
		"/admin/tools/fake.x/deny": false, "/admin/approvals": false, "/admin/keys": false,
		"/admin/policy/reload": false, "/admin/explain": false, "/admin/tools/": false,
	} {
		r := httptest.NewRequest("POST", path, nil)
		if got := leaderOnly(r); got != want {
			t.Errorf("POST %s: leader only %v, want %v", path, got, want)
		}
	}
	if leaderOnly(httptest.NewRequest("GET", "/admin/approvals/apr_1/approve", nil)) {
		t.Error("a GET is leader only")
	}
}

// A follower whose leader is not an mcp leader with data_dir does not
// start, nor one whose leader refuses its key.
func TestFollowerStartFailures(t *testing.T) {
	s := newSetup(t)
	lead := newSetup(t)
	delete(lead.env, "TOOLGATE_STATE_DIR")
	lead.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(lead.dir, "data")
	lead.env["AUTHZ_MCP_REPLICATION_KEYS"] = "another-replication-key-00"
	r := lead.start(t)
	defer r.stop(t)
	fs := followerOf(s, r.gw)
	var logs syncBuffer
	done := make(chan int, 1)
	go func() { done <- cli(t.Context(), nil, fs.getenv, nil, &logs, &logs, nil) }()
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(logs.String(), "following "+r.gw) {
			t.Fatalf("exit %d: %s", code, logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a follower with a refused key did not stop")
	}
}

// startFollower refuses a leader's store that no mcp leader with data_dir
// opened (no default tenant), and one whose pins or approvals it cannot
// read.
func TestStartFollowerOverOtherStores(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	serve := func(m storage.MVCC) string {
		t.Helper()
		repl, err := newReplicationServer(m, nil, []string{replKey}, log)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(leaderHandler(http.NotFoundHandler(), repl, nil, nil, log))
		t.Cleanup(func() { repl.Close(); srv.Close() })
		return srv.URL
	}
	empty := memstore.New()
	defer empty.Close()
	if _, err := startFollower(t.Context(), serve(empty), replKey, "", approval.Config{}, log); err == nil ||
		!strings.Contains(err.Error(), "has not been opened by authz mcp with data_dir") {
		t.Fatalf("a store without the default tenant: %v", err)
	}
	for _, sp := range []storage.Space{storage.SpacePins, storage.SpaceApprovals} {
		m := memstore.New()
		defer m.Close()
		ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpacePins, storage.SpaceApprovals}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ts.EnsureTenant(tenant.Default); err != nil {
			t.Fatal(err)
		}
		if _, err := ts.Update(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
			return tx.Put(sp, []byte("{not json"), "request", "x")
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := startFollower(t.Context(), serve(m), replKey, "", approval.Config{}, log); err == nil ||
			!strings.Contains(err.Error(), "damaged") {
			t.Fatalf("a store with a damaged row in space %d: %v", sp, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := startFollower(ctx, serve(empty), replKey, "", approval.Config{}, log); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled start: %v", err)
	}
}
