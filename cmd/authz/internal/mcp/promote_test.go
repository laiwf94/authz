package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// runPromote runs "authz mcp promote" with env and args, and returns its
// exit code, its JSON answer and what it wrote to standard error.
func runPromote(t *testing.T, env map[string]string, args ...string) (int, map[string]any, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), append([]string{"promote"}, args...), func(k string) string { return env[k] }, nil, &stdout, &stderr)
	var out map[string]any
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("promote printed %q: %v", stdout.String(), err)
		}
	}
	return code, out, stderr.String()
}

// promoteSetup is a leader on disk with replication keys and the approval
// policy, and its followers' setups.
type promoteSetup struct {
	*setup
	data string
}

func newPromoteSetup(t *testing.T) promoteSetup {
	t.Helper()
	s := newSetup(t)
	if err := os.WriteFile(s.policy, []byte(approvalPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	delete(s.env, "TOOLGATE_STATE_DIR")
	data := filepath.Join(s.dir, "leader")
	s.env["AUTHZ_MCP_DATA_DIR"] = data
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	s.env["TOOLGATE_LOG_LEVEL"] = "info"
	return promoteSetup{setup: s, data: data}
}

// with is a copy of the setup with env changed: an empty value deletes a
// variable.
func (s promoteSetup) with(env map[string]string) *setup {
	out := map[string]string{}
	for k, v := range s.env {
		out[k] = v
	}
	for k, v := range env {
		if v == "" {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return &setup{dir: s.dir, env: out, fake: s.fake, policy: s.policy}
}

// followerOn is a follower of the gateway at gw keeping its copy in dir,
// with an audit log of its own.
func (s promoteSetup) followerOn(gw, dir string) *setup {
	return s.with(map[string]string{"AUTHZ_MCP_FOLLOW": gw, "AUTHZ_MCP_DATA_DIR": dir,
		"TOOLGATE_AUDIT_LOG": filepath.Join(s.dir, filepath.Base(dir)+"-audit.jsonl")})
}

// startErr starts a gateway that must fail to start, and returns what it
// logged.
func startErr(t *testing.T, s *setup) string {
	t.Helper()
	var logs syncBuffer
	done := make(chan int, 1)
	go func() { done <- cli(t.Context(), nil, s.getenv, nil, &logs, &logs, func(string, string) {}) }()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("started and stopped with 0: %s", logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a gateway that should fail to start did not stop")
	}
	return logs.String()
}

// rawPost POSTs body to url with the bearer key and returns the status
// and the body.
func rawPost(t *testing.T, url, key, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// approvalIDs lists the IDs of the approval requests on an admin API.
func approvalIDs(t *testing.T, admin string) string {
	t.Helper()
	return fmt.Sprint(adminGet(t, admin, "/admin/approvals"))
}

// TestMCPPromote runs a leader with two followers that keep their copies
// on disk. One is restarted and streams on from its copy, then is stopped
// and promoted while the old leader opens an approval request only the
// other follower sees. Promote fences the old leader: it refuses agents,
// decisions and its followers' writes with 503 "fenced", serves no stream
// and fails readiness, also after a restart, while its reads go on. The
// gateway started on the promoted copy leads in epoch 1 with the pins and
// the grant from before the promotion and without the request from after
// it, and the grant runs its call there. The other follower, pointed at
// the new leader, replaces its diverged copy with a checkpoint and
// follows the new leader's writes.
func TestMCPPromote(t *testing.T) {
	s := newPromoteSetup(t)
	old := s.start(t)
	defer func() {
		if old != nil {
			old.stop(t)
		}
	}()
	if code, r := readyz(t, old.admin); code != 200 || r["role"] != "leader" || r["epoch"] != float64(0) || r["fenced_by"] != nil {
		t.Fatalf("leader /readyz: %d %v", code, r)
	}
	if !strings.Contains(old.logs.String(), `"epoch":0`) {
		t.Errorf("the leader does not log its epoch:\n%s", old.logs.String())
	}

	aDir, bDir := filepath.Join(s.dir, "a"), filepath.Join(s.dir, "b")
	as, bs := s.followerOn(old.gw, aDir), s.followerOn(old.gw, bDir)
	a, b := as.start(t), bs.start(t)
	defer func() {
		for _, g := range []*running{a, b} {
			if g != nil {
				g.stop(t)
			}
		}
	}()
	if !strings.Contains(a.logs.String(), `"msg":"copy of the leader's pins and approvals on disk"`) {
		t.Fatalf("the follower does not keep its copy on disk:\n%s", a.logs.String())
	}
	// A call needing approval on a follower; the leader grants it.
	granted, _ := errData(echo(t, a.gw, "granted"))["approval_id"].(string)
	if granted == "" {
		t.Fatal("no approval requested on the follower")
	}
	if code, body := adminPost(t, old.admin, "/admin/approvals/"+granted+"/approve", map[string]any{"ttl_seconds": 600}); code != http.StatusOK {
		t.Fatalf("approve on the leader: %d %v", code, body)
	}
	waitFor(t, "the grant on the followers", func() bool {
		return strings.Contains(fmt.Sprint(adminGet(t, a.admin, "/admin/approvals/"+granted)), "approved") &&
			strings.Contains(fmt.Sprint(adminGet(t, b.admin, "/admin/approvals/"+granted)), "approved")
	})

	// Restarted, a follower streams on from the revision its copy kept.
	a.stop(t)
	a = as.start(t)
	if !strings.Contains(a.logs.String(), `"msg":"copy of the leader's pins and approvals on disk"`) || strings.Contains(a.logs.String(), `"revision":0,`) {
		t.Fatalf("the restarted follower does not start from its copy:\n%s", a.logs.String())
	}
	if !strings.Contains(fmt.Sprint(adminGet(t, a.admin, "/admin/approvals/"+granted)), "approved") {
		t.Fatal("the restarted follower lost the grant")
	}

	// A running follower is not promoted: its copy is in use.
	if code, out, stderr := runPromote(t, as.env); code != promotion.Fail || out != nil || !strings.Contains(stderr, "stop the follower") {
		t.Fatalf("promoting a running follower: %d %v %s", code, out, stderr)
	}
	a.stop(t)
	a = nil
	// The old leader opens a request the promoted copy will not have.
	late, _ := errData(echo(t, old.gw, "late"))["approval_id"].(string)
	if late == "" {
		t.Fatal("no approval requested on the old leader")
	}
	waitFor(t, "the late request on the other follower", func() bool { return strings.Contains(approvalIDs(t, b.admin), late) })

	code, out, stderr := runPromote(t, as.env)
	if code != promotion.OK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true || out["old_leader_fenced_by"] != float64(1) ||
		out["already_promoted"] != false || out["old_leader"] != old.gw || out["data_dir"] != aDir || out["base"] == float64(0) {
		t.Fatalf("promote: %d %v %s", code, out, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(aDir, promotion.File)); err != nil || string(b) != "1\n" {
		t.Fatalf("%s: %q %v", promotion.File, b, err)
	}

	// The old leader is fenced: agents, decisions and followers' writes
	// are refused, no stream is served, readiness fails, reads go on.
	checkFenced := func(g *running) {
		t.Helper()
		if code, r := readyz(t, g.admin); code != http.StatusServiceUnavailable || r["status"] != "fenced" || r["fenced_by"] != float64(1) ||
			r["epoch"] != float64(0) || r["role"] != "leader" {
			t.Fatalf("fenced /readyz: %d %v", code, r)
		}
		call := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
		if code, body := rawPost(t, g.gw+"/mcp", agentKey, call); code != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"fenced"`) {
			t.Errorf("an agent on the fenced leader: %d %s", code, body)
		}
		if code, body := adminPost(t, g.admin, "/admin/approvals/"+late+"/approve", map[string]any{}); code != http.StatusServiceUnavailable ||
			!strings.Contains(fmt.Sprint(body), "fenced") {
			t.Errorf("a decision on the fenced leader: %d %v", code, body)
		}
		if code, body := adminPost(t, g.admin, "/admin/tools/fake.translate/approve", map[string]any{"hash": "x"}); code != http.StatusServiceUnavailable {
			t.Errorf("a tool approval on the fenced leader: %d %v", code, body)
		}
		for _, p := range []string{PinsObservePath, ApprovalsBeginPath, ApprovalsConsumePath, LimitsTakePath} {
			if code, body := rawPost(t, g.gw+p, replKey, `{}`); code != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"fenced"`) {
				t.Errorf("POST %s on the fenced leader: %d %s", p, code, body)
			}
		}
		// Unauthenticated, it is still refused for the key first.
		if code, _ := rawPost(t, g.gw+PinsObservePath, "wrong-key-0123456789", `{}`); code != http.StatusUnauthorized {
			t.Errorf("a wrong key on the fenced leader: %d", code)
		}
		req, _ := http.NewRequest("GET", g.gw+ReplicationPath+"?after=0", nil)
		req.Header.Set("Authorization", "Bearer "+replKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("the fenced leader's stream: %d", resp.StatusCode)
		}
		if !strings.Contains(approvalIDs(t, g.admin), late) {
			t.Error("the fenced leader's reads stopped")
		}
		if code, _ := adminPost(t, g.admin, "/admin/explain", map[string]any{}); code == http.StatusServiceUnavailable {
			t.Error("explain refused on the fenced leader")
		}
		if resp, err := http.Get(g.gw + "/healthz"); err != nil || resp.StatusCode != 200 {
			t.Errorf("the fenced leader's /healthz: %v %v", resp, err)
		} else {
			resp.Body.Close()
		}
	}
	checkFenced(old)
	// The fence is in the store: a restart comes back fenced.
	old.stop(t)
	old = s.start(t)
	if !strings.Contains(old.logs.String(), "fenced by a newer epoch") {
		t.Errorf("the restarted old leader does not say it is fenced:\n%s", old.logs.String())
	}
	checkFenced(old)

	// The promoted copy leads in epoch 1, with the grant from before the
	// promotion and without the request from after it.
	led := s.with(map[string]string{"AUTHZ_MCP_DATA_DIR": aDir, "TOOLGATE_AUDIT_LOG": filepath.Join(s.dir, "led-audit.jsonl")}).start(t)
	defer func() {
		if led != nil {
			led.stop(t)
		}
	}()
	if !strings.Contains(led.logs.String(), `"promoted_copy":true`) {
		t.Errorf("the new leader does not say it leads from a promoted copy:\n%s", led.logs.String())
	}
	if code, r := readyz(t, led.admin); code != 200 || r["epoch"] != float64(1) || r["status"] != "ready" || r["role"] != "leader" {
		t.Fatalf("new leader /readyz: %d %v", code, r)
	}
	if ids := approvalIDs(t, led.admin); strings.Contains(ids, late) {
		t.Fatalf("the new leader holds the request opened after the promotion: %s", ids)
	}
	if res := echo(t, led.gw, "granted"); !strings.Contains(fmt.Sprint(res["result"]), "granted") {
		t.Fatalf("the grant from before the promotion on the new leader: %v", res)
	}
	if tools := fmt.Sprint(adminGet(t, led.admin, "/admin/tools")); !strings.Contains(tools, "fake.translate") {
		t.Fatalf("the new leader's pins: %v", tools)
	}

	// The other follower, pointed at the new leader, took a batch from the
	// old leader after the promotion: it replaces its copy.
	b.stop(t)
	bs = s.followerOn(led.gw, bDir)
	b = bs.start(t)
	if !strings.Contains(b.logs.String(), `"msg":"restored a checkpoint from the leader"`) {
		t.Errorf("the diverged follower did not restore a checkpoint:\n%s", b.logs.String())
	}
	if ids := approvalIDs(t, b.admin); strings.Contains(ids, late) {
		t.Fatalf("the follower of the new leader holds the old leader's late request: %s", ids)
	}
	next, _ := errData(echo(t, b.gw, "next"))["approval_id"].(string)
	if next == "" || !strings.Contains(approvalIDs(t, led.admin), next) {
		t.Fatalf("a request opened on the follower of the new leader: %q", next)
	}
	if code, body := adminPost(t, led.admin, "/admin/approvals/"+next+"/deny", map[string]any{}); code != http.StatusOK {
		t.Fatalf("deny on the new leader: %d %v", code, body)
	}
	waitFor(t, "the new leader's decision on its follower", func() bool {
		return strings.Contains(fmt.Sprint(adminGet(t, b.admin, "/admin/approvals/"+next)), "denied")
	})

	// Promote again: the copy is not promoted twice, and the fence request
	// is repeated, here to the old leader by -leader.
	led.stop(t)
	led = nil
	code, out, stderr = runPromote(t, s.with(map[string]string{"AUTHZ_MCP_FOLLOW": "http://127.0.0.1:1", "AUTHZ_MCP_DATA_DIR": aDir}).env, "-leader", old.gw)
	if code != promotion.OK || out["epoch"] != float64(1) || out["already_promoted"] != true || out["old_leader_fenced"] != true {
		t.Fatalf("promote again: %d %v %s", code, out, stderr)
	}
	// A promoted copy is no follower's.
	if logs := startErr(t, as); !strings.Contains(logs, "was promoted (epoch 1)") {
		t.Fatalf("following with a promoted copy: %s", logs)
	}
}

// TestMCPPromoteUnfenced promotes a copy while the old leader is down:
// exit code 3 with the copy promoted. Run again once the old leader is
// back, promote repeats the fence request and fences it, and calls
// waiting there for an approval end at once.
func TestMCPPromoteUnfenced(t *testing.T) {
	s := newPromoteSetup(t)
	old := s.start(t)
	defer func() {
		if old != nil {
			old.stop(t)
		}
	}()
	fDir := filepath.Join(s.dir, "f")
	fs := s.followerOn(old.gw, fDir)
	f := fs.start(t)
	f.stop(t)
	old.stop(t)
	old = nil

	code, out, stderr := runPromote(t, fs.env)
	if code != promotion.Unfenced || out["epoch"] != float64(1) || out["old_leader_fenced"] != false || out["fence_error"] == nil ||
		!strings.Contains(stderr, "was not told") {
		t.Fatalf("promote with the old leader down: %d %v %s", code, out, stderr)
	}
	// Back, the old leader leads until it is told.
	old = s.start(t)
	if code, r := readyz(t, old.admin); code != 200 {
		t.Fatalf("old leader /readyz before the fence: %d %v", code, r)
	}
	env := s.with(map[string]string{"AUTHZ_MCP_FOLLOW": "http://127.0.0.1:1", "AUTHZ_MCP_DATA_DIR": fDir}).env
	code, out, stderr = runPromote(t, env, "-leader", old.gw+"/")
	if code != promotion.OK || out["already_promoted"] != true || out["old_leader_fenced"] != true || out["old_leader"] != old.gw {
		t.Fatalf("promote again: %d %v %s", code, out, stderr)
	}
	if code, r := readyz(t, old.admin); code != http.StatusServiceUnavailable || r["status"] != "fenced" {
		t.Fatalf("old leader /readyz after the fence: %d %v", code, r)
	}
	waitFor(t, "the fence in the old leader's log", func() bool {
		return strings.Contains(old.logs.String(), `"msg":"this leader was fenced by a newer epoch promoted elsewhere; refusing agents and writes"`)
	})
}

// TestMCPPromoteRefuses: promote needs a follower's configuration with a
// copy on disk, and the layouts of a leader and a follower are kept apart.
func TestMCPPromoteRefuses(t *testing.T) {
	s := newPromoteSetup(t)
	fDir := filepath.Join(s.dir, "f")
	follower := s.followerOn("http://127.0.0.1:1", fDir).env
	without := func(k string) map[string]string {
		m := map[string]string{}
		for kk, v := range follower {
			if kk != k {
				m[kk] = v
			}
		}
		return m
	}
	short := without("TOOLGATE_ADMIN_TOKEN")
	short["TOOLGATE_ADMIN_TOKEN"] = "short"
	conflict := without("")
	conflict["AUTHZ_MCP_ADDR"] = "127.0.0.1:1"
	conflict["TOOLGATE_ADDR"] = "127.0.0.1:2"
	for _, tc := range []struct {
		env  map[string]string
		args []string
		code int
		want string
	}{
		{without("AUTHZ_MCP_FOLLOW"), nil, promotion.Usage, "follow is not set"},
		{without("AUTHZ_MCP_DATA_DIR"), nil, promotion.Usage, "data_dir is not set"},
		{without("AUTHZ_MCP_REPLICATION_KEYS"), nil, promotion.Usage, "AUTHZ_MCP_REPLICATION_KEYS"},
		{follower, []string{"-leader", "ftp://x"}, promotion.Usage, "-leader"},
		{follower, []string{"extra"}, promotion.Usage, "unexpected argument"},
		{follower, []string{"-nope"}, promotion.Usage, "flag provided but not defined"},
		{short, nil, promotion.Usage, "TOOLGATE_ADMIN_TOKEN"},
		{conflict, nil, promotion.Usage, "ADDR"},
		{follower, nil, promotion.Fail, "holds no follower's copy"},
		{follower, []string{"-config", filepath.Join(s.dir, "missing.json")}, promotion.Usage, "missing.json"},
	} {
		code, out, stderr := runPromote(t, tc.env, tc.args...)
		if code != tc.code || out != nil || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: %d %v %q, want %d and %q", tc.args, code, out, stderr, tc.code, tc.want)
		}
	}
	if code, _, stderr := runPromote(t, follower, "-h"); code != promotion.OK || !strings.Contains(stderr, "authz mcp promote [-config file]") {
		t.Errorf("promote -h: %d %s", code, stderr)
	}
	var stdout, stderr bytes.Buffer
	if code := Toolgate(context.Background(), []string{"promote", "-h"}, func(string) string { return "" }, nil, &stdout, &stderr); code != 0 ||
		!strings.Contains(stderr.String(), "toolgate promote [-config file]") {
		t.Errorf("toolgate promote -h: %d %s", code, stderr.String())
	}

	// A follower refuses a leader's own store, and a leader a follower's
	// copy that was not promoted.
	leader := s.start(t)
	if logs := startErr(t, s.followerOn(leader.gw, s.data)); !strings.Contains(logs, "holds a store of its own") {
		t.Fatalf("a follower on a leader's store: %s", logs)
	}
	f := s.followerOn(leader.gw, fDir).start(t)
	f.stop(t)
	leader.stop(t)
	if logs := startErr(t, s.with(map[string]string{"AUTHZ_MCP_DATA_DIR": fDir})); !strings.Contains(logs, fmt.Sprintf("promoted with %q", PromoteCommand)) {
		t.Fatalf("a leader on a follower's copy: %s", logs)
	}
}

// TestMCPPromoteConfigFile promotes a follower configured by the mcp
// section of a platform file, where the TOOLGATE_ variables mean nothing.
func TestMCPPromoteConfigFile(t *testing.T) {
	s := newPromoteSetup(t)
	old := s.start(t)
	defer old.stop(t)
	fDir := filepath.Join(s.dir, "f")
	f := s.followerOn(old.gw, fDir).start(t)
	f.stop(t)

	// Secrets the file names as {"env": NAME} are found only when the
	// process has NAME, so they are files here.
	secret := func(name, v string) map[string]string {
		p := filepath.Join(s.dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return map[string]string{"file": p}
	}
	section := map[string]any{
		"admin_token": secret("at", adminToken), "config": s.env["TOOLGATE_CONFIG"], "policy": s.policy,
		"audit_log": filepath.Join(s.dir, "file-audit.jsonl"), "audit_key": secret("ak", auditKey),
		"follow": old.gw, "data_dir": fDir, "replication_keys": secret("rk", replKey),
	}
	doc, _ := json.Marshal(map[string]any{"version": 1, "mcp": section})
	path := filepath.Join(s.dir, "authz.json")
	if err := os.WriteFile(path, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	// The TOOLGATE_ variables are ignored with a file: a
	// TOOLGATE_ADMIN_TOKEN too short to start does not matter.
	env := map[string]string{"UP_TOKEN": "up-0123456789", "TOOLGATE_ADMIN_TOKEN": "short", ConfigEnv: path}
	code, out, stderr := runPromote(t, env)
	if code != promotion.OK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true || out["data_dir"] != fDir {
		t.Fatalf("promote from a file: %d %v %s", code, out, stderr)
	}
	if code, r := readyz(t, old.admin); code != http.StatusServiceUnavailable || r["fenced_by"] != float64(1) {
		t.Fatalf("old leader /readyz: %d %v", code, r)
	}
	// A file with no mcp section is refused.
	if err := os.WriteFile(path, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runPromote(t, env, "-config", path); code != promotion.Usage || !strings.Contains(stderr, "no mcp section") {
		t.Fatalf("a file without mcp: %d %s", code, stderr)
	}
}

// watchFence calls back once, when the fence is observed, and not at all
// when its context ends first.
func TestWatchFence(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	fence, err := replication.NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		watchFence(ctx, fence, func(uint64) { t.Error("called back without a fence") })
		close(stopped)
	}()
	cancel()
	<-stopped

	got := make(chan uint64, 2)
	done := make(chan struct{})
	go func() { watchFence(t.Context(), fence, func(by uint64) { got <- by }); close(done) }()
	if ok, err := fence.Observe(3); err != nil || !ok {
		t.Fatalf("observe: %v %v", ok, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchFence did not see the fence")
	}
	if by := <-got; by != 3 || len(got) != 0 {
		t.Fatalf("called back with %d, %d more", by, len(got))
	}
}
