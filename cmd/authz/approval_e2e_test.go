package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/fakeserver"
)

// A deploy to production needs two approvers, end to end through the
// binary. The agent's call waits for the decision (wait_seconds); carol
// approves; the gateway is restarted with SIGTERM while the call still
// waits, and answers it at once with "pending, one approval so far" instead
// of holding its drain up. The agent calls again on the new gateway, which
// knows the request and carol's approval; dave approves while that call
// waits, and the deploy runs, once. Calling again opens a new request.
//
// Every approval event goes to a webhook receiver over TLS that checks the
// Standard Webhooks signature over the raw body before it accepts the
// event, through the egress guard (the receiver's loopback address is
// allowed by private_networks, its certificate by ca_file): the receiver
// sees requested, partially approved by carol, approved by dave, and the
// next request, each once, across the restart. A delivery altered in
// transit is refused.
func TestMCPDeployNeedsTwoApproversAcrossRestart(t *testing.T) {
	const (
		agentKey   = "tgk_deploy_e2e_0123456789abcdefghijklmnop"
		upToken    = "up-deploy-e2e-0123456789"
		breakglass = "admin-deploy-e2e-0123456789abcdefghijklmn"
		carolKey   = "adm_carol_e2e_0123456789abcdefghijklmnopq"
		daveKey    = "adm_dave_e2e_0123456789abcdefghijklmnopqr"
		secret     = "whsec-deploy-e2e-0123456789abcdefghijklmnop"
		pendingRC  = -31004
		waitFor    = 30 * time.Second // the gateway's approval wait
	)
	dir := t.TempDir()
	box, state := filepath.Join(dir, "box"), filepath.Join(dir, "state")
	for _, d := range []string{box, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// The upstream counts the deploys it runs.
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: box, Token: upToken, Ops: true})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	var deploysMu sync.Mutex
	deploys := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var msg struct {
			Method string
			Params struct{ Name string }
		}
		if json.Unmarshal(body, &msg) == nil && msg.Method == "tools/call" && msg.Params.Name == "deploy" {
			deploysMu.Lock()
			deploys++
			deploysMu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		fake.ServeHTTP(w, r)
	}))
	defer up.Close()
	deployed := func() int {
		deploysMu.Lock()
		defer deploysMu.Unlock()
		return deploys
	}

	// The webhook receiver accepts an event only with a valid signature,
	// and drops a redelivery of one it has (same webhook-id).
	type delivery struct {
		header http.Header
		body   []byte
	}
	var (
		hookMu   sync.Mutex
		events   []approval.Event
		seen     = map[string]bool{}
		captured []delivery
		refused  int
	)
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hookMu.Lock()
		defer hookMu.Unlock()
		if err := approval.Verify([][]byte{[]byte(secret)}, r.Header, body, time.Now(), 0); err != nil {
			refused++
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		var ev approval.Event
		if err := json.Unmarshal(body, &ev); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if id := r.Header.Get(approval.HeaderID); !seen[id] {
			seen[id] = true
			events = append(events, ev)
			captured = append(captured, delivery{r.Header.Clone(), body})
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	caFile := filepath.Join(dir, "hook-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hook.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// waitEvents returns the events once there are n.
	waitEvents := func(n int) []approval.Event {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			hookMu.Lock()
			got := append([]approval.Event(nil), events...)
			hookMu.Unlock()
			if len(got) >= n {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("the receiver has %d event(s), want %d", len(got), n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	cfg := fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"deploy-e2e"},
	  "agents":[{"id":"release-bot","owner":"alice","scopes":["deploy"],"token_sha256":%q}],
	  "admins":[{"id":"carol","token_sha256":%q,"roles":["approver"]},{"id":"dave","token_sha256":%q,"roles":["approver"]}],
	  "upstreams":[{"name":"ops","url":"%s/mcp","credential_env":"UP_TOKEN","tools_ttl_seconds":3600}],
	  "approvals":{"wait_seconds":%d,"pending_ttl_seconds":600,"max_grant_ttl_seconds":600,
	    "webhooks":[{"url":%q,"secret_env":"DEPLOY_HOOK_SECRET","private_networks":["127.0.0.1/32"],"ca_file":%q}]}}`,
		sha256Hex(agentKey), sha256Hex(carolKey), sha256Hex(daveKey), up.URL, int(waitFor/time.Second), hook.URL+"/approvals", caFile)
	pol := `{"version":1,"rules":[{"id":"prod-deploy","effect":"allow","scopes":["deploy"],"upstreams":["ops"],"tools":["deploy"],
	  "requires_approval":true,"approvers":{"users":["carol","dave"]},"approvals_required":2}]}`
	for name, body := range map[string]string{"config.json": cfg, "policy.json": pol} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	env := []string{
		"AUTHZ_MCP_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_TOKEN=" + breakglass,
		"AUTHZ_MCP_CONFIG=" + filepath.Join(dir, "config.json"), "AUTHZ_MCP_POLICY=" + filepath.Join(dir, "policy.json"),
		"AUTHZ_MCP_AUDIT_LOG=" + logPath, "AUTHZ_MCP_AUDIT_KEY=" + strings.Repeat("ef", 32),
		"AUTHZ_MCP_STATE_DIR=" + state, "AUTHZ_MCP_POLICY_POLL=0", "UP_TOKEN=" + upToken, "DEPLOY_HOOK_SECRET=" + secret,
	}
	for _, k := range []string{"ADDR", "ADMIN_ADDR", "ADMIN_TOKEN", "CONFIG", "POLICY", "AUDIT_LOG", "AUDIT_KEY", "STATE_DIR", "POLICY_POLL", "LOG_LEVEL", "DRAIN_DELAY", "DRAIN_TIMEOUT"} {
		env = append(env, "TOOLGATE_"+k+"=")
	}

	type reply struct {
		text      string // the tool's output when it ran
		code      int    // the JSON-RPC error code otherwise
		approval  string
		approvals int
		err       error // no answer
	}
	client := &http.Client{Timeout: waitFor + 10*time.Second}
	deploy := func(addr string) reply {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ops.deploy","arguments":{"service":"web","env":"prod"},` +
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
		req, _ := http.NewRequest("POST", "http://"+addr+"/mcp", strings.NewReader(body))
		for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"Authorization": "Bearer " + agentKey, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "ops.deploy"} {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return reply{err: err}
		}
		defer resp.Body.Close()
		var out struct {
			Result struct{ Content []struct{ Text string } }
			Error  *struct {
				Code int
				Data struct {
					ApprovalID string `json:"approval_id"`
					Approvals  int
				}
			}
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return reply{err: err}
		}
		if out.Error != nil {
			return reply{code: out.Error.Code, approval: out.Error.Data.ApprovalID, approvals: out.Error.Data.Approvals}
		}
		var text strings.Builder
		for _, c := range out.Result.Content {
			text.WriteString(c.Text)
		}
		return reply{text: text.String()}
	}
	// deployAsync starts a call that waits for the decision.
	deployAsync := func(addr string) <-chan reply {
		ch := make(chan reply, 1)
		go func() { ch <- deploy(addr) }()
		return ch
	}
	type request struct {
		Status    string
		Approvals []struct{ By string }
	}
	admin := func(addr, token, method, path, body string, want int) request {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out request
		json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != want {
			t.Fatalf("%s %s: %d, want %d", method, path, resp.StatusCode, want)
		}
		return out
	}
	start := func() (addr, adminAddr string, stop func()) {
		t.Helper()
		cmd, sc := startMain(t, "mcp serve", env...)
		addr, adminAddr = listenAddrs(t, sc)
		return addr, adminAddr, func() {
			t.Helper()
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err := waitExit(t, cmd); err != nil {
				t.Fatalf("the gateway did not stop cleanly: %v", err)
			}
		}
	}
	// waitRequest returns once request id is open and the call that
	// asked is parked in its wait.
	waitRequest := func(adminAddr, id string) {
		t.Helper()
		admin(adminAddr, carolKey, "GET", "/admin/approvals/"+id, "", http.StatusOK)
		time.Sleep(200 * time.Millisecond) // let the call park in its wait
	}

	addr, adminAddr, stop := start()
	first := deployAsync(addr)
	opened := waitEvents(1)[0]
	if opened.Type != approval.EventRequested || opened.Request.Tool != "ops.deploy" || opened.Request.ApprovalsRequired != 2 {
		t.Fatalf("first event: %+v", opened)
	}
	id := opened.Request.ID
	waitRequest(adminAddr, id)
	if q := admin(adminAddr, carolKey, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":300,"note":"change 4711"}`, http.StatusOK); q.Status != "pending" || len(q.Approvals) != 1 {
		t.Fatalf("carol's approval: %+v", q)
	}
	if ev := waitEvents(2)[1]; ev.Type != approval.EventPartiallyApproved || ev.Actor != "carol" || ev.Request.ID != id {
		t.Fatalf("second event: %+v", ev)
	}

	// SIGTERM while the call waits: it is answered at once, and the
	// gateway exits well inside its 20 s drain timeout.
	stopped := time.Now()
	stop()
	if d := time.Since(stopped); d > 5*time.Second {
		t.Fatalf("the gateway took %s to stop with a call waiting for approval", d)
	}
	select {
	case r := <-first:
		if r.err != nil || r.code != pendingRC || r.approval != id || r.approvals != 1 {
			t.Fatalf("the waiting call when the gateway stopped: %+v, want %s pending with one approval", r, id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting call was not answered when the gateway stopped")
	}
	if deployed() != 0 {
		t.Fatal("the deploy ran with one approval")
	}

	// The next gateway knows the request; the agent calls again and waits.
	addr, adminAddr, stop = start()
	if q := admin(adminAddr, daveKey, "GET", "/admin/approvals/"+id, "", http.StatusOK); q.Status != "pending" || len(q.Approvals) != 1 || q.Approvals[0].By != "carol" {
		t.Fatalf("after the restart the request is %+v, want pending with carol's approval", q)
	}
	admin(adminAddr, carolKey, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":300}`, http.StatusConflict)
	second := deployAsync(addr)
	waitRequest(adminAddr, id)
	if q := admin(adminAddr, daveKey, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":300}`, http.StatusOK); q.Status != "approved" || len(q.Approvals) != 2 {
		t.Fatalf("dave's approval: %+v", q)
	}
	select {
	case r := <-second:
		if r.err != nil || r.text != "deployed web to prod" {
			t.Fatalf("the waiting call once dave approved: %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting call did not run once dave approved")
	}
	if n := deployed(); n != 1 {
		t.Fatalf("the upstream ran the deploy %d times, want 1", n)
	}
	// The grant was used: the same call asks again.
	admin(adminAddr, carolKey, "GET", "/admin/approvals/"+id, "", http.StatusNotFound)
	third := deployAsync(addr)
	next := waitEvents(4)[3]
	if next.Type != approval.EventRequested || next.Request.ID == id || next.Request.ID == "" {
		t.Fatalf("event after the deploy: %+v", next)
	}
	stop()
	if r := <-third; r.err != nil || r.code != pendingRC || r.approval != next.Request.ID || r.approvals != 0 {
		t.Fatalf("the deploy after the grant was used: %+v, want a new request", r)
	}
	if n := deployed(); n != 1 {
		t.Fatalf("the upstream ran the deploy %d times, want 1", n)
	}

	// The receiver has each event once, in order, all from verified
	// deliveries, and the approval names both approvers.
	got := waitEvents(4)
	if len(got) != 4 {
		t.Fatalf("the receiver has %d events, want 4: %+v", len(got), got)
	}
	approved := got[2]
	if approved.Type != approval.EventApproved || approved.Actor != "dave" || approved.Request.ID != id ||
		len(approved.Request.Approvals) != 2 || approved.Request.Approvals[0].By != "carol" || approved.Request.Approvals[1].By != "dave" {
		t.Fatalf("third event: %+v", approved)
	}
	for _, ev := range got {
		if (len(ev.Request.Arguments) != 0 && string(ev.Request.Arguments) != "null") || ev.Request.ArgsHash == "" {
			t.Fatalf("an event carries the arguments without include_arguments: %+v", ev)
		}
	}
	hookMu.Lock()
	if refused != 0 {
		t.Fatalf("the receiver refused %d of the gateway's deliveries", refused)
	}
	tampered := captured[2]
	hookMu.Unlock()

	// A delivery altered in transit is refused, and so is its replay with
	// a fresh timestamp but the old signature.
	post := func(h http.Header, body []byte) int {
		t.Helper()
		req, _ := http.NewRequest("POST", hook.URL+"/approvals", bytes.NewReader(body))
		for _, k := range []string{approval.HeaderID, approval.HeaderTimestamp, approval.HeaderSignature} {
			req.Header.Set(k, h.Get(k))
		}
		resp, err := hook.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	altered := bytes.Replace(tampered.body, []byte(`"dave"`), []byte(`"mallory"`), 1)
	if bytes.Equal(altered, tampered.body) {
		t.Fatal("the captured delivery does not name dave")
	}
	if code := post(tampered.header, altered); code != http.StatusUnauthorized {
		t.Fatalf("an altered delivery: %d, want 401", code)
	}
	h := tampered.header.Clone()
	h.Set(approval.HeaderTimestamp, fmt.Sprint(time.Now().Unix()+1))
	h.Set(approval.HeaderID, "msg_replayed")
	if code := post(h, tampered.body); code != http.StatusUnauthorized {
		t.Fatalf("a replay with a new timestamp: %d, want 401", code)
	}

	if code, out := runMain(t, "mcp audit verify "+logPath, env...); code != 0 {
		t.Fatalf("authz mcp audit verify exited %d: %s", code, out)
	}
}
