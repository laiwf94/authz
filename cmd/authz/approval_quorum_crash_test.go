package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
)

// Two-person approvals across SIGKILL: a rule needs approval by two of the
// named administrators carol and dave, and `authz mcp serve` is killed at
// every step between asking and using:
//
//   - after the first approval: the request is still pending with carol's
//     approval, carol cannot approve it again, and dave's approval completes it;
//   - after the second approval: the grant lets the call through exactly once;
//   - after the use: the grant is never usable again;
//   - after one approval and a denial: the denial stands;
//   - while the gateway is down, the grant lapses: it is gone when the
//     gateway comes back, and the call asks again.
//
// Then rounds in which both approvers approve at once while identical calls
// race for the grant and the gateway is killed at a random moment: the
// upstream may see the call at most once, before or after the restart.
func TestMCPTwoPersonApprovalSurvivesSIGKILL(t *testing.T) {
	const (
		agentKey   = "tgk_quorum_test_0123456789abcdefghijklmno"
		upToken    = "up-quorum-0123456789"
		breakglass = "admin-quorum-0123456789abcdefghijklmnopq"
		carolKey   = "adm_carol_0123456789abcdefghijklmnopqrstu"
		daveKey    = "adm_dave_0123456789abcdefghijklmnopqrstuv"
		races      = 5
		racers     = 4
		pendingRC  = -31004
		deniedRC   = -31005
	)
	dir := t.TempDir()
	box, state := filepath.Join(dir, "box"), filepath.Join(dir, "state")
	for _, d := range []string{box, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: box, Token: upToken})
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	var seenMu sync.Mutex
	seen := map[string]int{} // echo text -> calls the upstream received
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var msg struct {
			Method string
			Params struct{ Arguments struct{ Text string } }
		}
		if json.Unmarshal(body, &msg) == nil && msg.Method == "tools/call" {
			seenMu.Lock()
			seen[msg.Params.Arguments.Text]++
			seenMu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		fake.ServeHTTP(w, r)
	}))
	defer up.Close()
	upstreamSaw := func(text string) int {
		seenMu.Lock()
		defer seenMu.Unlock()
		return seen[text]
	}

	cfg := fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"quorum-test"},
	  "agents":[{"id":"bot","owner":"alice","scopes":["s"],"token_sha256":%q}],
	  "admins":[{"id":"carol","token_sha256":%q,"roles":["approver"]},{"id":"dave","token_sha256":%q,"roles":["approver"]}],
	  "upstreams":[{"name":"up","url":"%s/mcp","credential_env":"UP_TOKEN","max_concurrency":32,"tools_ttl_seconds":3600}],
	  "limits":{"agent_rps":100000,"agent_burst":100000,"tool_rps":100000,"tool_burst":100000,"daily_quota":10000000},
	  "approvals":{"wait_seconds":0,"pending_ttl_seconds":600,"max_grant_ttl_seconds":600}}`,
		sha256Hex(agentKey), sha256Hex(carolKey), sha256Hex(daveKey), up.URL)
	pol := `{"version":1,"rules":[{"id":"echo","effect":"allow","scopes":["s"],"upstreams":["up"],"tools":["echo"],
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
		"AUTHZ_MCP_AUDIT_LOG=" + logPath, "AUTHZ_MCP_AUDIT_KEY=" + strings.Repeat("cd", 32),
		"AUTHZ_MCP_STATE_DIR=" + state, "AUTHZ_MCP_POLICY_POLL=0", "UP_TOKEN=" + upToken,
	}
	for _, k := range []string{"ADDR", "ADMIN_ADDR", "ADMIN_TOKEN", "CONFIG", "POLICY", "AUDIT_LOG", "AUDIT_KEY", "STATE_DIR", "POLICY_POLL", "LOG_LEVEL"} {
		env = append(env, "TOOLGATE_"+k+"=")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	type reply struct {
		ok        bool   // the tool ran and echoed the text
		code      int    // JSON-RPC error code otherwise
		approval  string // approval_id from the error data
		approvals int    // approvals so far, from the error data
	}
	// call returns false when no answer arrived (the gateway was killed).
	call := func(addr, text string) (reply, bool) {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"up.echo","arguments":{"text":%q},`+
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, text)
		req, _ := http.NewRequest("POST", "http://"+addr+"/mcp", strings.NewReader(body))
		for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
			"Authorization": "Bearer " + agentKey, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "up.echo"} {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return reply{}, false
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
		if json.NewDecoder(resp.Body).Decode(&out) != nil {
			return reply{}, false
		}
		if out.Error != nil {
			return reply{code: out.Error.Code, approval: out.Error.Data.ApprovalID, approvals: out.Error.Data.Approvals}, true
		}
		if len(out.Result.Content) != 1 || out.Result.Content[0].Text != text {
			t.Errorf("call %q: unexpected result %+v", text, out.Result)
			return reply{}, false
		}
		return reply{ok: true}, true
	}
	mustCall := func(addr, text string) reply {
		t.Helper()
		r, ok := call(addr, text)
		if !ok {
			t.Fatalf("call %q got no answer", text)
		}
		return r
	}
	type request struct {
		Status    string
		Approvals []struct{ By string }
	}
	// admin returns the status, or 0 when no answer arrived.
	admin := func(addr, token, method, path, body string) (int, request) {
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, request{}
		}
		defer resp.Body.Close()
		var out request
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	mustAdmin := func(addr, token, method, path, body string, want int) request {
		t.Helper()
		code, out := admin(addr, token, method, path, body)
		if code != want {
			t.Fatalf("%s %s: %d, want %d", method, path, code, want)
		}
		return out
	}
	approve := func(addr, token, id string, ttl int, want int) request {
		t.Helper()
		return mustAdmin(addr, token, "POST", "/admin/approvals/"+id+"/approve", fmt.Sprintf(`{"ttl_seconds":%d}`, ttl), want)
	}
	get := func(addr, id string, want int) request {
		t.Helper()
		return mustAdmin(addr, carolKey, "GET", "/admin/approvals/"+id, "", want)
	}

	type gateway struct{ addr, admin string }
	var kill func()
	start := func() gateway {
		t.Helper()
		gw, sc := startMain(t, "mcp serve", env...)
		addr, adminAddr := listenAddrs(t, sc)
		kill = func() {
			t.Helper()
			if err := gw.Process.Signal(syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			waitExit(t, gw)
		}
		return gateway{addr, adminAddr}
	}
	restart := func() gateway { kill(); return start() }

	// Killed after the first of two approvals.
	g := start()
	r := mustCall(g.addr, "A")
	if r.code != pendingRC || r.approval == "" || r.approvals != 0 {
		t.Fatalf("first call: %+v, want a pending approval", r)
	}
	idA := r.approval
	if q := approve(g.admin, carolKey, idA, 300, 200); q.Status != "pending" || len(q.Approvals) != 1 {
		t.Fatalf("carol's approval: %+v", q)
	}
	g = restart()
	if q := get(g.admin, idA, 200); q.Status != "pending" || len(q.Approvals) != 1 || q.Approvals[0].By != "carol" {
		t.Fatalf("after a restart the request is %+v, want pending with carol's approval", q)
	}
	approve(g.admin, carolKey, idA, 300, http.StatusConflict)
	if r := mustCall(g.addr, "A"); r.code != pendingRC || r.approval != idA || r.approvals != 1 {
		t.Fatalf("retry after a restart: %+v, want %s pending with one approval", r, idA)
	}
	if q := approve(g.admin, daveKey, idA, 300, 200); q.Status != "approved" {
		t.Fatalf("dave's approval: %+v", q)
	}
	// Killed between the second approval and the call that uses it.
	g = restart()
	if upstreamSaw("A") != 0 {
		t.Fatal("the upstream saw the call before it was retried")
	}
	if r := mustCall(g.addr, "A"); !r.ok {
		t.Fatalf("the approved call after a restart: %+v, want it to run", r)
	}
	// Killed right after the grant was used.
	g = restart()
	get(g.admin, idA, http.StatusNotFound)
	if r := mustCall(g.addr, "A"); r.code != pendingRC || r.approval == idA || r.approval == "" {
		t.Fatalf("a used grant came back after a restart: %+v", r)
	}
	if n := upstreamSaw("A"); n != 1 {
		t.Fatalf("the upstream saw the approved call %d times, want 1", n)
	}

	// One approval, a restart, then a denial: the denial survives the next.
	idB := mustCall(g.addr, "B").approval
	approve(g.admin, daveKey, idB, 300, 200)
	g = restart()
	if q := mustAdmin(g.admin, carolKey, "POST", "/admin/approvals/"+idB+"/deny", `{"note":"no"}`, 200); q.Status != "denied" {
		t.Fatalf("carol's denial: %+v", q)
	}
	g = restart()
	if r := mustCall(g.addr, "B"); r.code != deniedRC {
		t.Fatalf("the denied call after a restart: %+v", r)
	}
	approve(g.admin, carolKey, idB, 300, http.StatusConflict)

	// A grant that lapses while the gateway is down is gone when it is back.
	idC := mustCall(g.addr, "C").approval
	approve(g.admin, carolKey, idC, 1, 200)
	approve(g.admin, daveKey, idC, 1, 200)
	approvedAt := time.Now()
	kill()
	time.Sleep(time.Until(approvedAt.Add(1500 * time.Millisecond)))
	g = start()
	get(g.admin, idC, http.StatusNotFound)
	if r := mustCall(g.addr, "C"); r.code != pendingRC || r.approval == idC || r.approvals != 0 {
		t.Fatalf("a lapsed grant after a restart: %+v, want a new request", r)
	}
	if upstreamSaw("C") != 0 {
		t.Fatal("a lapsed grant let the call through")
	}

	// Both approvers approve at once while identical calls race for the
	// grant and the gateway dies.
	rng := rand.New(rand.NewPCG(3, uint64(time.Now().UnixNano())))
	for round := range races {
		text := fmt.Sprintf("race%d", round)
		id := mustCall(g.addr, text).approval
		addr, adminAddr := g.addr, g.admin
		var wg sync.WaitGroup
		for _, key := range []string{carolKey, daveKey} {
			wg.Go(func() { admin(adminAddr, key, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":300}`) })
		}
		for range racers {
			wg.Go(func() {
				for range 200 {
					if r, ok := call(addr, text); !ok || r.ok {
						return
					}
				}
			})
		}
		time.Sleep(time.Duration(rng.IntN(15000)) * time.Microsecond)
		g = restart()
		wg.Wait()
		before := upstreamSaw(text)
		if before > 1 {
			t.Fatalf("round %d: the upstream ran one approved call %d times", round, before)
		}
		// Settle what the kill interrupted: finish the approvals of a
		// request still pending, then call once more. The grant runs now
		// only if no call ran before the kill.
		code, q := admin(g.admin, carolKey, "GET", "/admin/approvals/"+id, "")
		switch {
		case code == 200 && q.Status == "pending":
			for _, key := range []string{carolKey, daveKey} {
				if c, _ := admin(g.admin, key, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":300}`); c != 200 && c != http.StatusConflict {
					t.Fatalf("round %d: settling approval: %d", round, c)
				}
			}
		case code == 200 && q.Status == "approved" && before != 0:
			t.Fatalf("round %d: the grant was used before the kill and is still approved", round)
		case code != 200 && code != http.StatusNotFound:
			t.Fatalf("round %d: GET after the restart: %d", round, code)
		}
		after := mustCall(g.addr, text)
		switch {
		case before == 1 && after.ok:
			t.Fatalf("round %d: the grant was used before the kill and again after it", round)
		case !after.ok && after.code != pendingRC:
			t.Fatalf("round %d: after the restart: %+v", round, after)
		case code == 200 && !after.ok:
			t.Fatalf("round %d: an unused grant (%s) did not run after the restart: %+v", round, q.Status, after)
		}
		if n := upstreamSaw(text); n > 1 {
			t.Fatalf("round %d: the upstream ran one approved call %d times", round, n)
		}
		t.Logf("round %d: upstream ran it %d time(s) before the kill; request was %d %s; after: %+v", round, before, code, q.Status, after)
	}

	kill()
	if code, out := runMain(t, "mcp audit verify "+logPath, env...); code != 0 {
		t.Fatalf("authz mcp audit verify exited %d: %s", code, out)
	}
}
