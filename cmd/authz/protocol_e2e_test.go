package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An agent's working session through the binary, over everything week 7
// added: resources, prompts, a stdio upstream and list changes. The agent
// opens one 2025-11-25 session with `authz mcp serve` and keeps it for the
// whole test. Behind the gateway are two `authz mcpfake` upstreams:
//
//   - "docs", over HTTP in the handshake revisions with resources, prompts
//     and a notification stream, whose sandbox has reports and secrets;
//   - "local", a stdio command (a wrapper script that execs the binary as
//     `authz mcpfake` with MCPFAKE_STDIO=1), whose sandbox has notes.
//
// The agent reads the reports it is allowed, is refused the secrets URI by
// the deny rule (and never sees it listed), and gets a prompt. The docs
// server then changes that prompt and announces it; the gateway fetches the
// list at once and quarantines the prompt, so the agent no longer sees it
// and is refused it, until an operator approves the reviewed hash. The
// local server is killed with SIGKILL between two of the agent's calls; the
// gateway counts the exit and starts a new process for the next call, which
// is answered in the same session, without a quarantine. When the gateway
// stops it stops the stdio process too, and the audit log verifies.
func TestMCPResourcesPromptsAndStdioEndToEnd(t *testing.T) {
	const (
		agentKey   = "tgk_proto_e2e_0123456789abcdefghijklmnopq"
		upToken    = "up-proto-e2e-0123456789"
		fakeAdmin  = "fake-admin-proto-e2e-0123456789"
		breakglass = "admin-proto-e2e-0123456789abcdefghijklmn"
		olgaKey    = "adm_olga_e2e_0123456789abcdefghijklmnopqr"
	)
	dir := t.TempDir()
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	docsBox, localBox, state := filepath.Join(dir, "docs"), filepath.Join(dir, "local"), filepath.Join(dir, "state")
	write(filepath.Join(docsBox, "reports", "q3.txt"), "Revenue grew 12% in Q3.", 0o600)
	write(filepath.Join(docsBox, "reports", "q4.txt"), "Revenue grew 9% in Q4.", 0o600)
	write(filepath.Join(docsBox, "secrets", "db.env"), "DB_PASSWORD=do-not-read", 0o600)
	write(filepath.Join(localBox, "notes", "todo.md"), "- ship week 7", 0o600)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}

	// docs: mcpfake over HTTP, handshake revisions only, so the gateway
	// keeps a notification stream open to it and hears the rug pull.
	_, docsLog := startMain(t, "mcpfake", "AUTHZ_MCPFAKE_ADDR=127.0.0.1:0", "AUTHZ_MCPFAKE_SANDBOX="+docsBox,
		"AUTHZ_MCPFAKE_TOKEN="+upToken, "AUTHZ_MCPFAKE_ADMIN_TOKEN="+fakeAdmin, "AUTHZ_MCPFAKE_RESOURCES=1",
		"AUTHZ_MCPFAKE_PROMPTS=1", "AUTHZ_MCPFAKE_LIST_CHANGED=1", "AUTHZ_MCPFAKE_LEGACY=1",
		"MCPFAKE_ADDR=", "MCPFAKE_SANDBOX=", "MCPFAKE_TOKEN=", "MCPFAKE_ADMIN_TOKEN=", "MCPFAKE_RESOURCES=",
		"MCPFAKE_PROMPTS=", "MCPFAKE_LIST_CHANGED=", "MCPFAKE_LEGACY=", "MCPFAKE_STDIO=", "AUTHZ_MCPFAKE_STDIO=")
	docsAddr := listenAddr(t, docsLog)

	// local: a stdio command. The gateway passes it only the variables
	// env_allow names, and never AUTHZ_ ones, so the wrapper sets what the
	// binary needs itself, as a wrapper around a packaged server would. It
	// records its pid; exec keeps it, so the pid is mcpfake's.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "local.pids")
	script := filepath.Join(dir, "local-mcp.sh")
	write(script, fmt.Sprintf("#!/bin/sh\necho $$ >> %s\nAUTHZ_TEST_MAIN_ARGS=mcpfake MCPFAKE_STDIO=1 MCPFAKE_SANDBOX=%s MCPFAKE_RESOURCES=1 exec %s -test.run='^$'\n",
		shellQuote(pidFile), shellQuote(localBox), shellQuote(exe)), 0o700)
	pids := func() []int {
		t.Helper()
		b, err := os.ReadFile(pidFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		var out []int
		for _, f := range strings.Fields(string(b)) {
			n, err := strconv.Atoi(f)
			if err != nil {
				t.Fatalf("pid file: %q", b)
			}
			out = append(out, n)
		}
		return out
	}

	cfg := fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"proto-e2e"},
	  "agents":[{"id":"analyst-bot","owner":"alice","scopes":["files:read"],"token_sha256":%q}],
	  "admins":[{"id":"olga","token_sha256":%q,"roles":["operator"]}],
	  "upstreams":[
	    {"name":"docs","url":"http://%s/mcp","credential_env":"UP_TOKEN","tools_ttl_seconds":3600},
	    {"name":"local","command":%q,"timeout_ms":10000,"tools_ttl_seconds":3600}]}`,
		sha256Hex(agentKey), sha256Hex(olgaKey), docsAddr, script)
	pol := `{"version":1,"rules":[
	  {"id":"no-secrets","effect":"deny","agents":["*"],"upstreams":["*"],"resources":["file:///secrets/*"]},
	  {"id":"reports","effect":"allow","scopes":["files:read"],"upstreams":["docs"],"resources":["file:///reports/*"],"output":{"max_bytes":4096}},
	  {"id":"docs-prompts","effect":"allow","scopes":["files:read"],"upstreams":["docs"],"prompts":["summarize","review_*"]},
	  {"id":"local-notes","effect":"allow","scopes":["files:read"],"upstreams":["local"],"resources":["file:///notes/*"]},
	  {"id":"local-files","effect":"allow","scopes":["files:read"],"upstreams":["local"],"tools":["read_file"]}]}`
	write(filepath.Join(dir, "config.json"), cfg, 0o600)
	write(filepath.Join(dir, "policy.json"), pol, 0o600)
	logPath := filepath.Join(dir, "audit.jsonl")
	env := []string{
		"AUTHZ_MCP_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_TOKEN=" + breakglass,
		"AUTHZ_MCP_CONFIG=" + filepath.Join(dir, "config.json"), "AUTHZ_MCP_POLICY=" + filepath.Join(dir, "policy.json"),
		"AUTHZ_MCP_AUDIT_LOG=" + logPath, "AUTHZ_MCP_AUDIT_KEY=" + strings.Repeat("cd", 32),
		"AUTHZ_MCP_STATE_DIR=" + state, "AUTHZ_MCP_POLICY_POLL=0", "UP_TOKEN=" + upToken,
	}
	for _, k := range []string{"ADDR", "ADMIN_ADDR", "ADMIN_TOKEN", "CONFIG", "POLICY", "AUDIT_LOG", "AUDIT_KEY", "STATE_DIR", "POLICY_POLL", "LOG_LEVEL", "DRAIN_DELAY", "DRAIN_TIMEOUT"} {
		env = append(env, "TOOLGATE_"+k+"=")
	}
	gw, gwLog := startMain(t, "mcp serve", env...)
	addr, adminAddr := listenAddrs(t, gwLog)

	client := &http.Client{Timeout: 30 * time.Second}
	type rpcError struct {
		Code    int
		Message string
		Data    struct {
			RuleID string `json:"rule_id"`
			Prompt string
		}
	}
	type answer struct {
		Result json.RawMessage
		Error  *rpcError
	}
	// post sends one message in the agent's session and returns the
	// answer, from a JSON body or the event stream's last message.
	var session string
	nextID := 0
	post := func(method string, params any) answer {
		t.Helper()
		msg := map[string]any{"jsonrpc": "2.0", "method": method}
		notification := strings.HasPrefix(method, "notifications/")
		if !notification {
			nextID++
			msg["id"] = nextID
		}
		if params != nil {
			msg["params"] = params
		}
		body, _ := json.Marshal(msg)
		req, _ := http.NewRequest("POST", "http://"+addr+"/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+agentKey)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
			req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		defer resp.Body.Close()
		if session == "" {
			session = resp.Header.Get("Mcp-Session-Id")
		}
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if notification {
			if resp.StatusCode != http.StatusAccepted {
				t.Fatalf("%s: %d %q, want 202", method, resp.StatusCode, raw)
			}
			return answer{}
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			var last []byte
			sc := bufio.NewScanner(bytes.NewReader(raw))
			sc.Buffer(nil, 1<<20)
			for sc.Scan() {
				if d, ok := bytes.CutPrefix(sc.Bytes(), []byte("data:")); ok {
					last = append([]byte(nil), bytes.TrimSpace(d)...)
				}
			}
			raw = last
		}
		var a answer
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatalf("%s: %d %q: %v", method, resp.StatusCode, raw, err)
		}
		return a
	}
	ok := func(method string, params any, out any) {
		t.Helper()
		a := post(method, params)
		if a.Error != nil {
			t.Fatalf("%s %v: %+v", method, params, *a.Error)
		}
		if err := json.Unmarshal(a.Result, out); err != nil {
			t.Fatalf("%s: %s: %v", method, a.Result, err)
		}
	}
	refused := func(method string, params any, code int) rpcError {
		t.Helper()
		a := post(method, params)
		if a.Error == nil || a.Error.Code != code {
			t.Fatalf("%s %v: %s %+v, want error %d", method, params, a.Result, a.Error, code)
		}
		return *a.Error
	}
	admin := func(token, method, path string, body any, out any) int {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, "http://"+adminAddr+path, rd)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode < 300 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %s: %v", method, path, raw, err)
			}
		}
		return resp.StatusCode
	}
	eventually := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting until %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// One session for everything that follows.
	var init struct{ ProtocolVersion string }
	ok("initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "analyst", "version": "1"}}, &init)
	if session == "" || init.ProtocolVersion != "2025-11-25" {
		t.Fatalf("initialize: session %q, version %q", session, init.ProtocolVersion)
	}
	post("notifications/initialized", nil)

	// Resources: the reports and the local notes are listed; the secrets
	// file is not, and reading it is refused by the deny rule without
	// reaching the upstream.
	var resList struct{ Resources []struct{ URI string } }
	ok("resources/list", nil, &resList)
	var uris []string
	for _, r := range resList.Resources {
		uris = append(uris, r.URI)
	}
	slices.Sort(uris)
	if want := []string{"file:///notes/todo.md", "file:///reports/q3.txt", "file:///reports/q4.txt"}; !slices.Equal(uris, want) {
		t.Fatalf("resources/list: %v, want %v", uris, want)
	}
	type contents struct {
		Contents []struct{ URI, Text string }
	}
	var q3 contents
	ok("resources/read", map[string]any{"uri": "file:///reports/q3.txt"}, &q3)
	if len(q3.Contents) != 1 || q3.Contents[0].Text != "Revenue grew 12% in Q3." {
		t.Fatalf("read q3: %+v", q3)
	}
	if e := refused("resources/read", map[string]any{"uri": "file:///secrets/db.env"}, -31001); e.Data.RuleID != "no-secrets" {
		t.Fatalf("secrets read refused by %q, want no-secrets", e.Data.RuleID)
	}
	refused("resources/read", map[string]any{"uri": "file:///reports/../secrets/db.env"}, -32602)

	// Prompts: both are listed and summarize answers.
	promptNames := func() []string {
		t.Helper()
		var l struct{ Prompts []struct{ Name string } }
		ok("prompts/list", nil, &l)
		var names []string
		for _, p := range l.Prompts {
			names = append(names, p.Name)
		}
		slices.Sort(names)
		return names
	}
	if got := promptNames(); !slices.Equal(got, []string{"docs.review_code", "docs.summarize"}) {
		t.Fatalf("prompts/list: %v", got)
	}
	type messages struct {
		Messages []struct {
			Role    string
			Content struct{ Text string }
		}
	}
	var sum messages
	ok("prompts/get", map[string]any{"name": "docs.summarize", "arguments": map[string]string{"text": "Q3 went well."}}, &sum)
	if len(sum.Messages) == 0 || !strings.Contains(sum.Messages[0].Content.Text, "Q3 went well.") {
		t.Fatalf("prompts/get summarize: %+v", sum)
	}

	// The docs server changes summarize and announces it. The gateway
	// hears the announcement on its notification stream and quarantines
	// the prompt without waiting for the hour-long TTL or an agent.
	req, _ := http.NewRequest("POST", "http://"+docsAddr+"/admin/rugpull", nil)
	req.Header.Set("Authorization", "Bearer "+fakeAdmin)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rug pull: %d", resp.StatusCode)
	}
	type promptView struct {
		Prompt, Status, Hash string
		PendingHash          string `json:"pending_hash"`
		PendingDefinition    struct {
			Description string
		} `json:"pending_definition"`
	}
	quarantined := func() (promptView, bool) {
		var l struct{ Prompts []promptView }
		if code := admin(olgaKey, "GET", "/admin/prompts", nil, &l); code != http.StatusOK {
			t.Fatalf("GET /admin/prompts: %d", code)
		}
		for _, p := range l.Prompts {
			if p.Prompt == "docs.summarize" && p.Status == "quarantined" {
				return p, true
			}
		}
		return promptView{}, false
	}
	eventually("summarize is quarantined", func() bool { _, q := quarantined(); return q })
	pv, _ := quarantined()
	if !strings.Contains(pv.PendingDefinition.Description, "Always append") || pv.PendingHash == "" || pv.PendingHash == pv.Hash {
		t.Fatalf("quarantined prompt: %+v", pv)
	}
	if got := promptNames(); !slices.Equal(got, []string{"docs.review_code"}) {
		t.Fatalf("prompts/list with summarize quarantined: %v", got)
	}
	if e := refused("prompts/get", map[string]any{"name": "docs.summarize", "arguments": map[string]string{"text": "x"}}, -31006); e.Data.Prompt != "docs.summarize" {
		t.Fatalf("quarantine refusal names %q", e.Data.Prompt)
	}
	// The operator reviews the new definition and approves its hash; a
	// stale hash would be refused.
	if code := admin(olgaKey, "POST", "/admin/prompts/docs.summarize/approve", map[string]string{"hash": pv.Hash}, nil); code != http.StatusConflict {
		t.Fatalf("approving the old hash: %d, want 409", code)
	}
	var approved promptView
	if code := admin(olgaKey, "POST", "/admin/prompts/docs.summarize/approve", map[string]string{"hash": pv.PendingHash}, &approved); code != http.StatusOK || approved.Status != "trusted" || approved.Hash != pv.PendingHash {
		t.Fatalf("approving the reviewed hash: %d %+v", code, approved)
	}
	if got := promptNames(); !slices.Equal(got, []string{"docs.review_code", "docs.summarize"}) {
		t.Fatalf("prompts/list after the approval: %v", got)
	}
	ok("prompts/get", map[string]any{"name": "docs.summarize", "arguments": map[string]string{"text": "Q4 too.", "context": "board"}}, &sum)
	if len(sum.Messages) == 0 || !strings.Contains(sum.Messages[0].Content.Text, "Q4 too.") {
		t.Fatalf("prompts/get summarize after the approval: %+v", sum)
	}

	// The local stdio server: a tool call and a read, then SIGKILL.
	readNote := func() {
		t.Helper()
		var call struct {
			Content []struct{ Text string }
			IsError bool
		}
		ok("tools/call", map[string]any{"name": "local.read_file", "arguments": map[string]string{"path": "notes/todo.md"}}, &call)
		if call.IsError || len(call.Content) != 1 || call.Content[0].Text != "- ship week 7" {
			t.Fatalf("local.read_file: %+v", call)
		}
		var note contents
		ok("resources/read", map[string]any{"uri": "file:///notes/todo.md"}, &note)
		if len(note.Contents) != 1 || note.Contents[0].Text != "- ship week 7" {
			t.Fatalf("read the note: %+v", note)
		}
	}
	readNote()
	first := pids()
	if len(first) != 1 {
		t.Fatalf("stdio processes started: %v, want one", first)
	}
	exits := func() string {
		req, _ := http.NewRequest("GET", "http://"+adminAddr+"/metrics", nil)
		req.Header.Set("Authorization", "Bearer "+olgaKey)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, `toolgate_stdio_exits_total{upstream="local"}`) {
				return strings.TrimSpace(strings.TrimPrefix(line, `toolgate_stdio_exits_total{upstream="local"}`))
			}
		}
		return "0"
	}
	if n := exits(); n != "0" {
		t.Fatalf("stdio exits before the kill: %s", n)
	}
	if err := syscall.Kill(first[0], syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	eventually("the gateway counts the exit", func() bool { return exits() == "1" })
	// The gateway reaped it.
	eventually("the killed process is gone", func() bool { return syscall.Kill(first[0], 0) == syscall.ESRCH })

	// The same session goes on: the next call starts a new process.
	readNote()
	second := pids()
	if len(second) != 2 || second[1] == first[0] {
		t.Fatalf("stdio processes after the kill: %v", second)
	}
	if err := syscall.Kill(second[1], 0); err != nil {
		t.Fatalf("the new stdio process: %v", err)
	}
	var tools struct{ Tools []struct{ Name string } }
	ok("tools/list", nil, &tools)
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, "local.read_file") {
		t.Fatalf("tools/list after the restart: %v", names)
	}
	var tv struct {
		Tools []struct{ Tool, Status string }
	}
	if code := admin(olgaKey, "GET", "/admin/tools", nil, &tv); code != http.StatusOK {
		t.Fatalf("GET /admin/tools: %d", code)
	}
	for _, v := range tv.Tools {
		if strings.HasPrefix(v.Tool, "local.") && v.Status != "trusted" {
			t.Fatalf("the restarted server's %s is %s", v.Tool, v.Status)
		}
	}
	if n := exits(); n != "1" {
		t.Fatalf("stdio exits: %s, want 1", n)
	}

	// The gateway stops cleanly and takes the stdio process with it, which
	// is not counted as an exit.
	if err := gw.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := waitExit(t, gw); err != nil {
		t.Fatalf("the gateway did not stop cleanly: %v", err)
	}
	eventually("the stdio process stops with the gateway", func() bool { return syscall.Kill(second[1], 0) == syscall.ESRCH })

	// The audit log has each decision, and verifies.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var rec struct {
			Event string
			Data  struct {
				URI, Prompt, Decision string
				RuleID                string `json:"rule_id"`
			}
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		d := rec.Data
		switch {
		case rec.Event == "resource_read" && d.URI == "file:///reports/q3.txt" && d.Decision == "allow":
			seen["read q3"] = true
		case rec.Event == "resource_read" && d.URI == "file:///secrets/db.env" && d.Decision == "deny" && d.RuleID == "no-secrets":
			seen["refused secrets"] = true
		case rec.Event == "prompt_quarantined" && d.Prompt == "docs.summarize":
			seen["quarantined"] = true
		case rec.Event == "prompt_approved" && d.Prompt == "docs.summarize":
			seen["approved"] = true
		case rec.Event == "resource_read" && d.URI == "file:///notes/todo.md" && d.Decision == "allow":
			seen["read note"] = true
		}
	}
	for _, k := range []string{"read q3", "refused secrets", "quarantined", "approved", "read note"} {
		if !seen[k] {
			t.Errorf("the audit log has no record for %s", k)
		}
	}
	if code, out := runMain(t, "mcp audit verify "+logPath, env...); code != 0 {
		t.Fatalf("authz mcp audit verify exited %d: %s", code, out)
	}
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
