package mcpfake

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
)

// MCPFAKE_LEGACY=1 and MCPFAKE_LIST_CHANGED=1 make a server that a client
// reaches through a session, with a notification stream on which each
// rugpull and restore is announced. The run stops cleanly with the
// stream open.
func TestRunListChanged(t *testing.T) {
	env := map[string]string{"MCPFAKE_ADDR": "127.0.0.1:0", "MCPFAKE_SANDBOX": t.TempDir(),
		"AUTHZ_MCPFAKE_LIST_CHANGED": "1", "MCPFAKE_LEGACY": "1", "MCPFAKE_ADMIN_TOKEN": "admin-0123456789"}
	getenv, err := compatEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, getenv, io.Discard, func(a string) { addr <- a }) }()
	var a string
	select {
	case a = <-addr:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("did not start")
	}
	base := "http://" + a

	// A 2026-07-28 request is refused with a plain 400.
	req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.VersionModern)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 400 {
		t.Fatalf("modern request: %v", err)
	} else {
		resp.Body.Close()
	}

	changes := make(chan string, 16)
	c := mcp.NewClient(mcp.ClientConfig{URL: base + "/mcp", Header: http.Header{},
		OnListChanged: func(m string) { changes <- m }})
	defer c.Close()
	if _, err := c.ListTools(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.Listening() {
		t.Fatal("no notification stream")
	}
	// The stream is open once a rugpull is announced on it; until then
	// the announcement may go to no one, so it is repeated.
	admin := func(path string) {
		req, _ := http.NewRequest(http.MethodPost, base+path, nil)
		req.Header.Set("Authorization", "Bearer admin-0123456789")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v", path, err)
		}
		resp.Body.Close()
	}
	deadline := time.After(5 * time.Second)
	for got := false; !got; {
		admin("/admin/rugpull")
		select {
		case m := <-changes:
			if m != mcp.MethodToolsListChanged {
				t.Fatalf("change %s", m)
			}
			got = true
		case <-time.After(50 * time.Millisecond):
			admin("/admin/restore")
		case <-deadline:
			t.Fatal("no announcement")
		}
	}
	admin("/admin/rugpull") // no change: not announced
	admin("/admin/restore")
	select {
	case m := <-changes:
		if m != mcp.MethodToolsListChanged {
			t.Fatalf("change %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("restore not announced")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown waited for the open stream")
	}
}

func TestRunFlagValues(t *testing.T) {
	for _, name := range []string{"MCPFAKE_LIST_CHANGED", "MCPFAKE_LEGACY"} {
		err := run(context.Background(), func(k string) string {
			return map[string]string{"MCPFAKE_SANDBOX": t.TempDir(), name: "on"}[k]
		}, io.Discard, nil)
		if err == nil || !strings.Contains(err.Error(), name+` must be 0 or 1, not "on"`) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
