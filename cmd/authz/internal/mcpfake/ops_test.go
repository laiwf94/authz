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

// MCPFAKE_OPS=1 (or its AUTHZ_MCPFAKE_ spelling) adds deploy and search to
// the tool list; unset or 0 keeps the four default tools, and anything else
// stops the command.
func TestRunOps(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want []string
	}{
		{map[string]string{}, []string{"echo", "http_get", "read_file", "translate"}},
		{map[string]string{"MCPFAKE_OPS": "0"}, []string{"echo", "http_get", "read_file", "translate"}},
		{map[string]string{"MCPFAKE_OPS": "1"}, []string{"echo", "http_get", "read_file", "translate", "deploy", "search"}},
		{map[string]string{"AUTHZ_MCPFAKE_OPS": "1"}, []string{"echo", "http_get", "read_file", "translate", "deploy", "search"}},
	} {
		env := map[string]string{"MCPFAKE_ADDR": "127.0.0.1:0", "MCPFAKE_SANDBOX": t.TempDir()}
		for k, v := range tc.env {
			env[k] = v
		}
		getenv, err := compatEnv(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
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
		c := mcp.NewClient(mcp.ClientConfig{URL: "http://" + a + "/mcp", Header: http.Header{}})
		tools, err := c.ListTools(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, tl := range tools {
			got = append(got, tl.Name)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%v: tools %v, want %v", tc.env, got, tc.want)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	err := run(context.Background(), func(k string) string {
		return map[string]string{"MCPFAKE_SANDBOX": t.TempDir(), "MCPFAKE_OPS": "yes"}[k]
	}, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), `MCPFAKE_OPS must be 0 or 1, not "yes"`) {
		t.Fatalf("bad MCPFAKE_OPS: %v", err)
	}
}
