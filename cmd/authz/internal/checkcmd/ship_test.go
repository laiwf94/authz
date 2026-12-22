package checkcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Sections writing one audit file that ship it must ship it alike: one
// shipper serves them. Two files shipped as one log of one sink would be
// two chains under one name, which the sink refuses.
func TestConfigSharedAuditShipping(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "audit.jsonl")
	secret := write(t, "sink-secret", strings.Repeat("s", 40))
	other := write(t, "sink-secret-2", strings.Repeat("t", 40))
	ship := func(log, secretFile string) map[string]any {
		return map[string]any{"url": "https://sink.example.com", "log": log, "secret": map[string]any{"file": secretFile}}
	}
	doc := func(serveShip, mcpShip map[string]any, mcpLog string) string {
		var m map[string]any
		src, err := os.ReadFile(platformDoc(t, "https://idp.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(src, &m)
		sv := m["serve"].(map[string]any)
		sv["audit_log"] = shared
		if serveShip != nil {
			sv["audit_ship"] = serveShip
		}
		mc := m["mcp"].(map[string]any)
		mc["audit_log"] = mcpLog
		if mcpShip != nil {
			mc["audit_ship"] = mcpShip
		}
		b, _ := json.Marshal(m)
		return write(t, "authz.json", string(b))
	}
	for _, f := range []string{
		// The same settings for one file, one section shipping it, or
		// two files under two log names.
		doc(ship("node-1", secret), ship("node-1", secret), shared),
		doc(ship("node-1", secret), ship("node-1", secret), filepath.Join(dir, ".", "audit.jsonl")),
		doc(ship("node-1", secret), nil, shared),
		doc(nil, ship("node-1", secret), shared),
		doc(ship("node-1", secret), ship("node-1-mcp", secret), filepath.Join(dir, "mcp-audit.jsonl")),
	} {
		if code, out := runProcess(t, goodEnv(), "-config", f); code != OK || !strings.Contains(out, "config is valid") {
			t.Errorf("exit %d:\n%s", code, out)
		}
	}
	for _, tc := range []struct {
		mcpShip map[string]any
		mcpLog  string
		want    string
	}{
		{ship("node-2", secret), shared, "$.mcp.audit_ship: serve and mcp ship the audit log " + shared + " differently"},
		{ship("node-1", other), shared, "$.mcp.audit_ship: serve and mcp ship the audit log " + shared + " differently"},
		{ship("node-1", secret), filepath.Join(dir, "mcp-audit.jsonl"),
			"$.mcp.audit_ship.log: https://sink.example.com already receives the audit log " + shared + ` as "node-1"`},
	} {
		f := doc(ship("node-1", secret), tc.mcpShip, tc.mcpLog)
		code, out := runProcess(t, goodEnv(), "-config", f)
		if code != Problems || !strings.Contains(out, tc.want) || strings.Contains(out, "config is valid") {
			t.Errorf("%v: exit %d, want %q:\n%s", tc.mcpShip, code, tc.want, out)
		}
	}
	// A section's own rules are the check's too.
	f := doc(map[string]any{"url": "https://sink.example.com", "log": "Node 1"}, nil, shared)
	code, out := runProcess(t, goodEnv(), "-config", f)
	for _, want := range []string{"$.serve.audit_ship.log:", "$.serve.audit_ship.secret: is required with url"} {
		if code != Problems || !strings.Contains(out, want) {
			t.Errorf("want %q, exit %d:\n%s", want, code, out)
		}
	}
}
