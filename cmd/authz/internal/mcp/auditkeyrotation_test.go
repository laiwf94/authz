package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
)

// The gateway's audit log moves to a new checkpoint key with the old one
// as AUTHZ_AUDIT_PREVIOUS_KEY: during the overlap the old key's checkpoint
// still refuses a log cut at its end, an intact log starts and is signed
// by the new key from then on.
func TestAuditKeyRotationServes(t *testing.T) {
	oldKey, oldPub, err := audit.GenerateKey(rand.Reader, "mcp.audit")
	if err != nil {
		t.Fatal(err)
	}
	newKey, newPub, err := audit.GenerateKey(rand.Reader, "mcp.audit")
	if err != nil {
		t.Fatal(err)
	}
	s := newSetup(t)
	s.env["AUTHZ_AUDIT_SIGNING_KEY"] = oldKey
	r := s.start(t)
	for range 3 {
		if out := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": "hi"}}); out["result"] == nil {
			t.Fatalf("call: %v", out)
		}
	}
	r.stop(t)
	logPath := s.env["TOOLGATE_AUDIT_LOG"]
	whole, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(whole), "\n")
	cut := strings.Join(lines[:len(lines)-2], "") // the last record gone

	s.env["AUTHZ_AUDIT_SIGNING_KEY"] = newKey
	s.env["AUTHZ_AUDIT_PREVIOUS_KEY"] = oldPub
	s.env["AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(logPath, []byte(cut), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if code := cli(ctx, nil, s.getenv, nil, io.Discard, &out, nil); code == 0 || !strings.Contains(out.String(), "records were removed from its end") {
		t.Fatalf("start on a cut log during the overlap: exit %d, %s", code, out.String())
	}

	if err := os.WriteFile(logPath, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	r = s.start(t)
	req, _ := http.NewRequest("GET", r.admin+"/admin/audit/checkpoint", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	note, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	r.stop(t)
	v, err := audit.ParseVerifier(newPub)
	if err != nil {
		t.Fatal(err)
	}
	c, err := audit.OpenCheckpoint(note, v)
	if err != nil {
		t.Fatalf("the served checkpoint is not the new key's: %v\n%s", err, note)
	}
	if want := uint64(len(lines) - 1); c.Size < want {
		t.Fatalf("checkpoint covers %d records, want at least %d", c.Size, want)
	}
}
