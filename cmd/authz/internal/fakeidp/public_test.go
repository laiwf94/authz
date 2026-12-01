package fakeidp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A client marked "public" has no secret, as "authz login" registers; it
// may not name a secret_env, so a typo can't make a confidential client
// public.
func TestPublicClients(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	cfg, err := loadConfig(write("ok.json", `{"issuer":"http://x","clients":[
		{"id":"cli","public":true,"redirect_uris":["http://127.0.0.1/callback"]},
		{"id":"app","secret_env":"APP_SECRET","redirect_uris":["https://app/cb"]}]}`),
		func(k string) string {
			if k == "APP_SECRET" {
				return "pw"
			}
			return ""
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Clients) != 2 || cfg.Clients[0].Secret != "" || cfg.Clients[1].Secret != "pw" ||
		cfg.Clients[0].RedirectURIs[0] != "http://127.0.0.1/callback" {
		t.Fatalf("clients: %+v", cfg.Clients)
	}
	_, err = loadConfig(write("bad.json", `{"issuer":"http://x","clients":[{"id":"c","public":true,"secret_env":"HOME"}]}`), os.Getenv)
	if err == nil || !strings.Contains(err.Error(), "public client has no secret_env") {
		t.Fatalf("public client with a secret_env: %v", err)
	}
}
