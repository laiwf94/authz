package fakeidp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A client's scopes, the ones it may ask for with the client credentials
// grant, come from the config file.
func TestLoadConfigClientScopes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fakeidp.json")
	os.WriteFile(p, []byte(`{"issuer": "https://idp.example", "clients": [
	  {"id": "billing", "secret_env": "BILLING_SECRET", "scopes": ["orders:read", "orders:write"]},
	  {"id": "cli", "public": true}]}`), 0o600)
	cfg, err := loadConfig(p, func(k string) string { return map[string]string{"BILLING_SECRET": "s"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Clients) != 2 || !slices.Equal(cfg.Clients[0].Scopes, []string{"orders:read", "orders:write"}) ||
		cfg.Clients[0].Secret != "s" || cfg.Clients[1].Scopes != nil {
		t.Fatalf("clients %+v", cfg.Clients)
	}
}
