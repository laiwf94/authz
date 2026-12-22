package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// TestTenantObjectsSeeded stores the providers and apps the file lists
// for a tenant when the gateway starts, keeps them, and what was added
// since, across a restart with a file that no longer lists them, and
// refuses to start when the file's objects and the stored ones do not
// compose.
func TestTenantObjectsSeeded(t *testing.T) {
	st := settings{dataDir: filepath.Join(t.TempDir(), "data")}
	getenv := env(map[string]string{"CORP_SECRET": "s", "ACME_SECRET": "a"})
	parse := func(ten map[string]any) *config.Config {
		t.Helper()
		cfg, err := config.Parse(tenancyDoc(t, ten), getenv)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	okta := map[string]any{"id": "okta", "type": "oidc", "issuer": "https://acme.okta.example.com", "client_id": "acme",
		"client_secret_env": "ACME_SECRET"}
	wiki := map[string]any{"id": "wiki", "hosts": []string{"wiki.acme.com"}, "providers": []string{"okta"},
		"allow": map[string]any{"any_user": true}}
	ten := map[string]any{"path_prefix": "/t", "tenants": []any{
		map[string]any{"id": "acme", "providers": []any{okta}, "apps": []any{wiki}},
		// Disabled after its objects are stored.
		map[string]any{"id": "globex", "disabled": true, "apps": []any{map[string]any{"id": "erp", "hosts": []string{"erp.globex.com"},
			"providers": []string{"corp"}, "allow": map[string]any{"any_user": true}}}},
	}}
	cfg := parse(ten)
	ss, err := openSessionStorage(st, cfg, getenv, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if ss.objects == nil {
		t.Fatal("no object store")
	}
	acme, err := ss.objects.Config(cfg, tenant.InOrg("acme", "eng"))
	if err == nil {
		t.Fatalf("an organization the registry lacks served: %+v", acme)
	}
	acme, err = ss.objects.Config(cfg, tenant.In("acme"))
	if err != nil {
		t.Fatal(err)
	}
	if len(acme.Providers) != 1 || acme.Providers[0].ID != "okta" || acme.Providers[0].ClientSecret != "a" ||
		len(acme.Apps) != 1 || acme.Apps[0].ID != "wiki" {
		t.Fatalf("acme %+v", acme)
	}
	if def, err := ss.objects.Config(cfg, tenant.In(tenant.Default)); err != nil || def != cfg {
		t.Fatalf("default tenant: %v", err)
	}
	// The server is served each tenant's configuration from the store.
	if ss.tenancy == nil || ss.tenancy.Config == nil {
		t.Fatal("the server's tenancy does not serve the tenants' own objects")
	}
	if via, err := ss.tenancy.Config(cfg, tenant.In("acme")); err != nil || len(via.Providers) != 1 || via.Providers[0].ID != "okta" {
		t.Fatalf("acme through Tenancy.Config: %v", err)
	}
	if err := ss.tenants.Usable(tenant.In("globex")); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("globex: %v", err)
	}
	// Added through the store while running.
	crm := cfg.Tenancy.Tenants[0].Apps[0]
	crm.ID, crm.Hosts = "crm", []string{"crm.acme.com"}
	if _, err := ss.objects.PutApp(cfg, "acme", crm); err != nil {
		t.Fatal(err)
	}
	if err := ss.close(); err != nil {
		t.Fatal(err)
	}

	// The file no longer lists acme's objects and enables globex: what
	// was stored stays.
	ten["tenants"] = []any{map[string]any{"id": "acme"}, map[string]any{"id": "globex"}}
	cfg = parse(ten)
	ss, err = openSessionStorage(st, cfg, getenv, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	o, err := ss.objects.Objects("acme")
	if err != nil || len(o.Providers) != 1 || len(o.Apps) != 2 || o.Apps[0].ID != "crm" || o.Apps[1].ID != "wiki" {
		t.Fatalf("acme after restart %+v %v", o, err)
	}
	if o, err := ss.objects.Objects("globex"); err != nil || len(o.Apps) != 1 || o.Apps[0].ID != "erp" {
		t.Fatalf("globex after restart %+v %v", o, err)
	}
	if err := ss.close(); err != nil {
		t.Fatal(err)
	}

	// A file app on the host a stored app holds passes check alone, but
	// not with what the store holds: the gateway does not start.
	portal := map[string]any{"id": "portal", "hosts": []string{"wiki.acme.com"}, "providers": []string{"corp"},
		"allow": map[string]any{"any_user": true}}
	ten["tenants"] = []any{map[string]any{"id": "acme", "apps": []any{portal}}}
	_, err = openSessionStorage(st, parse(ten), getenv, nil, quiet)
	if !errors.Is(err, tenantconfig.ErrInvalid) || !strings.Contains(err.Error(), "tenant acme") ||
		!strings.Contains(err.Error(), "wiki.acme.com") {
		t.Fatalf("start with objects that do not compose: %v", err)
	}
	// Nothing of it was stored.
	ss, err = openSessionStorage(st, parse(map[string]any{"path_prefix": "/t"}), getenv, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if o, err := ss.objects.Objects("acme"); err != nil || len(o.Apps) != 2 {
		t.Fatalf("acme after a refused start %+v %v", o, err)
	}
}

// TestRunTenantObjectsAdmin (#91): through authz gateway's own
// listeners, a tenant's objects written on the admin API are checked
// against the file, kept in the data directory across a restart, and
// audited with the tenant.
func TestRunTenantObjectsAdmin(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "wicket.json")
	os.WriteFile(cfgPath, tenancyDoc(t, map[string]any{"path_prefix": "/t", "tenants": []any{map[string]any{"id": "acme"}}}), 0o600)
	e := map[string]string{"WICKET_CONFIG": cfgPath, "WICKET_COOKIE_KEYS": cookieKey, "CORP_SECRET": "s", "ACME_SECRET": "a",
		"WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0", "WICKET_DATA_DIR": filepath.Join(dir, "data"),
		"WICKET_ADMIN_TOKEN": "an-admin-token-of-enough-length"}
	start := func() (admin string, logs *syncBuf, stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		addrs := make(chan [2]string, 1)
		logs = &syncBuf{}
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, env(e), logs, make(chan os.Signal), func(p, a string) { addrs <- [2]string{p, a} })
		}()
		select {
		case a := <-addrs:
			admin = a[1]
		case err := <-done:
			cancel()
			t.Fatal(err)
		}
		return admin, logs, func() {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	}
	call := func(admin, method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+admin+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+e["WICKET_ADMIN_TOKEN"])
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	okta := map[string]any{"id": "okta", "type": "oidc", "issuer": "https://acme.okta.example.com", "client_id": "acme",
		"client_secret_env": "ACME_SECRET"}
	wiki := map[string]any{"id": "wiki", "hosts": []string{"wiki.acme.com"}, "providers": []string{"okta"},
		"allow": map[string]any{"any_user": true}}
	body, _ := json.Marshal(map[string]any{"providers": []any{okta}, "apps": []any{wiki}})

	admin, logs, stop := start()
	if code, out := call(admin, "PUT", "/admin/tenants/acme/config", string(body)); code != http.StatusOK {
		t.Fatalf("replace: %d %v", code, out)
	}
	// A provider whose secret variable is empty is refused at its path.
	empty := maps.Clone(okta)
	empty["client_secret_env"] = "UNSET_SECRET"
	b, _ := json.Marshal(empty)
	code, out := call(admin, "PUT", "/admin/tenants/acme/providers/okta", string(b))
	if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), "$.providers[0].client_secret_env") {
		t.Fatalf("empty secret: %d %v", code, out)
	}
	if !strings.Contains(logs.String(), `"event":"tenant_config_written"`) || !strings.Contains(logs.String(), `"tenant":"acme"`) {
		t.Fatalf("not audited:\n%s", logs.String())
	}
	stop()

	admin, _, stop = start()
	defer stop()
	code, out = call(admin, "GET", "/admin/tenants/acme/config", "")
	if code != http.StatusOK || len(out["providers"].([]any)) != 1 || len(out["apps"].([]any)) != 1 ||
		out["providers"].([]any)[0].(map[string]any)["client_secret_env"] != "ACME_SECRET" {
		t.Fatalf("after restart: %d %v", code, out)
	}
	if code, out = call(admin, "GET", "/admin/tenants/default/apps", ""); code != http.StatusOK || len(out["apps"].([]any)) != 0 {
		t.Fatalf("default tenant: %d %v", code, out)
	}
}
