package gateway

import (
	"errors"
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
