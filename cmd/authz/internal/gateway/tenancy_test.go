package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// tenancyDoc is writeConfig's file with a tenancy section.
func tenancyDoc(t *testing.T, tenancy map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"public_url": "https://auth.example.com",
		"providers": []any{map[string]any{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com",
			"client_id": "c", "client_secret_env": "CORP_SECRET"}},
		"apps": []any{map[string]any{"id": "app", "hosts": []string{"app.example.com"}, "providers": []string{"corp"},
			"allow": map[string]any{"any_user": true}}},
		"tenancy": tenancy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tenancyConfig(t *testing.T, tenancy map[string]any) *config.Config {
	t.Helper()
	cfg, err := config.Parse(tenancyDoc(t, tenancy), env(map[string]string{"CORP_SECRET": "s"}))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// TestTenancyStorage keeps the registry and each scope's sessions in the
// disk store under data_dir across a restart, one scope's sessions never
// seen in another's, and registers the file's tenants.
func TestTenancyStorage(t *testing.T) {
	dir := t.TempDir()
	st := settings{dataDir: filepath.Join(dir, "data")}
	ten := map[string]any{"path_prefix": "/t", "tenants": []any{
		map[string]any{"id": "acme", "display_name": "Acme", "organizations": []any{map[string]any{"id": "eng"}}},
		map[string]any{"id": "globex", "disabled": true, "organizations": []any{map[string]any{"id": "ops", "disabled": true}}},
	}}
	ss, err := openSessionStorage(st, tenancyConfig(t, ten), nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if ss.tenancy == nil || ss.tenants == nil || ss.def != tenant.In(tenant.Default) {
		t.Fatalf("storage %+v", ss)
	}
	if def, ok := ss.tenancy.Resolver.Default(); !ok || def != ss.def {
		t.Fatalf("resolver default %v %v", def, ok)
	}
	for sc, want := range map[tenant.Scope]error{
		tenant.In(tenant.Default): nil, tenant.In("acme"): nil, tenant.InOrg("acme", "eng"): nil,
		tenant.In("globex"): tenant.ErrDisabled, tenant.InOrg("globex", "ops"): tenant.ErrDisabled, tenant.In("initech"): tenant.ErrNotFound,
	} {
		if err := ss.tenants.Usable(sc); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", sc, err, want)
		}
	}
	if a, _ := ss.tenants.Tenant("acme"); a.DisplayName != "Acme" {
		t.Fatalf("acme %+v", a)
	}
	if _, err := ss.tenancy.Sessions(tenant.In("globex")); err == nil {
		t.Fatal("sessions of a disabled tenant opened")
	}
	acme, err := ss.tenancy.Sessions(tenant.In("acme"))
	if err != nil {
		t.Fatal(err)
	}
	defSecret, _, err := ss.sessions.Create(policy.Identity{Provider: "corp", Subject: "dee"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	acmeSecret, _, err := acme.Create(policy.Identity{Provider: "corp", Subject: "ann"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	// A second gateway cannot open the same data directory.
	if _, err := openSessionStorage(st, tenancyConfig(t, ten), nil, nil, quiet); err == nil {
		t.Fatal("data directory opened twice")
	}
	acme.Close()
	if err := ss.close(); err != nil {
		t.Fatal(err)
	}

	// After a restart with acme renamed, globex enabled and acme's
	// organization left out of the file, the sessions are where they were
	// and the registry holds what the file says, keeping what it no
	// longer lists.
	ten["tenants"] = []any{map[string]any{"id": "acme", "display_name": "Acme Corp"}, map[string]any{"id": "globex"}}
	ss, err = openSessionStorage(st, tenancyConfig(t, ten), nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if s, err := ss.sessions.Lookup(defSecret); err != nil || s.Identity.Subject != "dee" {
		t.Fatalf("default session after restart: %+v %v", s, err)
	}
	if _, err := ss.sessions.Lookup(acmeSecret); err == nil {
		t.Fatal("acme's session found in the default tenant")
	}
	acme, err = ss.tenancy.Sessions(tenant.In("acme"))
	if err != nil {
		t.Fatal(err)
	}
	defer acme.Close()
	if s, err := acme.Lookup(acmeSecret); err != nil || s.Identity.Subject != "ann" || acme.Len() != 1 {
		t.Fatalf("acme session after restart: %+v %v", s, err)
	}
	if _, err := acme.Lookup(defSecret); err == nil {
		t.Fatal("the default tenant's session found in acme")
	}
	if a, _ := ss.tenants.Tenant("acme"); a.DisplayName != "Acme Corp" {
		t.Fatalf("acme %+v", a)
	}
	for _, sc := range []tenant.Scope{tenant.In("globex"), tenant.InOrg("acme", "eng")} {
		if err := ss.tenants.Usable(sc); err != nil {
			t.Errorf("%s: %v", sc, err)
		}
	}
	if err := ss.tenants.Usable(tenant.InOrg("globex", "ops")); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("globex/ops: %v", err)
	}
}

// TestSessionStorageModes: no data_dir and no tenancy is the session log
// as before; data_dir alone keeps the default tenant on disk with no
// resolver; tenancy alone keeps every scope in memory; and a session file
// cannot be combined with either.
func TestSessionStorageModes(t *testing.T) {
	dir := t.TempDir()
	plain := tenancyConfig(t, nil)
	ss, err := openSessionStorage(settings{sessionFile: filepath.Join(dir, "s.log")}, plain, nil, nil, quiet)
	if err != nil || ss.tenants != nil || ss.tenancy != nil || ss.closeStore != nil {
		t.Fatalf("%+v %v", ss, err)
	}
	ss.close()
	if _, err := os.Stat(filepath.Join(dir, "s.log")); err != nil {
		t.Fatal(err)
	}

	ss, err = openSessionStorage(settings{dataDir: filepath.Join(dir, "d")}, plain, nil, nil, quiet)
	if err != nil || ss.tenants == nil || ss.tenancy != nil {
		t.Fatalf("%+v %v", ss, err)
	}
	if err := ss.tenants.Usable(tenant.In(tenant.Default)); err != nil {
		t.Fatal(err)
	}
	ss.close()

	ten := map[string]any{"host_suffix": "login.example.com", "default_tenant": "main", "require_tenant": true}
	ss, err = openSessionStorage(settings{}, tenancyConfig(t, ten), nil, nil, quiet)
	if err != nil || ss.tenancy == nil || ss.def != tenant.In("main") {
		t.Fatalf("%+v %v", ss, err)
	}
	if _, ok := ss.tenancy.Resolver.Default(); ok {
		t.Fatal("require_tenant has a default")
	}
	if err := ss.tenants.Usable(tenant.In("main")); err != nil {
		t.Fatal(err)
	}
	ss.close()

	for name, st := range map[string]settings{
		"file and dir":     {sessionFile: filepath.Join(dir, "s.log"), dataDir: filepath.Join(dir, "d2")},
		"file and tenancy": {sessionFile: filepath.Join(dir, "s.log")},
	} {
		if _, err := openSessionStorage(st, tenancyConfig(t, map[string]any{"path_prefix": "/t"}), nil, nil, quiet); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	if _, err := openSessionStorage(settings{dataDir: filepath.Join(dir, "file")}, plain, nil, nil, quiet); err == nil {
		t.Fatal("data directory on a file opened")
	}
	if _, err := loadSettings(env(map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": cookieKey,
		"WICKET_SESSION_FILE": "/s.log", "WICKET_DATA_DIR": "/d"})); err == nil {
		t.Fatal("WICKET_SESSION_FILE with WICKET_DATA_DIR accepted")
	}
}

// TestSectionStorageChecks applies data_dir's rules in the gateway
// section.
func TestSectionStorageChecks(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	check := func(members string) []string {
		doc := `{"version": 1, "gateway": {"cookie_keys": {"env": "CK"}, ` + members + wicketDoc + `}}`
		r := Schema(env(map[string]string{"CORP_SECRET": "s"})).Check([]byte(doc), []string{"CK=" + cookieKey})
		var out []string
		for _, p := range r.Problems {
			out = append(out, p.String())
		}
		return out
	}
	if got := check(`"data_dir": ` + q(filepath.Join(dir, "new")) + `, "tenancy": {"path_prefix": "/t"}, `); len(got) != 0 {
		t.Fatal(got)
	}
	for members, want := range map[string]string{
		`"data_dir": ` + q(filepath.Join(dir, "file")) + `, `:                                        "$.gateway.data_dir: " + filepath.Join(dir, "file") + " exists and is not a directory",
		`"data_dir": ` + q(dir) + `, "session_file": ` + q(filepath.Join(dir, "s.log")) + `, `:       "$.gateway.session_file: set data_dir or session_file, not both",
		`"tenancy": {"path_prefix": "/t"}, "session_file": ` + q(filepath.Join(dir, "s.log")) + `, `: "$.gateway.session_file: cannot hold the sessions of tenants",
		`"tenancy": {"path_prefix": "t"}, `:                                                          `$.gateway.tenancy.path_prefix: path prefix "t"`,
	} {
		got := check(members)
		if len(got) != 1 || !strings.Contains(got[0], want) {
			t.Errorf("%s: %v, want %q", members, got, want)
		}
	}
}

// TestRunTenancy starts the gateway with a tenancy section and a data
// directory, resolves requests to their tenants, keeps the resolver over
// a reload that changes the section, and starts again on the same data
// directory.
func TestRunTenancy(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "wicket.json")
	ten := map[string]any{"path_prefix": "/t", "hosts": map[string]any{"login.acme.com": "acme"}, "tenants": []any{
		map[string]any{"id": "acme", "organizations": []any{map[string]any{"id": "eng"}}},
		map[string]any{"id": "globex", "disabled": true},
	}}
	os.WriteFile(cfgPath, tenancyDoc(t, ten), 0o600)
	e := map[string]string{"WICKET_CONFIG": cfgPath, "WICKET_COOKIE_KEYS": cookieKey, "CORP_SECRET": "s",
		"WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0", "WICKET_DATA_DIR": filepath.Join(dir, "data")}
	start := func() (public string, logs *syncBuf, hup chan os.Signal, stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		hup = make(chan os.Signal, 1)
		addrs := make(chan [2]string, 1)
		logs = &syncBuf{}
		done := make(chan error, 1)
		go func() { done <- run(ctx, env(e), logs, hup, func(p, a string) { addrs <- [2]string{p, a} }) }()
		select {
		case a := <-addrs:
			public = a[0]
		case err := <-done:
			cancel()
			t.Fatal(err)
		}
		return public, logs, hup, func() {
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	}
	public, logs, hup, stop := start()
	auth := func(host, path string) (int, string, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+public+path, nil)
		req.Host = host
		req.Header.Set("X-Forwarded-Host", "app.example.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body.Error.Code, resp.Header.Get("X-Auth-Redirect")
	}
	for _, c := range []struct {
		host, path string
		code       int
		reason     string
		login      string
	}{
		{"auth.example.com", "/auth", 401, "unauthenticated", "https://auth.example.com/login?"},
		{"auth.example.com", "/t/acme/auth", 401, "unauthenticated", "https://auth.example.com/t/acme/login?"},
		{"auth.example.com", "/t/acme/o/eng/auth", 401, "unauthenticated", "https://auth.example.com/t/acme/o/eng/login?"},
		{"login.acme.com", "/auth", 401, "unauthenticated", "https://login.acme.com/login?"},
		{"auth.example.com", "/t/globex/auth", 403, "tenant_disabled", ""},
		{"auth.example.com", "/t/initech/auth", 404, "tenant_not_found", ""},
		{"login.acme.com", "/t/default/auth", 400, "tenant_conflict", ""},
	} {
		code, reason, login := auth(c.host, c.path)
		if code != c.code || reason != c.reason || !strings.HasPrefix(login, c.login) || (c.login == "") != (login == "") {
			t.Errorf("%s%s: %d %s %q, want %d %s %q", c.host, c.path, code, reason, login, c.code, c.reason, c.login)
		}
	}
	if !strings.Contains(logs.String(), `"msg":"serving per tenant"`) || !strings.Contains(logs.String(), `"msg":"sessions on disk"`) {
		t.Fatalf("start-up not logged:\n%s", logs.String())
	}

	// A reload that changes the section keeps the running resolver and
	// says the change applies on restart.
	ten["path_prefix"] = "/tenants"
	os.WriteFile(cfgPath, tenancyDoc(t, ten), 0o600)
	hup <- syscall.SIGHUP
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"members":["tenancy"]`) })
	if code, _, _ := auth("auth.example.com", "/t/acme/auth"); code != 401 {
		t.Fatalf("after reload: %d", code)
	}
	stop()

	// The data directory is free again, and the next start serves the
	// new section.
	public, _, _, stop = start()
	defer stop()
	if code, _, login := auth("auth.example.com", "/tenants/acme/auth"); code != 401 || !strings.HasPrefix(login, "https://auth.example.com/tenants/acme/login?") {
		t.Fatalf("after restart: %d %q", code, login)
	}
}
