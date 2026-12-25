package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// scopeCookie is the session cookie of secret at scope sc, sealed as the
// server seals it there: the cookie "__Host-wicket.<tenant>[.<org>]"
// with the purpose "session" and the scope's tag.
func scopeCookie(t *testing.T, sc tenant.Scope, secret string) string {
	t.Helper()
	b, _ := hex.DecodeString(cookieKey)
	kr, err := seal.New([][]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("wicket scope\x00" + sc.String()))
	name := "__Host-wicket." + sc.Tenant
	if sc.Org != "" {
		name += "." + sc.Org
	}
	return name + "=" + kr.Seal("session@"+base64.RawURLEncoding.EncodeToString(sum[:16]), []byte(secret))
}

// A leader and a follower with the same tenancy section: the follower
// answers forward-auth for a tenant and an organization from their own
// sessions, a scope's cookie opens no other scope's session, its
// lookups' touches are stored in the scope's sessions on the leader, a
// revocation in a scope on the leader reaches it, a tenant's app stored
// on the leader is served by the follower once replicated, and touches
// of a scope the leader does not serve are refused.
func TestFollowerTenancy(t *testing.T) {
	defer func(d time.Duration) { touchEvery = d }(touchEvery)
	touchEvery = 20 * time.Millisecond
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	ten := map[string]any{"path_prefix": "/t", "hosts": map[string]any{"login.acme.com": "acme"}, "tenants": []any{
		map[string]any{"id": "acme", "organizations": []any{map[string]any{"id": "eng"}}},
		map[string]any{"id": "globex", "disabled": true},
	}}
	cfgPath := filepath.Join(dir, "wicket.json")
	if err := os.WriteFile(cfgPath, tenancyDoc(t, ten), 0o600); err != nil {
		t.Fatal(err)
	}

	// The leader's data directory, with a session in acme and one in
	// acme/eng, as a running leader would have signed them in.
	acmeSc, engSc := tenant.In("acme"), tenant.InOrg("acme", "eng")
	ss, err := openSessionStorage(settings{dataDir: data}, tenancyConfig(t, ten), nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[tenant.Scope]string{}
	for sc, user := range map[tenant.Scope]string{acmeSc: "ann", engSc: "eve"} {
		st, err := ss.sessionsOf(sc)
		if err != nil {
			t.Fatal(err)
		}
		if secrets[sc], _, err = st.Create(policy.Identity{Provider: "corp", Subject: user}, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ss.close(); err != nil {
		t.Fatal(err)
	}

	var pemOut bytes.Buffer
	if err := subcommand("gensigningkey", &pemOut); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "sign.pem")
	if err := os.WriteFile(keyFile, pemOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	common := func(extra map[string]string) map[string]string {
		m := map[string]string{"WICKET_CONFIG": cfgPath, "CORP_SECRET": "s", "WICKET_COOKIE_KEYS": cookieKey,
			"WICKET_SIGNING_KEYS": keyFile, "WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0",
			"WICKET_REPLICATION_KEYS": replKey}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	leader, err := startPart(t, common(map[string]string{"WICKET_DATA_DIR": data}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if leader != nil {
			leader.stop(t)
		}
	}()
	// The follower's clock runs 90 seconds ahead, so its first lookup of
	// each session is a touch to send.
	ahead := func() time.Time { return time.Now().Add(90 * time.Second) }
	follower, err := startPart(t, common(map[string]string{"WICKET_FOLLOW": leader.public}), ahead)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if follower != nil {
			follower.stop(t)
		}
	}()
	if !strings.Contains(follower.log.String(), `"tenancy":true`) || !strings.Contains(follower.log.String(), `"msg":"serving per tenant"`) {
		t.Fatalf("the follower does not serve per tenant:\n%s", follower.log.String())
	}

	authAt := func(g *runningGateway, host, path, cookie, app string) int {
		t.Helper()
		req, _ := http.NewRequest("GET", g.public+path, nil)
		req.Host = host
		req.Header.Set("X-Forwarded-Host", app)
		req.Header.Set("X-Forwarded-Uri", "/")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := noRedirects.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	ann, eve := scopeCookie(t, acmeSc, secrets[acmeSc]), scopeCookie(t, engSc, secrets[engSc])
	for _, tc := range []struct {
		host, path, cookie string
		want               int
	}{
		{"login.acme.com", "/auth", ann, 200},
		{"auth.example.com", "/t/acme/auth", ann, 200},
		{"auth.example.com", "/t/acme/o/eng/auth", eve, 200},
		// A scope's cookie opens no other scope's session.
		{"auth.example.com", "/t/acme/o/eng/auth", ann, 401},
		{"auth.example.com", "/auth", ann, 401},
		{"auth.example.com", "/t/globex/auth", "", 403},
		{"auth.example.com", "/t/initech/auth", "", 404},
	} {
		if got := authAt(follower, tc.host, tc.path, tc.cookie, "app.example.com"); got != tc.want {
			t.Errorf("follower %s%s: %d, want %d", tc.host, tc.path, got, tc.want)
		}
		if got := authAt(leader, tc.host, tc.path, tc.cookie, "app.example.com"); got != tc.want {
			t.Errorf("leader %s%s: %d, want %d", tc.host, tc.path, got, tc.want)
		}
	}

	// Writes below a scope's prefix go to the same address on the
	// leader; forward-auth there is answered.
	for _, path := range []string{"/t/acme/logout", "/t/acme/o/eng/login?rd=https%3A%2F%2Fapp.example.com%2F", "/t/acme/sessions/end"} {
		method := "GET"
		if strings.HasSuffix(path, "/end") || strings.HasSuffix(path, "/logout") {
			method = "POST"
		}
		resp, _ := do(t, method, follower.public+path, ann, strings.NewReader("x=1"))
		if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != leader.public+path {
			t.Errorf("%s %s on the follower: %d to %q, want 307 to the leader", method, path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// The lookups' touches are stored in each scope's sessions on the
	// leader.
	waitUntil(t, "the scopes' touches to reach the leader", func() bool {
		return metricValue(t, leader.admin, "wicket_follower_touches_stored_total") >= 2
	})
	for sc, secret := range secrets {
		resp, b := do(t, "GET", leader.admin+"/admin/sessions?tenant="+sc.String(), "", nil)
		if resp.StatusCode != 200 || !strings.Contains(string(b), session.IDFromSecret(secret)) {
			t.Fatalf("the leader's sessions of %s: %d %s", sc, resp.StatusCode, b)
		}
	}

	// A revocation in acme/eng on the leader reaches the follower; acme's
	// session stays.
	if resp, b := do(t, "DELETE", leader.admin+"/admin/sessions/"+session.IDFromSecret(secrets[engSc])+"?tenant=acme/eng", "", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoking in acme/eng on the leader: %d %s", resp.StatusCode, b)
	}
	waitUntil(t, "the revocation to reach the follower", func() bool {
		return authAt(follower, "auth.example.com", "/t/acme/o/eng/auth", eve, "app.example.com") == 401
	})
	if got := authAt(follower, "login.acme.com", "/auth", ann, "app.example.com"); got != 200 {
		t.Fatalf("acme's session after eng's revocation: %d", got)
	}

	// An app acme stores on the leader is served by the follower once the
	// batch is replicated: the tenant's configuration is built again.
	if got := authAt(follower, "login.acme.com", "/auth", ann, "crm.acme.com"); got == 200 {
		t.Fatal("an app acme has not stored yet let ann in")
	}
	crm := `{"hosts": ["crm.acme.com"], "providers": ["corp"], "allow": {"any_user": true}}`
	if resp, b := do(t, "PUT", leader.admin+"/admin/tenants/acme/apps/crm", "", strings.NewReader(crm), "Content-Type", "application/json"); resp.StatusCode/100 != 2 {
		t.Fatalf("storing acme's app on the leader: %d %s", resp.StatusCode, b)
	}
	waitUntil(t, "acme's new app to be served by the follower", func() bool {
		return authAt(follower, "login.acme.com", "/auth", ann, "crm.acme.com") == 200
	})
	// The follower refuses the same write.
	if resp, _ := do(t, "PUT", follower.admin+"/admin/tenants/acme/apps/crm", "", strings.NewReader(crm), "Content-Type", "application/json"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("an object write on the follower: %d", resp.StatusCode)
	}

	// Touches of a scope the leader does not serve are refused with
	// unknown_scope; an organization needs its tenant.
	auth := []string{"Authorization", "Bearer " + replKey}
	touch := `"touches":[{"id":"` + session.IDFromSecret(secrets[acmeSc]) + `","at":"2000-01-01T00:00:00Z"}]`
	for body, want := range map[string]int{
		`{"tenant":"initech",` + touch + `}`:          404,
		`{"tenant":"globex",` + touch + `}`:           404,
		`{"tenant":"Bad!",` + touch + `}`:             404,
		`{"org":"eng",` + touch + `}`:                 400,
		`{"tenant":"acme",` + touch + `}`:             200,
		`{"tenant":"acme","org":"eng",` + touch + `}`: 200,
	} {
		resp, b := do(t, "POST", leader.public+TouchesPath, "", strings.NewReader(body), auth...)
		if resp.StatusCode != want || (want == 404 && !strings.Contains(string(b), codeUnknownScope)) {
			t.Errorf("touches %s: %d %s, want %d", body, resp.StatusCode, b, want)
		}
	}

	follower.stop(t)
	follower = nil
	leader.stop(t)
	leader = nil
}

// The follower's tenant watch names each tenant whose own objects a batch
// changed, once a scan, and every tenant once the history it would read
// is gone.
func TestTenantWatch(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	put := func(sc tenant.Scope, sp storage.Space, k string) {
		t.Helper()
		if _, err := ts.Update(sc, func(tx *tenant.Tx) error { return tx.Put(sp, []byte("v"), k) }); err != nil {
			t.Fatal(err)
		}
	}
	w := newTenantWatch(m, ts)
	var got []string
	put(tenant.In("a"), storage.SpaceConfig, "before")
	if err := w.scan(); err != nil || len(got) != 0 {
		t.Fatalf("before notify: %v %v", got, err)
	}
	w.notify(func(id string) { got = append(got, id) })
	for i := range 600 { // more than a page of batches
		put(tenant.In("b"), storage.SpaceSessions, "s"+string(rune('a'+i%26)))
	}
	put(tenant.In("c"), storage.SpaceConfig, "x")
	put(tenant.In("a"), storage.SpaceConfig, "y")
	put(tenant.In("c"), storage.SpaceConfig, "z")
	if err := w.scan(); err != nil || strings.Join(got, ",") != "a,c" {
		t.Fatalf("scan = %v, %v; want a,c", got, err)
	}
	got = nil
	if err := w.scan(); err != nil || len(got) != 0 {
		t.Fatalf("a scan with nothing new = %v, %v", got, err)
	}
	put(tenant.In("b"), storage.SpaceConfig, "x")
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if err := w.scan(); err != nil || strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("after compaction = %v, %v; want every tenant", got, err)
	}
}

// A follower drops the touches of a scope its leader does not serve, and
// keeps those a failed send did not deliver.
func TestTouchSenderScopes(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant("gone"); err != nil {
		t.Fatal(err)
	}
	var secrets []string
	for _, sc := range []tenant.Scope{tenant.In(tenant.Default), tenant.In("gone")} {
		w, err := session.Open(session.Options{Storage: ts, Scope: sc})
		if err != nil {
			t.Fatal(err)
		}
		sec, _, err := w.Create(policy.Identity{Provider: "corp", Subject: "u"}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, sec)
	}
	ahead := func() time.Time { return time.Now().Add(2 * time.Minute) }
	open := func(sc tenant.Scope) (*session.Store, error) {
		return session.Open(session.Options{Storage: ts, Scope: sc, Follower: true, Now: ahead})
	}
	def, err := open(tenant.In(tenant.Default))
	if err != nil {
		t.Fatal(err)
	}
	ss := &sessionStorage{sessions: def, def: tenant.In(tenant.Default), scopes: newScopeSessions(open)}
	gone, err := ss.sessionsOf(tenant.In("gone"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := def.Lookup(secrets[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := gone.Lookup(secrets[1]); err != nil {
		t.Fatal(err)
	}

	// The leader serves the default tenant but not "gone", and fails the
	// default tenant's first send.
	var got []touchesRequest
	failFirst := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req touchesRequest
		json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		switch {
		case req.Tenant == "gone":
			replError(w, http.StatusNotFound, codeUnknownScope, "no")
		case failFirst:
			failFirst = false
			replError(w, http.StatusServiceUnavailable, "unavailable", "later")
		default:
			w.Write([]byte(`{"stored":1}`))
		}
	}))
	defer srv.Close()
	reg := metrics.New()
	sender := newTouchSender(srv.URL, replKey, ss, reg, quiet)
	sender.flush(context.Background())
	if len(got) != 2 {
		t.Fatalf("first flush sent %d requests", len(got))
	}
	got = nil
	sender.flush(context.Background())
	// Only the default tenant's touch is sent again, with no scope named.
	if len(got) != 1 || got[0].Tenant != "" || len(got[0].Touches) != 1 || got[0].Touches[0].ID != session.IDFromSecret(secrets[0]) {
		t.Fatalf("second flush sent %+v", got)
	}
	got = nil
	sender.flush(context.Background())
	if len(got) != 0 {
		t.Fatalf("third flush sent %+v", got)
	}
}
