package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunOrgMembersAdmin (#91): authz gateway keeps an organization's
// members and invitations in its data directory: the admin API stores a
// member and makes an invitation whose link is the accept page at the
// organization's address, the page is served there, and the member, the
// revoked invitation and a pending one are still there after a restart,
// where the pending one's link still opens.
func TestRunOrgMembersAdmin(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "wicket.json")
	os.WriteFile(cfgPath, tenancyDoc(t, map[string]any{"path_prefix": "/t", "tenants": []any{map[string]any{"id": "acme",
		"organizations": []any{map[string]any{"id": "eng", "display_name": "Acme Engineering"}}}}}), 0o600)
	e := map[string]string{"WICKET_CONFIG": cfgPath, "WICKET_COOKIE_KEYS": cookieKey, "CORP_SECRET": "s",
		"WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0", "WICKET_DATA_DIR": filepath.Join(dir, "data"),
		"WICKET_ADMIN_TOKEN": "an-admin-token-of-enough-length"}
	start := func() (public, admin string, logs *syncBuf, stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		addrs := make(chan [2]string, 1)
		logs = &syncBuf{}
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, env(e), logs, make(chan os.Signal), func(p, a string) { addrs <- [2]string{p, a} })
		}()
		select {
		case a := <-addrs:
			public, admin = a[0], a[1]
		case err := <-done:
			cancel()
			t.Fatal(err)
		}
		return public, admin, logs, func() {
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
	// page fetches the accept page of an invitation link at the gateway's
	// public listener.
	page := func(public, link string) (int, string) {
		t.Helper()
		rest, ok := strings.CutPrefix(link, "https://auth.example.com/t/acme/o/eng/invitation?token=")
		if !ok {
			t.Fatalf("link %s is not at the organization's address", link)
		}
		resp, err := http.Get("http://" + public + "/t/acme/o/eng/invitation?token=" + rest)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	const org = "/admin/tenants/acme/orgs/eng"

	public, admin, logs, stop := start()
	if code, out := call(admin, "PUT", org+"/members/corp/alice", `{"roles":["admin","dev"],"email":"Alice@Example.com"}`); code != http.StatusOK {
		t.Fatalf("put member: %d %v", code, out)
	}
	// Only a provider the tenant is served with can hold members.
	if code, out := call(admin, "PUT", org+"/members/okta/bob", `{"roles":["dev"]}`); code != http.StatusBadRequest {
		t.Fatalf("member of an unknown provider: %d %v", code, out)
	}
	code, out := call(admin, "POST", org+"/invitations", `{"email":"bob@example.com","roles":["dev"],"ttl_seconds":3600}`)
	if code != http.StatusCreated {
		t.Fatalf("invite: %d %v", code, out)
	}
	pending := out["invitation"].(map[string]any)["id"].(string)
	link := out["url"].(string)
	if c, body := page(public, link); c != http.StatusOK || !strings.Contains(body, "Join Acme Engineering") || !strings.Contains(body, "bob@example.com") {
		t.Fatalf("accept page: %d %s", c, body)
	}
	code, out = call(admin, "POST", org+"/invitations", `{}`)
	if code != http.StatusCreated {
		t.Fatalf("second invite: %d %v", code, out)
	}
	revoked := out["invitation"].(map[string]any)["id"].(string)
	revokedLink := out["url"].(string)
	if code, out = call(admin, "DELETE", org+"/invitations/"+revoked, ""); code != http.StatusOK || out["invitation"].(map[string]any)["state"] != "revoked" {
		t.Fatalf("revoke: %d %v", code, out)
	}
	for _, ev := range []string{`"event":"org_member_written"`, `"event":"org_invitation_written"`, `"event":"org_request_rejected"`, `"tenant":"acme/eng"`} {
		if !strings.Contains(logs.String(), ev) {
			t.Fatalf("no %s in:\n%s", ev, logs.String())
		}
	}
	stop()

	public, admin, _, stop = start()
	defer stop()
	code, out = call(admin, "GET", org+"/members", "")
	if code != http.StatusOK || len(out["members"].([]any)) != 1 {
		t.Fatalf("members after restart: %d %v", code, out)
	}
	m := out["members"].([]any)[0].(map[string]any)
	if m["provider"] != "corp" || m["sub"] != "alice" || m["email"] != "alice@example.com" || len(m["roles"].([]any)) != 2 {
		t.Fatalf("member after restart: %v", m)
	}
	code, out = call(admin, "GET", org+"/invitations", "")
	if code != http.StatusOK || len(out["invitations"].([]any)) != 2 {
		t.Fatalf("invitations after restart: %d %v", code, out)
	}
	states := map[string]any{}
	for _, x := range out["invitations"].([]any) {
		in := x.(map[string]any)
		states[in["id"].(string)] = in["state"]
		if _, ok := in["token"]; ok {
			t.Fatalf("token listed: %v", in)
		}
	}
	if states[pending] != "pending" || states[revoked] != "revoked" {
		t.Fatalf("states after restart: %v", states)
	}
	if c, body := page(public, link); c != http.StatusOK || !strings.Contains(body, "Join Acme Engineering") {
		t.Fatalf("accept page after restart: %d %s", c, body)
	}
	if c, body := page(public, revokedLink); c != http.StatusGone || !strings.Contains(body, "withdrawn") {
		t.Fatalf("revoked link: %d %s", c, body)
	}
	if code, out = call(admin, "DELETE", org+"/members/corp/alice", ""); code != http.StatusOK {
		t.Fatalf("remove member: %d %v", code, out)
	}
	if code, _ = call(admin, "GET", "/admin/tenants/acme/orgs/ops/members", ""); code != http.StatusNotFound {
		t.Fatalf("missing organization: %d", code)
	}
}
