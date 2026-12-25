package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
)

const (
	carolNewAdminKey = "adm_carol_new_0123456789abcdefghijklmnopq"
	newBreakGlass    = "admin-token-new-0123456789abcdefghijklm"
)

// Rotating carol's token and the break-glass token with an overlap: until
// it ends both the old and the new token authenticate, with the same
// roles, and each use of an old one is counted and logged; from the end
// on, at the gateway's clock and without a reload, an old token is a 401
// counted apart, and the new ones keep working.
func TestAdminTokenOverlap(t *testing.T) {
	var until time.Time
	e := newEnv(t, withAdmins, func(c *Config) {
		until = time.Now().Add(time.Hour)
		c.Admins[0] = AdminConfig{ID: "carol", TokenSHA256: hashHex(carolNewAdminKey), Roles: []string{"approver"},
			PreviousTokenSHA256: hashHex(carolAdminKey), PreviousUntil: until}
	})
	// The clock starts at newEnv's time.Now(), before until.
	ts := httptest.NewServer(e.gw.AdminHandlerTokens(AdminTokens{Token: newBreakGlass, Previous: adminToken, PreviousUntil: until}))
	t.Cleanup(ts.Close)
	e.adminURL = ts.URL
	reg := e.gw.m

	used := func(id string) uint64 {
		return reg.Counter("toolgate_admin_previous_token_total", metrics.Labels("admin", id), "").Value()
	}
	expired := func(id string) uint64 {
		return reg.Counter("toolgate_admin_expired_token_total", metrics.Labels("admin", id), "").Value()
	}
	status := func(tok, method, path string) int {
		t.Helper()
		body := ""
		if method == "POST" {
			body = "{}"
		}
		return e.adminAs(tok, method, path, body).status
	}

	for name, tok := range map[string]string{"carol new": carolNewAdminKey, "carol previous": carolAdminKey,
		"break-glass new": newBreakGlass, "break-glass previous": adminToken} {
		if s := status(tok, "GET", "/admin/approvals"); s != http.StatusOK {
			t.Errorf("%s during the overlap: %d, want 200", name, s)
		}
	}
	// The previous token carries carol's roles, no more.
	if s := status(carolAdminKey, "POST", "/admin/policy/reload"); s != http.StatusForbidden {
		t.Errorf("carol's previous token on an operator route: %d, want 403", s)
	}
	if s := status(adminToken, "POST", "/admin/policy/reload"); s == http.StatusForbidden || s == http.StatusUnauthorized {
		t.Errorf("break-glass previous token on an operator route: %d, want it let through", s)
	}
	// carol decides with her previous token, as carol.
	args := map[string]any{"text": "hello", "language": "de"}
	id := e.call(aliceKey, "fake.translate", args, lang("de")).errData()["approval_id"].(string)
	if r := e.adminAs(carolAdminKey, "POST", "/admin/approvals/"+id+"/approve", "{}"); r.status != http.StatusOK || r.body["decided_by"] != "carol" {
		t.Fatalf("carol approving with her previous token: %d %s", r.status, r.raw)
	}
	if n := used("carol"); n != 3 {
		t.Errorf("carol's previous token counted %v times, want 3", n)
	}
	if n := used(BootstrapAdminID); n != 2 {
		t.Errorf("break-glass previous token counted %v times, want 2", n)
	}
	if used("dave") != 0 || expired("carol") != 0 {
		t.Error("counted a token that is not a previous one, or an expiry during the overlap")
	}

	// One nanosecond before the end the old tokens still work; at the end
	// they stop.
	e.clk.mu.Lock()
	e.clk.t = until.Add(-time.Nanosecond)
	e.clk.mu.Unlock()
	if s := status(carolAdminKey, "GET", "/admin/approvals"); s != http.StatusOK {
		t.Errorf("carol's previous token just before the end: %d", s)
	}
	e.clk.add(time.Nanosecond)
	for name, tok := range map[string]string{"carol previous": carolAdminKey, "break-glass previous": adminToken} {
		r := e.adminAs(tok, "GET", "/admin/approvals", "")
		if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s after the overlap: %d %s, want 401", name, r.status, r.raw)
		}
	}
	if expired("carol") != 1 || expired(BootstrapAdminID) != 1 {
		t.Errorf("expired tokens counted: carol %v, admin %v, want 1 each", expired("carol"), expired(BootstrapAdminID))
	}
	for name, tok := range map[string]string{"carol new": carolNewAdminKey, "break-glass new": newBreakGlass, "dave": daveAdminKey} {
		if s := status(tok, "GET", "/admin/approvals"); s != http.StatusOK {
			t.Errorf("%s after the overlap: %d, want 200", name, s)
		}
	}
	// A wrong token is a 401 that counts as neither.
	if s := status("adm_wrong_0123456789abcdefghijklmnopq", "GET", "/admin/approvals"); s != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", s)
	}
	if used("carol") != 4 || expired("carol") != 1 {
		t.Errorf("after a wrong token: used %v, expired %v", used("carol"), expired("carol"))
	}
}

// A previous token ends early when a reload drops it, and a reload can
// start a rotation; the break-glass previous token needs its end time.
func TestAdminTokenOverlapReload(t *testing.T) {
	e := newEnv(t, withAdmins)
	until := e.clk.now().Add(time.Hour)
	c, auth := e.replaced(t, func(c *Config) {
		c.Admins = append([]AdminConfig(nil), c.Admins...)
		c.Admins[1] = AdminConfig{ID: "dave", TokenSHA256: hashHex("adm_dave_new_0123456789abcdefghijklmnopq"), Roles: []string{"approver"},
			PreviousTokenSHA256: hashHex(daveAdminKey), PreviousUntil: until}
	})
	if err := e.gw.SetAgents(c, auth); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{daveAdminKey, "adm_dave_new_0123456789abcdefghijklmnopq"} {
		if r := e.adminAs(tok, "GET", "/admin/approvals", ""); r.status != http.StatusOK {
			t.Fatalf("dave during the overlap: %s", r.raw)
		}
	}
	c, auth = e.replaced(t, func(c *Config) {
		c.Admins = append([]AdminConfig(nil), c.Admins...)
		c.Admins[1] = AdminConfig{ID: "dave", TokenSHA256: hashHex("adm_dave_new_0123456789abcdefghijklmnopq"), Roles: []string{"approver"}}
	})
	if err := e.gw.SetAgents(c, auth); err != nil {
		t.Fatal(err)
	}
	if r := e.adminAs(daveAdminKey, "GET", "/admin/approvals", ""); r.status != http.StatusUnauthorized {
		t.Fatalf("dave's previous token after the reload dropped it: %s", r.raw)
	}
	if r := e.adminAs("adm_dave_new_0123456789abcdefghijklmnopq", "GET", "/admin/approvals", ""); r.status != http.StatusOK {
		t.Fatalf("dave's new token after the reload: %s", r.raw)
	}

	// Without an end time the break-glass previous token is never accepted.
	ts := httptest.NewServer(e.gw.AdminHandlerTokens(AdminTokens{Token: newBreakGlass, Previous: adminToken}))
	t.Cleanup(ts.Close)
	e.adminURL = ts.URL
	if r := e.adminAs(adminToken, "GET", "/admin/approvals", ""); r.status != http.StatusUnauthorized {
		t.Fatalf("previous break-glass token without an end: %s", r.raw)
	}
}

func TestAdminPreviousTokenValidation(t *testing.T) {
	h := func(s string) string { return hashHex(s) }
	agents := []AgentConfig{{ID: "a", TokenSHA256: h("agent")}}
	end := time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)
	adm := func(id, tok, prev string, until time.Time) AdminConfig {
		return AdminConfig{ID: id, TokenSHA256: h(tok), Roles: []string{"approver"}, PreviousTokenSHA256: prev, PreviousUntil: until}
	}
	for _, tc := range []struct {
		admins []AdminConfig
		want   string
	}{
		{[]AdminConfig{adm("c", "x", h("old"), time.Time{})}, "needs previous_until"},
		{[]AdminConfig{adm("c", "x", "", end)}, "previous_until needs previous_token_sha256"},
		{[]AdminConfig{adm("c", "x", "abc", end)}, "previous_token_sha256 must be 64 hex"},
		{[]AdminConfig{adm("c", "x", strings.ToUpper(h("x")), end)}, "is token_sha256"},
		{[]AdminConfig{adm("c", "x", h("agent"), end)}, "is an agent's key"},
		{[]AdminConfig{adm("c", "x", "", time.Time{}), adm("d", "y", h("x"), end)}, "previous_token_sha256 is another administrator's"},
		{[]AdminConfig{adm("c", "x", h("old"), end), adm("d", "old", "", time.Time{})}, "token_sha256 is another administrator's"},
		{[]AdminConfig{adm("c", "x", h("old"), end), adm("d", "y", h("old"), end)}, "previous_token_sha256 is another administrator's"},
	} {
		err := checkAdmins(tc.admins, agents)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.admins, err, tc.want)
		}
	}
	if err := checkAdmins([]AdminConfig{adm("c", "x", h("old"), end), adm("d", "y", "", time.Time{})}, agents); err != nil {
		t.Fatal(err)
	}

	// The members parse through ParseConfig, previous_until as RFC 3339.
	src := func(until string) string {
		return `{"agents":[],"admins":[{"id":"carol","token_sha256":"` + h("x") + `","roles":["approver"],
		 "previous_token_sha256":"` + h("old") + `","previous_until":` + until + `}],
		 "upstreams":[{"name":"fake","url":"http://127.0.0.1:1/mcp"}]}`
	}
	c, err := ParseConfig([]byte(src(`"2027-01-08T09:00:00+09:00"`)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Admins[0].PreviousUntil; !got.Equal(end) {
		t.Errorf("previous_until = %v, want %v", got, end)
	}
	if p := newAdminSet(c).previous[digest(h("old"))]; p.p == nil || p.p.id != "carol" || !p.until.Equal(end) {
		t.Errorf("admin set's previous token: %+v", p)
	}
	if _, err := ParseConfig([]byte(src(`"next week"`)), nil); err == nil {
		t.Error("ParseConfig accepted a previous_until that is not a time")
	}
}
