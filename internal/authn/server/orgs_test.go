package server

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const engAdmin = "/admin/tenants/acme/orgs/eng"

// invite makes an invitation to acme/eng through the admin API and
// returns its ID and link.
func (th *tenantHarness) invite(body string) (id, link string) {
	th.t.Helper()
	resp, out := th.adminDo("POST", engAdmin+"/invitations", tenantAdminToken, body)
	if resp.StatusCode != http.StatusCreated {
		th.t.Fatalf("invite %s: %d %v", body, resp.StatusCode, out)
	}
	in := out["invitation"].(map[string]any)
	if in["state"] != "pending" || out["token"] == "" || out["tenant"] != "acme" || out["org"] != "eng" {
		th.t.Fatalf("invitation %v", out)
	}
	return in["id"].(string), out["url"].(string)
}

// invitationState is the state the admin API gives acme/eng's
// invitation id.
func (th *tenantHarness) invitationState(id string) string {
	th.t.Helper()
	resp, out := th.adminDo("GET", engAdmin+"/invitations/"+id, tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK {
		th.t.Fatalf("get invitation %s: %d %v", id, resp.StatusCode, out)
	}
	return out["invitation"].(map[string]any)["state"].(string)
}

// members lists acme/eng's members through the admin API.
func (th *tenantHarness) members() []map[string]any {
	th.t.Helper()
	resp, out := th.adminDo("GET", engAdmin+"/members", tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK {
		th.t.Fatalf("members: %d %v", resp.StatusCode, out)
	}
	var list []map[string]any
	for _, x := range out["members"].([]any) {
		list = append(list, x.(map[string]any))
	}
	return list
}

var providerLinkRe = regexp.MustCompile(`<a class="btn" href="([^"]+)">([^<]+)</a>`)

// providerLinks are the sign-in links of an invitation page, by name.
func providerLinks(body string) map[string]string {
	out := map[string]string{}
	for _, m := range providerLinkRe.FindAllStringSubmatch(body, -1) {
		out[html.UnescapeString(m[2])] = html.UnescapeString(m[1])
	}
	return out
}

// signInFromInvitation follows the invitation page's link to sign in at
// Corp SSO as user and returns where the callback sends the browser.
func (b *browser) signInFromInvitation(page, user, pass string) string {
	b.h.t.Helper()
	link := providerLinks(page)["Corp SSO"]
	if link == "" {
		b.h.t.Fatalf("no Corp SSO link on:\n%s", page)
	}
	resp, _ := b.get(link)
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("sign-in link: %d", resp.StatusCode)
	}
	resp, body := b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("authorize form: %d %s", resp.StatusCode, body)
	}
	action, fields := formFields(body)
	fields.Set("username", user)
	fields.Set("password", pass)
	resp, body = b.post(action, fields)
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("authorize submit: %d %s", resp.StatusCode, body)
	}
	resp, body = b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("callback: %d %s", resp.StatusCode, body)
	}
	return resp.Header.Get("Location")
}

// TestOrgInvitationAccept (#91): an invitation link opens the accept page
// at the organization's address; the user signs in there with one of the
// tenant's providers, comes back to the page, accepts, and is a member
// with the invitation's roles, audited with the organization. The link
// is then used up, an invitation for another address is not accepted by
// this user, and a link opened at another address is sent to the
// organization's.
func TestOrgInvitationAccept(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	eng := h.public + "/t/acme/o/eng"
	id, link := h.invite(`{"email":"Alice@Example.org","roles":["dev","ops"],"invited_by":"admin@acme"}`)
	if !strings.HasPrefix(link, eng+"/invitation?token=") {
		t.Fatalf("link %s is not at %s", link, eng)
	}
	tok, _ := url.Parse(link)

	// At the tenant's address the link is sent to the organization's.
	b := h.browser()
	resp, _ := b.get(h.public + "/t/acme/invitation?" + tok.RawQuery)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != link {
		t.Fatalf("at acme: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Not signed in: the page offers acme's providers.
	resp, page := b.get(link)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Join eng") || !strings.Contains(page, "dev, ops") ||
		!strings.Contains(page, "alice@example.org") || strings.Contains(page, "/invitation/accept") {
		t.Fatalf("page before sign-in: %d %s", resp.StatusCode, page)
	}
	if l := providerLinks(page); len(l) != 2 || l["Partner SAML"] == "" {
		t.Fatalf("sign-in links %v", l)
	}
	if got := b.signInFromInvitation(page, "alice", "alice-pass"); got != link {
		t.Fatalf("the sign-in returned to %s, want %s", got, link)
	}
	if b.cookie("__Host-wicket.acme.eng") == "" || b.cookie("__Host-wicket.acme") != "" {
		t.Fatal("the sign-in did not make a session at the organization's address")
	}

	// Signed in: a form to accept.
	resp, page = b.get(link)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "signed in as <span class=\"who\">alice@example.org") {
		t.Fatalf("page after sign-in: %d %s", resp.StatusCode, page)
	}
	action, fields := formFields(page)
	if action != eng+"/invitation/accept" || fields.Get("token") == "" || fields.Get("csrf") == "" {
		t.Fatalf("form %s %v", action, fields)
	}
	resp, page = b.post(action, fields)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "You joined eng") || !strings.Contains(page, "dev, ops") {
		t.Fatalf("accept: %d %s", resp.StatusCode, page)
	}
	ms := h.members()
	if len(ms) != 1 || ms[0]["provider"] != "corp" || ms[0]["email"] != "alice@example.org" || ms[0]["invitation"] != id ||
		len(ms[0]["roles"].([]any)) != 2 {
		t.Fatalf("members %v", ms)
	}
	if st := h.invitationState(id); st != orgs.StateAccepted {
		t.Fatalf("state %s", st)
	}
	if h.auditLines("org_invitation_accepted", `"tenant":"acme/eng"`, `"invitation":"`+id+`"`, `"provider":"corp"`) != 1 {
		t.Fatalf("acceptance not audited:\n%s", h.logs.String())
	}
	// The link is used up.
	if resp, page = b.post(action, fields); resp.StatusCode != http.StatusGone || !strings.Contains(page, "already been accepted") {
		t.Fatalf("second acceptance: %d %s", resp.StatusCode, page)
	}
	if h.auditLines("org_request_rejected", `"reason":"already_accepted"`, `"tenant":"acme/eng"`) != 1 {
		t.Fatalf("second acceptance not audited:\n%s", h.logs.String())
	}
	// An accepted invitation cannot be revoked.
	if resp, out := h.adminDo("DELETE", engAdmin+"/invitations/"+id, tenantAdminToken, ""); resp.StatusCode != http.StatusConflict || errCode(out) != "already_accepted" {
		t.Fatalf("revoke accepted: %d %v", resp.StatusCode, out)
	}

	// An invitation for bob's address: alice gets no form, but the
	// providers to sign in with another account.
	bobID, bobLink := h.invite(`{"email":"bob@example.org","roles":["sales"]}`)
	resp, page = b.get(bobLink)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "not the one the invitation was sent to") ||
		strings.Contains(page, "/invitation/accept") || len(providerLinks(page)) != 2 {
		t.Fatalf("bob's invitation for alice: %d %s", resp.StatusCode, page)
	}
	bobTok, _ := url.Parse(bobLink)
	// alice's form token is for her invitation, not bob's.
	forged := url.Values{"token": {bobTok.Query().Get("token")}, "csrf": {fields.Get("csrf")}}
	if resp, _ = b.post(action, forged); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("form token of another invitation: %d", resp.StatusCode)
	}
	if h.auditLines("org_request_rejected", `"reason":"csrf_token_invalid"`, `"invitation":"`+bobID+`"`) != 1 {
		t.Fatalf("forged form not audited:\n%s", h.logs.String())
	}
	// With a form token for bob's invitation, the address still decides.
	engScope := tenant.InOrg("acme", "eng")
	sess := &session.Session{ID: sessionID(t, h, engScope)}
	forged.Set("csrf", h.srv.keys.Seal(purposeOrgAccept+scopeTag(engScope), acceptBinding(sess, bobID)))
	if resp, page = b.post(action, forged); resp.StatusCode != http.StatusForbidden || !strings.Contains(page, "another email address") {
		t.Fatalf("alice accepting bob's invitation: %d %s", resp.StatusCode, page)
	}
	if st := h.invitationState(bobID); st != orgs.StatePending {
		t.Fatalf("bob's invitation is %s after alice's refusal", st)
	}
	if h.auditLines("org_request_rejected", `"reason":"wrong_user"`, `"sub":`) != 1 {
		t.Fatalf("wrong user not audited:\n%s", h.logs.String())
	}
	// Bob signs in with his own account from alice's browser and accepts.
	if got := b.signInFromInvitation(page0(t, b, bobLink), "bob", "bob-pass"); got != bobLink {
		t.Fatalf("bob's sign-in returned to %s", got)
	}
	_, page = b.get(bobLink)
	action, fields = formFields(page)
	if resp, page = b.post(action, fields); resp.StatusCode != http.StatusOK || !strings.Contains(page, "sales") {
		t.Fatalf("bob accepts: %d %s", resp.StatusCode, page)
	}
	if len(h.members()) != 2 {
		t.Fatalf("members %v", h.members())
	}
}

// page0 is the body of a GET of u that must answer 200.
func page0(t *testing.T, b *browser, u string) string {
	t.Helper()
	resp, body := b.get(u)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", u, resp.StatusCode, body)
	}
	return body
}

// TestOrgInvitationRefusals (#91): the accept page refuses links that are
// malformed, forged, revoked or expired, and acceptances that are
// cross-origin, not signed in, or posted at another scope's address.
func TestOrgInvitationRefusals(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	eng := h.public + "/t/acme/o/eng"
	b := h.browser()
	for name, c := range map[string]struct {
		u      string
		status int
		text   string
	}{
		"no token":      {eng + "/invitation", http.StatusBadRequest, "incomplete"},
		"long token":    {eng + "/invitation?token=" + strings.Repeat("a", maxInviteToken+1), http.StatusBadRequest, "incomplete"},
		"forged token":  {eng + "/invitation?token=garbage", http.StatusNotFound, "not valid"},
		"unknown scope": {h.public + "/t/acme/o/ops/invitation?token=x", http.StatusNotFound, ""},
	} {
		if resp, body := b.get(c.u); resp.StatusCode != c.status || !strings.Contains(body, c.text) {
			t.Errorf("%s: %d %s", name, resp.StatusCode, body)
		}
	}

	revoked, revokedLink := h.invite(`{}`)
	if resp, out := h.adminDo("DELETE", engAdmin+"/invitations/"+revoked, tenantAdminToken, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d %v", resp.StatusCode, out)
	}
	if resp, body := b.get(revokedLink); resp.StatusCode != http.StatusGone || !strings.Contains(body, "withdrawn") {
		t.Fatalf("revoked: %d %s", resp.StatusCode, body)
	}
	// At another scope's address the link is sent to its organization's
	// before its invitation is read, so nothing there says it was
	// withdrawn, and an acceptance posted there is refused unread (#91).
	revokedTok, _ := url.Parse(revokedLink)
	for _, base := range []string{h.public, h.public + "/t/acme", h.public + "/t/globex"} {
		resp, body := b.get(base + "/invitation?" + revokedTok.RawQuery)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != revokedLink || strings.Contains(body, "withdrawn") {
			t.Fatalf("revoked link at %s: %d %q %s", base, resp.StatusCode, resp.Header.Get("Location"), body)
		}
		resp, body = b.post(base+"/invitation/accept", url.Values{"token": {revokedTok.Query().Get("token")}, "csrf": {"x"}})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not valid here") {
			t.Fatalf("revoked link accepted at %s: %d %s", base, resp.StatusCode, body)
		}
	}
	if h.auditLines("org_request_rejected", `"reason":"invalid_token"`, `"invitation":"`+revoked+`"`) != 0 {
		t.Fatalf("another scope's refusal names the invitation:\n%s", h.logs.String())
	}
	// A provider the tenant does not have.
	_, link := h.invite(`{"ttl_seconds":3600}`)
	if resp, _ := b.get(link + "&provider=okta"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown provider: %d", resp.StatusCode)
	}
	tok, _ := url.Parse(link)
	form := url.Values{"token": {tok.Query().Get("token")}, "csrf": {"x"}}
	// Not signed in.
	if resp, body := b.post(eng+"/invitation/accept", form); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "not signed in") {
		t.Fatalf("not signed in: %d %s", resp.StatusCode, body)
	}
	// Posted at the tenant's address.
	if resp, _ := b.post(h.public+"/t/acme/invitation/accept", form); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("at acme: %d", resp.StatusCode)
	}
	// Cross-origin.
	req, _ := http.NewRequest(http.MethodPost, eng+"/invitation/accept", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp := b.do(req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", resp.StatusCode)
	}
	// Not a form.
	req, _ = http.NewRequest(http.MethodPost, eng+"/invitation/accept", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	if resp := b.do(req); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("JSON: %d", resp.StatusCode)
	}
	// Past its expiry, the page says so, and so does an acceptance.
	h.clk.Advance(time.Hour + time.Second)
	if resp, body := b.get(link); resp.StatusCode != http.StatusGone || !strings.Contains(body, "expired") {
		t.Fatalf("expired: %d %s", resp.StatusCode, body)
	}
	if resp, _ := b.post(eng+"/invitation/accept", form); resp.StatusCode != http.StatusGone {
		t.Fatalf("expired acceptance: %d", resp.StatusCode)
	}
	if h.auditLines("org_request_rejected", `"reason":"expired"`) != 1 || h.auditLines("org_request_rejected", `"reason":"not_signed_in"`) != 1 {
		t.Fatalf("refusals not audited:\n%s", h.logs.String())
	}
	// A disabled organization's links are refused at its address.
	_, link = h.invite(`{}`)
	if _, err := h.tenants.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if resp, _ := b.get(link); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled organization: %d", resp.StatusCode)
	}
}

// TestOrgMembersAdmin (#91): the admin API lists, stores and removes an
// organization's members and makes, lists, reads and revokes its
// invitations, refuses malformed and impossible writes with the reason,
// keeps each organization's apart, and audits every write with the
// organization.
func TestOrgMembersAdmin(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	if len(h.members()) != 0 {
		t.Fatal("eng starts with members")
	}
	resp, out := h.adminDo("PUT", engAdmin+"/members/corp/alice", tenantAdminToken, `{"roles":["ops","dev","ops"],"email":"Alice@Example.org"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put: %d %v", resp.StatusCode, out)
	}
	m := out["member"].(map[string]any)
	if r := m["roles"].([]any); len(r) != 2 || r[0] != "dev" || r[1] != "ops" || m["email"] != "alice@example.org" {
		t.Fatalf("member %v", m)
	}
	// A subject with a slash takes the rest of the path.
	if resp, out = h.adminDo("PUT", engAdmin+"/members/partner/team/x", tenantAdminToken, `{}`); resp.StatusCode != http.StatusOK ||
		out["member"].(map[string]any)["sub"] != "team/x" {
		t.Fatalf("put team/x: %d %v", resp.StatusCode, out)
	}
	if ms := h.members(); len(ms) != 2 {
		t.Fatalf("members %v", ms)
	}
	// Replacing keeps exactly the new roles.
	if resp, out = h.adminDo("PUT", engAdmin+"/members/corp/alice", tenantAdminToken, `{"roles":["dev"]}`); resp.StatusCode != http.StatusOK ||
		len(out["member"].(map[string]any)["roles"].([]any)) != 1 {
		t.Fatalf("replace: %d %v", resp.StatusCode, out)
	}
	if resp, out = h.adminDo("DELETE", engAdmin+"/members/partner/team/x", tenantAdminToken, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("remove: %d %v", resp.StatusCode, out)
	}
	if h.auditLines("org_member_written", `"tenant":"acme/eng"`, `"provider":"corp"`) != 2 ||
		h.auditLines("org_member_written", `"tenant":"acme/eng"`, `"sub":"team/x"`) != 2 {
		t.Fatalf("member writes not audited:\n%s", h.logs.String())
	}

	// Invitations: made, listed without tokens, read, revoked twice.
	id, _ := h.invite(`{"roles":["dev"],"ttl_seconds":60}`)
	resp, out = h.adminDo("GET", engAdmin+"/invitations", tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK || len(out["invitations"].([]any)) != 1 {
		t.Fatalf("list: %d %v", resp.StatusCode, out)
	}
	if in := out["invitations"].([]any)[0].(map[string]any); in["id"] != id || in["token"] != nil || in["url"] != nil {
		t.Fatalf("listed %v", in)
	}
	for range 2 {
		if resp, out = h.adminDo("DELETE", engAdmin+"/invitations/"+id, tenantAdminToken, ""); resp.StatusCode != http.StatusOK ||
			out["invitation"].(map[string]any)["state"] != "revoked" {
			t.Fatalf("revoke: %d %v", resp.StatusCode, out)
		}
	}
	if h.auditLines("org_invitation_written", `"tenant":"acme/eng"`, `"id":"`+id+`"`) != 3 {
		t.Fatalf("invitation writes not audited:\n%s", h.logs.String())
	}

	// Another organization's members and invitations are its own.
	if _, err := h.tenants.CreateOrg(tenant.Organization{Tenant: "globex", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/members", "/invitations"} {
		resp, out = h.adminDo("GET", "/admin/tenants/globex/orgs/eng"+p, tenantAdminToken, "")
		if resp.StatusCode != http.StatusOK || len(out[strings.TrimPrefix(p, "/")].([]any)) != 0 {
			t.Fatalf("globex/eng%s: %d %v", p, resp.StatusCode, out)
		}
	}

	for name, c := range map[string]struct {
		method, path, body string
		status             int
		code               string
	}{
		"unknown provider":  {"PUT", engAdmin + "/members/okta/bob", `{}`, http.StatusBadRequest, "invalid_argument"},
		"bad role":          {"PUT", engAdmin + "/members/corp/bob", `{"roles":["a b"]}`, http.StatusBadRequest, "invalid_argument"},
		"bad email":         {"PUT", engAdmin + "/members/corp/bob", `{"email":"bob"}`, http.StatusBadRequest, "invalid_argument"},
		"unknown member":    {"PUT", engAdmin + "/members/corp/bob", `{"client_secret":"x"}`, http.StatusBadRequest, "invalid_argument"},
		"not JSON":          {"PUT", engAdmin + "/members/corp/bob", `roles`, http.StatusBadRequest, "invalid_argument"},
		"remove non-member": {"DELETE", engAdmin + "/members/corp/bob", "", http.StatusNotFound, "not_found"},
		"negative TTL":      {"POST", engAdmin + "/invitations", `{"ttl_seconds":-1}`, http.StatusBadRequest, "invalid_argument"},
		"long TTL":          {"POST", engAdmin + "/invitations", `{"ttl_seconds":2592001}`, http.StatusBadRequest, "invalid_argument"},
		"too many roles":    {"POST", engAdmin + "/invitations", `{"roles":["r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","r13","r14","r15","r16","r17","r18","r19","r20","r21","r22","r23","r24","r25","r26","r27","r28","r29","r30","r31","r32"]}`, http.StatusBadRequest, "invalid_argument"},
		"malformed id":      {"GET", engAdmin + "/invitations/xyz", "", http.StatusBadRequest, "invalid_argument"},
		"unknown id":        {"GET", engAdmin + "/invitations/" + strings.Repeat("0", 32), "", http.StatusNotFound, "not_found"},
		"revoke unknown":    {"DELETE", engAdmin + "/invitations/" + strings.Repeat("0", 32), "", http.StatusNotFound, "not_found"},
		"missing org":       {"GET", "/admin/tenants/acme/orgs/ops/members", "", http.StatusNotFound, "tenant_not_found"},
		"missing tenant":    {"POST", "/admin/tenants/initech/orgs/eng/invitations", `{}`, http.StatusNotFound, "tenant_not_found"},
		"malformed org":     {"GET", "/admin/tenants/acme/orgs/Eng/members", "", http.StatusBadRequest, "invalid_argument"},
	} {
		resp, out := h.adminDo(c.method, c.path, tenantAdminToken, c.body)
		if resp.StatusCode != c.status || errCode(out) != c.code {
			t.Errorf("%s: %d %v", name, resp.StatusCode, out)
		}
	}
	if h.auditLines("org_request_rejected", `"reason":"invalid_argument"`, `"tenant":"acme/eng"`) < 5 ||
		h.auditLines("org_request_rejected", `"reason":"not_found"`, `"id":"corp/bob"`) != 1 {
		t.Fatalf("refusals not audited:\n%s", h.logs.String())
	}
	// Bodies must be JSON, and small.
	req, _ := http.NewRequest("POST", h.admin.URL+engAdmin+"/invitations", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tenantAdminToken)
	req.Header.Set("Content-Type", "text/plain")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("text body: %v %v", resp, err)
	}
	big := `{"invited_by":"` + strings.Repeat("x", maxOrgBody) + `"}`
	if resp, out := h.adminDo("POST", engAdmin+"/invitations", tenantAdminToken, big); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.adminDo("GET", engAdmin+"/members", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no admin token: %d", resp.StatusCode)
	}
	// A disabled organization is refused as its public requests are.
	if _, err := h.tenants.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if resp, out = h.adminDo("GET", engAdmin+"/members", tenantAdminToken, ""); resp.StatusCode != http.StatusForbidden || errCode(out) != "tenant_disabled" {
		t.Fatalf("disabled: %d %v", resp.StatusCode, out)
	}
}

// TestOrgsWithoutTenancy: a gateway without Tenancy.Orgs answers the
// organization API and page with 404.
func TestOrgsWithoutTenancy(t *testing.T) {
	h := newHarness(t, harnessOpts{adminToken: tenantAdminToken})
	resp, out := h.adminDo("GET", engAdmin+"/members", tenantAdminToken, "")
	if resp.StatusCode != http.StatusNotFound || errCode(out) != "not_found" {
		t.Fatalf("admin: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.browser().get(h.public + "/invitation?token=x"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("page: %d", resp.StatusCode)
	}
	if resp, _ := h.browser().post(h.public+"/invitation/accept", url.Values{"token": {"x"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("accept: %d", resp.StatusCode)
	}
}
