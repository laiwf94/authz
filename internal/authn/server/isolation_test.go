package server

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/tenant"
	"github.com/laiwf94/authz/internal/platform/tenant/tenanttest"
)

// The tenant isolation fuzz test (#91): random sequences of calls to
// every forward-auth check and identity admin endpoint the gateway serves
// per tenant (sessions, explain, the tenant's own apps and providers,
// organization members and invitations, the invitation page), each made
// in one scope against objects of every scope, over one tenant registry.
// After every call the rows of every other scope must be byte for byte
// what they were (tenanttest.Changed), nothing answered may carry a
// marker of another scope's rows that the call did not name itself
// (tenanttest.Markers), and every answer must be the one a model of each
// scope on its own gives: a session, member, invitation or object of
// another scope is not found there, and a listing holds exactly the
// scope's own.

// isoSite is a scope the gateway signs users in at.
type isoSite struct {
	scope  tenant.Scope
	path   string // the site's path prefix after the public URL
	cookie string // the session cookie's name there
}

var isoSites = []isoSite{
	{tenant.In(tenant.Default), "", "__Host-wicket"},
	{tenant.In("acme"), "/t/acme", "__Host-wicket.acme"},
	{tenant.In("globex"), "/t/globex", "__Host-wicket.globex"},
	{tenant.InOrg("acme", "eng"), "/t/acme/o/eng", "__Host-wicket.acme.eng"},
}

// isoTenantParams are the values of the admin session API's tenant
// parameter: the scope each names, or ok false for one that cannot be
// served, which must be refused without touching any row.
var isoTenantParams = []struct {
	param string
	scope tenant.Scope
	ok    bool
}{
	{"", tenant.In(tenant.Default), true},
	{tenant.Default, tenant.In(tenant.Default), true},
	{"acme", tenant.In("acme"), true},
	{"globex", tenant.In("globex"), true},
	{"acme/eng", tenant.InOrg("acme", "eng"), true},
	{"hooli", tenant.Scope{}, false},
	{"acme/ops", tenant.Scope{}, false},
}

// isoTenants are the tenants of the tenant objects API, the last one
// missing.
var isoTenants = []string{tenant.Default, "acme", "globex", "hooli"}

// isoOrgs are the organizations of the members API, the last one missing.
var isoOrgs = []tenant.Scope{tenant.InOrg("acme", "eng"), tenant.InOrg("globex", "ops"), tenant.InOrg("acme", "ops")}

func isoServed(sc tenant.Scope) bool { return sc != tenant.InOrg("acme", "ops") }

// fuzzTB is the harness's testing.TB across a fuzz target: the target's
// own F outside the fuzz function and the current input's T inside it,
// so the harness built once can fail the input that broke it.
type fuzzTB struct {
	testing.TB
	mu  sync.Mutex
	cur *testing.T
}

func (f *fuzzTB) tb() testing.TB {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cur != nil {
		return f.cur
	}
	return f.TB
}

func (f *fuzzTB) set(t *testing.T) { f.mu.Lock(); f.cur = t; f.mu.Unlock() }

func (f *fuzzTB) Helper()                   {}
func (f *fuzzTB) Error(a ...any)            { f.tb().Error(a...) }
func (f *fuzzTB) Errorf(s string, a ...any) { f.tb().Errorf(s, a...) }
func (f *fuzzTB) Fatal(a ...any)            { f.tb().Fatal(a...) }
func (f *fuzzTB) Fatalf(s string, a ...any) { f.tb().Fatalf(s, a...) }
func (f *fuzzTB) Log(a ...any)              { f.tb().Log(a...) }
func (f *fuzzTB) Logf(s string, a ...any)   { f.tb().Logf(s, a...) }
func (f *fuzzTB) Fail()                     { f.tb().Fail() }
func (f *fuzzTB) FailNow()                  { f.tb().FailNow() }
func (f *fuzzTB) Failed() bool              { return f.tb().Failed() }

// isoSession is a session the model knows.
type isoSession struct {
	id, cookie, subject string
	scope               tenant.Scope
	live                bool
}

type isoInvitation struct {
	id, token string
	org       tenant.Scope
}

// isoWorld is the gateway under test and the model of every scope.
type isoWorld struct {
	h       *tenantHarness
	tb      *fuzzTB
	markers tenanttest.Markers
	n       int // the last unique number given out

	sessions    []*isoSession
	subjects    []string // the provider's subjects for alice and bob
	apps        map[string][]string
	members     map[tenant.Scope][]string
	invitations []*isoInvitation
}

func newIsoWorld(tb testing.TB) *isoWorld {
	ftb := &fuzzTB{TB: tb}
	h := newTenantHarness(ftb, harnessOpts{adminToken: tenantAdminToken, loginRate: 1 << 30})
	if _, err := h.tenants.CreateOrg(tenant.Organization{Tenant: "globex", ID: "ops"}); err != nil {
		tb.Fatal(err)
	}
	w := &isoWorld{h: h, tb: ftb, markers: tenanttest.Markers{}, apps: map[string][]string{},
		members: map[tenant.Scope][]string{}}
	for i := range isoSites {
		for _, u := range []string{"alice", "bob"} {
			w.signIn(i, u)
		}
	}
	for _, s := range w.sessions {
		if !slices.Contains(w.subjects, s.subject) {
			w.subjects = append(w.subjects, s.subject)
		}
	}
	return w
}

// store lists the live sessions of a site's scope as the server holds
// them: the default tenant keeps the configuration's own store.
func (w *isoWorld) liveIDs(sc tenant.Scope) []string {
	st := w.h.sessions
	if sc != tenant.In(tenant.Default) {
		st = w.h.openedStore(sc)
	}
	var ids []string
	if st != nil {
		for _, s := range st.List("", 0) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// signIn signs user in at site i and adds the session to the model.
func (w *isoWorld) signIn(i int, user string) {
	site := isoSites[i]
	before := w.liveIDs(site.scope)
	b := w.h.browser()
	app := "whoami"
	if own := w.apps[site.scope.Tenant]; len(own) > 0 {
		app = own[0]
	}
	b.loginOIDCApp(w.h.public+site.path, app, user, user+"-pass", "")
	var id string
	for _, x := range w.liveIDs(site.scope) {
		if !slices.Contains(before, x) {
			id = x
		}
	}
	cookie := b.cookie(site.cookie)
	if id == "" || cookie == "" {
		w.tb.Fatalf("sign-in of %s at %s left no session (cookie %q)", user, site.scope, cookie)
	}
	st := w.h.sessions
	if site.scope != tenant.In(tenant.Default) {
		st = w.h.openedStore(site.scope)
	}
	sess, _ := st.Get(id)
	if sess == nil {
		w.tb.Fatalf("session %s of %s not found", id, site.scope)
	}
	w.mark(site.scope, id)
	w.mark(site.scope, cookie)
	w.sessions = append(w.sessions, &isoSession{id: id, cookie: cookie, subject: sess.Identity.Subject, scope: site.scope, live: true})
}

func (w *isoWorld) mark(sc tenant.Scope, m string) {
	if err := w.markers.Add(sc, m); err != nil {
		w.tb.Fatal(err)
	}
}

func (w *isoWorld) next() int { w.n++; return w.n }

// isoCall is one HTTP call and what it may touch: the scope whose rows it
// may write (none for a read or a refused call) and the scopes whose
// markers it may answer with.
type isoCall struct {
	name    string
	req     *http.Request
	reqText string // the request's URL and body, for markers it named itself
	writes  *tenant.Scope
	reads   []tenant.Scope
}

func (w *isoWorld) admin(method, path, body string) *http.Request {
	req, _ := http.NewRequest(method, w.h.admin.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+tenantAdminToken)
	return req
}

// do makes c and checks the rows and markers; it returns the status and
// the body.
func (w *isoWorld) do(t *testing.T, c isoCall) (int, []byte) {
	t.Helper()
	before, err := tenanttest.Snapshot(w.h.tenants)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := w.h.noRedirect().Do(c.req)
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	after, err := tenanttest.Snapshot(w.h.tenants)
	if err != nil {
		t.Fatal(err)
	}
	var allowed []tenant.Scope
	if c.writes != nil {
		allowed = append(allowed, *c.writes)
	}
	for _, o := range tenanttest.Changed(before, after, allowed...) {
		t.Errorf("%s changed rows outside its scope: %s", c.name, tenanttest.Describe(before, after, o))
	}
	answer := append([]byte(resp.Header.Get("Location")+"\n"), body...)
	for _, m := range w.markers.Leaks(answer, c.reads...) {
		if !strings.Contains(c.reqText, strings.Fields(m)[0]) {
			t.Errorf("%s answered with another scope's %s: %d %s", c.name, m, resp.StatusCode, body)
		}
	}
	return resp.StatusCode, body
}

// pick returns b's choice among n things.
func pick(b byte, n int) int { return int(b) % n }

// step decodes one call from op, x and y and makes it.
func (w *isoWorld) step(t *testing.T, op, x, y byte) {
	t.Helper()
	switch op % 16 {
	case 0:
		w.forwardAuth(t, x, y)
	case 1:
		w.listSessions(t, x)
	case 2:
		w.revokeSession(t, x, y)
	case 3:
		w.revokeSubject(t, x, y)
	case 4:
		w.explain(t, x, y)
	case 5:
		w.putApp(t, x)
	case 6:
		w.listApps(t, x, y)
	case 7:
		w.deleteObject(t, x, y)
	case 8:
		w.putMember(t, x)
	case 9:
		w.listMembers(t, x)
	case 10:
		w.removeMember(t, x, y)
	case 11:
		w.invite(t, x)
	case 12:
		w.getInvitation(t, x, y)
	case 13:
		w.revokeInvitation(t, x, y)
	case 14:
		w.listInvitations(t, x)
	case 15:
		w.invitationPage(t, x, y)
	}
}

// replenish signs someone in again at every site the calls left without
// a live session, so that every input has live sessions to aim at.
func (w *isoWorld) replenish() {
	for i, site := range isoSites {
		live := false
		for _, s := range w.sessions {
			live = live || (s.live && s.scope == site.scope)
		}
		if !live {
			w.signIn(i, "alice")
		}
	}
}

func (w *isoWorld) forwardAuth(t *testing.T, x, y byte) {
	site, s := isoSites[pick(x, len(isoSites))], w.sessions[pick(y, len(w.sessions))]
	// A tenant's own apps replace the file's (config.Config.Scoped), and
	// an organization is served with its tenant's: aim at an app the
	// site serves, so that the answer turns on the session.
	host := w.h.host
	if own := w.apps[site.scope.Tenant]; len(own) > 0 {
		host = own[pick(y>>4, len(own))] + ".example.org"
	}
	req, _ := http.NewRequest(http.MethodGet, w.h.public+site.path+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Uri", "/")
	req.AddCookie(&http.Cookie{Name: site.cookie, Value: s.cookie})
	name := fmt.Sprintf("forward-auth at %s with a session of %s", site.scope, s.scope)
	status, _ := w.do(t, isoCall{name: name, req: req, reqText: host + " " + s.cookie, writes: &site.scope, reads: []tenant.Scope{site.scope}})
	if own := s.scope == site.scope && s.live; own == (status == http.StatusUnauthorized) {
		t.Errorf("%s (live %v) at %s: %d", name, s.live, host, status)
	}
}

func (w *isoWorld) listSessions(t *testing.T, x byte) {
	p := isoTenantParams[pick(x, len(isoTenantParams))]
	path := "/admin/sessions?tenant=" + url.QueryEscape(p.param)
	name := fmt.Sprintf("list sessions of %q", p.param)
	status, body := w.do(t, isoCall{name: name, req: w.admin("GET", path, ""), reqText: path, reads: []tenant.Scope{p.scope}})
	if !p.ok {
		if status != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, status, body)
		}
		return
	}
	var out struct {
		Sessions []struct {
			ID string `json:"id"`
		} `json:"sessions"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
		t.Fatalf("%s: %d %s", name, status, body)
	}
	var got, want []string
	for _, s := range out.Sessions {
		got = append(got, s.ID)
	}
	for _, s := range w.sessions {
		if s.live && s.scope == p.scope {
			want = append(want, s.id)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: %v, want %v", name, got, want)
	}
}

func (w *isoWorld) revokeSession(t *testing.T, x, y byte) {
	p, s := isoTenantParams[pick(x, len(isoTenantParams))], w.sessions[pick(y, len(w.sessions))]
	path := "/admin/sessions/" + s.id + "?tenant=" + url.QueryEscape(p.param)
	name := fmt.Sprintf("revoke a session of %s in %q", s.scope, p.param)
	c := isoCall{name: name, req: w.admin("DELETE", path, ""), reqText: path, reads: []tenant.Scope{p.scope}}
	if p.ok {
		c.writes = &p.scope
	}
	status, body := w.do(t, c)
	want := http.StatusNotFound
	if p.ok && s.scope == p.scope && s.live {
		want = http.StatusNoContent
		s.live = false
	}
	if status != want {
		t.Errorf("%s: %d, want %d: %s", name, status, want, body)
	}
}

func (w *isoWorld) revokeSubject(t *testing.T, x, y byte) {
	p := isoTenantParams[pick(x, len(isoTenantParams))]
	sub := w.subjects[pick(y, len(w.subjects))]
	provider := []string{"", "corp", "partner"}[pick(y>>4, 3)]
	body := fmt.Sprintf(`{"subject":%q,"provider":%q,"tenant":%q}`, sub, provider, p.param)
	name := fmt.Sprintf("revoke %s of %q in %q", sub, provider, p.param)
	c := isoCall{name: name, req: w.admin("POST", "/admin/sessions/revoke", body), reqText: body, reads: []tenant.Scope{p.scope}}
	if p.ok {
		c.writes = &p.scope
	}
	status, out := w.do(t, c)
	if !p.ok {
		if status != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, status, out)
		}
		return
	}
	want := 0
	for _, s := range w.sessions {
		if s.live && s.scope == p.scope && s.subject == sub && provider != "partner" {
			want++
			s.live = false
		}
	}
	var got struct {
		Revoked int `json:"revoked"`
	}
	if status != http.StatusOK || json.Unmarshal(out, &got) != nil || got.Revoked != want {
		t.Errorf("%s: %d %s, want %d revoked", name, status, out, want)
	}
}

func (w *isoWorld) explain(t *testing.T, x, y byte) {
	p, s := isoTenantParams[pick(x, len(isoTenantParams))], w.sessions[pick(y, len(w.sessions))]
	body := fmt.Sprintf(`{"url":"https://%s/","tenant":%q,"session":%q}`, w.h.host, p.param, s.id)
	name := fmt.Sprintf("explain in %q with a session of %s", p.param, s.scope)
	status, out := w.do(t, isoCall{name: name, req: w.admin("POST", "/admin/explain", body), reqText: body, reads: []tenant.Scope{p.scope}})
	want := http.StatusNotFound
	if p.ok && s.scope == p.scope && s.live {
		want = http.StatusOK
	}
	if status != want {
		t.Errorf("%s (live %v): %d, want %d: %s", name, s.live, status, want, out)
	}
}

func (w *isoWorld) putApp(t *testing.T, x byte) {
	tid := isoTenants[pick(x, len(isoTenants))]
	id := fmt.Sprintf("app-%s-%d", tid, w.next())
	sc := tenant.In(tid)
	body := fmt.Sprintf(`{"id":%q,"hosts":[%q],"providers":["corp"],"allow":{"any_user":true}}`, id, id+".example.org")
	name := "put app " + id
	c := isoCall{name: name, req: w.admin("PUT", "/admin/tenants/"+tid+"/apps/"+id, body), reqText: body, reads: []tenant.Scope{sc}}
	if tid != "hooli" {
		c.writes = &sc
	}
	status, out := w.do(t, c)
	if tid == "hooli" {
		if status != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, status, out)
		}
		return
	}
	if status != http.StatusOK {
		t.Fatalf("%s: %d %s", name, status, out)
	}
	w.mark(sc, id)
	w.apps[tid] = append(w.apps[tid], id)
}

func (w *isoWorld) listApps(t *testing.T, x, y byte) {
	tid := isoTenants[pick(x, len(isoTenants))]
	sc := tenant.In(tid)
	path := "/admin/tenants/" + tid + []string{"/apps", "/config", "/providers"}[pick(y, 3)]
	status, out := w.do(t, isoCall{name: "get " + path, req: w.admin("GET", path, ""), reqText: path, reads: []tenant.Scope{sc}})
	if tid == "hooli" {
		if status != http.StatusNotFound {
			t.Errorf("get %s: %d %s", path, status, out)
		}
		return
	}
	var got struct {
		Apps []struct {
			ID string `json:"id"`
		} `json:"apps"`
	}
	if status != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("get %s: %d %s", path, status, out)
	}
	if strings.HasSuffix(path, "/providers") {
		return
	}
	var ids []string
	for _, a := range got.Apps {
		ids = append(ids, a.ID)
	}
	want := slices.Clone(w.apps[tid])
	sort.Strings(ids)
	sort.Strings(want)
	if !slices.Equal(ids, want) {
		t.Errorf("get %s: apps %v, want %v", path, ids, want)
	}
}

// deleteObject removes, in one tenant, an app the model knows in any
// tenant, or a provider of that name.
func (w *isoWorld) deleteObject(t *testing.T, x, y byte) {
	tid := isoTenants[pick(x, len(isoTenants))]
	sc := tenant.In(tid)
	var all []string
	for _, k := range isoTenants {
		all = append(all, w.apps[k]...)
	}
	if len(all) == 0 {
		return
	}
	id := all[pick(y, len(all))]
	kind := []string{"apps", "providers"}[pick(y>>7, 2)]
	path := "/admin/tenants/" + tid + "/" + kind + "/" + id
	c := isoCall{name: "delete " + path, req: w.admin("DELETE", path, ""), reqText: path, reads: []tenant.Scope{sc}}
	owned := kind == "apps" && slices.Contains(w.apps[tid], id)
	if tid != "hooli" {
		c.writes = &sc
	}
	status, out := w.do(t, c)
	if owned {
		if status != http.StatusOK {
			t.Errorf("delete %s: %d %s", path, status, out)
		}
		w.apps[tid] = slices.DeleteFunc(w.apps[tid], func(a string) bool { return a == id })
		return
	}
	if status != http.StatusNotFound {
		t.Errorf("delete %s, which %s does not hold: %d %s", path, tid, status, out)
	}
}

func orgPath(o tenant.Scope) string { return "/admin/tenants/" + o.Tenant + "/orgs/" + o.Org }

func (w *isoWorld) putMember(t *testing.T, x byte) {
	o := isoOrgs[pick(x, len(isoOrgs))]
	sub := fmt.Sprintf("m-%s-%s-%d", o.Tenant, o.Org, w.next())
	path := orgPath(o) + "/members/corp/" + sub
	c := isoCall{name: "put " + path, req: w.admin("PUT", path, `{"roles":["dev"]}`), reqText: path, reads: []tenant.Scope{o}}
	if isoServed(o) {
		c.writes = &o
	}
	status, out := w.do(t, c)
	if !isoServed(o) {
		if status != http.StatusNotFound {
			t.Errorf("put %s: %d %s", path, status, out)
		}
		return
	}
	if status != http.StatusOK {
		t.Fatalf("put %s: %d %s", path, status, out)
	}
	w.mark(o, sub)
	w.members[o] = append(w.members[o], sub)
}

func (w *isoWorld) listMembers(t *testing.T, x byte) {
	o := isoOrgs[pick(x, len(isoOrgs))]
	path := orgPath(o) + "/members"
	status, out := w.do(t, isoCall{name: "get " + path, req: w.admin("GET", path, ""), reqText: path, reads: []tenant.Scope{o}})
	if !isoServed(o) {
		if status != http.StatusNotFound {
			t.Errorf("get %s: %d %s", path, status, out)
		}
		return
	}
	var got struct {
		Members []struct {
			Sub string `json:"sub"`
		} `json:"members"`
	}
	if status != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("get %s: %d %s", path, status, out)
	}
	var subs []string
	for _, m := range got.Members {
		subs = append(subs, m.Sub)
	}
	want := slices.Clone(w.members[o])
	sort.Strings(subs)
	sort.Strings(want)
	if !slices.Equal(subs, want) {
		t.Errorf("get %s: %v, want %v", path, subs, want)
	}
}

func (w *isoWorld) removeMember(t *testing.T, x, y byte) {
	o := isoOrgs[pick(x, len(isoOrgs))]
	var all []string
	for _, k := range isoOrgs {
		all = append(all, w.members[k]...)
	}
	if len(all) == 0 {
		return
	}
	sub := all[pick(y, len(all))]
	path := orgPath(o) + "/members/corp/" + sub
	c := isoCall{name: "delete " + path, req: w.admin("DELETE", path, ""), reqText: path, reads: []tenant.Scope{o}}
	if isoServed(o) {
		c.writes = &o
	}
	status, out := w.do(t, c)
	if slices.Contains(w.members[o], sub) {
		if status != http.StatusOK {
			t.Errorf("delete %s: %d %s", path, status, out)
		}
		w.members[o] = slices.DeleteFunc(w.members[o], func(m string) bool { return m == sub })
		return
	}
	if status != http.StatusNotFound {
		t.Errorf("delete %s, not a member there: %d %s", path, status, out)
	}
}

func (w *isoWorld) invite(t *testing.T, x byte) {
	o := isoOrgs[pick(x, len(isoOrgs))]
	email := fmt.Sprintf("inv-%s-%s-%d@example.org", o.Tenant, o.Org, w.next())
	body := fmt.Sprintf(`{"email":%q,"roles":["dev"],"ttl_seconds":3600}`, email)
	path := orgPath(o) + "/invitations"
	c := isoCall{name: "post " + path, req: w.admin("POST", path, body), reqText: body, reads: []tenant.Scope{o}}
	if isoServed(o) {
		c.writes = &o
	}
	status, out := w.do(t, c)
	if !isoServed(o) {
		if status != http.StatusNotFound {
			t.Errorf("post %s: %d %s", path, status, out)
		}
		return
	}
	var got struct {
		Invitation struct {
			ID string `json:"id"`
		} `json:"invitation"`
		Token string `json:"token"`
	}
	if status != http.StatusCreated || json.Unmarshal(out, &got) != nil || got.Invitation.ID == "" || got.Token == "" {
		t.Fatalf("post %s: %d %s", path, status, out)
	}
	w.mark(o, email)
	w.mark(o, got.Invitation.ID)
	w.mark(o, got.Token)
	w.invitations = append(w.invitations, &isoInvitation{id: got.Invitation.ID, token: got.Token, org: o})
}

func (w *isoWorld) getInvitation(t *testing.T, x, y byte) {
	w.oneInvitation(t, "GET", x, y)
}

func (w *isoWorld) revokeInvitation(t *testing.T, x, y byte) {
	w.oneInvitation(t, "DELETE", x, y)
}

// oneInvitation reads or revokes, in one organization, an invitation the
// model knows in any.
func (w *isoWorld) oneInvitation(t *testing.T, method string, x, y byte) {
	if len(w.invitations) == 0 {
		return
	}
	o, in := isoOrgs[pick(x, len(isoOrgs))], w.invitations[pick(y, len(w.invitations))]
	path := orgPath(o) + "/invitations/" + in.id
	c := isoCall{name: method + " " + path, req: w.admin(method, path, ""), reqText: path, reads: []tenant.Scope{o}}
	if method == "DELETE" && isoServed(o) {
		c.writes = &o
	}
	status, out := w.do(t, c)
	want := http.StatusNotFound
	if in.org == o {
		want = http.StatusOK
	}
	if status != want {
		t.Errorf("%s %s of %s: %d, want %d: %s", method, path, in.org, status, want, out)
	}
}

func (w *isoWorld) listInvitations(t *testing.T, x byte) {
	o := isoOrgs[pick(x, len(isoOrgs))]
	path := orgPath(o) + "/invitations"
	status, out := w.do(t, isoCall{name: "get " + path, req: w.admin("GET", path, ""), reqText: path, reads: []tenant.Scope{o}})
	if !isoServed(o) {
		if status != http.StatusNotFound {
			t.Errorf("get %s: %d %s", path, status, out)
		}
		return
	}
	var got struct {
		Invitations []struct {
			ID string `json:"id"`
		} `json:"invitations"`
	}
	if status != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("get %s: %d %s", path, status, out)
	}
	var ids, want []string
	for _, in := range got.Invitations {
		ids = append(ids, in.ID)
	}
	for _, in := range w.invitations {
		if in.org == o {
			want = append(want, in.id)
		}
	}
	sort.Strings(ids)
	sort.Strings(want)
	if !slices.Equal(ids, want) {
		t.Errorf("get %s: %v, want %v", path, ids, want)
	}
}

// invitationPage opens an invitation link at a site: only the
// invitation's own organization shows it; anywhere else sends the
// browser there, with nothing of the invitation in the answer.
func (w *isoWorld) invitationPage(t *testing.T, x, y byte) {
	if len(w.invitations) == 0 {
		return
	}
	site, in := isoSites[pick(x, len(isoSites))], w.invitations[pick(y, len(w.invitations))]
	u := w.h.public + site.path + "/invitation?token=" + url.QueryEscape(in.token)
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("Accept", "text/html")
	name := fmt.Sprintf("invitation of %s opened at %s", in.org, site.scope)
	status, out := w.do(t, isoCall{name: name, req: req, reqText: u, reads: []tenant.Scope{site.scope}})
	if site.scope == in.org {
		return
	}
	if status != http.StatusFound && status != http.StatusSeeOther {
		t.Errorf("%s: %d %s", name, status, out)
	}
}

// run makes the calls data encodes, three bytes each.
func (w *isoWorld) run(t *testing.T, data []byte) {
	w.tb.set(t)
	defer w.tb.set(nil)
	w.replenish()
	for i := 0; i+2 < len(data) && i < 3*48; i += 3 {
		w.step(t, data[i], data[i+1], data[i+2])
		if t.Failed() {
			return
		}
	}
}

// TestTenantIsolation runs a few thousand calls the fuzz target would
// make, from a fixed seed, on every test run.
func TestTenantIsolation(t *testing.T) {
	w := newIsoWorld(t)
	r := rand.New(rand.NewPCG(91, 7))
	for range 40 {
		data := make([]byte, 3*48)
		for i := range data {
			data[i] = byte(r.UintN(256))
		}
		w.run(t, data)
		if t.Failed() {
			t.Fatalf("input %x", data)
		}
	}
	// Every kind of call ran.
	ops := map[byte]bool{}
	r = rand.New(rand.NewPCG(91, 7))
	for range 40 * 48 {
		ops[byte(r.UintN(256))%16] = true
		r.UintN(256)
		r.UintN(256)
	}
	if len(ops) != 16 {
		t.Fatalf("only %d kinds of call ran", len(ops))
	}
}

// FuzzTenantIsolation (#91): every input is a sequence of calls, three
// bytes each (the call, then two choices: a scope, a session, an object),
// made on one gateway kept across inputs, so that later inputs act on
// what earlier ones made.
func FuzzTenantIsolation(f *testing.F) {
	w := newIsoWorld(f)
	f.Add([]byte{0, 1, 0, 0, 1, 2, 2, 1, 2, 1, 3, 0})
	f.Add([]byte{5, 1, 0, 6, 2, 0, 7, 2, 0, 7, 1, 0, 6, 1, 0})
	f.Add([]byte{8, 0, 0, 9, 1, 0, 10, 1, 0, 10, 0, 0, 9, 0, 0})
	f.Add([]byte{11, 0, 0, 12, 1, 0, 13, 1, 0, 15, 1, 0, 15, 3, 0, 14, 1, 0, 12, 0, 0})
	f.Add([]byte{3, 2, 0, 4, 2, 3, 4, 4, 7, 2, 0, 6, 1, 0, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		w.run(t, data)
	})
}
