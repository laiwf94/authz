package gateway

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/enginetest"
)

const (
	carolAdminKey = "adm_carol_0123456789abcdefghijklmnopqrstu"
	daveAdminKey  = "adm_dave_0123456789abcdefghijklmnopqrstuv"
	erinAdminKey  = "adm_erin_0123456789abcdefghijklmnopqrstuv"
	olgaAdminKey  = "adm_olga_0123456789abcdefghijklmnopqrstuv"
	auditAdminKey = "adm_audit_0123456789abcdefghijklmnopqrstu"
)

// withAdmins gives the gateway an administrator of each role: carol, dave
// and erin approve, olga operates and audit audits.
func withAdmins(c *Config) {
	c.Admins = []AdminConfig{
		{ID: "carol", TokenSHA256: hashHex(carolAdminKey), Roles: []string{"approver"}},
		{ID: "dave", TokenSHA256: hashHex(daveAdminKey), Roles: []string{"approver"}},
		{ID: "erin", TokenSHA256: hashHex(erinAdminKey), Roles: []string{"approver"}},
		{ID: "olga", TokenSHA256: hashHex(olgaAdminKey), Roles: []string{"operator"}},
		{ID: "audit", TokenSHA256: hashHex(auditAdminKey), Roles: []string{"auditor"}},
	}
}

func (e *env) adminAs(token, method, path, body string) reply {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.adminURL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return e.do(req)
}

func errorCode(r reply) string {
	m, _ := r.body["error"].(map[string]any)
	c, _ := m["code"].(string)
	return c
}

// Every admin endpoint refuses each role it does not list with 403, and
// lets the roles it lists through to the handler; admin passes
// everywhere, and a missing, wrong or agent credential is a 401.
func TestAdminRolesPerEndpoint(t *testing.T) {
	e := newEnv(t, withAdmins)
	keys := map[Role]string{RoleApprover: erinAdminKey, RoleOperator: olgaAdminKey, RoleAuditor: auditAdminKey, RoleAdmin: adminToken}
	path := func(pattern string) (string, string) {
		m, p, _ := strings.Cut(pattern, " ")
		p = strings.NewReplacer("{id}", "apr_nosuch", "{name}", "fake.nosuch").Replace(p)
		return m, p
	}
	for _, rt := range e.gw.adminRoutes() {
		m, p := path(rt.pattern)
		body := ""
		if m == "POST" {
			body = "{}"
		}
		for _, role := range Roles {
			r := e.adminAs(keys[role], m, p, body)
			allowed := role == RoleAdmin
			for _, want := range rt.roles {
				allowed = allowed || want == role
			}
			switch {
			case allowed && (r.status == http.StatusForbidden || r.status == http.StatusUnauthorized):
				t.Errorf("%s as %s: %d %s, want it let through", rt.pattern, role, r.status, r.raw)
			case !allowed && (r.status != http.StatusForbidden || errorCode(r) != "permission_denied" ||
				!strings.Contains(r.raw, "needs the role")):
				t.Errorf("%s as %s: %d %s, want 403 permission_denied", rt.pattern, role, r.status, r.raw)
			}
		}
		for name, tok := range map[string]string{"none": "", "wrong": "adm_wrong_0123456789abcdefghijklmnopq", "agent": aliceKey} {
			if r := e.adminAs(tok, m, p, body); r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") == "" {
				t.Errorf("%s with %s credential: %d %s", rt.pattern, name, r.status, r.raw)
			}
		}
	}
	// Every route is listed once, with roles, and /healthz needs nothing.
	seen := map[string]bool{}
	for _, rt := range e.gw.adminRoutes() {
		if seen[rt.pattern] || len(rt.roles) == 0 {
			t.Errorf("route %s listed twice or without roles", rt.pattern)
		}
		seen[rt.pattern] = true
	}
	if r := e.adminAs("", "GET", "/healthz", ""); r.status != http.StatusOK {
		t.Errorf("healthz: %d", r.status)
	}
	if n := e.gw.m.Counter("toolgate_admin_refusals_total", `route="/admin/approvals/{id}/approve"`, "").Value(); n != 2 {
		t.Errorf("refusals counted on approve: %v, want 2 (operator and auditor)", n)
	}

	// An approver decides a request whose rule names no approvers.
	args := map[string]any{"text": "hello", "language": "de"}
	id := e.call(aliceKey, "fake.translate", args, lang("de")).errData()["approval_id"].(string)
	if r := e.adminAs(olgaAdminKey, "POST", "/admin/approvals/"+id+"/approve", "{}"); r.status != http.StatusForbidden {
		t.Fatalf("operator approved: %s", r.raw)
	}
	r := e.adminAs(erinAdminKey, "POST", "/admin/approvals/"+id+"/approve", "{}")
	if r.status != http.StatusOK || r.body["decided_by"] != "erin" {
		t.Fatalf("approver: %d %s", r.status, r.raw)
	}
	if r := e.call(aliceKey, "fake.translate", args, lang("de")); r.status != http.StatusOK || r.body["error"] != nil {
		t.Fatalf("approved call: %s", r.raw)
	}
	// The break-glass token decides too; its records name no one, as
	// they did before administrators had identities.
	args2 := map[string]any{"text": "bye", "language": "de"}
	id2 := e.call(aliceKey, "fake.translate", args2, lang("de")).errData()["approval_id"].(string)
	if r := e.adminAs(adminToken, "POST", "/admin/approvals/"+id2+"/deny", "{}"); r.status != http.StatusOK || r.body["decided_by"] != "admin" {
		t.Fatalf("break-glass deny: %d %s", r.status, r.raw)
	}
	by := map[string]any{}
	for _, rec := range e.auditRecords() {
		if rec.Event == "approval_decided" {
			d := recordData(t, rec)
			v, ok := d["by"]
			if !ok {
				v = "<none>"
			}
			by[d["approval_id"].(string)] = v
		}
	}
	if by[id] != "erin" || by[id2] != "<none>" {
		t.Errorf("approval_decided by: %v", by)
	}
}

const approversSchema = `definition user {}

definition repository {
  relation owner: user
}
`

const approversPolicy = `{"version":1,"rules":[
 {"id":"echo-all","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["echo"]},
 {"id":"translate","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["translate"],"requires_approval":true,
  "approvers":{"users":["carol"],"relationship":{"resource":"repository:{args.text}","permission":"owner"}}}
]}`

// A request whose rule names approvers is decided only by them: a named
// administrator, or one the engine finds holding the relationship. Other
// approvers, the break-glass admin included, are refused; an engine that
// cannot answer is an outage, not a refusal.
func TestApproversFromRelationships(t *testing.T) {
	f, err := enginetest.NewFake(approversSchema, "repository:hello#owner@user:dave")
	if err != nil {
		t.Fatal(err)
	}
	var down atomic.Bool
	e := newEnv(t, noToolLimit, withAdmins)
	e.gw.opt.Engine = func(context.Context) (engine.Engine, error) {
		if down.Load() {
			return nil, errors.New("engine down")
		}
		return f, nil
	}
	writePolicy(t, e, approversPolicy)

	open := func(text string) string {
		t.Helper()
		r := e.call(aliceKey, "fake.translate", map[string]any{"text": text, "language": "de"}, lang("de"))
		if r.errCode() != mcp.CodeApprovalPending {
			t.Fatalf("call %q: %s", text, r.raw)
		}
		return r.errData()["approval_id"].(string)
	}
	decide := func(token, id string) reply {
		t.Helper()
		return e.adminAs(token, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":60}`)
	}

	id := open("hello")
	got := e.adminAs(erinAdminKey, "GET", "/admin/approvals/"+id, "")
	ap, _ := got.body["approvers"].(map[string]any)
	rel, _ := ap["relationship"].(map[string]any)
	if rel["resource_type"] != "repository" || rel["resource_id"] != "hello" || rel["permission"] != "owner" || rel["subject_type"] != "user" {
		t.Fatalf("request approvers: %s", got.raw)
	}
	for name, tok := range map[string]string{"erin": erinAdminKey, "admin": adminToken} {
		r := decide(tok, id)
		if r.status != http.StatusForbidden || errorCode(r) != "permission_denied" ||
			!strings.Contains(r.raw, "only the administrators carol or holders of repository:hello#owner@user may decide") {
			t.Fatalf("%s decided: %d %s", name, r.status, r.raw)
		}
	}
	if r := e.adminAs(erinAdminKey, "POST", "/admin/approvals/"+id+"/deny", "{}"); r.status != http.StatusForbidden {
		t.Fatalf("erin denied: %s", r.raw)
	}
	if r := decide(daveAdminKey, id); r.status != http.StatusOK || r.body["decided_by"] != "dave" {
		t.Fatalf("dave, the owner: %d %s", r.status, r.raw)
	}
	if r := e.call(aliceKey, "fake.translate", map[string]any{"text": "hello", "language": "de"}, lang("de")); r.body["error"] != nil {
		t.Fatalf("approved by the owner: %s", r.raw)
	}

	// dave owns hello, not world; carol is named and needs no engine.
	id = open("world")
	if r := decide(daveAdminKey, id); r.status != http.StatusForbidden {
		t.Fatalf("dave on world: %s", r.raw)
	}
	down.Store(true)
	if r := decide(erinAdminKey, id); r.status != http.StatusServiceUnavailable || errorCode(r) != "unavailable" {
		t.Fatalf("engine down: %d %s", r.status, r.raw)
	}
	if r := decide(carolAdminKey, id); r.status != http.StatusOK || r.body["decided_by"] != "carol" {
		t.Fatalf("carol: %d %s", r.status, r.raw)
	}
	down.Store(false)

	// A call whose arguments cannot name the resource opens no request.
	r := e.call(aliceKey, "fake.translate", map[string]any{"text": "two words", "language": "de"}, lang("de"))
	if r.status != http.StatusBadRequest || !strings.Contains(r.raw, "rule translate cannot name the approvers of this call") {
		t.Fatalf("unresolvable approvers: %d %s", r.status, r.raw)
	}
	for _, q := range e.gw.approvals.List() {
		if strings.Contains(string(q.Arguments), "two words") {
			t.Fatalf("a request was opened: %+v", q)
		}
	}
	// A missing request is a 404 for anyone who may decide.
	if r := decide(erinAdminKey, "apr_nosuch"); r.status != http.StatusNotFound {
		t.Fatalf("missing request: %s", r.raw)
	}
	// erin, admin and dave were refused approving, erin denying.
	for route, want := range map[string]uint64{"approve": 3, "deny": 1} {
		if n := e.gw.m.Counter("toolgate_admin_refusals_total", `route="/admin/approvals/{id}/`+route+`"`, "").Value(); n != want {
			t.Errorf("%s refusals: %d, want %d", route, n, want)
		}
	}
}

// Administrators change with the configuration: one removed stops
// authenticating at once, one added starts.
func TestSetAgentsReplacesAdmins(t *testing.T) {
	e := newEnv(t, withAdmins)
	if r := e.adminAs(carolAdminKey, "GET", "/admin/approvals", ""); r.status != http.StatusOK {
		t.Fatalf("carol: %s", r.raw)
	}
	c, auth := e.replaced(t, func(c *Config) {
		c.Admins = []AdminConfig{{ID: "carol", TokenSHA256: hashHex(carolAdminKey), Roles: []string{"auditor"}},
			{ID: "zed", TokenSHA256: hashHex("adm_zed_0123456789abcdefghijklmnopqrstuvw"), Roles: []string{"approver"}}}
	})
	if err := e.gw.SetAgents(c, auth); err != nil {
		t.Fatal(err)
	}
	if r := e.adminAs(daveAdminKey, "GET", "/admin/approvals", ""); r.status != http.StatusUnauthorized {
		t.Fatalf("dave after removal: %s", r.raw)
	}
	if r := e.adminAs("adm_zed_0123456789abcdefghijklmnopqrstuvw", "GET", "/admin/approvals", ""); r.status != http.StatusOK {
		t.Fatalf("zed after adding: %s", r.raw)
	}
	if r := e.adminAs(carolAdminKey, "POST", "/admin/approvals/x/approve", "{}"); r.status != http.StatusForbidden {
		t.Fatalf("carol, now an auditor, approved: %s", r.raw)
	}
	if r := e.adminAs(carolAdminKey, "GET", "/admin/audit/head", ""); r.status != http.StatusOK {
		t.Fatalf("carol, now an auditor: %s", r.raw)
	}
}

func TestAdminsConfigValidation(t *testing.T) {
	h := func(s string) string { return hashHex(s) }
	agents := []AgentConfig{{ID: "a", TokenSHA256: h("agent")}}
	for _, tc := range []struct {
		admins []AdminConfig
		want   string
	}{
		{[]AdminConfig{{ID: "two words", TokenSHA256: h("x"), Roles: []string{"approver"}}}, "must be 1 to 128"},
		{[]AdminConfig{{ID: "admin", TokenSHA256: h("x"), Roles: []string{"approver"}}}, "command-line admin token"},
		{[]AdminConfig{{ID: "c", TokenSHA256: h("x"), Roles: []string{"approver"}}, {ID: "c", TokenSHA256: h("y"), Roles: []string{"approver"}}}, "configured twice"},
		{[]AdminConfig{{ID: "c", TokenSHA256: "abc", Roles: []string{"approver"}}}, "64 hex characters"},
		{[]AdminConfig{{ID: "c", TokenSHA256: strings.ToUpper(h("agent")), Roles: []string{"approver"}}}, "is an agent's key"},
		{[]AdminConfig{{ID: "c", TokenSHA256: h("x"), Roles: []string{"approver"}}, {ID: "d", TokenSHA256: h("x"), Roles: []string{"auditor"}}}, "another administrator's"},
		{[]AdminConfig{{ID: "c", TokenSHA256: h("x")}}, "at least one of"},
		{[]AdminConfig{{ID: "c", TokenSHA256: h("x"), Roles: []string{"root"}}}, `unknown role "root"`},
		{make([]AdminConfig, MaxAdmins+1), "at most"},
	} {
		err := checkAdmins(tc.admins, agents)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.admins, err, tc.want)
		}
	}
	ok := []AdminConfig{{ID: "carol@example.com", TokenSHA256: h("x"), Roles: []string{"approver", "auditor", "approver"}}}
	if err := checkAdmins(ok, agents); err == nil || !strings.Contains(err.Error(), "must be 1 to 128") {
		// "@" is not an object ID character: the engine could not be asked about it.
		t.Errorf("an e-mail address as an ID: %v", err)
	}
	ok[0].ID = "carol"
	if err := checkAdmins(ok, agents); err != nil {
		t.Fatal(err)
	}
	if p := newAdminSet(&Config{Admins: ok}).current[identity.HashToken("x")]; p == nil || p.id != "carol" || len(p.roles) != 2 {
		t.Fatalf("admin set: %+v", p)
	}
	// The section parses through ParseConfig.
	src := `{"agents":[],"admins":[{"id":"carol","token_sha256":"` + h("x") + `","roles":["approver"]},{"id":"carol","token_sha256":"` + h("y") + `","roles":["approver"]}],
	 "upstreams":[{"name":"fake","url":"http://127.0.0.1:1/mcp"}]}`
	if _, err := ParseConfig([]byte(src), nil); err == nil || !strings.Contains(err.Error(), `config: admins[1]: id "carol" is configured twice`) {
		t.Fatalf("ParseConfig: %v", err)
	}
}
