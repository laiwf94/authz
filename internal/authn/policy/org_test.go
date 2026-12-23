package policy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authz/engine"
)

func member(id *Identity, org string, roles ...string) *Identity {
	c := *id
	c.Org = &Membership{Org: org, Member: true, Roles: roles}
	return &c
}

func outsider(id *Identity, org string) *Identity {
	c := *id
	c.Org = &Membership{Org: org}
	return &c
}

func orgApp(t testing.TB) *Policy {
	return mustCompile(t, App{
		Rule: Rule{Providers: []string{"corp"}, Org: &OrgCondition{}},
		Paths: []PathRule{
			{Path: "/admin", Org: &OrgCondition{Roles: []string{"admin", "billing"}}},           // paths[0]: both
			{Path: "/ops", Org: &OrgCondition{AnyRoles: []string{"sre", "admin"}}},              // paths[1]: either
			{Path: "/eng", Groups: []string{"eng"}, Org: &OrgCondition{Roles: []string{"dev"}}}, // paths[2]: listed and member
			{Path: "/open", AnyUser: true}, // paths[3]: no org condition
			{Path: "/docs/{id}", Check: &CheckRule{Resource: "doc:{path.id}", Permission: "view"},
				Org: &OrgCondition{Roles: []string{"reader"}}}, // paths[4]: member, then the engine
			{Path: "/pub", Public: true}, // paths[5]
		},
	})
}

func TestOrgConditions(t *testing.T) {
	p := orgApp(t)
	const org = "acme/eng"
	cases := []struct {
		name, path string
		id         *Identity
		ok         bool
		reason     string
	}{
		{"member of the app", "/", member(bob, org), true, Allowed},
		{"member with roles", "/", member(bob, org, "x"), true, Allowed},
		{"not a member", "/", outsider(bob, org), false, DeniedNotMember},
		{"no organization", "/", outsider(bob, ""), false, DeniedNoOrg},
		{"never looked up", "/", bob, false, DeniedNoOrg},
		{"other provider", "/", member(eve, org), false, DeniedProvider},
		{"every role", "/admin", member(bob, org, "admin", "billing", "dev"), true, Allowed},
		{"one role of two", "/admin", member(bob, org, "admin"), false, DeniedOrgRole},
		{"roles are exact", "/admin", member(bob, org, "Admin", "billing"), false, DeniedOrgRole},
		{"unsorted roles", "/admin", member(bob, org, "billing", "admin"), true, Allowed},
		{"any role: first", "/ops", member(bob, org, "sre"), true, Allowed},
		{"any role: second", "/ops", member(bob, org, "admin"), true, Allowed},
		{"any role: none", "/ops", member(bob, org, "dev"), false, DeniedOrgRole},
		{"any role: no roles", "/ops", member(bob, org), false, DeniedOrgRole},
		{"listed member", "/eng", member(alice, org, "dev"), true, Allowed},
		{"listed, not a member", "/eng", outsider(alice, org), false, DeniedNotMember},
		{"member, not listed", "/eng", member(bob, org, "dev"), false, DeniedNoMatch},
		{"listed member without role", "/eng", member(alice, org), false, DeniedOrgRole},
		{"no condition", "/open", outsider(bob, ""), true, Allowed},
		{"check rule, member", "/docs/1", member(bob, org, "reader"), false, CheckRequired},
		{"check rule, not member", "/docs/1", outsider(bob, org), false, DeniedNotMember},
		{"public", "/pub", nil, true, AllowedPublic},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := p.Decide("GET", c.path, c.id)
			if ok != c.ok || reason != c.reason {
				t.Fatalf("Decide(%s) = %v %s, want %v %s", c.path, ok, reason, c.ok, c.reason)
			}
		})
	}
}

func TestOrgConditionTokens(t *testing.T) {
	p := mustCompile(t, App{Rule: Rule{Providers: []string{"corp"}},
		Paths: []PathRule{{Path: "/api", Scopes: []string{"read"}, Org: &OrgCondition{Roles: []string{"api"}}}}})
	tok := &Identity{Provider: "corp", Subject: "svc", Token: true, ClientID: "c", Scopes: []string{"read"}}
	if ok, reason := p.Decide("GET", "/api", member(tok, "acme/eng", "api")); !ok {
		t.Fatalf("member token refused: %s", reason)
	}
	if ok, reason := p.Decide("GET", "/api", member(tok, "acme/eng")); ok || reason != DeniedOrgRole {
		t.Fatalf("token without the role: %v %s", ok, reason)
	}
	noScope := member(tok, "acme/eng", "api")
	noScope.Scopes = nil
	if ok, reason := p.Decide("GET", "/api", noScope); ok || reason != DeniedScope {
		t.Fatalf("token without the scope: %v %s", ok, reason)
	}
}

func TestOrgAuthorizeAsksEngineOnlyForMembers(t *testing.T) {
	p := orgApp(t)
	eng := &countChecker{allowed: true}
	m := p.Match("GET", "/docs/7")
	if d := p.Authorize(context.Background(), &m, outsider(bob, "acme/eng"), eng, ""); d.Allowed || d.Reason != DeniedNotMember || eng.n != 0 {
		t.Fatalf("outsider: %+v after %d checks", d, eng.n)
	}
	if d := p.Authorize(context.Background(), &m, member(bob, "acme/eng", "reader"), eng, ""); !d.Allowed || eng.n != 1 {
		t.Fatalf("member: %+v after %d checks", d, eng.n)
	}
}

type countChecker struct {
	n       int
	allowed bool
}

func (c *countChecker) Check(context.Context, engine.CheckRequest) (engine.CheckResult, error) {
	c.n++
	return engine.CheckResult{Allowed: c.allowed}, nil
}

func TestNeedsOrg(t *testing.T) {
	p := orgApp(t)
	for path, want := range map[string]bool{"/": true, "/admin": true, "/open": false, "/pub": false, "/docs/1": true, "/a/%2f": false} {
		m := p.Match("GET", path)
		if got := p.NeedsOrg(&m); got != want {
			t.Errorf("NeedsOrg(%s) = %v, want %v", path, got, want)
		}
	}
	if !p.HasOrgRules() {
		t.Error("HasOrgRules is false")
	}
	plain := wiki(t)
	if plain.HasOrgRules() {
		t.Error("the wiki has org rules")
	}
	m := plain.Match("GET", "/wiki/x")
	if plain.NeedsOrg(&m) {
		t.Error("the wiki needs an org")
	}
	onlyPath := mustCompile(t, App{Rule: Rule{Providers: []string{"corp"}, AnyUser: true},
		Paths: []PathRule{{Path: "/x", Org: &OrgCondition{}}}})
	if !onlyPath.HasOrgRules() {
		t.Error("a path rule's org condition is not found")
	}
}

func TestOrgConditionErrors(t *testing.T) {
	long := strings.Repeat("r", MaxRoleBytes+1)
	many := make([]string, MaxOrgRoles+1)
	for i := range many {
		many[i] = "r" + strings.Repeat("x", i)
	}
	_, err := CompileApp(App{
		Rule: Rule{Providers: []string{"corp"}, Org: &OrgCondition{Roles: []string{"ok", "bad role"}}},
		Paths: []PathRule{
			{Path: "/a", Org: &OrgCondition{AnyRoles: []string{""}}},
			{Path: "/b", Org: &OrgCondition{Roles: many}},
			{Path: "/c", Public: true, Org: &OrgCondition{}},
			{Path: "/d", Deny: true, Org: &OrgCondition{Roles: []string{"x"}}},
			{Path: "/e", Org: &OrgCondition{Roles: []string{long}}},
		},
	})
	if err == nil {
		t.Fatal("bad org conditions compiled")
	}
	want := map[string]string{
		"allow":    "org.roles[1]",
		"paths[0]": "org.any_roles[0]",
		"paths[1]": "org.roles",
		"paths[4]": "org.roles[0]",
	}
	got := map[string]string{}
	var deny []string
	for _, e := range err.(interface{ Unwrap() []error }).Unwrap() {
		var re *RuleError
		if !errors.As(e, &re) {
			t.Fatalf("not a RuleError: %v", e)
		}
		if re.Field == "" {
			deny = append(deny, re.Rule)
			if !strings.Contains(re.Msg, "org") {
				t.Errorf("%s: %s", re.Rule, re.Msg)
			}
			continue
		}
		got[re.Rule] = re.Field
	}
	for r, f := range want {
		if got[r] != f {
			t.Errorf("%s: field %q, want %q (all: %v)", r, got[r], f, got)
		}
	}
	if strings.Join(deny, ",") != "paths[2],paths[3]" {
		t.Errorf("public and deny refusals: %v", deny)
	}
	// Compile, which does not report, lets nobody in with a bad condition.
	c := Compile(Rule{Providers: []string{"corp"}, AnyUser: true, Org: &OrgCondition{Roles: []string{"a b"}}})
	if ok, _ := c.Evaluate(*member(bob, "acme/eng", "a b")); ok {
		t.Error("a rule with a bad org condition allowed someone")
	}
	// Repeats are allowed and folded.
	p := mustCompile(t, App{Rule: Rule{Providers: []string{"corp"}, Org: &OrgCondition{Roles: []string{"a", "a"}}}})
	if ok, reason := p.Decide("GET", "/", member(bob, "acme/eng", "a")); !ok {
		t.Errorf("repeated role: %s", reason)
	}
}

func TestOrgCandidates(t *testing.T) {
	p := orgApp(t)
	_, cands := p.CandidatesFor("GET", "/admin/x", member(bob, "acme/eng", "admin"))
	if len(cands) != 2 || cands[0].Rule != "paths[0]" || cands[1].Rule != "allow" {
		t.Fatalf("candidates: %+v", cands)
	}
	o := cands[0].Org
	if o == nil || strings.Join(o.Roles, ",") != "admin,billing" || o.Holds == nil || *o.Holds || o.Reason != DeniedOrgRole {
		t.Fatalf("paths[0] org: %+v", o)
	}
	a := cands[1].Org
	if a == nil || a.Holds == nil || !*a.Holds || a.Reason != "" {
		t.Fatalf("allow org: %+v", a)
	}
	_, cands = p.CandidatesFor("GET", "/ops", nil)
	if o := cands[0].Org; o == nil || o.Holds != nil || strings.Join(o.AnyRoles, ",") != "sre,admin" {
		t.Fatalf("org without identity: %+v", o)
	}
	_, cands = p.CandidatesFor("GET", "/open", bob)
	if cands[0].Org != nil {
		t.Fatalf("org on a rule without one: %+v", cands[0].Org)
	}
}

func TestUnavailable(t *testing.T) {
	for r, want := range map[string]bool{CheckUnavailable: true, OrgUnavailable: true, DeniedCheck: false, DeniedNotMember: false, Allowed: false} {
		if Unavailable(r) != want {
			t.Errorf("Unavailable(%s) = %v", r, !want)
		}
	}
}

func TestValidRole(t *testing.T) {
	for r, want := range map[string]bool{"admin": true, "org:owner": true, "a.b-c_D9": true, "": false, "a b": false,
		"é": false, strings.Repeat("a", MaxRoleBytes): true, strings.Repeat("a", MaxRoleBytes+1): false, "a/b": false} {
		if ValidRole(r) != want {
			t.Errorf("ValidRole(%q) = %v", r, !want)
		}
	}
}
