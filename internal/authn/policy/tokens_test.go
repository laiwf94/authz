package policy

import (
	"errors"
	"strings"
	"testing"
)

func tokenID(sub string, scopes []string, auds ...string) *Identity {
	return &Identity{Provider: "corp", Subject: sub, Token: true, ClientID: "cli-" + sub, Scopes: scopes, Audiences: auds}
}

// An API under one host: reads need docs:read, writes docs:write, the
// billing API is its own audience, and the admin area wants a group.
func tokenApp(t *testing.T) *Policy {
	t.Helper()
	p, err := CompileApp(App{
		Rule: Rule{Providers: []string{"corp"}, AnyUser: true, Scopes: []string{"api"}},
		Paths: []PathRule{
			{Path: "/docs", Methods: []string{"GET"}, Scopes: []string{"docs:read"}},
			{Path: "/docs", Methods: []string{"PUT", "DELETE"}, Scopes: []string{"docs:read", "docs:write"}},
			{Path: "/billing", Audiences: []string{"https://billing.example"}, Scopes: []string{"billing"}},
			{Path: "/admin", Groups: []string{"admins"}, Scopes: []string{"admin"}},
			{Path: "/eng", Claims: []ClaimCondition{{Claim: "groups", Equals: "eng"}}, Scopes: []string{"eng"}},
			{Path: "/open", AnyUser: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenConditions(t *testing.T) {
	p := tokenApp(t)
	reader := tokenID("svc-r", []string{"docs:read"}, "https://api.example")
	writer := tokenID("svc-w", []string{"docs:write", "docs:read"}, "https://api.example")
	biller := tokenID("svc-b", []string{"billing"}, "https://billing.example", "https://api.example")
	wrongAud := tokenID("svc-x", []string{"billing"}, "https://api.example")
	admin := tokenID("svc-a", []string{"admin"})
	admin.Groups = []string{"admins"}
	adminNoGroup := tokenID("svc-n", []string{"admin"})
	eng := tokenID("svc-e", []string{"eng"})
	eng.Groups = []string{"eng"}
	engNoScope := tokenID("svc-f", nil)
	engNoScope.Groups = []string{"eng"}
	api := tokenID("svc-api", []string{"api"})
	noScopes := tokenID("svc-0", nil)
	bob := &Identity{Provider: "corp", Subject: "bob"}
	bobEng := &Identity{Provider: "corp", Subject: "bobe", Groups: []string{"eng"}}
	bobAdmin := &Identity{Provider: "corp", Subject: "boba", Groups: []string{"admins"}}
	other := tokenID("svc-o", []string{"docs:read"})
	other.Provider = "partner"
	cases := []struct {
		method, path string
		id           *Identity
		ok           bool
		reason       string
	}{
		{"GET", "/docs/a", reader, true, Allowed},
		{"HEAD", "/docs/a", reader, true, Allowed},
		{"PUT", "/docs/a", reader, false, DeniedScope},
		{"PUT", "/docs/a", writer, true, Allowed},
		{"GET", "/docs/a", noScopes, false, DeniedScope},
		{"GET", "/docs/a", other, false, DeniedProvider},
		// A token-only rule (scopes, no lists) lets no session through.
		{"GET", "/docs/a", bob, false, DeniedNoMatch},
		{"GET", "/billing/x", biller, true, Allowed},
		{"GET", "/billing/x", wrongAud, false, DeniedAudience},
		// Lists still apply to tokens, after the token conditions.
		{"GET", "/admin", admin, true, Allowed},
		{"GET", "/admin", adminNoGroup, false, DeniedNoMatch},
		{"GET", "/admin", noScopes, false, DeniedScope},
		{"GET", "/admin", bobAdmin, true, Allowed},
		{"GET", "/admin", bob, false, DeniedNoMatch},
		// Claims and scopes, no lists: sessions meeting the claims, tokens
		// meeting both.
		{"GET", "/eng", eng, true, Allowed},
		{"GET", "/eng", engNoScope, false, DeniedScope},
		{"GET", "/eng", bobEng, true, Allowed},
		{"GET", "/eng", bob, false, DeniedClaims},
		// A rule without token conditions takes any token its lists allow.
		{"GET", "/open", noScopes, true, Allowed},
		{"GET", "/open", bob, true, Allowed},
		// The app-wide rule: any_user, and tokens need "api".
		{"GET", "/elsewhere", api, true, Allowed},
		{"GET", "/elsewhere", reader, false, DeniedScope},
		{"GET", "/elsewhere", bob, true, Allowed},
	}
	for _, c := range cases {
		ok, reason := p.Decide(c.method, c.path, c.id)
		if ok != c.ok || reason != c.reason {
			t.Errorf("%s %s as %s: %v %s, want %v %s", c.method, c.path, c.id.Subject, ok, reason, c.ok, c.reason)
		}
	}
	m := p.Match("PUT", "/docs/a")
	if got := strings.Join(p.RuleScopes(&m), " "); got != "docs:read docs:write" {
		t.Errorf("RuleScopes = %q", got)
	}
	m = p.Match("GET", "/x")
	if got := strings.Join(p.RuleScopes(&m), " "); got != "api" {
		t.Errorf("app RuleScopes = %q", got)
	}
	m = p.Match("GET", "/open")
	if p.RuleScopes(&m) != nil {
		t.Error("open rule has scopes")
	}
}

// Token conditions alone on the app-wide rule make the app token-only.
func TestTokenOnlyApp(t *testing.T) {
	c := Compile(Rule{Providers: []string{"corp"}, Audiences: []string{"https://api.example"}})
	if ok, r := c.Evaluate(*tokenID("s", nil, "https://api.example")); !ok || r != Allowed {
		t.Errorf("token: %v %s", ok, r)
	}
	if ok, r := c.Evaluate(*tokenID("s", nil, "https://other.example")); ok || r != DeniedAudience {
		t.Errorf("other audience: %v %s", ok, r)
	}
	if ok, r := c.Evaluate(Identity{Provider: "corp", Subject: "bob"}); ok || r != DeniedNoMatch {
		t.Errorf("session: %v %s", ok, r)
	}
	if got := c.Scopes(); got != nil {
		t.Errorf("Scopes = %q", got)
	}
}

func TestTokenConditionErrors(t *testing.T) {
	_, err := CompileApp(App{
		Rule: Rule{Providers: []string{"corp"}, Scopes: []string{"ok", "bad scope"}},
		Paths: []PathRule{
			{Path: "/a", Scopes: []string{"x", "x"}, Audiences: []string{""}, Claims: []ClaimCondition{{Claim: ""}}},
			{Path: "/b", Public: true, Scopes: []string{"x"}},
			{Path: "/c", Deny: true, Audiences: []string{"x"}},
			{Path: "/d", Scopes: make([]string, MaxRuleScopes+1), Audiences: make([]string, MaxRuleAudiences+1)},
		},
	})
	if err == nil {
		t.Fatal("compiled")
	}
	got := map[string]bool{}
	for _, e := range err.(interface{ Unwrap() []error }).Unwrap() {
		var re *RuleError
		if !errors.As(e, &re) {
			t.Fatalf("not a RuleError: %v", e)
		}
		got[re.Rule+" "+re.Field] = true
	}
	for _, want := range []string{"allow scopes[1]", "paths[0] scopes[1]", "paths[0] audiences[0]", "paths[0] claims[0]",
		"paths[1] ", "paths[2] ", "paths[3] scopes", "paths[3] audiences", "paths[3] scopes[0]"} {
		if !got[want] {
			t.Errorf("no error at %q; got %v", want, got)
		}
	}
	// A rule whose token conditions do not compile allows nobody.
	c := Compile(Rule{Providers: []string{"corp"}, AnyUser: true, Scopes: []string{"a b"}})
	if ok, _ := c.Evaluate(Identity{Provider: "corp", Subject: "bob"}); ok {
		t.Error("bad scopes allowed a session")
	}
}

func TestCandidatesTokenConditions(t *testing.T) {
	p := tokenApp(t)
	_, cs := p.CandidatesFor("GET", "/billing/x", tokenID("s", []string{"billing"}, "https://api.example"))
	if len(cs) != 2 || cs[0].Rule != "paths[2]" {
		t.Fatalf("candidates %+v", cs)
	}
	b := cs[0]
	if strings.Join(b.Scopes, ",") != "billing" || strings.Join(b.Audiences, ",") != "https://billing.example" ||
		b.TokenHolds == nil || *b.TokenHolds {
		t.Errorf("billing candidate %+v", b)
	}
	if a := cs[1]; strings.Join(a.Scopes, ",") != "api" || a.TokenHolds == nil || *a.TokenHolds {
		t.Errorf("app candidate %+v", a)
	}
	// A session, or no identity: conditions listed, no answer.
	for _, id := range []*Identity{nil, {Provider: "corp", Subject: "bob"}} {
		_, cs = p.CandidatesFor("GET", "/billing/x", id)
		if cs[0].TokenHolds != nil || cs[0].Scopes == nil {
			t.Errorf("%v: %+v", id, cs[0])
		}
	}
	_, cs = p.CandidatesFor("GET", "/open", tokenID("s", nil))
	if cs[0].Scopes != nil || cs[0].TokenHolds != nil {
		t.Errorf("open candidate %+v", cs[0])
	}
}
