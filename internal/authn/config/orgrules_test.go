package config

import (
	"fmt"
	"testing"

	"github.com/laiwf94/authz/internal/authn/policy"
)

const orgRulesDoc = `{
  "public_url": "https://auth.example.com",%s
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}
  ],
  "apps": [
    {"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["corp"],
     "allow": {"org": {}},
     "paths": [
       {"path": "/admin", "allow": {"org": {"roles": ["admin", "billing"]}}},
       {"path": "/ops", "allow": {"groups": ["sre"], "org": {"any_roles": ["oncall", "admin"]}}},
       {"path": "/docs/{id}", "allow": {"org": {"roles": ["reader"]}},
        "check": {"resource": "doc:{path.id}", "permission": "view"}}
     ]}
  ]
}`

func TestOrgRules(t *testing.T) {
	doc := fmt.Sprintf(orgRulesDoc, `
  "tenancy": {"host_suffix": "login.example.com", "tenants": [{"id": "acme", "organizations": [{"id": "eng"}]}]},`)
	r := Check([]byte(doc), getenvSecret)
	// A rule whose only condition is an org condition lets in members:
	// no "nobody is allowed" warning.
	expect(t, r.Problems)
	p, err := r.Config.Apps[0].Policy()
	if err != nil {
		t.Fatal(err)
	}
	mem := func(groups []string, roles ...string) *policy.Identity {
		return &policy.Identity{Provider: "corp", Subject: "alice", Groups: groups,
			Org: &policy.Membership{Org: "acme/eng", Member: true, Roles: roles}}
	}
	out := &policy.Identity{Provider: "corp", Subject: "bob", Org: &policy.Membership{Org: "acme/eng"}}
	for _, c := range []struct {
		path   string
		id     *policy.Identity
		ok     bool
		reason string
	}{
		{"/", mem(nil), true, policy.Allowed},
		{"/", out, false, policy.DeniedNotMember},
		{"/", &policy.Identity{Provider: "corp", Subject: "carol"}, false, policy.DeniedNoOrg},
		{"/admin", mem(nil, "admin", "billing"), true, policy.Allowed},
		{"/admin", mem(nil, "admin"), false, policy.DeniedOrgRole},
		{"/ops", mem([]string{"sre"}, "oncall"), true, policy.Allowed},
		{"/ops", mem(nil, "oncall"), false, policy.DeniedNoMatch},
		{"/ops", mem([]string{"sre"}, "dev"), false, policy.DeniedOrgRole},
		{"/docs/1", mem(nil, "reader"), false, policy.CheckRequired},
		{"/docs/1", mem(nil), false, policy.DeniedOrgRole},
	} {
		if ok, reason := p.Decide("GET", c.path, c.id); ok != c.ok || reason != c.reason {
			t.Errorf("%s for %+v: %v %s, want %v %s", c.path, c.id.Org, ok, reason, c.ok, c.reason)
		}
	}

	// Without tenancy no request is in an organization: each condition
	// is flagged, as it lets nobody in.
	ps := checkDoc(t, fmt.Sprintf(orgRulesDoc, ""))
	msg := "only requests at an organization's address meet an org condition"
	expect(t, ps,
		want{"$.apps[0].allow.org", SeverityWarning, msg},
		want{"$.apps[0].paths[0].allow.org", SeverityWarning, msg},
		want{"$.apps[0].paths[1].allow.org", SeverityWarning, msg},
		want{"$.apps[0].paths[2].allow.org", SeverityWarning, msg},
	)
}

func TestOrgRuleProblems(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "tenancy": {"host_suffix": "login.example.com"},
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}
  ],
  "apps": [
    {"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["corp"],
     "allow": {"org": {"roles": ["ok", "not ok"]}},
     "paths": [
       {"path": "/a", "allow": {"org": {"any_roles": [""]}}},
       {"path": "/b", "public": true, "allow": {"org": {}}},
       {"path": "/c", "allow": {"org": {"role": ["x"]}}}
     ]}
  ]
}`
	ps := checkDoc(t, doc)
	expect(t, ps,
		want{"$.apps[0].allow.org.roles[1]", SeverityError, `role "not ok"`},
		want{"$.apps[0].paths[0].allow.org.any_roles[0]", SeverityError, `role ""`},
		want{"$.apps[0].paths[1]", SeverityError, "a public or deny rule takes no allow"},
		want{"$.apps[0].paths[2].allow.org.role", SeverityError, `unknown field (did you mean "roles"?)`},
	)
}
