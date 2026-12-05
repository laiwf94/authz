package login

import (
	"slices"
	"strings"
	"testing"
)

// $AUTHZ_LOGIN_SCOPE sets the scopes asked for, as $AUTHZ_LOGIN_ISSUER
// and $AUTHZ_LOGIN_CLIENT_ID set the provider and client, and -scope
// overrides it.
func TestScopeFromEnvironment(t *testing.T) {
	e := newEnv(t)
	e.vars["AUTHZ_LOGIN_SCOPE"] = "openid offline_access orders:read"
	if code, stderr := e.login("-profile", "env"); code != OK {
		t.Fatalf("login: %d %s", code, stderr)
	}
	if tok := e.stored("env"); !slices.Equal(tok.Scopes, []string{"openid", "offline_access", "orders:read"}) {
		t.Fatalf("scopes from the environment: %v", tok.Scopes)
	}
	if code, stderr := e.login("-profile", "flag", "-scope", "openid"); code != OK {
		t.Fatalf("login: %d %s", code, stderr)
	}
	if tok := e.stored("flag"); !slices.Equal(tok.Scopes, []string{"openid"}) {
		t.Fatalf("-scope over the environment: %v", tok.Scopes)
	}
	if code, _, stderr := e.run("-h"); code != OK || !strings.Contains(stderr, "$AUTHZ_LOGIN_SCOPE") {
		t.Fatalf("help: %d", code)
	}
}
