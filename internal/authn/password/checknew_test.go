package password_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
)

// TestCheckNew holds a password for a user not yet made to the tenant's
// policy, in the order Change does, and writes nothing.
func TestCheckNew(t *testing.T) {
	src := newLeaked("password123")
	e := newEnv(t, nil, password.Options{Breach: checker(t, src, false)})
	if err := e.s.SetPolicy("acme", password.Policy{MinLength: 10, MaxLength: 64, History: 3}); err != nil {
		t.Fatal(err)
	}
	newcomer := directory.User{Username: "newcomer", Email: "New.Comer@example.com"}
	for _, tc := range []struct {
		name, pw, want string
	}{
		{"short", "abc", password.ReasonTooShort},
		{"long", strings.Repeat("x", 65), password.ReasonTooLong},
		{"username", "NEWCOMER12", ""},
		{"username exactly", "Newcomer", password.ReasonTooShort},
		{"email", "new.comer@example.com", password.ReasonMatchesUser},
		{"email local part", "New.Comer!", ""},
		{"breached", "password123", password.ReasonBreached},
		{"good", "a long and new passphrase", ""},
	} {
		ch, err := e.s.CheckNew(ctx, "acme", newcomer, tc.pw)
		if got := reason(err); got != tc.want || (tc.want == "" && err != nil) {
			t.Errorf("%s: CheckNew = %v (reason %q), want %q", tc.name, err, got, tc.want)
		}
		if tc.want == "" && !ch.Breach.Checked {
			t.Errorf("%s: breach not checked", tc.name)
		}
	}
	// Under the default policy of another tenant (8 characters) the
	// username itself is refused for being the username.
	if _, err := e.s.CheckNew(ctx, "globex", newcomer, "Newcomer"); reason(err) != password.ReasonMatchesUser {
		t.Errorf("username at length 8: %v", err)
	}
	// Nothing about a user is stored.
	if _, err := e.d.UserByUsername("acme", "newcomer"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("CheckNew made a user: %v", err)
	}
	for _, pw := range []string{"", "\xff\xfe invalid utf-8"} {
		if _, err := e.s.CheckNew(ctx, "acme", newcomer, pw); !errors.Is(err, password.ErrInvalid) {
			t.Errorf("%q: %v", pw, err)
		}
	}
	if _, err := e.s.CheckNew(ctx, "Not A Tenant", newcomer, "a long and new passphrase"); err == nil {
		t.Error("bad tenant accepted")
	}
	if _, err := e.s.CheckNew(ctx, "nosuchtenant", newcomer, "a long and new passphrase"); err == nil {
		t.Error("missing tenant accepted")
	}
	// A source that fails closed refuses with ErrUnavailable.
	src.err = errors.New("down")
	closed := newEnv(t, nil, password.Options{Breach: checker(t, src, true)})
	if _, err := closed.s.CheckNew(ctx, "acme", newcomer, "a long and new passphrase"); !errors.Is(err, breach.ErrUnavailable) {
		t.Fatalf("failing closed: %v", err)
	}
	// And one that fails open allows the password, and says so.
	ch, err := e.s.CheckNew(ctx, "acme", newcomer, "a long and new passphrase")
	if err != nil || !errors.Is(ch.Breach.Err, breach.ErrUnavailable) {
		t.Fatalf("failing open: %+v %v", ch, err)
	}
}
