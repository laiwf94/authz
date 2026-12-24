package orgs_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var (
	t0     = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	sales  = tenant.InOrg("acme", "sales")
	eng    = tenant.InOrg("acme", "eng")
	gSales = tenant.InOrg("globex", "sales")
	alice  = orgs.User{Provider: "corp", Subject: "u-alice", Email: "Alice@Acme.com"}
	bob    = orgs.User{Provider: "corp", Subject: "u-bob", Email: "bob@acme.com"}
)

type env struct {
	ts  *tenant.Store
	os  *orgs.Store
	kr  *seal.Keyring
	clk *clock.Fake
}

func newEnv(t testing.TB, m storage.MVCC, kr *seal.Keyring) env {
	t.Helper()
	if m == nil {
		m = memstore.New()
	}
	if kr == nil {
		var err error
		if kr, err = seal.New([][]byte{seal.RandomKey()}); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range []tenant.Scope{sales, eng, gSales} {
		if _, err := ts.EnsureTenant(sc.Tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := ts.CreateOrg(tenant.Organization{Tenant: sc.Tenant, ID: sc.Org}); err != nil && !errors.Is(err, tenant.ErrExists) {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(t0)
	os, err := orgs.New(ts, kr, orgs.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return env{ts: ts, os: os, kr: kr, clk: clk}
}

func TestNew(t *testing.T) {
	m := memstore.New()
	kr, _ := seal.New([][]byte{seal.RandomKey()})
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.New(ts, kr, orgs.Options{}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("a store that does not scope the members space: %v", err)
	}
	if _, err := orgs.New(nil, kr, orgs.Options{}); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("nil tenant store: %v", err)
	}
	ts2, _ := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceMembers}})
	if _, err := orgs.New(ts2, nil, orgs.Options{}); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("nil key ring: %v", err)
	}
	// Without a default tenant yet, and with the wall clock.
	if _, err := orgs.New(ts2, kr, orgs.Options{}); err != nil {
		t.Errorf("no default tenant: %v", err)
	}
}

func TestMembers(t *testing.T) {
	e := newEnv(t, nil, nil)
	m, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-alice", Email: "Alice@Acme.com", Roles: []string{"viewer", "admin", "viewer"}})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Added.Equal(t0) || m.Email != "alice@acme.com" || !slices.Equal(m.Roles, []string{"admin", "viewer"}) {
		t.Fatalf("added %+v", m)
	}
	if !m.HasRole("admin") || m.HasRole("owner") {
		t.Error("HasRole")
	}
	e.clk.Advance(time.Hour)
	// Replacing keeps when the member was added.
	m2, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-alice", Roles: []string{"billing:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if !m2.Added.Equal(t0) || !slices.Equal(m2.Roles, []string{"billing:read"}) || m2.Email != "" {
		t.Fatalf("replaced %+v", m2)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "a-first", Subject: "z", Added: t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, err := e.os.Member(sales, "corp", "u-alice")
	if err != nil || !got.Added.Equal(m2.Added) || !slices.Equal(got.Roles, m2.Roles) {
		t.Fatalf("Member = %+v, %v", got, err)
	}
	list, err := e.os.Members(sales)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range list {
		names = append(names, m.Provider+"/"+m.Subject)
	}
	if !slices.Equal(names, []string{"a-first/z", "corp/u-alice", "corp/u-bob"}) {
		t.Fatalf("Members = %v", names)
	}
	if !list[0].Added.Equal(t0.Add(-time.Hour)) {
		t.Errorf("a given Added was not kept: %v", list[0].Added)
	}
	// Another organization, and the same organization ID in another
	// tenant, hold none of them.
	for _, sc := range []tenant.Scope{eng, gSales} {
		if l, err := e.os.Members(sc); err != nil || len(l) != 0 {
			t.Errorf("%s: %v, %v", sc, l, err)
		}
		if _, err := e.os.Member(sc, "corp", "u-alice"); !errors.Is(err, orgs.ErrNotFound) {
			t.Errorf("%s: %v", sc, err)
		}
	}
	if err := e.os.RemoveMember(sales, "corp", "u-alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.os.RemoveMember(sales, "corp", "u-alice"); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if _, err := e.os.Member(sales, "corp", "u-alice"); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("removed member: %v", err)
	}
}

func TestMemberRefusals(t *testing.T) {
	e := newEnv(t, nil, nil)
	many := make([]string, orgs.MaxRoles+1)
	for i := range many {
		many[i] = "r" + strings.Repeat("x", i)
	}
	for name, c := range map[string]struct {
		sc  tenant.Scope
		m   orgs.Member
		err error
	}{
		"tenant scope":    {tenant.In("acme"), orgs.Member{Provider: "corp", Subject: "s"}, orgs.ErrInvalid},
		"bad scope":       {tenant.InOrg("acme", "Sales"), orgs.Member{Provider: "corp", Subject: "s"}, tenant.ErrInvalid},
		"missing org":     {tenant.InOrg("acme", "hr"), orgs.Member{Provider: "corp", Subject: "s"}, tenant.ErrNotFound},
		"missing tenant":  {tenant.InOrg("initech", "hr"), orgs.Member{Provider: "corp", Subject: "s"}, tenant.ErrNotFound},
		"no provider":     {sales, orgs.Member{Subject: "s"}, orgs.ErrInvalid},
		"no subject":      {sales, orgs.Member{Provider: "corp"}, orgs.ErrInvalid},
		"long subject":    {sales, orgs.Member{Provider: "corp", Subject: strings.Repeat("s", orgs.MaxUserLen+1)}, orgs.ErrInvalid},
		"control":         {sales, orgs.Member{Provider: "corp", Subject: "a\x00b"}, orgs.ErrInvalid},
		"not utf-8":       {sales, orgs.Member{Provider: "corp", Subject: "a\xffb"}, orgs.ErrInvalid},
		"bad email":       {sales, orgs.Member{Provider: "corp", Subject: "s", Email: "nobody"}, orgs.ErrInvalid},
		"two ats":         {sales, orgs.Member{Provider: "corp", Subject: "s", Email: "a@b@c"}, orgs.ErrInvalid},
		"space in email":  {sales, orgs.Member{Provider: "corp", Subject: "s", Email: "a b@c"}, orgs.ErrInvalid},
		"bad role":        {sales, orgs.Member{Provider: "corp", Subject: "s", Roles: []string{"a b"}}, orgs.ErrInvalid},
		"empty role":      {sales, orgs.Member{Provider: "corp", Subject: "s", Roles: []string{""}}, orgs.ErrInvalid},
		"long role":       {sales, orgs.Member{Provider: "corp", Subject: "s", Roles: []string{strings.Repeat("r", orgs.MaxRoleLen+1)}}, orgs.ErrInvalid},
		"too many roles":  {sales, orgs.Member{Provider: "corp", Subject: "s", Roles: many}, orgs.ErrInvalid},
		"bad invitation":  {sales, orgs.Member{Provider: "corp", Subject: "s", Invitation: "x"}, orgs.ErrInvalid},
		"upper hex":       {sales, orgs.Member{Provider: "corp", Subject: "s", Invitation: strings.Repeat("A", 32)}, orgs.ErrInvalid},
		"empty email ats": {sales, orgs.Member{Provider: "corp", Subject: "s", Email: "a@"}, orgs.ErrInvalid},
		"long email":      {sales, orgs.Member{Provider: "corp", Subject: "s", Email: strings.Repeat("a", orgs.MaxEmailLen) + "@b"}, orgs.ErrInvalid},
	} {
		if _, err := e.os.PutMember(c.sc, c.m); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
	}
	if _, err := e.os.Member(tenant.In("acme"), "corp", "s"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Member of a tenant: %v", err)
	}
	if _, err := e.os.Member(sales, "", "s"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Member without a provider: %v", err)
	}
	if _, err := e.os.Members(tenant.In("acme")); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Members of a tenant: %v", err)
	}
	if err := e.os.RemoveMember(tenant.In("acme"), "corp", "s"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("RemoveMember of a tenant: %v", err)
	}
	if err := e.os.RemoveMember(sales, "corp", ""); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("RemoveMember without a subject: %v", err)
	}
	// A valid member with a valid invitation ID is stored as given.
	m, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "s", Invitation: strings.Repeat("0a", 16), Roles: []string{"A.b_c-d:e"}})
	if err != nil || m.Invitation != strings.Repeat("0a", 16) {
		t.Fatalf("%+v, %v", m, err)
	}
	// A disabled organization takes no writes.
	if _, err := e.ts.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.PutMember(eng, orgs.Member{Provider: "corp", Subject: "s"}); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("disabled organization: %v", err)
	}
}

func TestInviteAccept(t *testing.T) {
	e := newEnv(t, nil, nil)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{Email: "ALICE@acme.com", Roles: []string{"viewer", "editor"}, InvitedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(in.ID) != 32 || in.Email != "alice@acme.com" || !slices.Equal(in.Roles, []string{"editor", "viewer"}) ||
		!in.Created.Equal(t0) || !in.Expires.Equal(t0.Add(orgs.DefaultInviteTTL)) || in.InvitedBy != "admin" {
		t.Fatalf("invitation %+v", in)
	}
	if in.State(t0) != orgs.StatePending {
		t.Errorf("state %s", in.State(t0))
	}
	if strings.Contains(tok, in.ID) || strings.Contains(tok, "acme") {
		t.Error("the token shows what it names in the clear")
	}
	sc, got, err := e.os.Open(tok)
	if err != nil || sc != sales || got.ID != in.ID {
		t.Fatalf("Open = %v %+v %v", sc, got, err)
	}
	// Alice already belongs, with another role; accepting adds the
	// invitation's roles to hers.
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-alice", Roles: []string{"billing"}}); err != nil {
		t.Fatal(err)
	}
	// Bob holds the link, but the invitation is for Alice's address.
	if _, _, err := e.os.Accept(tok, bob); !errors.Is(err, orgs.ErrWrongUser) {
		t.Fatalf("Bob accepted Alice's invitation: %v", err)
	}
	if _, _, err := e.os.Accept(tok, orgs.User{Provider: "corp", Subject: "u-carol"}); !errors.Is(err, orgs.ErrWrongUser) {
		t.Fatalf("a user without an email accepted: %v", err)
	}
	e.clk.Advance(time.Minute)
	sc, m, err := e.os.Accept(tok, alice)
	if err != nil {
		t.Fatal(err)
	}
	if sc != sales || !slices.Equal(m.Roles, []string{"billing", "editor", "viewer"}) || !m.Added.Equal(t0) || m.Email != "alice@acme.com" || m.Invitation != "" {
		t.Fatalf("accepted into %v as %+v", sc, m)
	}
	in2, err := e.os.Invitation(sales, in.ID)
	if err != nil || in2.State(e.clk.Now()) != orgs.StateAccepted || !in2.Accepted.Equal(t0.Add(time.Minute)) ||
		in2.AcceptedBy != (orgs.User{Provider: "corp", Subject: "u-alice", Email: "alice@acme.com"}) {
		t.Fatalf("after accepting %+v, %v", in2, err)
	}
	// Single use.
	if _, _, err := e.os.Accept(tok, alice); !errors.Is(err, orgs.ErrAccepted) {
		t.Errorf("accepted twice: %v", err)
	}
	if _, _, err := e.os.Open(tok); !errors.Is(err, orgs.ErrAccepted) {
		t.Errorf("opened after accepting: %v", err)
	}
	if _, err := e.os.Revoke(sales, in.ID); !errors.Is(err, orgs.ErrAccepted) {
		t.Errorf("revoked after accepting: %v", err)
	}

	// An invitation without an address is for whoever holds the link,
	// and a new member records it.
	in3, tok3, err := e.os.Invite(sales, orgs.InviteOptions{Roles: []string{"viewer"}})
	if err != nil {
		t.Fatal(err)
	}
	_, m3, err := e.os.Accept(tok3, orgs.User{Provider: "corp", Subject: "u-carol"})
	if err != nil || m3.Invitation != in3.ID || !slices.Equal(m3.Roles, []string{"viewer"}) || m3.Email != "" {
		t.Fatalf("%+v, %v", m3, err)
	}
	if got, err := e.os.Member(sales, "corp", "u-carol"); err != nil || got.Invitation != in3.ID {
		t.Fatalf("%+v, %v", got, err)
	}
	// Other organizations are untouched.
	for _, o := range []tenant.Scope{eng, gSales} {
		if l, _ := e.os.Members(o); len(l) != 0 {
			t.Errorf("%s has members %v", o, l)
		}
		if l, _ := e.os.Invitations(o); len(l) != 0 {
			t.Errorf("%s has invitations %v", o, l)
		}
	}
	list, err := e.os.Invitations(sales)
	if err != nil || len(list) != 2 || list[0].ID != in.ID || list[1].ID != in3.ID {
		t.Fatalf("Invitations = %+v, %v", list, err)
	}
}

func TestInviteRefusals(t *testing.T) {
	e := newEnv(t, nil, nil)
	for name, c := range map[string]struct {
		sc  tenant.Scope
		o   orgs.InviteOptions
		err error
	}{
		"tenant scope":   {tenant.In("acme"), orgs.InviteOptions{}, orgs.ErrInvalid},
		"missing org":    {tenant.InOrg("acme", "hr"), orgs.InviteOptions{}, tenant.ErrNotFound},
		"negative TTL":   {sales, orgs.InviteOptions{TTL: -time.Second}, orgs.ErrInvalid},
		"long TTL":       {sales, orgs.InviteOptions{TTL: orgs.MaxInviteTTL + time.Second}, orgs.ErrInvalid},
		"bad email":      {sales, orgs.InviteOptions{Email: "@acme.com"}, orgs.ErrInvalid},
		"bad role":       {sales, orgs.InviteOptions{Roles: []string{"rôle"}}, orgs.ErrInvalid},
		"bad invited by": {sales, orgs.InviteOptions{InvitedBy: "a\nb"}, orgs.ErrInvalid},
	} {
		if _, _, err := e.os.Invite(c.sc, c.o); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
	}
	if in, _, err := e.os.Invite(sales, orgs.InviteOptions{TTL: orgs.MaxInviteTTL}); err != nil || !in.Expires.Equal(t0.Add(orgs.MaxInviteTTL)) {
		t.Errorf("the longest TTL: %+v, %v", in, err)
	}
	if _, err := e.os.Invitation(sales, "nope"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("malformed ID: %v", err)
	}
	if _, err := e.os.Invitation(sales, strings.Repeat("0", 32)); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("missing invitation: %v", err)
	}
	if _, err := e.os.Invitation(tenant.In("acme"), strings.Repeat("0", 32)); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Invitation of a tenant: %v", err)
	}
	if _, err := e.os.Invitations(tenant.In("acme")); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Invitations of a tenant: %v", err)
	}
	if _, err := e.os.Revoke(sales, strings.Repeat("0", 32)); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("Revoke of a missing invitation: %v", err)
	}
	if _, err := e.os.Revoke(sales, "x"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Revoke of a malformed ID: %v", err)
	}
	if _, err := e.os.Revoke(tenant.In("acme"), strings.Repeat("0", 32)); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Revoke in a tenant: %v", err)
	}
	if _, err := e.os.Prune(tenant.In("acme"), t0); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Prune of a tenant: %v", err)
	}
	_, tok, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string]orgs.User{
		"no provider": {Subject: "s"},
		"no subject":  {Provider: "corp"},
		"bad email":   {Provider: "corp", Subject: "s", Email: "x"},
	} {
		if _, _, err := e.os.Accept(tok, u); !errors.Is(err, orgs.ErrInvalid) {
			t.Errorf("Accept by %s: %v", name, err)
		}
	}
	// Accepting would give more roles than a member may hold.
	many := make([]string, orgs.MaxRoles)
	for i := range many {
		many[i] = "r" + strings.Repeat("x", i)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "full", Roles: many}); err != nil {
		t.Fatal(err)
	}
	_, tok2, err := e.os.Invite(sales, orgs.InviteOptions{Roles: []string{"extra"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok2, orgs.User{Provider: "corp", Subject: "full"}); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("too many roles after accepting: %v", err)
	}
	if _, _, err := e.os.Open(tok2); err != nil {
		t.Errorf("a refused acceptance used the invitation: %v", err)
	}
}

func TestInviteExpiry(t *testing.T) {
	e := newEnv(t, nil, nil)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(time.Hour - time.Second)
	if _, _, err := e.os.Open(tok); err != nil {
		t.Fatalf("a second before expiry: %v", err)
	}
	e.clk.Advance(time.Second)
	if _, _, err := e.os.Open(tok); !errors.Is(err, orgs.ErrExpired) {
		t.Errorf("Open at expiry: %v", err)
	}
	if _, _, err := e.os.Accept(tok, alice); !errors.Is(err, orgs.ErrExpired) {
		t.Errorf("Accept at expiry: %v", err)
	}
	if got, _ := e.os.Invitation(sales, in.ID); got.State(e.clk.Now()) != orgs.StateExpired {
		t.Errorf("state %s", got.State(e.clk.Now()))
	}
	if _, err := e.os.Member(sales, alice.Provider, alice.Subject); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("an expired invitation made a member: %v", err)
	}
	// An expired invitation can still be revoked, which ends it for good.
	r, err := e.os.Revoke(sales, in.ID)
	if err != nil || r.State(e.clk.Now()) != orgs.StateRevoked {
		t.Fatalf("%+v, %v", r, err)
	}
	// LinkScope names the organization from the token alone, whatever
	// the invitation's state, so another scope's page can send the link
	// on without reading it (#91).
	if sc, err := e.os.LinkScope(tok); err != nil || sc != sales {
		t.Fatalf("LinkScope of an expired, revoked link = %v, %v", sc, err)
	}
	if _, err := e.os.LinkScope("garbage"); !errors.Is(err, orgs.ErrInvalidToken) {
		t.Fatalf("LinkScope of a forged link: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	e := newEnv(t, nil, nil)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{Email: "bob@acme.com"})
	if err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(time.Minute)
	r, err := e.os.Revoke(sales, in.ID)
	if err != nil || !r.Revoked.Equal(t0.Add(time.Minute)) {
		t.Fatalf("%+v, %v", r, err)
	}
	e.clk.Advance(time.Minute)
	r2, err := e.os.Revoke(sales, in.ID)
	if err != nil || !r2.Revoked.Equal(r.Revoked) {
		t.Fatalf("revoked again: %+v, %v", r2, err)
	}
	if _, _, err := e.os.Accept(tok, bob); !errors.Is(err, orgs.ErrRevoked) {
		t.Errorf("accepted a revoked invitation: %v", err)
	}
	if _, _, err := e.os.Open(tok); !errors.Is(err, orgs.ErrRevoked) {
		t.Errorf("opened a revoked invitation: %v", err)
	}
	if _, err := e.os.Member(sales, bob.Provider, bob.Subject); !errors.Is(err, orgs.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestTokenTampering(t *testing.T) {
	e := newEnv(t, nil, nil)
	_, tok, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other := newEnv(t, nil, nil)
	_, foreign, err := other.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cookie := e.kr.Seal("session", []byte(`{"t":"acme","o":"sales"}`))
	flip := []byte(tok)
	if flip[len(flip)/2] == 'A' {
		flip[len(flip)/2] = 'B'
	} else {
		flip[len(flip)/2] = 'A'
	}
	for name, s := range map[string]string{
		"empty":            "",
		"garbage":          "not a token",
		"flipped":          string(flip),
		"truncated":        tok[:len(tok)-2],
		"newline":          tok + "\n",
		"another key ring": foreign,
		"another purpose":  cookie,
		"sealed junk":      sealedForInvites(e.kr, []byte("{")),
		"short secret":     sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"00000000000000000000000000000000","s":"AAAA","e":4102444800}`)),
		"tenant scope":     sealedForInvites(e.kr, []byte(`{"t":"acme","o":"","i":"00000000000000000000000000000000","s":"`+secret32+`","e":4102444800}`)),
		"bad ID":           sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"zz","s":"`+secret32+`","e":4102444800}`)),
		"unknown member":   sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"00000000000000000000000000000000","s":"`+secret32+`","e":4102444800,"x":1}`)),
		"no invitation":    sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"00000000000000000000000000000000","s":"`+secret32+`","e":4102444800}`)),
	} {
		if _, _, err := e.os.Open(s); !errors.Is(err, orgs.ErrInvalidToken) {
			t.Errorf("Open %s: %v", name, err)
		}
		if _, _, err := e.os.Accept(s, alice); !errors.Is(err, orgs.ErrInvalidToken) {
			t.Errorf("Accept %s: %v", name, err)
		}
	}
	if l, _ := e.os.Members(sales); len(l) != 0 {
		t.Fatalf("a bad token made members: %v", l)
	}
	// A token whose own expiry has passed is refused before the store is
	// read.
	if _, _, err := e.os.Open(sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"00000000000000000000000000000000","s":"`+secret32+`","e":1}`))); !errors.Is(err, orgs.ErrExpired) {
		t.Errorf("expired token: %v", err)
	}
	// A token naming an organization that does not exist.
	if _, _, err := e.os.Open(sealedForInvites(e.kr, []byte(`{"t":"acme","o":"hr","i":"00000000000000000000000000000000","s":"`+secret32+`","e":4102444800}`))); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("missing organization: %v", err)
	}
	// The real one still works after all of that.
	if _, _, err := e.os.Accept(tok, alice); err != nil {
		t.Fatal(err)
	}
}

// secret32 is 32 zero bytes as JSON encodes a []byte.
const secret32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func sealedForInvites(kr *seal.Keyring, b []byte) string { return kr.Seal(orgs.PurposeInvite, b) }

func TestWrongSecret(t *testing.T) {
	e := newEnv(t, nil, nil)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The keys alone do not make a link: one naming the invitation with
	// another secret is refused.
	forged := sealedForInvites(e.kr, []byte(`{"t":"acme","o":"sales","i":"`+in.ID+`","s":"`+secret32+`","e":4102444800}`))
	if _, _, err := e.os.Accept(forged, alice); !errors.Is(err, orgs.ErrInvalidToken) {
		t.Fatalf("forged secret: %v", err)
	}
	// Nor does moving a real link's invitation to another organization:
	// the same ID in eng is not the same invitation.
	moved := orgs.Retarget(t, e.kr, tok, eng)
	if _, _, err := e.os.Accept(moved, alice); !errors.Is(err, orgs.ErrInvalidToken) {
		t.Fatalf("moved token: %v", err)
	}
	if _, _, err := e.os.Accept(tok, alice); err != nil {
		t.Fatal(err)
	}
}

func TestKeyRotation(t *testing.T) {
	k1, k2 := seal.RandomKey(), seal.RandomKey()
	kr, err := seal.New([][]byte{k1})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, nil, kr)
	_, tok1, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Rotate([][]byte{k2, k1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok1, alice); err != nil {
		t.Fatalf("a link sealed by a retired key that still opens: %v", err)
	}
	if err := kr.Rotate([][]byte{k2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok2, bob); !errors.Is(err, orgs.ErrInvalidToken) {
		t.Fatalf("a link sealed by a dropped key: %v", err)
	}
}

func TestDeletedOrganization(t *testing.T) {
	e := newEnv(t, nil, nil)
	_, tok, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.PutMember(gSales, orgs.Member{Provider: "corp", Subject: "u-alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ts.UpdateOrg("acme", "sales", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok, bob); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("disabled organization: %v", err)
	}
	if err := e.ts.DeleteOrg("acme", "sales"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok, bob); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("deleted organization: %v", err)
	}
	// An organization made again with the same ID starts empty: the old
	// link and members went with the old one.
	if _, err := e.ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.os.Accept(tok, bob); !errors.Is(err, orgs.ErrInvalidToken) {
		t.Errorf("old link in a new organization: %v", err)
	}
	if l, err := e.os.Members(sales); err != nil || len(l) != 0 {
		t.Errorf("members survived: %v, %v", l, err)
	}
	if _, err := e.os.Member(gSales, "corp", "u-alice"); err != nil {
		t.Errorf("another tenant's organization lost its member: %v", err)
	}
}

func TestConcurrentAccept(t *testing.T) {
	e := newEnv(t, nil, nil)
	_, tok, err := e.os.Invite(sales, orgs.InviteOptions{Roles: []string{"viewer"}})
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errs[i] = e.os.Accept(tok, orgs.User{Provider: "corp", Subject: "u-" + strings.Repeat("x", i+1)})
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, orgs.ErrAccepted), errors.Is(err, storage.ErrConflict):
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d acceptances of one link succeeded", ok)
	}
	if l, _ := e.os.Members(sales); len(l) != 1 {
		t.Fatalf("members %v", l)
	}
}

func TestPrune(t *testing.T) {
	e := newEnv(t, nil, nil)
	pending, _, _ := e.os.Invite(sales, orgs.InviteOptions{TTL: 48 * time.Hour})
	expired, _, _ := e.os.Invite(sales, orgs.InviteOptions{TTL: time.Hour})
	accepted, tokA, _ := e.os.Invite(sales, orgs.InviteOptions{})
	revoked, _, _ := e.os.Invite(sales, orgs.InviteOptions{})
	late, tokL, _ := e.os.Invite(sales, orgs.InviteOptions{})
	other, _, _ := e.os.Invite(eng, orgs.InviteOptions{TTL: time.Hour})
	e.clk.Advance(time.Minute)
	if _, _, err := e.os.Accept(tokA, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.Revoke(sales, revoked.ID); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(2 * time.Hour)
	if _, _, err := e.os.Accept(tokL, bob); err != nil {
		t.Fatal(err)
	}
	// Pruning what settled more than an hour ago: the expired, accepted
	// and revoked ones, not the one accepted just now or the pending one.
	n, err := e.os.Prune(sales, e.clk.Now().Add(-time.Hour))
	if err != nil || n != 3 {
		t.Fatalf("Prune = %d, %v", n, err)
	}
	var ids []string
	l, _ := e.os.Invitations(sales)
	for _, in := range l {
		ids = append(ids, in.ID)
	}
	// Invitations made at one instant are listed in ID order.
	if want := slices.Sorted(slices.Values([]string{pending.ID, late.ID})); !slices.Equal(ids, want) {
		t.Fatalf("left %v, want %v and %v (pruned %s %s %s)", ids, pending.ID, late.ID, expired.ID, accepted.ID, revoked.ID)
	}
	if _, err := e.os.Invitation(eng, other.ID); err != nil {
		t.Errorf("another organization's invitation was pruned: %v", err)
	}
	// Members stay.
	if _, err := e.os.Member(sales, alice.Provider, alice.Subject); err != nil {
		t.Error(err)
	}
	if n, err := e.os.Prune(sales, e.clk.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Errorf("again: %d, %v", n, err)
	}
}

func TestPruneBounded(t *testing.T) {
	e := newEnv(t, nil, nil)
	for range orgs.MaxPrune + 5 {
		if _, _, err := e.os.Invite(sales, orgs.InviteOptions{TTL: time.Minute}); err != nil {
			t.Fatal(err)
		}
	}
	e.clk.Advance(time.Hour)
	if n, err := e.os.Prune(sales, e.clk.Now()); err != nil || n != orgs.MaxPrune {
		t.Fatalf("first Prune = %d, %v", n, err)
	}
	if n, err := e.os.Prune(sales, e.clk.Now()); err != nil || n != 5 {
		t.Fatalf("second Prune = %d, %v", n, err)
	}
}

func TestDamagedRecords(t *testing.T) {
	m := memstore.New()
	e := newEnv(t, m, nil)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ts.Update(sales, func(tx *tenant.Tx) error {
		if err := tx.Put(storage.SpaceMembers, []byte("{"), "member", "corp", "broken"); err != nil {
			return err
		}
		return tx.Put(storage.SpaceMembers, []byte(`{"id":1}`), "invite", in.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.Members(sales); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Members: %v", err)
	}
	if _, err := e.os.Member(sales, "corp", "broken"); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Member: %v", err)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "broken"}); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("PutMember over a damaged record: %v", err)
	}
	if _, err := e.os.Invitations(sales); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Invitations: %v", err)
	}
	if _, _, err := e.os.Accept(tok, alice); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Accept: %v", err)
	}
	if _, err := e.os.Prune(sales, e.clk.Now()); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("Prune: %v", err)
	}
	if _, err := e.ts.Update(sales, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceMembers, []byte(`{} {}`), "invite", in.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.Invitation(sales, in.ID); !errors.Is(err, orgs.ErrInvalid) {
		t.Errorf("trailing data: %v", err)
	}
}

func TestRandomFailure(t *testing.T) {
	e := newEnv(t, nil, nil)
	os, err := orgs.New(e.ts, e.kr, orgs.Options{Random: bytes.NewReader(make([]byte, 10))})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := os.Invite(sales, orgs.InviteOptions{}); err == nil {
		t.Fatal("an invitation without enough randomness")
	}
	// The same randomness twice makes the same ID, which is refused
	// rather than overwriting the first invitation.
	fixed := bytes.Repeat([]byte{7}, 96)
	os, _ = orgs.New(e.ts, e.kr, orgs.Options{Random: bytes.NewReader(fixed)})
	if _, _, err := os.Invite(sales, orgs.InviteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := os.Invite(sales, orgs.InviteOptions{}); !errors.Is(err, orgs.ErrInvalid) {
		t.Fatalf("a repeated ID: %v", err)
	}
}

func TestOnDisk(t *testing.T) {
	dir := t.TempDir()
	kr, _ := seal.New([][]byte{seal.RandomKey()})
	d, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, d, kr)
	in, tok, err := e.os.Invite(sales, orgs.InviteOptions{Email: "alice@acme.com", Roles: []string{"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.os.PutMember(sales, orgs.Member{Provider: "corp", Subject: "u-bob", Roles: []string{"viewer"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	e = newEnv(t, d, kr)
	if got, err := e.os.Invitation(sales, in.ID); err != nil || got.Email != "alice@acme.com" {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, m, err := e.os.Accept(tok, alice); err != nil || !m.HasRole("admin") {
		t.Fatalf("%+v, %v", m, err)
	}
	if m, err := e.os.Member(sales, "corp", "u-bob"); err != nil || !m.HasRole("viewer") {
		t.Fatalf("%+v, %v", m, err)
	}
}

// TestOrganization reads the registry's record of an organization, for a
// page that names it, and refuses a tenant's scope and a missing
// organization.
func TestOrganization(t *testing.T) {
	e := newEnv(t, nil, nil)
	if _, err := e.ts.UpdateOrg("acme", "eng", func(o *tenant.Organization) error {
		o.DisplayName = "Engineering"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	o, err := e.os.Organization(eng)
	if err != nil || o.DisplayName != "Engineering" || o.Tenant != "acme" || o.ID != "eng" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := e.os.Organization(tenant.In("acme")); !errors.Is(err, orgs.ErrInvalid) {
		t.Fatalf("tenant scope: %v", err)
	}
	if _, err := e.os.Organization(tenant.InOrg("acme", "ops")); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("missing organization: %v", err)
	}
}
