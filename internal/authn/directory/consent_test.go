package directory_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func TestCreateUserConsenting(t *testing.T) {
	e := newEnv(t, nil)
	given := t0.Add(-time.Minute).In(time.FixedZone("x", 3600))
	u, err := e.d.CreateUserConsenting("acme", directory.User{Username: "Nina"}, []directory.Consent{
		{ID: "terms", Version: "2026-12", Given: given},
		{ID: "privacy", Version: "v3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.d.Consents("acme", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []directory.Consent{{ID: "terms", Version: "2026-12", Given: given.UTC()}, {ID: "privacy", Version: "v3", Given: t0}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("consents %+v, want %+v", got, want)
	}
	// Another tenant has no such user.
	if _, err := e.d.Consents("globex", u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("other tenant: %v", err)
	}
	// A user made without consents has none.
	plain := e.user(t, "acme", directory.User{Username: "omar"})
	if cs, err := e.d.Consents("acme", plain.ID); err != nil || len(cs) != 0 {
		t.Fatalf("plain user: %v %v", cs, err)
	}
	// Deleting the user deletes its consents.
	if err := e.d.DeleteUser("acme", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Consents("acme", u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{"c"}, func(parts []string, _ []byte) bool {
			t.Errorf("consent row left behind: %q", parts)
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "Bad ID"} {
		if _, err := e.d.Consents("acme", id); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("Consents(%q): %v", id, err)
		}
	}
	if _, err := e.d.Consents("Bad Tenant", "x"); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("bad tenant: %v", err)
	}
}

// TestCreateUserConsentingAtomic: a user that cannot be made leaves no
// consents, and bad consents make no user.
func TestCreateUserConsentingAtomic(t *testing.T) {
	e := newEnv(t, nil)
	e.user(t, "acme", directory.User{ID: "taken", Username: "taken"})
	if _, err := e.d.CreateUserConsenting("acme", directory.User{ID: "u2", Username: "Taken"},
		[]directory.Consent{{ID: "terms", Version: "1"}}); !errors.Is(err, directory.ErrExists) {
		t.Fatalf("taken username: %v", err)
	}
	if _, err := e.d.Consents("acme", "u2"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("consents of a user never made: %v", err)
	}
	long := strings.Repeat("v", directory.MaxConsentLen+1)
	many := make([]directory.Consent, directory.MaxConsents+1)
	for i := range many {
		many[i] = directory.Consent{ID: "c" + strings.Repeat("x", i), Version: "1"}
	}
	for name, cs := range map[string][]directory.Consent{
		"no id":        {{Version: "1"}},
		"no version":   {{ID: "terms"}},
		"twice":        {{ID: "terms", Version: "1"}, {ID: "terms", Version: "2"}},
		"long id":      {{ID: long, Version: "1"}},
		"long version": {{ID: "terms", Version: long}},
		"control":      {{ID: "terms", Version: "1\n2"}},
		"too many":     many,
	} {
		if _, err := e.d.CreateUserConsenting("acme", directory.User{ID: "u3", Username: "nobody"}, cs); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.d.User("acme", "u3"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("user made with bad consents: %v", err)
	}
}

// TestAttributeError: a schema's refusal names the attribute and the
// problem, for a form to show next to its field, and still reads as it
// did.
func TestAttributeError(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.d.SetSchema("acme", directory.KindUser, directory.Schema{Attributes: map[string]directory.Attribute{
		"team":    {Type: directory.TypeString, MaxLength: 4},
		"country": {Type: directory.TypeString, Required: true},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		attrs         map[string]any
		name, problem string
		text          string
	}{
		{map[string]any{"team": "core"}, "country", "is required", "attribute country is required"},
		{map[string]any{"country": "NZ", "shoe": "9"}, "shoe", "is not in the schema", "attribute shoe is not in the schema"},
		{map[string]any{"country": "NZ", "team": "platform"}, "team", "longer than 4 characters", "attribute team: longer than 4 characters"},
	} {
		_, err := e.d.CreateUser("acme", directory.User{Username: "pat", Attributes: tc.attrs})
		var ae *directory.AttributeError
		if !errors.Is(err, directory.ErrSchema) || !errors.As(err, &ae) || ae.Name != tc.name || ae.Problem != tc.problem ||
			!strings.HasSuffix(err.Error(), tc.text) {
			t.Errorf("%v: %v (%+v)", tc.attrs, err, ae)
		}
	}
}

func TestVerifyEmailIn(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", directory.User{Username: "alice", Email: "alice@example.com", EmailVerified: true})
	e.user(t, "acme", directory.User{Username: "bob", Email: "bob@example.com"})
	in := func(fn func(tx *tenant.Tx) error) error {
		_, err := e.ts.Update(tenant.In("acme"), fn)
		return err
	}
	// A verified user moved to a proved new address stays verified, where
	// UpdateUser would take the flag as the old address's.
	var got directory.User
	if err := in(func(tx *tenant.Tx) error {
		var err error
		got, err = e.d.VerifyEmailIn(tx, u.ID, "Alice@New.example")
		return err
	}); err != nil || got.Email != "alice@new.example" || !got.EmailVerified {
		t.Fatalf("moved: %+v %v", got, err)
	}
	if byMail, err := e.d.UserByEmail("acme", "alice@new.example"); err != nil || byMail.ID != u.ID {
		t.Fatalf("index: %+v %v", byMail, err)
	}
	if _, err := e.d.UserByEmail("acme", "alice@example.com"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("old index: %v", err)
	}
	for addr, want := range map[string]error{"bob@example.com": directory.ErrExists, "": directory.ErrInvalid, "no at": directory.ErrInvalid} {
		if err := in(func(tx *tenant.Tx) error { _, err := e.d.VerifyEmailIn(tx, u.ID, addr); return err }); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", addr, err, want)
		}
	}
	if err := in(func(tx *tenant.Tx) error { _, err := e.d.VerifyEmailIn(tx, "nobody", "x@example.com"); return err }); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	// UpdateUser keeps its rule: a new address set by an admin is not
	// verified because the old one was.
	got, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.Email = "alice@third.example"; return nil })
	if err != nil || got.EmailVerified {
		t.Fatalf("admin change: %+v %v", got, err)
	}
}
