package directory_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var t0 = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

type env struct {
	ts  *tenant.Store
	d   *directory.Directory
	clk *clock.Fake
}

func newEnv(t testing.TB, m storage.MVCC) env {
	t.Helper()
	if m == nil {
		m = memstore.New()
	}
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(t0)
	d, err := directory.New(ts, directory.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return env{ts: ts, d: d, clk: clk}
}

func (e env) user(t testing.TB, tn string, u directory.User) directory.User {
	t.Helper()
	out, err := e.d.CreateUser(tn, u)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (e env) group(t testing.TB, tn string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := e.d.CreateGroup(tn, directory.Group{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
}

func (e env) add(t testing.TB, tn, group string, m directory.Member) {
	t.Helper()
	if err := e.d.AddMember(tn, group, m); err != nil {
		t.Fatalf("AddMember(%s, %s): %v", group, m, err)
	}
}

func TestNew(t *testing.T) {
	if _, err := directory.New(nil, directory.Options{}); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("nil store: %v", err)
	}
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.New(ts, directory.Options{}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("a store that does not scope the directory space: %v", err)
	}
	// A store without the default tenant is fine: tenants come later.
	ts, err = tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.New(ts, directory.Options{}); err != nil {
		t.Errorf("no default tenant: %v", err)
	}
}

func TestUsers(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", directory.User{Username: "Alice", Email: "Alice@Acme.COM", EmailVerified: true, DisplayName: "Alice Liddell"})
	if len(u.ID) != 32 || u.Username != "alice" || u.Email != "alice@acme.com" || !u.Created.Equal(t0) || !u.Updated.Equal(t0) {
		t.Fatalf("created %+v", u)
	}
	for name, get := range map[string]func() (directory.User, error){
		"by ID":       func() (directory.User, error) { return e.d.User("acme", u.ID) },
		"by username": func() (directory.User, error) { return e.d.UserByUsername("acme", "ALICE") },
		"by email":    func() (directory.User, error) { return e.d.UserByEmail("acme", "alice@ACME.com") },
	} {
		got, err := get()
		if err != nil || got.ID != u.ID || got.DisplayName != "Alice Liddell" || !got.EmailVerified {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}

	// Usernames and addresses are unique in a tenant, whatever their case.
	for _, dup := range []directory.User{
		{Username: "ALICE"},
		{Username: "alice2", Email: "ALICE@acme.com"},
		{ID: u.ID, Username: "alice3"},
	} {
		if _, err := e.d.CreateUser("acme", dup); !errors.Is(err, directory.ErrExists) {
			t.Errorf("CreateUser(%+v): %v", dup, err)
		}
	}
	// Nothing of a refused create is left behind.
	if _, err := e.d.UserByUsername("acme", "alice2"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("refused username claimed: %v", err)
	}
	// Another tenant has its own names.
	if _, err := e.d.CreateUser("globex", directory.User{ID: u.ID, Username: "alice", Email: "alice@acme.com"}); err != nil {
		t.Errorf("same names in another tenant: %v", err)
	}

	// A chosen ID, as an import carries.
	b := e.user(t, "acme", directory.User{ID: "legacy_42.b", Username: "bob"})
	if b.ID != "legacy_42.b" {
		t.Fatalf("chosen ID: %+v", b)
	}

	// Renaming frees the old names and claims the new ones; a new
	// address is not verified unless the change says so.
	e.clk.Advance(time.Minute)
	u2, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error {
		u.Username, u.Email = "alice.l", "al@acme.com"
		u.ID, u.Created = "ignored", time.Time{}
		return nil
	})
	if err != nil || u2.ID != u.ID || u2.Username != "alice.l" || u2.EmailVerified || !u2.Created.Equal(t0) || !u2.Updated.Equal(t0.Add(time.Minute)) {
		t.Fatalf("UpdateUser: %+v, %v", u2, err)
	}
	if _, err := e.d.UserByUsername("acme", "alice"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("old username: %v", err)
	}
	if _, err := e.d.UserByEmail("acme", "alice@acme.com"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("old email: %v", err)
	}
	if got, err := e.d.UserByEmail("acme", "al@acme.com"); err != nil || got.ID != u.ID {
		t.Errorf("new email: %+v, %v", got, err)
	}
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error {
		u.Email, u.EmailVerified = "alice@acme.com", true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.User("acme", u.ID); !got.EmailVerified {
		t.Errorf("verified on change: %+v", got)
	}
	// Clearing the address clears its verification.
	if got, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.Email = ""; return nil }); err != nil || got.EmailVerified || got.Email != "" {
		t.Errorf("clear email: %+v, %v", got, err)
	}
	// Taking another user's name fails and changes nothing.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.Username = "BOB"; return nil }); !errors.Is(err, directory.ErrExists) {
		t.Errorf("take bob's name: %v", err)
	}
	if got, _ := e.d.User("acme", u.ID); got.Username != "alice.l" {
		t.Errorf("after a refused rename: %+v", got)
	}
	errFn := errors.New("no")
	if _, err := e.d.UpdateUser("acme", u.ID, func(*directory.User) error { return errFn }); err != errFn {
		t.Errorf("fn error: %v", err)
	}
	if _, err := e.d.UpdateUser("acme", "nobody", func(*directory.User) error { return nil }); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}

	// Deleting frees the names.
	if err := e.d.DeleteUser("acme", u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteUser("acme", u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if _, err := e.d.User("acme", u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("deleted user: %v", err)
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "alice.l"}); err != nil {
		t.Errorf("reuse a deleted name: %v", err)
	}
	if _, err := e.d.UserByUsername("globex", "alice"); err != nil {
		t.Errorf("the other tenant's user: %v", err)
	}
}

func TestUserValidation(t *testing.T) {
	e := newEnv(t, nil)
	for _, u := range []directory.User{
		{Username: ""},
		{Username: "has space"},
		{Username: "émile"},
		{Username: strings.Repeat("a", directory.MaxUsernameLen+1)},
		{Username: "a", Email: "not-an-address"},
		{Username: "a", Email: "a@b@c"},
		{Username: "a", EmailVerified: true},
		{Username: "a", ID: "has/slash"},
		{Username: "a", ID: strings.Repeat("x", directory.MaxIDLen+1)},
		{Username: "a", DisplayName: "bell\a"},
		{Username: "a", DisplayName: "\xff"},
		{Username: "a", Attributes: map[string]any{"1st": "x"}},
		{Username: "a", Attributes: map[string]any{"nested": map[string]any{"a": 1}}},
		{Username: "a", Attributes: map[string]any{"mixed": []any{"a", 1}}},
		{Username: "a", Attributes: map[string]any{"big": strings.Repeat("x", directory.MaxAttributesSize)}},
		{Username: "a", Attributes: map[string]any{"ctl": "a\x00b"}},
		{Username: "a", Attributes: map[string]any{"ch": make(chan int)}},
	} {
		if _, err := e.d.CreateUser("acme", u); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("CreateUser(%.80v): %v", u, err)
		}
	}
	many := map[string]any{}
	for i := range directory.MaxAttributes + 1 {
		many[fmt.Sprintf("a%d", i)] = i
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "a", Attributes: many}); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("too many attributes: %v", err)
	}
	for _, tn := range []string{"", "ACME"} {
		if _, err := e.d.CreateUser(tn, directory.User{Username: "a"}); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("tenant %q: %v", tn, err)
		}
	}
	if _, err := e.d.CreateUser("initech", directory.User{Username: "a"}); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("missing tenant: %v", err)
	}
	if _, err := e.ts.UpdateTenant("globex", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.CreateUser("globex", directory.User{Username: "a"}); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("disabled tenant: %v", err)
	}
	for _, f := range []func() error{
		func() error { _, err := e.d.User("acme", "a/b"); return err },
		func() error { _, err := e.d.UserByUsername("acme", "a b"); return err },
		func() error { _, err := e.d.UserByEmail("acme", ""); return err },
		func() error { _, err := e.d.UserByEmail("acme", "x"); return err },
		func() error { return e.d.DeleteUser("acme", "") },
		func() error { _, err := e.d.UpdateUser("acme", "", nil); return err },
	} {
		if err := f(); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("invalid lookup: %v", err)
		}
	}
	// A failing random source fails a create that needs an ID.
	d, err := directory.New(e.ts, directory.Options{Random: strings.NewReader("short")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("acme", directory.User{Username: "a"}); err == nil {
		t.Error("short random source")
	}
}

func TestAttributesFreeForm(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", directory.User{Username: "a", Attributes: map[string]any{
		"dept": "eng", "level": 3, "ratio": 0.5, "admin": true, "tags": []string{"x", "y"}, "gone": nil,
	}})
	want := map[string]any{"dept": "eng", "level": float64(3), "ratio": 0.5, "admin": true, "tags": []any{"x", "y"}}
	got, err := e.d.User("acme", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.Attributes) != fmt.Sprint(want) || fmt.Sprint(u.Attributes) != fmt.Sprint(want) {
		t.Errorf("attributes %v, created %v, want %v", got.Attributes, u.Attributes, want)
	}
	// UpdateUser's fn gets its own copy: changing it and failing leaves
	// the stored record alone.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error {
		u.Attributes["tags"].([]any)[0] = "changed"
		u.Attributes["dept"] = "sales"
		return errors.New("no")
	}); err == nil {
		t.Fatal("fn error ignored")
	}
	if got, _ := e.d.User("acme", u.ID); got.Attributes["dept"] != "eng" || got.Attributes["tags"].([]any)[0] != "x" {
		t.Errorf("after a failed update: %v", got.Attributes)
	}
	// Setting an attribute to nil removes it; none left is nil.
	got, err = e.d.UpdateUser("acme", u.ID, func(u *directory.User) error {
		for k := range u.Attributes {
			u.Attributes[k] = nil
		}
		return nil
	})
	if err != nil || got.Attributes != nil {
		t.Errorf("cleared: %v, %v", got.Attributes, err)
	}
}

func f(v float64) *float64 { return &v }

var userSchema = directory.Schema{Attributes: map[string]directory.Attribute{
	"dept":      {Type: directory.TypeString, Required: true, Enum: []string{"eng", "sales", "ops"}},
	"cost_code": {Type: directory.TypeString, Pattern: `[A-Z]{2}-\d{4}`, MaxLength: 7},
	"level":     {Type: directory.TypeInteger, Min: f(1), Max: f(10)},
	"ratio":     {Type: directory.TypeNumber, Min: f(0), Max: f(1)},
	"admin":     {Type: directory.TypeBoolean},
	"tags":      {Type: directory.TypeStrings, MaxItems: 3, MaxLength: 5},
	"nickname":  {Type: directory.TypeString, MaxLength: 3, Description: "Short name"},
}}

func TestSchema(t *testing.T) {
	e := newEnv(t, nil)
	if _, ok, err := e.d.Schema("acme", directory.KindUser); ok || err != nil {
		t.Fatalf("no schema: %v %v", ok, err)
	}
	if err := e.d.SetSchema("acme", directory.KindUser, userSchema); err != nil {
		t.Fatal(err)
	}
	s, ok, err := e.d.Schema("acme", directory.KindUser)
	if err != nil || !ok || len(s.Attributes) != len(userSchema.Attributes) || *s.Attributes["level"].Max != 10 {
		t.Fatalf("Schema: %+v %v %v", s, ok, err)
	}
	good := map[string]any{"dept": "eng", "cost_code": "AB-1234", "level": 10, "ratio": 0.25, "admin": false, "tags": []string{"a", "bcdef"}, "nickname": "Bé"}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "good", Attributes: good}); err != nil {
		t.Fatalf("a fitting user: %v", err)
	}
	for name, attrs := range map[string]map[string]any{
		"missing required": {"level": 2},
		"unknown":          {"dept": "eng", "shoe": 9},
		"not in enum":      {"dept": "legal"},
		"wrong type":       {"dept": 1},
		"pattern":          {"dept": "eng", "cost_code": "AB-12345"},
		"partial pattern":  {"dept": "eng", "cost_code": "xAB-1234"},
		"fraction":         {"dept": "eng", "level": 2.5},
		"below min":        {"dept": "eng", "level": 0},
		"above max":        {"dept": "eng", "ratio": 1.5},
		"number as string": {"dept": "eng", "ratio": "0.5"},
		"bool":             {"dept": "eng", "admin": "yes"},
		"list":             {"dept": "eng", "tags": "a"},
		"too many items":   {"dept": "eng", "tags": []string{"a", "b", "c", "d"}},
		"long item":        {"dept": "eng", "tags": []string{"abcdef"}},
		"long string":      {"dept": "eng", "nickname": "abcd"},
	} {
		if _, err := e.d.CreateUser("acme", directory.User{Username: "bad", Attributes: attrs}); !errors.Is(err, directory.ErrSchema) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Updates are held to the schema too.
	u, err := e.d.UserByUsername("acme", "good")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { delete(u.Attributes, "dept"); return nil }); !errors.Is(err, directory.ErrSchema) {
		t.Errorf("drop a required attribute: %v", err)
	}
	// The group schema is separate.
	if _, err := e.d.CreateGroup("acme", directory.Group{ID: "g", Attributes: map[string]any{"shoe": 9}}); err != nil {
		t.Errorf("group without a schema: %v", err)
	}
	// Another tenant has no schema.
	if _, err := e.d.CreateUser("globex", directory.User{Username: "x", Attributes: map[string]any{"shoe": 9}}); err != nil {
		t.Errorf("other tenant: %v", err)
	}

	// A schema an existing record does not fit is refused, naming it,
	// and the old one stays.
	tighter := directory.Schema{Attributes: map[string]directory.Attribute{
		"dept":  {Type: directory.TypeString, Required: true, Enum: []string{"eng"}},
		"level": {Type: directory.TypeInteger, Required: true},
	}}
	if _, err := e.d.CreateUser("acme", directory.User{ID: "sam", Username: "sam", Attributes: map[string]any{"dept": "sales"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.SetSchema("acme", directory.KindUser, tighter); !errors.Is(err, directory.ErrSchema) || !strings.Contains(err.Error(), "user") {
		t.Errorf("tighter schema: %v", err)
	}
	if s, _, _ := e.d.Schema("acme", directory.KindUser); len(s.Attributes) != len(userSchema.Attributes) {
		t.Errorf("schema after a refused change: %+v", s)
	}
	// And writes are no longer held to the refused one.
	if _, err := e.d.CreateUser("acme", directory.User{Username: "sue", Attributes: map[string]any{"dept": "ops"}}); err != nil {
		t.Errorf("after a refused change: %v", err)
	}

	// Removing the schema frees the attributes; an empty one forbids
	// them all.
	if err := e.d.DeleteSchema("acme", directory.KindUser); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.d.Schema("acme", directory.KindUser); ok {
		t.Error("schema after delete")
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "free", Attributes: map[string]any{"shoe": 9}}); err != nil {
		t.Errorf("after delete: %v", err)
	}
	if err := e.d.SetSchema("acme", directory.KindGroup, directory.Schema{}); !errors.Is(err, directory.ErrSchema) {
		t.Errorf("empty group schema with an attributed group: %v", err)
	}
	if _, err := e.d.UpdateGroup("acme", "g", func(g *directory.Group) error { g.Attributes = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.d.SetSchema("acme", directory.KindGroup, directory.Schema{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.CreateGroup("acme", directory.Group{ID: "h", Attributes: map[string]any{"a": 1}}); !errors.Is(err, directory.ErrSchema) {
		t.Errorf("empty schema: %v", err)
	}
	if _, err := e.d.UpdateGroup("acme", "g", func(g *directory.Group) error { g.Attributes = map[string]any{"a": 1}; return nil }); !errors.Is(err, directory.ErrSchema) {
		t.Errorf("empty schema on update: %v", err)
	}
}

func TestSchemaValidation(t *testing.T) {
	e := newEnv(t, nil)
	str := directory.TypeString
	for name, a := range map[string]directory.Attribute{
		"type":                {Type: "date"},
		"pattern on int":      {Type: directory.TypeInteger, Pattern: "x"},
		"min on string":       {Type: str, Min: f(1)},
		"max_items on string": {Type: str, MaxItems: 2},
		"negative length":     {Type: str, MaxLength: -1},
		"too many items":      {Type: directory.TypeStrings, MaxItems: directory.MaxListItems + 1},
		"min above max":       {Type: directory.TypeNumber, Min: f(2), Max: f(1)},
		"bad pattern":         {Type: str, Pattern: "("},
		"long pattern":        {Type: str, Pattern: strings.Repeat("a", directory.MaxPatternLen+1)},
		"empty enum":          {Type: str, Enum: []string{}},
		"repeated enum":       {Type: str, Enum: []string{"a", "a"}},
		"unfit enum":          {Type: str, Enum: []string{"abc"}, MaxLength: 2},
		"description":         {Type: str, Description: "a\nb"},
	} {
		s := directory.Schema{Attributes: map[string]directory.Attribute{"x": a}}
		if err := e.d.SetSchema("acme", directory.KindUser, s); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.d.SetSchema("acme", directory.KindUser, directory.Schema{Attributes: map[string]directory.Attribute{"_x": {Type: str}}}); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("bad name: %v", err)
	}
	many := map[string]directory.Attribute{}
	for i := range directory.MaxAttributes + 1 {
		many[fmt.Sprintf("a%d", i)] = directory.Attribute{Type: str}
	}
	if err := e.d.SetSchema("acme", directory.KindUser, directory.Schema{Attributes: many}); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("too many: %v", err)
	}
	for _, f := range []func() error{
		func() error { return e.d.SetSchema("acme", "role", directory.Schema{}) },
		func() error { return e.d.DeleteSchema("acme", "role") },
		func() error { _, _, err := e.d.Schema("acme", "role"); return err },
		func() error { return e.d.SetSchema("", directory.KindUser, directory.Schema{}) },
		func() error { return e.d.DeleteSchema("", directory.KindUser) },
		func() error { _, _, err := e.d.Schema("", directory.KindUser); return err },
	} {
		if err := f(); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("invalid: %v", err)
		}
	}
	if _, ok, _ := e.d.Schema("acme", directory.KindUser); ok {
		t.Error("a refused schema was set")
	}
}

// TestSchemaHold checks that while a schema change checks the records,
// writes are held to the new schema as well as the old, so one that the
// new schema refuses cannot slip in behind the check; that a second
// change waits its turn; and that a change dropped by DeleteSchema, or
// outlived by its hold, is not put in force.
func TestSchemaHold(t *testing.T) {
	e := newEnv(t, nil)
	need := directory.Schema{Attributes: map[string]directory.Attribute{"dept": {Type: directory.TypeString, Required: true}}}
	var during []error
	directory.SetAfterHold(e.d, func() {
		_, err := e.d.CreateUser("acme", directory.User{Username: "late"})
		during = append(during, err)
		_, err = e.d.CreateUser("acme", directory.User{Username: "fits", Attributes: map[string]any{"dept": "eng"}})
		during = append(during, err)
		during = append(during, e.d.SetSchema("acme", directory.KindUser, directory.Schema{}))
	})
	if err := e.d.SetSchema("acme", directory.KindUser, need); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(during[0], directory.ErrSchema) || during[1] != nil || !errors.Is(during[2], directory.ErrBusy) {
		t.Errorf("writes during the check: %v", during)
	}
	if s, ok, _ := e.d.Schema("acme", directory.KindUser); !ok || !s.Attributes["dept"].Required {
		t.Errorf("schema in force: %+v", s)
	}

	// Deleted while checking.
	directory.SetAfterHold(e.d, func() {
		if err := e.d.DeleteSchema("acme", directory.KindUser); err != nil {
			t.Error(err)
		}
	})
	if err := e.d.SetSchema("acme", directory.KindUser, need); !errors.Is(err, directory.ErrBusy) {
		t.Errorf("deleted during the check: %v", err)
	}
	if _, ok, _ := e.d.Schema("acme", directory.KindUser); ok {
		t.Error("a dropped change was put in force")
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "free", Attributes: map[string]any{"x": 1}}); err != nil {
		t.Errorf("writes after a dropped change: %v", err)
	}

	// A check that outlives its hold is not put in force, and the hold
	// stops counting.
	directory.SetAfterHold(e.d, func() { e.clk.Advance(directory.SchemaCheckTTL) })
	if err := e.d.SetSchema("acme", directory.KindGroup, directory.Schema{}); !errors.Is(err, directory.ErrBusy) {
		t.Errorf("expired hold: %v", err)
	}
	directory.SetAfterHold(e.d, nil)
	if _, err := e.d.CreateGroup("acme", directory.Group{ID: "g", Attributes: map[string]any{"x": 1}}); err != nil {
		t.Errorf("after an expired hold: %v", err)
	}
}

func TestGroups(t *testing.T) {
	e := newEnv(t, nil)
	g, err := e.d.CreateGroup("acme", directory.Group{ID: "eng:platform", DisplayName: "Platform", Description: "Builds the platform"})
	if err != nil || !g.Created.Equal(t0) {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := e.d.CreateGroup("acme", directory.Group{ID: "eng:platform"}); !errors.Is(err, directory.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	for _, bad := range []directory.Group{{ID: ""}, {ID: "a b"}, {ID: "a/b"}, {ID: "a", DisplayName: "x\n"}, {ID: "a", Description: strings.Repeat("x", directory.MaxNameLen+1)}, {ID: "a", Attributes: map[string]any{"": 1}}} {
		if _, err := e.d.CreateGroup("acme", bad); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("CreateGroup(%+v): %v", bad, err)
		}
	}
	e.clk.Advance(time.Hour)
	g, err = e.d.UpdateGroup("acme", "eng:platform", func(g *directory.Group) error {
		g.DisplayName, g.ID = "Platform team", "other"
		return nil
	})
	if err != nil || g.ID != "eng:platform" || g.DisplayName != "Platform team" || !g.Updated.Equal(t0.Add(time.Hour)) || !g.Created.Equal(t0) {
		t.Fatalf("UpdateGroup: %+v %v", g, err)
	}
	if got, err := e.d.Group("acme", "eng:platform"); err != nil || got.DisplayName != "Platform team" {
		t.Errorf("Group: %+v %v", got, err)
	}
	if _, err := e.d.UpdateGroup("acme", "eng:platform", func(g *directory.Group) error { g.DisplayName = "\x00"; return nil }); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("bad update: %v", err)
	}
	if _, err := e.d.UpdateGroup("acme", "none", func(*directory.Group) error { return nil }); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}
	errFn := errors.New("no")
	if _, err := e.d.UpdateGroup("acme", "eng:platform", func(*directory.Group) error { return errFn }); err != errFn {
		t.Errorf("fn error: %v", err)
	}
	if _, err := e.d.Group("globex", "eng:platform"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("other tenant: %v", err)
	}
	for _, f := range []func() error{
		func() error { _, err := e.d.Group("acme", ""); return err },
		func() error { _, err := e.d.UpdateGroup("acme", "", nil); return err },
		func() error { return e.d.DeleteGroup("acme", "") },
		func() error { _, err := e.d.CreateGroup("", directory.Group{ID: "a"}); return err },
		func() error { _, err := e.d.Group("", "a"); return err },
		func() error { _, err := e.d.UpdateGroup("", "a", nil); return err },
		func() error { return e.d.DeleteGroup("", "a") },
		func() error { _, _, err := e.d.Groups("", directory.Page{}); return err },
		func() error { _, _, err := e.d.Users("", directory.Page{}); return err },
		func() error { _, err := e.d.User("", "a"); return err },
		func() error { _, err := e.d.UserByUsername("", "a"); return err },
		func() error { _, err := e.d.UpdateUser("", "a", nil); return err },
		func() error { return e.d.DeleteUser("", "a") },
	} {
		if err := f(); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("invalid: %v", err)
		}
	}
	if err := e.d.DeleteGroup("acme", "eng:platform"); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteGroup("acme", "eng:platform"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

func TestPages(t *testing.T) {
	e := newEnv(t, nil)
	var want []string
	for i := range 25 {
		id := fmt.Sprintf("u%02d", i)
		want = append(want, id)
		e.user(t, "acme", directory.User{ID: id, Username: id})
		e.group(t, "acme", "g"+id)
	}
	e.user(t, "globex", directory.User{ID: "u00a", Username: "other"})
	var got []string
	after := ""
	pages := 0
	for {
		us, next, err := e.d.Users("acme", directory.Page{After: after, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, u := range us {
			got = append(got, u.ID)
		}
		if next == "" {
			break
		}
		after = next
	}
	if !slices.Equal(got, want) || pages != 3 {
		t.Errorf("paged users %v in %d pages", got, pages)
	}
	// Exactly a page's worth leaves no next page.
	us, next, err := e.d.Users("acme", directory.Page{After: "u14", Limit: 10})
	if err != nil || len(us) != 10 || next != "" {
		t.Errorf("last full page: %d users, next %q, %v", len(us), next, err)
	}
	us, next, err = e.d.Users("acme", directory.Page{})
	if err != nil || len(us) != 25 || next != "" {
		t.Errorf("default page: %d %q %v", len(us), next, err)
	}
	us, _, _ = e.d.Users("acme", directory.Page{Limit: directory.MaxPage + 1})
	if len(us) != 25 {
		t.Errorf("capped page: %d", len(us))
	}
	gs, next, err := e.d.Groups("acme", directory.Page{After: "gu20", Limit: 2})
	if err != nil || len(gs) != 2 || gs[0].ID != "gu21" || next != "gu22" {
		t.Errorf("groups page: %+v %q %v", gs, next, err)
	}
}

// nest builds, in tenant acme:
//
//	all      <- eng, sales
//	eng      <- platform, alice
//	platform <- bob, carol
//	sales    <- carol, dave
func nest(t *testing.T) env {
	e := newEnv(t, nil)
	for _, u := range []string{"alice", "bob", "carol", "dave", "erin"} {
		e.user(t, "acme", directory.User{ID: u, Username: u})
	}
	e.group(t, "acme", "all", "eng", "sales", "platform", "empty")
	e.add(t, "acme", "all", directory.GroupMember("eng"))
	e.add(t, "acme", "all", directory.GroupMember("sales"))
	e.add(t, "acme", "eng", directory.GroupMember("platform"))
	e.add(t, "acme", "eng", directory.UserMember("alice"))
	e.add(t, "acme", "platform", directory.UserMember("bob"))
	e.add(t, "acme", "platform", directory.UserMember("carol"))
	e.add(t, "acme", "sales", directory.UserMember("carol"))
	e.add(t, "acme", "sales", directory.UserMember("dave"))
	return e
}

func TestMembership(t *testing.T) {
	e := nest(t)
	ms, err := e.d.Members("acme", "eng")
	if want := []directory.Member{directory.UserMember("alice"), directory.GroupMember("platform")}; err != nil || !slices.Equal(ms, want) {
		t.Errorf("Members(eng) = %v, %v", ms, err)
	}
	for g, want := range map[string][]string{
		"all":      {"alice", "bob", "carol", "dave"},
		"eng":      {"alice", "bob", "carol"},
		"platform": {"bob", "carol"},
		"sales":    {"carol", "dave"},
		"empty":    nil,
	} {
		if got, err := e.d.UsersIn("acme", g); err != nil || !slices.Equal(got, want) {
			t.Errorf("UsersIn(%s) = %v, %v; want %v", g, got, err, want)
		}
	}
	for _, c := range []struct {
		m          directory.Member
		transitive bool
		want       []string
	}{
		{directory.UserMember("carol"), false, []string{"platform", "sales"}},
		{directory.UserMember("carol"), true, []string{"all", "eng", "platform", "sales"}},
		{directory.UserMember("alice"), true, []string{"all", "eng"}},
		{directory.UserMember("erin"), true, nil},
		{directory.GroupMember("platform"), false, []string{"eng"}},
		{directory.GroupMember("platform"), true, []string{"all", "eng"}},
		{directory.GroupMember("all"), true, nil},
	} {
		if got, err := e.d.GroupsOf("acme", c.m, c.transitive); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("GroupsOf(%s, %v) = %v, %v; want %v", c.m, c.transitive, got, err, c.want)
		}
	}

	// Refusals.
	for _, c := range []struct {
		group string
		m     directory.Member
		want  error
	}{
		{"eng", directory.UserMember("alice"), directory.ErrExists},
		{"eng", directory.UserMember("zed"), directory.ErrNotFound},
		{"eng", directory.GroupMember("none"), directory.ErrNotFound},
		{"none", directory.UserMember("alice"), directory.ErrNotFound},
		{"eng", directory.Member{Kind: "role", ID: "x"}, directory.ErrInvalid},
		{"eng", directory.UserMember("a/b"), directory.ErrInvalid},
		{"a b", directory.UserMember("alice"), directory.ErrInvalid},
		{"eng", directory.GroupMember("eng"), directory.ErrCycle},
		{"platform", directory.GroupMember("all"), directory.ErrCycle},
		{"sales", directory.GroupMember("all"), directory.ErrCycle},
	} {
		if err := e.d.AddMember("acme", c.group, c.m); !errors.Is(err, c.want) {
			t.Errorf("AddMember(%s, %s) = %v, want %v", c.group, c.m, err, c.want)
		}
	}
	// A diamond is not a cycle: platform in sales as well as in eng.
	e.add(t, "acme", "sales", directory.GroupMember("platform"))
	if got, _ := e.d.UsersIn("acme", "sales"); !slices.Equal(got, []string{"bob", "carol", "dave"}) {
		t.Errorf("UsersIn(sales) with a diamond = %v", got)
	}

	// Removing.
	if err := e.d.RemoveMember("acme", "eng", directory.GroupMember("platform")); err != nil {
		t.Fatal(err)
	}
	if err := e.d.RemoveMember("acme", "eng", directory.GroupMember("platform")); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
	if got, _ := e.d.UsersIn("acme", "eng"); !slices.Equal(got, []string{"alice"}) {
		t.Errorf("UsersIn(eng) after removing platform = %v", got)
	}
	if err := e.d.RemoveMember("acme", "eng", directory.UserMember("alice")); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.GroupsOf("acme", directory.UserMember("alice"), true); got != nil {
		t.Errorf("alice's groups after removal = %v", got)
	}
	// Now eng is empty and platform no longer under it: eng can go under
	// platform.
	e.add(t, "acme", "platform", directory.GroupMember("eng"))

	// Deleting a user takes it out of its groups.
	if err := e.d.DeleteUser("acme", "carol"); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.UsersIn("acme", "all"); !slices.Equal(got, []string{"bob", "dave"}) {
		t.Errorf("UsersIn(all) after deleting carol = %v", got)
	}
	// A new user with the deleted one's ID starts with no groups.
	e.user(t, "acme", directory.User{ID: "carol", Username: "carol2"})
	if got, _ := e.d.GroupsOf("acme", directory.UserMember("carol"), true); got != nil {
		t.Errorf("a recreated user's groups = %v", got)
	}

	// Deleting a group unlinks it both ways.
	if err := e.d.DeleteGroup("acme", "sales"); err != nil {
		t.Fatal(err)
	}
	if ms, _ := e.d.Members("acme", "all"); !slices.Equal(ms, []directory.Member{directory.GroupMember("eng")}) {
		t.Errorf("Members(all) after deleting sales = %v", ms)
	}
	if got, _ := e.d.GroupsOf("acme", directory.UserMember("dave"), false); got != nil {
		t.Errorf("dave's groups after deleting sales = %v", got)
	}
	if got, _ := e.d.GroupsOf("acme", directory.GroupMember("platform"), false); got != nil {
		t.Errorf("platform's groups after deleting sales = %v", got)
	}
	e.group(t, "acme", "sales")
	if ms, err := e.d.Members("acme", "sales"); err != nil || ms != nil {
		t.Errorf("a recreated group's members = %v, %v", ms, err)
	}

	// Lookups of what does not exist, and of another tenant.
	for _, f := range []func() error{
		func() error { _, err := e.d.Members("acme", "none"); return err },
		func() error { _, err := e.d.UsersIn("acme", "none"); return err },
		func() error { _, err := e.d.GroupsOf("acme", directory.UserMember("zed"), true); return err },
		func() error { _, err := e.d.GroupsOf("acme", directory.GroupMember("none"), true); return err },
		func() error { _, err := e.d.UsersIn("globex", "all"); return err },
		func() error { return e.d.RemoveMember("globex", "all", directory.GroupMember("eng")) },
	} {
		if err := f(); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("missing: %v", err)
		}
	}
	for _, f := range []func() error{
		func() error { _, err := e.d.Members("acme", ""); return err },
		func() error { _, err := e.d.UsersIn("acme", ""); return err },
		func() error { _, err := e.d.GroupsOf("acme", directory.Member{}, true); return err },
		func() error { return e.d.RemoveMember("acme", "", directory.UserMember("a")) },
		func() error { return e.d.RemoveMember("acme", "all", directory.Member{}) },
		func() error { return e.d.AddMember("", "all", directory.UserMember("a")) },
		func() error { return e.d.RemoveMember("", "all", directory.UserMember("a")) },
		func() error { _, err := e.d.Members("", "all"); return err },
		func() error { _, err := e.d.UsersIn("", "all"); return err },
		func() error { _, err := e.d.GroupsOf("", directory.UserMember("a"), true); return err },
	} {
		if err := f(); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("invalid: %v", err)
		}
	}
}

// TestDepth builds a chain of MaxDepth groups and checks that nothing can
// lengthen it from either end, or by joining two chains in the middle,
// while a group can still join at a depth that fits.
func TestDepth(t *testing.T) {
	e := newEnv(t, nil)
	chain := make([]string, directory.MaxDepth)
	for i := range chain {
		chain[i] = fmt.Sprintf("c%d", i)
		e.group(t, "acme", chain[i])
		if i > 0 {
			e.add(t, "acme", chain[i-1], directory.GroupMember(chain[i]))
		}
	}
	e.group(t, "acme", "top", "bottom", "a1", "a2", "b1", "b2")
	if err := e.d.AddMember("acme", "top", directory.GroupMember("c0")); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("above the chain: %v", err)
	}
	if err := e.d.AddMember("acme", chain[len(chain)-1], directory.GroupMember("bottom")); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("below the chain: %v", err)
	}
	// A side branch that keeps to the depth is fine.
	e.add(t, "acme", chain[len(chain)-2], directory.GroupMember("bottom"))
	e.add(t, "acme", "top", directory.GroupMember("c1"))
	// Two chains of half the depth join into one of exactly MaxDepth, and
	// then nothing more fits above or below.
	half := directory.MaxDepth / 2
	var up, down []string
	for i := range half {
		up = append(up, fmt.Sprintf("u%d", i))
		down = append(down, fmt.Sprintf("d%d", i))
	}
	e.group(t, "acme", append(up, down...)...)
	for i := 1; i < half; i++ {
		e.add(t, "acme", up[i-1], directory.GroupMember(up[i]))
		e.add(t, "acme", down[i-1], directory.GroupMember(down[i]))
	}
	e.add(t, "acme", up[half-1], directory.GroupMember(down[0]))
	e.group(t, "acme", "over")
	if err := e.d.AddMember("acme", down[half-1], directory.GroupMember("over")); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("below the joined chain: %v", err)
	}
	if err := e.d.AddMember("acme", "over", directory.GroupMember(up[0])); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("above the joined chain: %v", err)
	}
	// Users sit at any depth.
	e.user(t, "acme", directory.User{ID: "deep", Username: "deep"})
	e.add(t, "acme", chain[len(chain)-1], directory.UserMember("deep"))
	// The chain, and top above c1.
	if got, _ := e.d.GroupsOf("acme", directory.UserMember("deep"), true); len(got) != directory.MaxDepth+1 || got[len(got)-1] != "top" {
		t.Errorf("deep user's groups = %v", got)
	}
	if got, _ := e.d.UsersIn("acme", "top"); !slices.Equal(got, []string{"deep"}) {
		t.Errorf("UsersIn(top) = %v", got)
	}
}

// TestConcurrentCycle races the two halves of a cycle, a in b and b in a,
// many times over: exactly one of each pair commits.
func TestConcurrentCycle(t *testing.T) {
	e := newEnv(t, nil)
	for i := range 50 {
		a, b := fmt.Sprintf("a%d", i), fmt.Sprintf("b%d", i)
		e.group(t, "acme", a, b)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); errs[0] = e.d.AddMember("acme", a, directory.GroupMember(b)) }()
		go func() { defer wg.Done(); errs[1] = e.d.AddMember("acme", b, directory.GroupMember(a)) }()
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, directory.ErrCycle):
				t.Fatalf("round %d: %v", i, err)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d of the two halves of a cycle committed: %v", i, ok, errs)
		}
	}
}

// TestConcurrentNames races creates and renames for one username and one
// address: exactly one user ends up holding each, and the index agrees
// with the records.
func TestConcurrentNames(t *testing.T) {
	e := newEnv(t, nil)
	const n = 16
	for i := range n {
		e.user(t, "acme", directory.User{ID: fmt.Sprintf("r%d", i), Username: fmt.Sprintf("r%d", i)})
	}
	var wg sync.WaitGroup
	errs := make([]error, 2*n)
	for i := range n {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, errs[i] = e.d.CreateUser("acme", directory.User{Username: "Taken", Email: fmt.Sprintf("c%d@x.com", i)})
		}()
		go func() {
			defer wg.Done()
			_, errs[n+i] = e.d.UpdateUser("acme", fmt.Sprintf("r%d", i), func(u *directory.User) error {
				u.Email = "same@x.com"
				return nil
			})
		}()
	}
	wg.Wait()
	created, renamed := 0, 0
	for i, err := range errs {
		switch {
		case err == nil && i < n:
			created++
		case err == nil:
			renamed++
		case !errors.Is(err, directory.ErrExists):
			t.Fatalf("%d: %v", i, err)
		}
	}
	if created != 1 || renamed != 1 {
		t.Fatalf("%d creates and %d renames won", created, renamed)
	}
	us, _, err := e.d.Users("acme", directory.Page{})
	if err != nil {
		t.Fatal(err)
	}
	holders := map[string]int{}
	for _, u := range us {
		holders[u.Username]++
		if u.Email != "" {
			holders[u.Email]++
			if got, err := e.d.UserByEmail("acme", u.Email); err != nil || got.ID != u.ID {
				t.Errorf("index for %s: %+v %v", u.Email, got, err)
			}
		}
		if got, err := e.d.UserByUsername("acme", u.Username); err != nil || got.ID != u.ID {
			t.Errorf("index for %s: %+v %v", u.Username, got, err)
		}
	}
	if holders["taken"] != 1 || holders["same@x.com"] != 1 {
		t.Errorf("holders %v", holders)
	}
}

// TestIsolation writes the same IDs and names in two tenants and checks
// that no change to one reaches the other.
func TestIsolation(t *testing.T) {
	e := newEnv(t, nil)
	for _, tn := range []string{"acme", "globex"} {
		e.user(t, tn, directory.User{ID: "u1", Username: "same", Email: "same@x.com"})
		e.group(t, tn, "g1", "g2")
		e.add(t, tn, "g1", directory.UserMember("u1"))
		e.add(t, tn, "g2", directory.GroupMember("g1"))
	}
	if err := e.d.SetSchema("globex", directory.KindUser, directory.Schema{}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteUser("acme", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteGroup("acme", "g1"); err != nil {
		t.Fatal(err)
	}
	if got, err := e.d.UsersIn("globex", "g2"); err != nil || !slices.Equal(got, []string{"u1"}) {
		t.Errorf("globex UsersIn(g2) = %v, %v", got, err)
	}
	if u, err := e.d.UserByEmail("globex", "same@x.com"); err != nil || u.ID != "u1" {
		t.Errorf("globex user: %+v %v", u, err)
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "x", Attributes: map[string]any{"a": 1}}); err != nil {
		t.Errorf("acme has no schema: %v", err)
	}
	if _, err := e.d.CreateUser("globex", directory.User{Username: "x", Attributes: map[string]any{"a": 1}}); !errors.Is(err, directory.ErrSchema) {
		t.Errorf("globex's schema: %v", err)
	}
}

func TestOnDisk(t *testing.T) {
	dir := t.TempDir()
	ds, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, ds)
	if err := e.d.SetSchema("acme", directory.KindUser, userSchema); err != nil {
		t.Fatal(err)
	}
	e.user(t, "acme", directory.User{ID: "alice", Username: "alice", Email: "alice@acme.com", Attributes: map[string]any{"dept": "eng", "level": 3}})
	e.group(t, "acme", "eng", "all")
	e.add(t, "acme", "eng", directory.UserMember("alice"))
	e.add(t, "acme", "all", directory.GroupMember("eng"))
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}
	ds, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	e = newEnv(t, ds)
	if u, err := e.d.UserByEmail("acme", "alice@acme.com"); err != nil || u.Attributes["level"] != float64(3) {
		t.Fatalf("%+v %v", u, err)
	}
	if got, err := e.d.GroupsOf("acme", directory.UserMember("alice"), true); err != nil || !slices.Equal(got, []string{"all", "eng"}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := e.d.CreateUser("acme", directory.User{Username: "bob"}); !errors.Is(err, directory.ErrSchema) {
		t.Fatalf("schema after reopening: %v", err)
	}
}

// TestCorruptRows writes rows the package would never write, straight
// into the store, and checks that reads refuse them rather than return
// half a record, and that a nesting deeper than the package allows,
// written around it, stops a walk instead of running away.
func TestCorruptRows(t *testing.T) {
	e := newEnv(t, nil)
	e.group(t, "acme", "g")
	put := func(v string, parts ...string) {
		t.Helper()
		if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
			return tx.Put(storage.SpaceDirectory, []byte(v), parts...)
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"id":"bad","username":"bad","extra":1}`, "u", "bad")
	put(`{"id":"bad2","username":"bad2"} {}`, "u", "bad2")
	put("bad", "n", "bad")
	put(`{"id":"badg"`, "g", "badg")
	put(`{"active":{"attributes":{"x":{"type":"date"}}}}`, "s", directory.KindGroup)
	for name, err := range map[string]error{
		"unknown field": func() error { _, err := e.d.User("acme", "bad"); return err }(),
		"trailing data": func() error { _, err := e.d.User("acme", "bad2"); return err }(),
		"by username":   func() error { _, err := e.d.UserByUsername("acme", "bad"); return err }(),
		"list users":    func() error { _, _, err := e.d.Users("acme", directory.Page{}); return err }(),
		"truncated":     func() error { _, err := e.d.Group("acme", "badg"); return err }(),
		"list groups":   func() error { _, _, err := e.d.Groups("acme", directory.Page{}); return err }(),
		"delete":        e.d.DeleteUser("acme", "bad"),
		"stored schema": func() error { _, err := e.d.CreateGroup("acme", directory.Group{ID: "h"}); return err }(),
		"schema check":  e.d.SetSchema("acme", directory.KindUser, directory.Schema{}),
		"read schema": func() error {
			_, err := e.d.UpdateGroup("acme", "g", func(*directory.Group) error { return nil })
			return err
		}(),
		"update corrupt": func() error {
			_, err := e.d.UpdateUser("acme", "bad", func(*directory.User) error { return nil })
			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := e.d.DeleteSchema("acme", directory.KindGroup); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.CreateGroup("acme", directory.Group{ID: "h"}); err != nil {
		t.Errorf("after deleting the corrupt schema: %v", err)
	}

	// A chain of MaxDepth+3 groups written around the package.
	var chain []string
	for i := range directory.MaxDepth + 3 {
		chain = append(chain, fmt.Sprintf("x%d", i))
	}
	e.group(t, "acme", chain...)
	for i := 1; i < len(chain); i++ {
		put("", "m", chain[i-1], directory.KindGroup, chain[i])
		put("", "o", directory.KindGroup, chain[i], chain[i-1])
	}
	e.group(t, "acme", "new")
	if err := e.d.AddMember("acme", chain[len(chain)-1], directory.GroupMember("new")); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("below an over-deep chain: %v", err)
	}
	if err := e.d.AddMember("acme", "new", directory.GroupMember(chain[0])); !errors.Is(err, directory.ErrTooDeep) {
		t.Errorf("above an over-deep chain: %v", err)
	}
	// Deleting a group in the middle of it unlinks both ways.
	if err := e.d.DeleteGroup("acme", chain[2]); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.GroupsOf("acme", directory.GroupMember(chain[3]), true); got != nil {
		t.Errorf("above x3 after deleting x2: %v", got)
	}
	if ms, _ := e.d.Members("acme", chain[1]); ms != nil {
		t.Errorf("x1's members after deleting x2: %v", ms)
	}
}

// TestHasUser reads users in a caller's transaction, and DeleteUser
// takes the user's password row with it.
func TestHasUser(t *testing.T) {
	e := newEnv(t, nil)
	e.user(t, "acme", directory.User{ID: "alice", Username: "alice"})
	has := func(tn, id string) bool {
		t.Helper()
		var ok bool
		if err := e.ts.View(tenant.In(tn), func(tx *tenant.Tx) (err error) {
			ok, err = directory.HasUser(tx, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !has("acme", "alice") || has("acme", "bob") || has("globex", "alice") {
		t.Error("HasUser")
	}
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte("{}"), directory.PasswordRow, "alice")
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteUser("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordRow, "alice"); err != nil || ok {
			t.Errorf("password row after DeleteUser: %v, %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if has("acme", "alice") {
		t.Error("deleted user still there")
	}
}

// TestUserIn reads a user's record in a caller's transaction, and
// DeleteUser takes the user's password history with it.
func TestUserIn(t *testing.T) {
	e := newEnv(t, nil)
	e.user(t, "acme", directory.User{ID: "alice", Username: "Alice", Email: "Alice@Example.com"})
	in := func(tn, id string) (directory.User, error) {
		t.Helper()
		var (
			u   directory.User
			err error
		)
		if verr := e.ts.View(tenant.In(tn), func(tx *tenant.Tx) error {
			u, err = directory.UserIn(tx, id)
			return nil
		}); verr != nil {
			t.Fatal(verr)
		}
		return u, err
	}
	if u, err := in("acme", "alice"); err != nil || u.Username != "alice" || u.Email != "alice@example.com" {
		t.Errorf("UserIn = %+v, %v", u, err)
	}
	for _, tc := range [][2]string{{"acme", "bob"}, {"globex", "alice"}} {
		if _, err := in(tc[0], tc[1]); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("UserIn(%s, %s): %v", tc[0], tc[1], err)
		}
	}
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"hashes":[]}`), directory.PasswordHistoryRow, "alice")
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeleteUser("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordHistoryRow, "alice"); err != nil || ok {
			t.Errorf("password history after DeleteUser: %v, %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
