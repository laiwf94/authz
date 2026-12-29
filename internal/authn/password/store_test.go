package password_test

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var t0 = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

type env struct {
	ts  *tenant.Store
	d   *directory.Directory
	s   *password.Store
	clk *clock.Fake
}

func newEnv(t testing.TB, m storage.MVCC, o password.Options) env {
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
	if o.Defaults == (password.Params{}) {
		o.Defaults = cheap
	}
	o.Clock = clk
	s, err := password.NewCheapStore(ts, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, tn := range []string{"acme", "globex"} {
		for _, id := range []string{"alice", "bob"} {
			if _, err := d.CreateUser(tn, directory.User{ID: id, Username: id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return env{ts: ts, d: d, s: s, clk: clk}
}

var ctx = context.Background()

func (e env) set(t testing.TB, tn, id, pw string) {
	t.Helper()
	if err := e.s.Set(ctx, tn, id, pw); err != nil {
		t.Fatal(err)
	}
}

func (e env) hash(t testing.TB, tn, id string) password.Hash {
	t.Helper()
	c, err := e.s.Credential(tn, id)
	if err != nil {
		t.Fatal(err)
	}
	h, err := password.Parse(c.Hash, password.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestNewStore(t *testing.T) {
	if _, err := password.NewStore(nil, password.Options{}); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("nil store: %v", err)
	}
	other, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := password.NewStore(other, password.Options{}); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("store without the directory: %v", err)
	}
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := password.NewStore(ts, password.Options{Defaults: cheap}); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("defaults below the floor: %v", err)
	}
	if _, err := password.NewStore(ts, password.Options{Limits: password.Limits{MemoryBytes: 1 << 20, Argon2Time: 16}}); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("defaults beyond the limits: %v", err)
	}
	s, err := password.NewStore(ts, password.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant("acme"); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Params("acme"); err != nil || p != password.DefaultParams {
		t.Errorf("Params = %v, %v", p, err)
	}
	// The real floors hold on a real store.
	if err := s.SetParams("acme", password.Params{Time: 1, MemoryKiB: 19 * 1024, Threads: 1}); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("SetParams below OWASP: %v", err)
	}
	if err := s.SetParams("acme", password.Params{Time: 2, MemoryKiB: 19 * 1024, Threads: 1}); err != nil {
		t.Errorf("SetParams at OWASP: %v", err)
	}
}

func TestSetVerify(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	e.set(t, "acme", "alice", horse)
	c, err := e.s.Credential("acme", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c.Imported || !c.Updated.Equal(t0) || !strings.HasPrefix(c.Hash, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Errorf("credential %+v", c)
	}
	if r, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil || r.Rehashed {
		t.Errorf("Verify = %+v, %v", r, err)
	}
	for _, wrong := range []string{"", horse + " ", strings.ToUpper(horse), horse[:len(horse)-1]} {
		if _, err := e.s.Verify(ctx, "acme", "alice", wrong); !errors.Is(err, password.ErrMismatch) {
			t.Errorf("Verify(%d bytes) = %v", len(wrong), err)
		}
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", strings.Repeat("x", password.MaxLen+1)); !errors.Is(err, password.ErrMismatch) {
		t.Errorf("long password: %v", err)
	}
	// bob has no password; carol is not a user. Both read the same.
	for _, id := range []string{"bob", "carol"} {
		if _, err := e.s.Verify(ctx, "acme", id, horse); !errors.Is(err, password.ErrNoPassword) {
			t.Errorf("Verify(%s) = %v", id, err)
		}
	}
	// Setting again replaces it.
	e.clk.Advance(time.Hour)
	e.set(t, "acme", "alice", "new passphrase")
	if _, err := e.s.Verify(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrMismatch) {
		t.Errorf("old password after a change: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "new passphrase"); err != nil {
		t.Errorf("new password: %v", err)
	}
	if c, _ := e.s.Credential("acme", "alice"); !c.Updated.Equal(t0.Add(time.Hour)) {
		t.Errorf("updated %v", c.Updated)
	}
	// Unicode passwords are bytes as given: composed and decomposed
	// forms are different passwords.
	e.set(t, "acme", "bob", "caf\u00e9 \u2603")
	if _, err := e.s.Verify(ctx, "acme", "bob", "cafe\u0301 \u2603"); !errors.Is(err, password.ErrMismatch) {
		t.Errorf("decomposed form: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "bob", "caf\u00e9 \u2603"); err != nil {
		t.Errorf("Unicode password: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"set bad tenant", e.s.Set(ctx, "Bad Tenant", "alice", horse), password.ErrInvalid},
		{"set bad user", e.s.Set(ctx, "acme", "a/b", horse), password.ErrInvalid},
		{"set empty", e.s.Set(ctx, "acme", "alice", ""), password.ErrInvalid},
		{"set long", e.s.Set(ctx, "acme", "alice", strings.Repeat("x", password.MaxLen+1)), password.ErrInvalid},
		{"set not UTF-8", e.s.Set(ctx, "acme", "alice", "abc\xff"), password.ErrInvalid},
		{"set no user", e.s.Set(ctx, "acme", "carol", horse), password.ErrNotFound},
		{"set no tenant", e.s.Set(ctx, "initech", "alice", horse), tenant.ErrNotFound},
		{"import bad tenant", e.s.Import("", "alice", vectors[0].encoded), password.ErrInvalid},
		{"import bad user", e.s.Import("acme", "", vectors[0].encoded), password.ErrInvalid},
		{"import no user", e.s.Import("acme", "carol", vectors[0].encoded), password.ErrNotFound},
		{"import unsupported", e.s.Import("acme", "alice", "$1$saltsalt$qjXMvbEw8oaL.CzflDugX/"), password.ErrUnsupported},
		{"import malformed", e.s.Import("acme", "alice", "$argon2id$v=19$m=64"), password.ErrInvalid},
		{"import costly", e.s.Import("acme", "alice", "$2a$17$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"), password.ErrTooCostly},
		{"credential bad tenant", second(e.s.Credential("-", "alice")), password.ErrInvalid},
		{"credential bad user", second(e.s.Credential("acme", "a b")), password.ErrInvalid},
		{"credential none", second(e.s.Credential("acme", "alice")), password.ErrNoPassword},
		{"verify bad tenant", second(e.s.Verify(ctx, "", "alice", horse)), password.ErrInvalid},
		{"verify bad user", second(e.s.Verify(ctx, "acme", "", horse)), password.ErrInvalid},
		{"verify no tenant", second(e.s.Verify(ctx, "initech", "alice", horse)), tenant.ErrNotFound},
		{"remove bad tenant", e.s.Remove("", "alice"), password.ErrInvalid},
		{"remove bad user", e.s.Remove("acme", ""), password.ErrInvalid},
		{"params bad tenant", second(e.s.Params("")), password.ErrInvalid},
		{"set params bad tenant", e.s.SetParams("", cheap), password.ErrInvalid},
		{"set params invalid", e.s.SetParams("acme", password.Params{Time: 1, MemoryKiB: 64, Threads: 0}), password.ErrInvalid},
		{"set params beyond limits", e.s.SetParams("acme", password.Params{Time: 1, MemoryKiB: 1 << 20, Threads: 1}), nil},
	} {
		if tc.want == nil {
			if tc.err != nil {
				t.Errorf("%s: %v", tc.name, tc.err)
			}
			continue
		}
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
		}
	}
	lim := newEnv(t, nil, password.Options{Limits: password.Limits{MemoryBytes: 1 << 20, Argon2Time: 4, BcryptCost: 10, ScryptP: 1, PBKDF2Iterations: 1000}})
	if err := lim.s.SetParams("acme", password.Params{Time: 1, MemoryKiB: 2048, Threads: 1}); !errors.Is(err, password.ErrTooCostly) {
		t.Errorf("parameters beyond the limits: %v", err)
	}
	if err := lim.s.SetParams("acme", password.Params{Time: 5, MemoryKiB: 64, Threads: 1}); !errors.Is(err, password.ErrTooCostly) {
		t.Errorf("time beyond the limits: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	e.set(t, "acme", "alice", "acme secret")
	e.set(t, "globex", "alice", "globex secret")
	if _, err := e.s.Verify(ctx, "globex", "alice", "acme secret"); !errors.Is(err, password.ErrMismatch) {
		t.Errorf("acme's password in globex: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "acme secret"); err != nil {
		t.Error(err)
	}
	if err := e.s.SetParams("globex", password.Params{Time: 2, MemoryKiB: 64, Threads: 1}); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.s.Params("acme"); p != cheap {
		t.Errorf("acme's parameters changed with globex's: %v", p)
	}
	if err := e.s.Remove("globex", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "acme secret"); err != nil {
		t.Errorf("removing globex's alice removed acme's: %v", err)
	}
}

// TestRehashImported imports a hash of every supported format and signs
// in with it: the first sign-in replaces it with argon2id at the tenant's
// parameters, and later ones check that.
func TestRehashImported(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			e := newEnv(t, nil, password.Options{})
			if err := e.s.Import("acme", "alice", v.encoded); err != nil {
				t.Fatal(err)
			}
			if c, _ := e.s.Credential("acme", "alice"); !c.Imported || c.Hash != v.encoded {
				t.Errorf("imported credential %+v", c)
			}
			if st, err := e.s.Status("acme", "alice"); err != nil || !st.Imported || st.Current || st.Algorithm != v.alg {
				t.Errorf("imported status %+v %v", st, err)
			}
			if _, err := e.s.Verify(ctx, "acme", "alice", v.password+"!"); !errors.Is(err, password.ErrMismatch) {
				t.Errorf("wrong password: %v", err)
			}
			if c, _ := e.s.Credential("acme", "alice"); c.Hash != v.encoded {
				t.Error("a failed sign-in replaced the hash")
			}
			e.clk.Advance(time.Minute)
			r, err := e.s.Verify(ctx, "acme", "alice", v.password)
			if err != nil || !r.Rehashed {
				t.Fatalf("Verify = %+v, %v", r, err)
			}
			c, err := e.s.Credential("acme", "alice")
			if err != nil {
				t.Fatal(err)
			}
			if c.Imported || !c.Updated.Equal(t0.Add(time.Minute)) {
				t.Errorf("rehashed credential %+v", c)
			}
			if h := e.hash(t, "acme", "alice"); !h.Current(cheap) {
				t.Errorf("rehashed to %s %s", h.Algorithm, h.Argon2)
			}
			if st, err := e.s.Status("acme", "alice"); err != nil || st.Imported || !st.Current ||
				st.Algorithm != password.Argon2id || !st.Updated.Equal(t0.Add(time.Minute)) {
				t.Errorf("rehashed status %+v %v", st, err)
			}
			if r, err := e.s.Verify(ctx, "acme", "alice", v.password); err != nil || r.Rehashed {
				t.Errorf("second Verify = %+v, %v", r, err)
			}
		})
	}
}

func TestRehashOnNewParams(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	e.set(t, "acme", "alice", horse)
	next := password.Params{Time: 2, MemoryKiB: 128, Threads: 2}
	if err := e.s.SetParams("acme", next); err != nil {
		t.Fatal(err)
	}
	if p, err := e.s.Params("acme"); err != nil || p != next {
		t.Fatalf("Params = %v, %v", p, err)
	}
	if h := e.hash(t, "acme", "alice"); h.Argon2 != cheap {
		t.Errorf("SetParams rewrote a hash: %s", h.Argon2)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "wrong"); !errors.Is(err, password.ErrMismatch) {
		t.Errorf("wrong password: %v", err)
	}
	if r, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil || !r.Rehashed {
		t.Errorf("Verify = %+v, %v", r, err)
	}
	if h := e.hash(t, "acme", "alice"); !h.Current(next) {
		t.Errorf("rehashed to %s", h.Argon2)
	}
	// New passwords take the tenant's parameters.
	e.set(t, "acme", "bob", horse)
	if h := e.hash(t, "acme", "bob"); !h.Current(next) {
		t.Errorf("new password hashed with %s", h.Argon2)
	}
	// Back to the defaults, and the next sign-in follows.
	if err := e.s.SetParams("acme", password.Params{}); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.s.Params("acme"); p != cheap {
		t.Errorf("Params after reset = %v", p)
	}
	if r, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil || !r.Rehashed {
		t.Errorf("Verify after reset = %+v, %v", r, err)
	}
	if h := e.hash(t, "acme", "alice"); !h.Current(cheap) {
		t.Errorf("rehashed to %s", h.Argon2)
	}
}

// TestRehashLosesToChange changes the password between a sign-in's check
// and its rehash: the change stands.
func TestRehashLosesToChange(t *testing.T) {
	for _, change := range []string{"set", "remove"} {
		t.Run(change, func(t *testing.T) {
			e := newEnv(t, nil, password.Options{})
			if err := e.s.Import("acme", "alice", vectors[2].encoded); err != nil {
				t.Fatal(err)
			}
			password.SetBeforeRehash(e.s, func() {
				var err error
				if change == "set" {
					err = e.s.Set(ctx, "acme", "alice", "changed meanwhile")
				} else {
					err = e.s.Remove("acme", "alice")
				}
				if err != nil {
					t.Error(err)
				}
			})
			r, err := e.s.Verify(ctx, "acme", "alice", vectors[2].password)
			if err != nil || r.Rehashed {
				t.Fatalf("Verify = %+v, %v", r, err)
			}
			password.SetBeforeRehash(e.s, nil)
			if change == "remove" {
				if _, err := e.s.Credential("acme", "alice"); !errors.Is(err, password.ErrNoPassword) {
					t.Errorf("rehash brought back a removed password: %v", err)
				}
				return
			}
			if _, err := e.s.Verify(ctx, "acme", "alice", "changed meanwhile"); err != nil {
				t.Errorf("the change was overwritten: %v", err)
			}
		})
	}
}

func TestRemoveAndDeleteUser(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	e.set(t, "acme", "alice", horse)
	if err := e.s.Remove("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Remove("acme", "alice"); err != nil {
		t.Errorf("removing again: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("after Remove: %v", err)
	}
	// Deleting the user deletes the password: a new user with the same
	// ID does not inherit it.
	e.set(t, "acme", "bob", horse)
	if err := e.d.DeleteUser("acme", "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Verify(ctx, "acme", "bob", horse); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("after DeleteUser: %v", err)
	}
	if _, err := e.d.CreateUser("acme", directory.User{ID: "bob", Username: "bob2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Credential("acme", "bob"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("recreated user inherited a password: %v", err)
	}
}

func TestCorruptRows(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	put := func(tn string, v string, parts ...string) {
		t.Helper()
		if _, err := e.ts.Update(tenant.In(tn), func(tx *tenant.Tx) error {
			return tx.Put(storage.SpaceDirectory, []byte(v), parts...)
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("acme", `{"hash":"x","extra":1}`, directory.PasswordRow, "alice")
	if _, err := e.s.Verify(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("unknown member: %v", err)
	}
	put("acme", `{"hash":"x"} {}`, directory.PasswordRow, "alice")
	if _, err := e.s.Credential("acme", "alice"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("trailing data: %v", err)
	}
	put("acme", `{"hash":"$2a$05$short"}`, directory.PasswordRow, "alice")
	if _, err := e.s.Verify(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("malformed stored hash: %v", err)
	}
	put("acme", `{"hash":"$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"}`, directory.PasswordRow, "alice")
	put("acme", `{"time":"x"}`, directory.PasswordParamsRow)
	if _, err := e.s.Params("acme"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("corrupt parameters: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "U*U"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("Verify with corrupt parameters: %v", err)
	}
	if err := e.s.Set(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("Set with corrupt parameters: %v", err)
	}
	// Corrupt parameters in a rehash's way: the match stands, the rehash
	// fails and says so.
	put("acme", `{"time":1,"memory_kib":64,"threads":0}`, directory.PasswordParamsRow)
	if _, err := e.s.Verify(ctx, "acme", "alice", "U*U"); !errors.Is(err, password.ErrRehash) || errors.Is(err, password.ErrMismatch) {
		t.Errorf("rehash with unusable parameters: %v", err)
	}
}

// TestStatus: Status says how a password is stored and whether it is
// current, follows the tenant's parameters, and refuses what Credential
// refuses.
func TestStatus(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	if _, err := e.s.Status("acme", "alice"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("no password: %v", err)
	}
	if _, err := e.s.Status("acme", ""); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("empty ID: %v", err)
	}
	if _, err := e.s.Status("no such", "alice"); err == nil {
		t.Error("malformed tenant")
	}
	e.set(t, "acme", "alice", horse)
	st, err := e.s.Status("acme", "alice")
	if err != nil || st.Algorithm != password.Argon2id || st.Imported || !st.Current || !st.Updated.Equal(t0) {
		t.Fatalf("set: %+v %v", st, err)
	}
	// New parameters make the stored hash outdated, not the user's.
	if err := e.s.SetParams("acme", password.Params{Time: cheap.Time + 1, MemoryKiB: cheap.MemoryKiB, Threads: 1}); err != nil {
		t.Fatal(err)
	}
	if st, err := e.s.Status("acme", "alice"); err != nil || st.Current {
		t.Errorf("after new parameters: %+v %v", st, err)
	}
	if st, err := e.s.Status("globex", "alice"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("other tenant: %+v %v", st, err)
	}
	if err := e.s.Import("acme", "bob", "pbkdf2_sha256$1000$c2FsdA$ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U="); err != nil {
		t.Fatal(err)
	}
	if st, err := e.s.Status("acme", "bob"); err != nil || st.Algorithm != password.PBKDF2 || st.Digest != "sha256" || !st.Imported {
		t.Errorf("imported PBKDF2: %+v %v", st, err)
	}
	put := func(v string, parts ...string) {
		t.Helper()
		if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
			return tx.Put(storage.SpaceDirectory, []byte(v), parts...)
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(`{"hash":"$2a$05$short"}`, directory.PasswordRow, "alice")
	if _, err := e.s.Status("acme", "alice"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("malformed stored hash: %v", err)
	}
	put(`{"time":"x"}`, directory.PasswordParamsRow)
	if _, err := e.s.Status("acme", "bob"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("corrupt parameters: %v", err)
	}
}

func TestContext(t *testing.T) {
	e := newEnv(t, nil, password.Options{MaxConcurrent: 1})
	e.set(t, "acme", "alice", horse)
	if err := e.s.Import("acme", "bob", vectors[2].encoded); err != nil {
		t.Fatal(err)
	}
	release := password.HoldSlots(e.s)
	c, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	for name, err := range map[string]error{
		"set":           e.s.Set(c, "acme", "alice", horse),
		"verify":        second(e.s.Verify(c, "acme", "alice", horse)),
		"verify none":   second(e.s.Verify(c, "acme", "carol", horse)),
		"verify bcrypt": second(e.s.Verify(c, "acme", "bob", vectors[2].password)),
	} {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s with every slot taken: %v", name, err)
		}
	}
	release()
	// A check that matched but cannot get a slot to rehash says so, and
	// is not a mismatch.
	release = password.HoldSlots(e.s)
	go func() {
		time.Sleep(10 * time.Millisecond)
		release()
	}()
	if _, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil {
		t.Errorf("Verify waiting for a slot: %v", err)
	}
}

// TestConcurrentLimit holds hashing to MaxConcurrent at a time.
func TestConcurrentLimit(t *testing.T) {
	e := newEnv(t, nil, password.Options{MaxConcurrent: 2})
	e.set(t, "acme", "alice", horse)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

type flakyReader struct{ fail bool }

func (r *flakyReader) Read(p []byte) (int, error) {
	if r.fail {
		return 0, errors.New("no entropy")
	}
	return rand.Read(p)
}

func TestRandomFailure(t *testing.T) {
	r := &flakyReader{}
	e := newEnv(t, nil, password.Options{Random: r})
	if err := e.s.Import("acme", "alice", vectors[2].encoded); err != nil {
		t.Fatal(err)
	}
	r.fail = true
	if err := e.s.Set(ctx, "acme", "bob", horse); err == nil {
		t.Error("Set without entropy succeeded")
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", vectors[2].password); !errors.Is(err, password.ErrRehash) || errors.Is(err, password.ErrMismatch) {
		t.Errorf("rehash without entropy: %v", err)
	}
	if c, _ := e.s.Credential("acme", "alice"); c.Hash != vectors[2].encoded {
		t.Error("a failed rehash changed the hash")
	}
}

func TestDiskReopen(t *testing.T) {
	dir := t.TempDir()
	open := func() *diskstore.Store {
		ds, err := diskstore.Open(dir, diskstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return ds
	}
	ds := open()
	e := newEnv(t, ds, password.Options{})
	if err := e.s.Import("acme", "alice", vectors[7].encoded); err != nil {
		t.Fatal(err)
	}
	e.set(t, "acme", "bob", horse)
	if err := e.s.SetParams("acme", password.Params{Time: 2, MemoryKiB: 64, Threads: 1}); err != nil {
		t.Fatal(err)
	}
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}
	ds = open()
	defer ds.Close()
	ts, err := tenant.New(ds, tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := password.NewCheapStore(ts, password.Options{Defaults: cheap})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Verify(ctx, "acme", "alice", vectors[7].password); err != nil || !r.Rehashed {
		t.Errorf("imported after reopen: %+v, %v", r, err)
	}
	if r, err := s.Verify(ctx, "acme", "bob", horse); err != nil || !r.Rehashed {
		t.Errorf("set after reopen, new parameters: %+v, %v", r, err)
	}
}

func TestBcryptImportedThroughStore(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	enc, err := bcrypt.GenerateFromPassword([]byte(horse), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Import("acme", "alice", string(enc)); err != nil {
		t.Fatal(err)
	}
	if r, err := e.s.Verify(ctx, "acme", "alice", horse); err != nil || !r.Rehashed {
		t.Fatalf("Verify = %+v, %v", r, err)
	}
	if h := e.hash(t, "acme", "alice"); h.Algorithm != password.Argon2id {
		t.Errorf("rehashed to %s", h.Algorithm)
	}
}

// TestDecoy: a decoy check takes a hashing slot like a real one, checks
// nothing, and refuses a tenant it can't read.
func TestDecoy(t *testing.T) {
	e := newEnv(t, nil, password.Options{MaxConcurrent: 1})
	if err := e.s.Decoy(ctx, "acme", horse); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Decoy(ctx, "acme", strings.Repeat("x", password.MaxLen+1)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Decoy(ctx, "", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("no tenant: %v", err)
	}
	if err := e.s.Decoy(ctx, "initech", horse); err == nil {
		t.Error("a tenant that does not exist")
	}
	release := password.HoldSlots(e.s)
	defer release()
	c, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := e.s.Decoy(c, "acme", horse); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("decoy with every slot taken: %v", err)
	}
}
