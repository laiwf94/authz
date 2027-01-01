package password_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// leaked is a breach source holding the passwords it was given, or
// failing every lookup with err.
type leaked struct {
	hashes map[string]int64
	err    error
}

func newLeaked(passwords ...string) *leaked {
	l := &leaked{hashes: map[string]int64{}}
	for _, p := range passwords {
		pre, suf := breach.Hash(p)
		l.hashes[pre+suf] += 3
	}
	return l
}

func (l *leaked) Lookup(_ context.Context, prefix, suffix string) (int64, error) {
	if l.err != nil {
		return 0, l.err
	}
	return l.hashes[prefix+suffix], nil
}

func checker(t *testing.T, src breach.Source, failClosed bool) *breach.Checker {
	t.Helper()
	c, err := breach.New(breach.Options{Source: src, FailClosed: failClosed})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// reason is the PolicyError reason of err, or "".
func reason(err error) string {
	var pe *password.PolicyError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return ""
}

func TestPolicyValidate(t *testing.T) {
	for _, tc := range []struct {
		p  password.Policy
		ok bool
	}{
		{password.Policy{}, true},
		{password.Policy{MinLength: 15, MaxLength: 64, History: 24}, true},
		{password.Policy{MinLength: 1}, true},
		{password.Policy{MinLength: password.MaxMaxLength, MaxLength: password.MaxMaxLength}, true},
		{password.Policy{MinLength: -1}, false},
		{password.Policy{MinLength: password.MaxMaxLength + 1}, false},
		{password.Policy{MaxLength: password.MinMaxLength - 1}, false},
		{password.Policy{MaxLength: password.MaxMaxLength + 1}, false},
		{password.Policy{MinLength: 200}, false}, // above the default maximum
		{password.Policy{MinLength: 100, MaxLength: 99}, false},
		{password.Policy{History: -1}, false},
		{password.Policy{History: password.MaxHistory + 1}, false},
	} {
		err := tc.p.Validate()
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, password.ErrInvalid)) {
			t.Errorf("%+v: Validate = %v, want ok %v", tc.p, err, tc.ok)
		}
	}
	if r := (password.Policy{History: 3}).Resolved(); r != (password.Policy{MinLength: password.DefaultMinLength,
		MaxLength: password.DefaultMaxLength, History: 3}) {
		t.Errorf("Resolved = %+v", r)
	}
	if password.MaxMaxLength*4 > password.MaxLen {
		t.Errorf("MaxMaxLength %d code points may not fit in MaxLen %d bytes", password.MaxMaxLength, password.MaxLen)
	}
}

func TestNewStoreRefusesBadPolicy(t *testing.T) {
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err == nil {
		_, err = password.NewStore(ts, password.Options{Policy: password.Policy{History: 99}})
	}
	if !errors.Is(err, password.ErrInvalid) {
		t.Fatalf("NewStore with history 99: %v", err)
	}
}

func TestTenantPolicy(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{MinLength: 12, History: 2}})
	def := password.Policy{MinLength: 12, MaxLength: password.DefaultMaxLength, History: 2}
	if tp, err := e.s.Policy("acme"); err != nil || tp.Own || tp.Policy != def {
		t.Fatalf("default policy = %+v, %v", tp, err)
	}
	own := password.Policy{MinLength: 15, MaxLength: 64}
	if err := e.s.SetPolicy("acme", own); err != nil {
		t.Fatal(err)
	}
	if tp, err := e.s.Policy("acme"); err != nil || !tp.Own || tp.Policy != own {
		t.Fatalf("own policy = %+v, %v", tp, err)
	}
	// Another tenant keeps the default.
	if tp, _ := e.s.Policy("globex"); tp.Own || tp.Policy != def {
		t.Fatalf("globex policy = %+v", tp)
	}
	// Unset lengths are stored resolved; history 0 is off, not the
	// default's 2.
	if err := e.s.SetPolicy("acme", password.Policy{History: 0, MinLength: 9}); err != nil {
		t.Fatal(err)
	}
	if tp, _ := e.s.Policy("acme"); tp.Policy != (password.Policy{MinLength: 9, MaxLength: password.DefaultMaxLength}) {
		t.Fatalf("policy = %+v", tp)
	}
	if err := e.s.SetPolicy("acme", password.Policy{}); err != nil {
		t.Fatal(err)
	}
	if tp, _ := e.s.Policy("acme"); tp.Own || tp.Policy != def {
		t.Fatalf("after reset = %+v", tp)
	}
	for name, err := range map[string]error{
		"bad policy":        e.s.SetPolicy("acme", password.Policy{MaxLength: 10}),
		"bad tenant set":    e.s.SetPolicy("Bad Tenant", own),
		"no tenant set":     e.s.SetPolicy("initech", own),
		"bad tenant policy": func() error { _, err := e.s.Policy("Bad Tenant"); return err }(),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A stored policy that does not decode is an error, not the default.
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"min_length":"x"}`), directory.PasswordPolicyRow)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Policy("acme"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("corrupt policy: %v", err)
	}
	if _, err := e.s.Change(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("Change under a corrupt policy: %v", err)
	}
}

func TestChangeLength(t *testing.T) {
	e := newEnv(t, nil, password.Options{})
	if err := e.s.SetPolicy("acme", password.Policy{MinLength: 8, MaxLength: 64}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, pw, want string
	}{
		{"seven", "abcdefg", password.ReasonTooShort},
		{"eight", "abcdefgh", ""},
		// Code points, not bytes: seven two-byte letters are too short,
		// eight are enough.
		{"seven accented", strings.Repeat("é", 7), password.ReasonTooShort},
		{"eight accented", strings.Repeat("é", 8), ""},
		{"spaces count", "a b c d ", ""},
		{"64", strings.Repeat("x", 64), ""},
		{"65", strings.Repeat("y", 65), password.ReasonTooLong},
		{"65 emoji", strings.Repeat("🔑", 65), password.ReasonTooLong},
		{"beyond MaxLen", strings.Repeat("z", password.MaxLen+1), password.ReasonTooLong},
	} {
		_, err := e.s.Change(ctx, "acme", "alice", tc.pw)
		if got := reason(err); got != tc.want || (tc.want == "" && err != nil) {
			t.Errorf("%s: Change = %v (reason %q), want %q", tc.name, err, got, tc.want)
		}
		if tc.want != "" && !errors.Is(err, password.ErrPolicy) {
			t.Errorf("%s: %v is not ErrPolicy", tc.name, err)
		}
	}
	if ok, _ := e.hash(t, "acme", "alice").Matches(strings.Repeat("x", 64)); !ok {
		t.Error("the last accepted password is not the one stored")
	}
	// The default policy of another tenant is 8 to 128.
	if _, err := e.s.Change(ctx, "globex", "alice", strings.Repeat("x", 128)); err != nil {
		t.Errorf("128 under the default: %v", err)
	}
	if _, err := e.s.Change(ctx, "globex", "alice", strings.Repeat("x", 129)); reason(err) != password.ReasonTooLong {
		t.Errorf("129 under the default: %v", err)
	}
}

func TestChangeRefusesUserNames(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{MinLength: 4}})
	if _, err := e.d.CreateUser("acme", directory.User{ID: "carol", Username: "carol.smith", Email: "Carol.Jones@example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"carol.smith", "CAROL.SMITH", "carol.jones@example.com", "Carol.Jones@Example.COM", "carol.jones"} {
		if _, err := e.s.Change(ctx, "acme", "carol", pw); reason(err) != password.ReasonMatchesUser {
			t.Errorf("%q: %v", pw, err)
		} else if strings.Contains(err.Error(), pw) {
			t.Errorf("refusal %q holds the password", err)
		}
	}
	for _, pw := range []string{"carol.smith!", "example.com", "carol"} {
		if _, err := e.s.Change(ctx, "acme", "carol", pw); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
	// A user without an email address is held to its username only.
	if _, err := e.s.Change(ctx, "acme", "bob", "Bob1"); err != nil {
		t.Errorf("bob: %v", err)
	}
	if _, err := e.s.Change(ctx, "acme", "bob", "BOB"); reason(err) != password.ReasonTooShort {
		t.Errorf("BOB: %v", err)
	}
	if _, err := e.s.Change(ctx, "acme", "bob", "BoB "); err != nil {
		t.Errorf("BoB with a space: %v", err)
	}
	if _, err := e.s.Change(ctx, "acme", "bob", "bOb"); reason(err) != password.ReasonTooShort {
		t.Errorf("bOb: %v", err)
	}
	if err := e.s.SetPolicy("acme", password.Policy{MinLength: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Change(ctx, "acme", "bob", "bOb"); reason(err) != password.ReasonMatchesUser {
		t.Errorf("bOb at length 3: %v", err)
	}
}

func TestChangeBreached(t *testing.T) {
	src := newLeaked("password123", "Summer2026!")
	e := newEnv(t, nil, password.Options{Breach: checker(t, src, false)})
	for _, pw := range []string{"password123", "Summer2026!"} {
		ch, err := e.s.Change(ctx, "acme", "alice", pw)
		if reason(err) != password.ReasonBreached || !ch.Breach.Checked || ch.Breach.Count != 3 {
			t.Errorf("%q: %+v, %v", pw, ch, err)
		}
	}
	if _, err := e.s.Credential("acme", "alice"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("a refused password was stored: %v", err)
	}
	ch, err := e.s.Change(ctx, "acme", "alice", horse)
	if err != nil || !ch.Breach.Checked || ch.Breach.Count != 0 || ch.Breach.Err != nil {
		t.Fatalf("clean password: %+v, %v", ch, err)
	}
	// The source failing: allowed, and said so.
	src.err = errors.New("range file missing")
	ch, err = e.s.Change(ctx, "acme", "alice", "another fine passphrase")
	if err != nil || ch.Breach.Checked || !errors.Is(ch.Breach.Err, breach.ErrUnavailable) {
		t.Fatalf("failing open: %+v, %v", ch, err)
	}
	if ok, _ := e.hash(t, "acme", "alice").Matches("another fine passphrase"); !ok {
		t.Error("the password allowed unchecked was not stored")
	}
	// Failing closed: refused with ErrUnavailable, which is not a policy
	// refusal.
	closed := newEnv(t, nil, password.Options{Breach: checker(t, src, true)})
	_, err = closed.s.Change(ctx, "acme", "alice", horse)
	if !errors.Is(err, breach.ErrUnavailable) || errors.Is(err, password.ErrPolicy) {
		t.Fatalf("failing closed: %v", err)
	}
	if _, err := closed.s.Credential("acme", "alice"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("stored while the check was down: %v", err)
	}
	// Length is checked before the source is asked.
	src.err = nil
	if ch, err := e.s.Change(ctx, "acme", "alice", "pass"); reason(err) != password.ReasonTooShort || ch.Breach.Checked {
		t.Errorf("short and leaked: %+v, %v", ch, err)
	}
}

func historyRow(t *testing.T, e env, tn, id string) (string, bool) {
	t.Helper()
	var (
		b  []byte
		ok bool
	)
	if err := e.ts.View(tenant.In(tn), func(tx *tenant.Tx) error {
		var err error
		b, ok, err = tx.Get(storage.SpaceDirectory, directory.PasswordHistoryRow, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return string(b), ok
}

func TestChangeHistory(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{History: 3}})
	change := func(pw string) error {
		_, err := e.s.Change(ctx, "acme", "alice", pw)
		return err
	}
	for _, pw := range []string{"first passphrase", "second passphrase", "third passphrase"} {
		if err := change(pw); err != nil {
			t.Fatalf("%q: %v", pw, err)
		}
	}
	// The current one and the two before it are refused.
	for _, pw := range []string{"third passphrase", "second passphrase", "first passphrase"} {
		if err := change(pw); reason(err) != password.ReasonReused {
			t.Errorf("%q: %v", pw, err)
		}
	}
	if err := change("fourth passphrase"); err != nil {
		t.Fatal(err)
	}
	// "first" is now four back, beyond a history of three.
	if err := change("first passphrase"); err != nil {
		t.Errorf("four back: %v", err)
	}
	row, _ := historyRow(t, e, "acme", "alice")
	if strings.Count(row, "$argon2id$") != 2 {
		t.Errorf("history row keeps %d hashes, want 2 besides the current one: %s", strings.Count(row, "$argon2id$"), row)
	}
	if strings.Contains(row, "passphrase") {
		t.Error("history row holds a password")
	}
	// A tenant's history is its own: globex remembers nothing beyond the
	// default's three, and alice there has her own.
	if _, err := e.s.Change(ctx, "globex", "alice", "fourth passphrase"); err != nil {
		t.Errorf("globex: %v", err)
	}

	// History 1 refuses only the current password, and keeps no row.
	if err := e.s.SetPolicy("acme", password.Policy{History: 1}); err != nil {
		t.Fatal(err)
	}
	if err := change("first passphrase"); reason(err) != password.ReasonReused {
		t.Errorf("current under history 1: %v", err)
	}
	if err := change("fourth passphrase"); err != nil {
		t.Errorf("previous under history 1: %v", err)
	}
	if _, ok := historyRow(t, e, "acme", "alice"); ok {
		t.Error("history 1 kept a history row")
	}
	// History 0 refuses nothing.
	if err := e.s.SetPolicy("acme", password.Policy{MinLength: 8}); err != nil {
		t.Fatal(err)
	}
	if err := change("fourth passphrase"); err != nil {
		t.Errorf("current under history 0: %v", err)
	}
}

func TestHistoryCountsImportsSetsAndRemovals(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{History: 5}})
	bc, err := bcrypt.GenerateFromPassword([]byte("imported passphrase"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Import("acme", "alice", string(bc)); err != nil {
		t.Fatal(err)
	}
	e.set(t, "acme", "alice", "seeded passphrase")
	if err := e.s.Remove("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Remove("acme", "alice"); err != nil {
		t.Fatal(err) // nothing to remove, nothing retired
	}
	for _, pw := range []string{"imported passphrase", "seeded passphrase"} {
		if _, err := e.s.Change(ctx, "acme", "alice", pw); reason(err) != password.ReasonReused {
			t.Errorf("%q: %v", pw, err)
		}
	}
	row, _ := historyRow(t, e, "acme", "alice")
	// Each hash is a JSON string: count where they start, since a bcrypt
	// salt can itself begin with "2" (#311).
	if strings.Count(row, `"$2`) != 1 || strings.Count(row, `"$argon2id$`) != 1 {
		t.Errorf("history row: %s", row)
	}
	// A rehash at sign-in replaces the hash, not the password: nothing
	// is retired.
	if err := e.s.Import("acme", "bob", string(bc)); err != nil {
		t.Fatal(err)
	}
	if res, err := e.s.Verify(ctx, "acme", "bob", "imported passphrase"); err != nil || !res.Rehashed {
		t.Fatalf("Verify = %+v, %v", res, err)
	}
	if _, ok := historyRow(t, e, "acme", "bob"); ok {
		t.Error("a rehash retired a hash")
	}
	// Deleting the user deletes its history.
	if err := e.d.DeleteUser("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := historyRow(t, e, "acme", "alice"); ok {
		t.Error("history outlived its user")
	}
	// A password row that does not decode is still removed.
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{`), directory.PasswordRow, "bob")
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Remove("acme", "bob"); err != nil {
		t.Errorf("removing a corrupt password: %v", err)
	}
	if _, err := e.s.Credential("acme", "bob"); !errors.Is(err, password.ErrNoPassword) {
		t.Errorf("after removing a corrupt password: %v", err)
	}
}

func TestChangeErrors(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{History: 2}})
	for name, tc := range map[string]struct {
		tn, id, pw string
		want       error
	}{
		"bad tenant": {"Bad Tenant", "alice", horse, password.ErrInvalid},
		"no tenant":  {"initech", "alice", horse, tenant.ErrNotFound},
		"bad user":   {"acme", "a/b", horse, password.ErrInvalid},
		"no user":    {"acme", "carol", horse, password.ErrNotFound},
		"empty":      {"acme", "alice", "", password.ErrInvalid},
		"not UTF-8":  {"acme", "alice", "abcdefgh\xff", password.ErrInvalid},
	} {
		if _, err := e.s.Change(ctx, tc.tn, tc.id, tc.pw); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// A stored hash in the history that does not parse is an error, not
	// a pass.
	e.set(t, "acme", "alice", "first passphrase")
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"hash":"$unknown$x","updated":"2026-12-27T09:00:00Z"}`), directory.PasswordRow, "alice")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Change(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrUnsupported) {
		t.Errorf("unparsable current hash: %v", err)
	}
	// A history row that does not decode is an error.
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"hashes":1}`), directory.PasswordHistoryRow, "alice")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Change(ctx, "acme", "alice", horse); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("corrupt history: %v", err)
	}
	bc, err := bcrypt.GenerateFromPassword([]byte(horse), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Import("acme", "alice", string(bc)); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("Import over a corrupt history: %v", err)
	}
	// Waiting for a hashing slot ends with the context.
	e.set(t, "acme", "bob", "first passphrase")
	release := password.HoldSlots(e.s)
	defer release()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.s.Change(cctx, "acme", "bob", horse); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while checking history: %v", err)
	}
	if err := e.s.SetPolicy("acme", password.Policy{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Change(cctx, "acme", "bob", horse); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while hashing: %v", err)
	}
}

// ChangeWith runs its function in the commit that stores the password:
// an error from it stores nothing, and a refused password never calls it.
func TestChangeWith(t *testing.T) {
	e := newEnv(t, nil, password.Options{Policy: password.Policy{History: 2}})
	e.set(t, "acme", "alice", "first passphrase")
	calls := 0
	marker := func(tx *tenant.Tx) error {
		calls++
		return tx.Put(storage.SpaceDirectory, []byte("done"), "test-marker", "alice")
	}
	if _, err := e.s.ChangeWith(ctx, "acme", "alice", "short", marker); reason(err) != password.ReasonTooShort || calls != 0 {
		t.Fatalf("refused password: %v, %d calls", err, calls)
	}
	if _, err := e.s.ChangeWith(ctx, "acme", "alice", "first passphrase", marker); reason(err) != password.ReasonReused || calls != 0 {
		t.Fatalf("reused password: %v, %d calls", err, calls)
	}
	boom := errors.New("link used up elsewhere")
	if _, err := e.s.ChangeWith(ctx, "acme", "alice", "second passphrase", func(*tenant.Tx) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("failing function: %v", err)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "first passphrase"); err != nil {
		t.Fatalf("the old password after a failed commit: %v", err)
	}
	if _, err := e.s.ChangeWith(ctx, "acme", "alice", "second passphrase", marker); err != nil || calls == 0 {
		t.Fatalf("change: %v, %d calls", err, calls)
	}
	if _, err := e.s.Verify(ctx, "acme", "alice", "second passphrase"); err != nil {
		t.Fatalf("the new password: %v", err)
	}
	var v []byte
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		var err error
		v, _, err = tx.Get(storage.SpaceDirectory, "test-marker", "alice")
		return err
	}); err != nil || string(v) != "done" {
		t.Fatalf("marker %q %v", v, err)
	}
	// The old password went to the history with it.
	if _, err := e.s.Change(ctx, "acme", "alice", "first passphrase"); reason(err) != password.ReasonReused {
		t.Fatalf("history: %v", err)
	}
	if _, err := e.s.ChangeWith(ctx, "acme", "nobody", "third passphrase", marker); !errors.Is(err, password.ErrNotFound) {
		t.Fatalf("no user: %v", err)
	}
}
