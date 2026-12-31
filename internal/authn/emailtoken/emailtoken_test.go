package emailtoken_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var t0 = time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

type env struct {
	ts  *tenant.Store
	d   *directory.Directory
	s   *emailtoken.Store
	kr  *seal.Keyring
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
	kr, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	s, err := emailtoken.New(ts, kr, d, emailtoken.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return env{ts: ts, d: d, s: s, kr: kr, clk: clk}
}

func (e env) user(t testing.TB, tn, name, email string) directory.User {
	t.Helper()
	u, err := e.d.CreateUser(tn, directory.User{Username: name, Email: email})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e env) issue(t testing.TB, tn, id, purpose, email string) emailtoken.Link {
	t.Helper()
	l, err := e.s.Issue(tn, id, purpose, email)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestNew(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := emailtoken.New(nil, e.kr, e.d, emailtoken.Options{}); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("nil store: %v", err)
	}
	if _, err := emailtoken.New(e.ts, nil, e.d, emailtoken.Options{}); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("nil keys: %v", err)
	}
	if _, err := emailtoken.New(e.ts, e.kr, nil, emailtoken.Options{}); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("nil directory: %v", err)
	}
	// The default random source works.
	s, err := emailtoken.New(e.ts, e.kr, e.d, emailtoken.Options{})
	if err != nil {
		t.Fatal(err)
	}
	u := e.user(t, "acme", "alice", "alice@example.com")
	if _, err := s.Issue("acme", u.ID, emailtoken.Verify, ""); err != nil {
		t.Fatal(err)
	}
}

func TestVerify(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "Alice@Example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "ignored@example.com")
	if l.Email != "alice@example.com" || l.Purpose != emailtoken.Verify || !l.Expires.Equal(t0.Add(emailtoken.VerifyTTL)) {
		t.Fatalf("link %+v", l)
	}
	p, err := e.s.Open("acme", l.Token)
	if err != nil || p.User != u.ID || p.Email != "alice@example.com" || p.Purpose != emailtoken.Verify {
		t.Fatalf("open: %+v %v", p, err)
	}
	// Opening uses nothing up.
	if _, err := e.s.Open("acme", l.Token); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.User("acme", u.ID); got.EmailVerified {
		t.Fatal("verified by opening")
	}
	res, err := e.s.Use("acme", l.Token)
	if err != nil || res.Purpose != emailtoken.Verify || !res.User.EmailVerified || res.Previous != "" {
		t.Fatalf("use: %+v %v", res, err)
	}
	if got, _ := e.d.User("acme", u.ID); !got.EmailVerified || got.Email != "alice@example.com" {
		t.Fatalf("stored %+v", got)
	}
	// Single use.
	if _, err := e.s.Use("acme", l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("second use: %v", err)
	}
	if _, err := e.s.Open("acme", l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("open after use: %v", err)
	}
	// A verified address asks for no link.
	e.clk.Advance(emailtoken.ResendAfter)
	if _, err := e.s.Issue("acme", u.ID, emailtoken.Verify, ""); !errors.Is(err, emailtoken.ErrVerified) {
		t.Fatalf("verified: %v", err)
	}
}

func TestIssueRefusals(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	noMail := e.user(t, "acme", "bob", "")
	for _, c := range []struct {
		name                 string
		tn, id, purpose, adr string
		want                 error
	}{
		{"bad tenant", "Acme!", u.ID, emailtoken.Verify, "", emailtoken.ErrInvalid},
		{"bad purpose", "acme", u.ID, "reset", "", emailtoken.ErrInvalid},
		{"bad user", "acme", "no/such", emailtoken.Verify, "", directory.ErrInvalid},
		{"missing user", "acme", "nobody", emailtoken.Verify, "", directory.ErrNotFound},
		{"user of another tenant", "globex", u.ID, emailtoken.Verify, "", directory.ErrNotFound},
		{"no address", "acme", noMail.ID, emailtoken.Verify, "", emailtoken.ErrNoEmail},
		{"change to nothing", "acme", u.ID, emailtoken.Change, "", emailtoken.ErrInvalid},
		{"change to a non-address", "acme", u.ID, emailtoken.Change, "not an address", emailtoken.ErrInvalid},
		{"change to the same address", "acme", u.ID, emailtoken.Change, "ALICE@example.com", emailtoken.ErrSameEmail},
	} {
		if _, err := e.s.Issue(c.tn, c.id, c.purpose, c.adr); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestResendPacing(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	first := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	e.clk.Advance(emailtoken.ResendAfter - time.Second)
	_, err := e.s.Issue("acme", u.ID, emailtoken.Verify, "")
	var soon *emailtoken.TooSoonError
	if !errors.As(err, &soon) || !soon.Retry.Equal(t0.Add(emailtoken.ResendAfter)) || !strings.Contains(err.Error(), "ask again after") {
		t.Fatalf("too soon: %v", err)
	}
	// The other purpose is paced on its own.
	e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	e.clk.Advance(time.Second)
	second := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	// The newer link replaced the first, which no longer works.
	if _, err := e.s.Use("acme", first.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("replaced link: %v", err)
	}
	if _, err := e.s.Use("acme", second.Token); err != nil {
		t.Fatal(err)
	}
}

func TestChange(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	// The change from a verified address must leave the new one verified
	// too.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.EmailVerified = true; return nil }); err != nil {
		t.Fatal(err)
	}
	l := e.issue(t, "acme", u.ID, emailtoken.Change, "Alice@New.example")
	if l.Email != "alice@new.example" || !l.Expires.Equal(t0.Add(emailtoken.ChangeTTL)) {
		t.Fatalf("link %+v", l)
	}
	if p, ok, err := e.s.Outstanding("acme", u.ID, emailtoken.Change); err != nil || !ok || p.Email != "alice@new.example" {
		t.Fatalf("outstanding: %+v %v %v", p, ok, err)
	}
	// Nothing changes until the link is used.
	if got, _ := e.d.User("acme", u.ID); got.Email != "alice@example.com" {
		t.Fatalf("changed early: %+v", got)
	}
	res, err := e.s.Use("acme", l.Token)
	if err != nil || res.Purpose != emailtoken.Change || res.Previous != "alice@example.com" ||
		res.User.Email != "alice@new.example" || !res.User.EmailVerified {
		t.Fatalf("use: %+v %v", res, err)
	}
	if got, err := e.d.UserByEmail("acme", "alice@new.example"); err != nil || got.ID != u.ID {
		t.Fatalf("by new address: %+v %v", got, err)
	}
	if _, err := e.d.UserByEmail("acme", "alice@example.com"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("old address still held: %v", err)
	}
	if _, ok, _ := e.s.Outstanding("acme", u.ID, emailtoken.Change); ok {
		t.Fatal("change still outstanding")
	}
}

func TestChangeDropsVerificationLink(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	verify := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	c := e.issue(t, "acme", u.ID, emailtoken.Change, "alice@new.example")
	if _, err := e.s.Use("acme", c.Token); err != nil {
		t.Fatal(err)
	}
	// The old address's verification link went with the change.
	if _, err := e.s.Use("acme", verify.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("old verification link: %v", err)
	}
}

func TestChangeToTakenAddress(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	// Asking says nothing about other accounts: the link is issued
	// whether or not someone holds the address.
	l := e.issue(t, "acme", u.ID, emailtoken.Change, "bob@example.com")
	e.user(t, "acme", "bob", "bob@example.com")
	if _, err := e.s.Use("acme", l.Token); !errors.Is(err, emailtoken.ErrTaken) {
		t.Fatalf("taken: %v", err)
	}
	// The refused link stays, and works once the address is free.
	bob, _ := e.d.UserByUsername("acme", "bob")
	if err := e.d.DeleteUser("acme", bob.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := e.s.Use("acme", l.Token); err != nil || res.User.Email != "bob@example.com" {
		t.Fatalf("after the address is free: %+v %v", res, err)
	}
}

func TestStaleVerification(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	// An admin moves the user to another address: the link was sent to
	// the old one and must not verify the new one.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.Email = "other@example.com"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("acme", l.Token); !errors.Is(err, emailtoken.ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	if got, _ := e.d.User("acme", u.ID); got.EmailVerified {
		t.Fatal("verified the new address")
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	v := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	c := e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	e.clk.Advance(emailtoken.ChangeTTL)
	if _, err := e.s.Open("acme", c.Token); !errors.Is(err, emailtoken.ErrExpired) {
		t.Fatalf("change expired: %v", err)
	}
	if _, err := e.s.Use("acme", c.Token); !errors.Is(err, emailtoken.ErrExpired) {
		t.Fatalf("use expired change: %v", err)
	}
	if _, ok, _ := e.s.Outstanding("acme", u.ID, emailtoken.Change); ok {
		t.Fatal("an expired change is outstanding")
	}
	if _, err := e.s.Open("acme", v.Token); err != nil {
		t.Fatalf("verification still valid: %v", err)
	}
	e.clk.Advance(emailtoken.VerifyTTL - emailtoken.ChangeTTL)
	if _, err := e.s.Use("acme", v.Token); !errors.Is(err, emailtoken.ErrExpired) {
		t.Fatalf("verification expired: %v", err)
	}
	if got, _ := e.d.User("acme", u.ID); got.EmailVerified || got.Email != "alice@example.com" {
		t.Fatalf("changed by an expired link: %+v", got)
	}
}

func TestTamperedAndForeignLinks(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	other, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := emailtoken.New(e.ts, other, e.d, emailtoken.Options{Clock: e.clk})
	flipped := []byte(l.Token)
	flipped[len(flipped)/2] ^= 1
	for name, tok := range map[string]string{
		"empty":           "",
		"garbage":         "not-a-link",
		"flipped":         string(flipped),
		"with a newline":  l.Token + "\n",
		"truncated":       l.Token[:len(l.Token)-4],
		"sealed for else": e.kr.Seal("org_invitation", []byte(`{}`)),
	} {
		if _, err := e.s.Use("acme", tok); !errors.Is(err, emailtoken.ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Keys that did not seal it do not open it.
	if _, err := forged.Use("acme", l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("other keys: %v", err)
	}
	// A link of one tenant is no link in another, even for a user of the
	// same ID there.
	if _, err := e.d.CreateUser("globex", directory.User{ID: u.ID, Username: "alice", Email: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("globex", l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("other tenant: %v", err)
	}
	if _, err := e.s.Use("Bad Tenant", l.Token); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("bad tenant: %v", err)
	}
	// A verification link is not a change link: the purpose is sealed in.
	c := e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	if res, err := e.s.Use("acme", l.Token); err != nil || res.Purpose != emailtoken.Verify || res.User.Email != "alice@example.com" {
		t.Fatalf("verification: %+v %v", res, err)
	}
	if res, err := e.s.Use("acme", c.Token); err != nil || res.Purpose != emailtoken.Change {
		t.Fatalf("change: %+v %v", res, err)
	}
}

func TestStoredHashed(t *testing.T) {
	m := memstore.New()
	e := newEnv(t, m)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	plain, err := e.kr.Open("email_link_verify", l.Token)
	if err != nil {
		t.Fatal(err)
	}
	var row []byte
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		v, ok, err := tx.Get(storage.SpaceDirectory, directory.EmailTokenRow, u.ID, emailtoken.Verify)
		if !ok {
			t.Fatal("no row")
		}
		row = v
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The row holds neither the token nor the secret it seals.
	if strings.Contains(string(row), l.Token) {
		t.Fatal("token stored")
	}
	var tok struct {
		Secret []byte `json:"s"`
	}
	if err := jsonUnmarshal(plain, &tok); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(tok.Secret)
	if strings.Contains(string(row), b64(tok.Secret)) || !strings.Contains(string(row), b64(sum[:])) {
		t.Fatalf("row %s", row)
	}
}

func TestConcurrentUseOnce(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	const n = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, invalid := 0, 0
	for range n {
		wg.Go(func() {
			_, err := e.s.Use("acme", l.Token)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, emailtoken.ErrInvalidToken):
				invalid++
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok != 1 || invalid != n-1 {
		t.Fatalf("%d uses succeeded, %d refused", ok, invalid)
	}
}

func TestRevokeAndDelete(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	c := e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	if err := e.s.Revoke("acme", u.ID, emailtoken.Change); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("acme", c.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("revoked: %v", err)
	}
	for _, bad := range [][3]string{{"Bad!", u.ID, emailtoken.Change}, {"acme", u.ID, "x"}, {"acme", "a/b", emailtoken.Change}} {
		if err := e.s.Revoke(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("revoke %q accepted", bad)
		}
		if _, _, err := e.s.Outstanding(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("outstanding %q accepted", bad)
		}
	}
	v := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	e.clk.Advance(emailtoken.ResendAfter)
	e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	if err := e.d.DeleteUser("acme", u.ID); err != nil {
		t.Fatal(err)
	}
	// Deleting the user deleted its links: none is left in the store, and
	// a user made again with the same ID does not inherit them.
	if err := e.ts.View(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.EmailTokenRow}, func(parts []string, _ []byte) bool {
			t.Errorf("row left: %q", parts)
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.CreateUser("acme", directory.User{ID: u.ID, Username: "alice2", Email: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("acme", v.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("link of a deleted user: %v", err)
	}
}

func TestUseOfDeletedUserReadsInvalid(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	// A row whose user is gone, as a crash between two commits of an
	// older version could leave, reads as no link.
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceDirectory, "u", u.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("acme", l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("deleted user: %v", err)
	}
}

func TestCorruptRow(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	if _, err := e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"id":1}`), directory.EmailTokenRow, u.ID, emailtoken.Verify)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Use("acme", l.Token); err == nil || errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("corrupt row: %v", err)
	}
	if _, _, err := e.s.Outstanding("acme", u.ID, emailtoken.Verify); err == nil {
		t.Fatal("corrupt row read")
	}
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// b64 is b as encoding/json writes a []byte.
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
