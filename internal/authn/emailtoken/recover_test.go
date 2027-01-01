package emailtoken_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var wiki = emailtoken.Target{Provider: "local", App: "wiki", Return: "https://wiki.example.com/page"}

func (e env) recover(t testing.TB, tn, id, purpose string) emailtoken.Link {
	t.Helper()
	l, err := e.s.Recover(tn, id, purpose, wiki)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// use redeems a recovery link and uses it in a commit of its own.
func (e env) use(tn, purpose, tok string) (directory.User, emailtoken.Target, error) {
	rd, err := e.s.Redeem(tn, purpose, tok)
	if err != nil {
		return directory.User{}, emailtoken.Target{}, err
	}
	return rd.Use()
}

func TestRecover(t *testing.T) {
	for _, tc := range []struct {
		purpose string
		ttl     time.Duration
	}{{emailtoken.Reset, emailtoken.ResetTTL}, {emailtoken.Magic, emailtoken.MagicTTL}} {
		t.Run(tc.purpose, func(t *testing.T) {
			e := newEnv(t, nil)
			u := e.user(t, "acme", "alice", "Alice@Example.com")
			l := e.recover(t, "acme", u.ID, tc.purpose)
			if l.Email != "alice@example.com" || l.Purpose != tc.purpose || l.Expires.Sub(t0) != tc.ttl {
				t.Fatalf("link %+v", l)
			}
			p, err := e.s.OpenRecovery("acme", tc.purpose, l.Token)
			if err != nil || p.User != u.ID || p.Email != "alice@example.com" || p.Target != wiki || !p.Expires.Equal(l.Expires) {
				t.Fatalf("open: %+v %v", p, err)
			}
			if got, _ := e.d.User("acme", u.ID); got.EmailVerified {
				t.Fatal("verified by opening")
			}
			got, to, err := e.use("acme", tc.purpose, l.Token)
			if err != nil || got.ID != u.ID || !got.EmailVerified || to != wiki {
				t.Fatalf("use: %+v %+v %v", got, to, err)
			}
			// Once.
			if _, _, err := e.use("acme", tc.purpose, l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
				t.Fatalf("second use: %v", err)
			}
			if _, err := e.s.OpenRecovery("acme", tc.purpose, l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
				t.Fatalf("open after use: %v", err)
			}
		})
	}
}

// A link's purpose is sealed in it: no recovery link verifies or changes
// an address, no email link resets or signs in, and a reset link is no
// magic link.
func TestRecoveryPurposesApart(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	reset := e.recover(t, "acme", u.ID, emailtoken.Reset)
	magic := e.recover(t, "acme", u.ID, emailtoken.Magic)
	verify := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	change := e.issue(t, "acme", u.ID, emailtoken.Change, "new@example.com")
	for _, tok := range []string{reset.Token, magic.Token} {
		if _, err := e.s.Open("acme", tok); !errors.Is(err, emailtoken.ErrInvalidToken) {
			t.Fatalf("open a recovery link as an email link: %v", err)
		}
		if _, err := e.s.Use("acme", tok); !errors.Is(err, emailtoken.ErrInvalidToken) {
			t.Fatalf("use a recovery link as an email link: %v", err)
		}
	}
	for _, tok := range []string{verify.Token, change.Token, magic.Token} {
		if _, err := e.s.Redeem("acme", emailtoken.Reset, tok); !errors.Is(err, emailtoken.ErrInvalidToken) {
			t.Fatalf("redeem as a reset link: %v", err)
		}
	}
	for _, tok := range []string{verify.Token, change.Token, reset.Token} {
		if _, err := e.s.OpenRecovery("acme", emailtoken.Magic, tok); !errors.Is(err, emailtoken.ErrInvalidToken) {
			t.Fatalf("open as a magic link: %v", err)
		}
	}
	for _, p := range []string{emailtoken.Verify, emailtoken.Change, "other"} {
		if _, err := e.s.Redeem("acme", p, reset.Token); !errors.Is(err, emailtoken.ErrInvalid) {
			t.Fatalf("redeem as %s: %v", p, err)
		}
		if _, err := e.s.Recover("acme", u.ID, p, wiki); !errors.Is(err, emailtoken.ErrInvalid) {
			t.Fatalf("recover as %s: %v", p, err)
		}
	}
	if _, err := e.s.Issue("acme", u.ID, emailtoken.Reset, ""); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("issue a reset link: %v", err)
	}
	// Every link still works for what it is.
	if _, err := e.s.Use("acme", change.Token); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverRefusals(t *testing.T) {
	e := newEnv(t, nil)
	noMail := e.user(t, "acme", "bob", "")
	off, err := e.d.CreateUser("acme", directory.User{Username: "carol", Email: "carol@example.com", Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{emailtoken.Reset, emailtoken.Magic} {
		if _, err := e.s.Recover("acme", noMail.ID, p, wiki); !errors.Is(err, emailtoken.ErrNoEmail) {
			t.Fatalf("no address: %v", err)
		}
		if _, err := e.s.Recover("acme", off.ID, p, wiki); !errors.Is(err, emailtoken.ErrDisabled) {
			t.Fatalf("disabled: %v", err)
		}
		if _, err := e.s.Recover("acme", "nobody", p, wiki); !errors.Is(err, directory.ErrNotFound) {
			t.Fatalf("no user: %v", err)
		}
		if _, err := e.s.Recover("not a tenant", noMail.ID, p, wiki); !errors.Is(err, emailtoken.ErrInvalid) {
			t.Fatalf("bad tenant: %v", err)
		}
		if _, err := e.s.Recover("acme", "", p, wiki); !errors.Is(err, directory.ErrInvalid) {
			t.Fatalf("bad user: %v", err)
		}
	}
}

func TestRecoverPacing(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	first := e.recover(t, "acme", u.ID, emailtoken.Reset)
	_, err := e.s.Recover("acme", u.ID, emailtoken.Reset, wiki)
	var soon *emailtoken.TooSoonError
	if !errors.As(err, &soon) || !soon.Retry.Equal(t0.Add(emailtoken.ResendAfter)) {
		t.Fatalf("second within a minute: %v", err)
	}
	// Pacing is per purpose.
	e.recover(t, "acme", u.ID, emailtoken.Magic)
	e.clk.Advance(emailtoken.ResendAfter)
	second := e.recover(t, "acme", u.ID, emailtoken.Reset)
	// A new link replaces the last.
	if _, _, err := e.use("acme", emailtoken.Reset, first.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("replaced link: %v", err)
	}
	if _, _, err := e.use("acme", emailtoken.Reset, second.Token); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryLinkExpiry(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	reset := e.recover(t, "acme", u.ID, emailtoken.Reset)
	magic := e.recover(t, "acme", u.ID, emailtoken.Magic)
	e.clk.Advance(emailtoken.MagicTTL)
	if _, err := e.s.Redeem("acme", emailtoken.Magic, magic.Token); !errors.Is(err, emailtoken.ErrExpired) {
		t.Fatalf("magic link at its expiry: %v", err)
	}
	if _, err := e.s.OpenRecovery("acme", emailtoken.Reset, reset.Token); err != nil {
		t.Fatalf("reset link before its expiry: %v", err)
	}
	e.clk.Advance(emailtoken.ResetTTL - emailtoken.MagicTTL)
	if _, err := e.s.OpenRecovery("acme", emailtoken.Reset, reset.Token); !errors.Is(err, emailtoken.ErrExpired) {
		t.Fatalf("reset link at its expiry: %v", err)
	}
}

// A redemption checked before its user changed is held to the user as
// it is when used.
func TestRecoveryLinkFollowsTheUser(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.recover(t, "acme", u.ID, emailtoken.Reset)
	rd, err := e.s.Redeem("acme", emailtoken.Reset, l.Token)
	if err != nil {
		t.Fatal(err)
	}
	// Disabled after the link was sent.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rd.Use(); !errors.Is(err, emailtoken.ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	if _, err := e.s.OpenRecovery("acme", emailtoken.Reset, l.Token); !errors.Is(err, emailtoken.ErrDisabled) {
		t.Fatalf("open disabled: %v", err)
	}
	// Enabled again, at another address: the link went to the old one.
	if _, err := e.d.UpdateUser("acme", u.ID, func(u *directory.User) error {
		u.Disabled, u.Email = false, "alice@elsewhere.example"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rd.Use(); !errors.Is(err, emailtoken.ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	// Deleted: the link goes with the user.
	if err := e.d.DeleteUser("acme", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rd.Use(); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("deleted: %v", err)
	}
}

func TestResetEndsMagicLinkAndVerifiesAddress(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	verify := e.issue(t, "acme", u.ID, emailtoken.Verify, "")
	magic := e.recover(t, "acme", u.ID, emailtoken.Magic)
	reset := e.recover(t, "acme", u.ID, emailtoken.Reset)
	got, _, err := e.use("acme", emailtoken.Reset, reset.Token)
	if err != nil || !got.EmailVerified {
		t.Fatalf("reset: %+v %v", got, err)
	}
	if _, _, err := e.use("acme", emailtoken.Magic, magic.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("magic link after a reset: %v", err)
	}
	if _, err := e.s.Use("acme", verify.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("verification link after the address was verified: %v", err)
	}
	// A magic link leaves a reset link working, and a verified address
	// as it was.
	e.clk.Advance(emailtoken.ResendAfter)
	reset = e.recover(t, "acme", u.ID, emailtoken.Reset)
	magic = e.recover(t, "acme", u.ID, emailtoken.Magic)
	if _, _, err := e.use("acme", emailtoken.Magic, magic.Token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.use("acme", emailtoken.Reset, reset.Token); err != nil {
		t.Fatalf("reset after a magic link: %v", err)
	}
}

// A failed commit leaves the link as it was.
func TestRecoveryLinkKeptWhenCommitFails(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.recover(t, "acme", u.ID, emailtoken.Reset)
	rd, err := e.s.Redeem("acme", emailtoken.Reset, l.Token)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("password refused")
	_, err = e.ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		if _, _, err := rd.In(tx); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if got, _ := e.d.User("acme", u.ID); got.EmailVerified {
		t.Fatal("verified by a failed commit")
	}
	if _, _, err := rd.Use(); err != nil {
		t.Fatalf("use after a failed commit: %v", err)
	}
}

func TestRecoveryLinkForeignTenant(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.recover(t, "acme", u.ID, emailtoken.Magic)
	if _, err := e.s.Redeem("globex", emailtoken.Magic, l.Token); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("other tenant: %v", err)
	}
	if _, err := e.s.Redeem("acme", emailtoken.Magic, l.Token+"x"); !errors.Is(err, emailtoken.ErrInvalidToken) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := e.s.Redeem("not a tenant", emailtoken.Magic, l.Token); !errors.Is(err, emailtoken.ErrInvalid) {
		t.Fatalf("bad tenant: %v", err)
	}
}

func TestConcurrentRecoveryOnce(t *testing.T) {
	e := newEnv(t, nil)
	u := e.user(t, "acme", "alice", "alice@example.com")
	l := e.recover(t, "acme", u.ID, emailtoken.Magic)
	var (
		wg sync.WaitGroup
		mu sync.Mutex
		ok int
	)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := e.use("acme", emailtoken.Magic, l.Token); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, emailtoken.ErrInvalidToken) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d uses succeeded, want 1", ok)
	}
}
