package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// newDefaultCostHarness is the password harness with the store's real
// argon2id parameters, DefaultParams, and alice's password hashed with
// them, so a sign-in costs what it does in production.
func newDefaultCostHarness(b *testing.B) *pwHarness {
	h := newPWHarness(b, map[string]any{"address_failures": lockout.MaxIPFailures})
	if err := h.dl.Passwords.SetParams(tenant.Default, password.DefaultParams); err != nil {
		b.Fatal(err)
	}
	if err := h.dl.Passwords.Set(context.Background(), tenant.Default, "u-alice", alicePassword); err != nil {
		b.Fatal(err)
	}
	return h
}

// pwSignIn signs in from a new browser, through the sign-in page and its
// form, and returns the status of the form's answer. It reports errors
// instead of failing, so parallel benchmarks can use it.
func (h *pwHarness) pwSignIn(user, pw string) (int, error) {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: h.pub.Client().Transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(h.public + "/login?app=whoami")
	if err != nil {
		return 0, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	action, fields := formFields(strings.Replace(string(body), `<form class="login" method="post"`, `<form method="post"`, 1))
	if resp.StatusCode != http.StatusOK || action == "" {
		return 0, fmt.Errorf("sign-in page: %d", resp.StatusCode)
	}
	form := url.Values{"state": {fields.Get("state")}, "username": {user}, "password": {pw}}
	resp, err = c.PostForm(action, form)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// BenchmarkPasswordLogin is one password sign-in through the hosted
// pages with DefaultParams: the sign-in page, then the form's post
// (lockout check, user lookup, argon2id, session) answered with a
// redirect and a session cookie. serial is one sign-in at a time, the
// time a user waits; refused is a wrong password for a name no user has
// (decoy hash, lockout counters, and the wait that paces refusals);
// parallel is as many sign-ins as the benchmark's goroutines send, whose
// logins/s is what a busy node serves. docs/DIRECTORY.md, "Cost of a
// sign-in".
func BenchmarkPasswordLogin(b *testing.B) {
	h := newDefaultCostHarness(b)
	if code, err := h.pwSignIn("alice", alicePassword); err != nil || code != http.StatusSeeOther {
		b.Fatalf("sign-in: %d %v", code, err)
	}
	b.Run("serial", func(b *testing.B) {
		for b.Loop() {
			if code, err := h.pwSignIn("alice", alicePassword); err != nil || code != http.StatusSeeOther {
				b.Fatalf("sign-in: %d %v", code, err)
			}
		}
	})
	b.Run("refused", func(b *testing.B) {
		n := 0
		for b.Loop() {
			n++
			if code, err := h.pwSignIn(fmt.Sprintf("nobody-%d", n), "wrong"); err != nil || code != http.StatusUnauthorized {
				b.Fatalf("refusal: %d %v", code, err)
			}
		}
	})
	b.Run("parallel", func(b *testing.B) {
		var failed atomic.Value
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if code, err := h.pwSignIn("alice", alicePassword); err != nil || code != http.StatusSeeOther {
					failed.Store(fmt.Sprintf("sign-in: %d %v", code, err))
				}
			}
		})
		if f := failed.Load(); f != nil {
			b.Fatal(f)
		}
		b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "logins/s")
	})
}
