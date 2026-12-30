package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// leakedSource is a breach source holding the given passwords, or
// failing every lookup with err.
type leakedSource struct {
	hashes map[string]bool
	err    error
}

func (l *leakedSource) Lookup(_ context.Context, prefix, suffix string) (int64, error) {
	if l.err != nil {
		return 0, l.err
	}
	if l.hashes[prefix+suffix] {
		return 7, nil
	}
	return 0, nil
}

// withBreach gives h's directory a password store that checks passwords
// against src, failing closed when told to.
func (h *pwHarness) withBreach(src breach.Source, failClosed bool, leaked ...string) {
	h.t.Helper()
	if l, ok := src.(*leakedSource); ok {
		l.hashes = map[string]bool{}
		for _, p := range leaked {
			pre, suf := breach.Hash(p)
			l.hashes[pre+suf] = true
		}
	}
	ck, err := breach.New(breach.Options{Source: src, FailClosed: failClosed})
	if err != nil {
		h.t.Fatal(err)
	}
	pws, err := password.NewStore(h.ts, password.Options{Defaults: testParams, Clock: h.clk, Breach: ck})
	if err != nil {
		h.t.Fatal(err)
	}
	h.dl.Passwords = pws
}

// TestDirectoryAdminPasswordPolicy: every password the admin API sets is
// held to the tenant's policy, each refusal answers and is audited with
// its reason and never holds the password, a refused create leaves no
// user, and an imported hash is not held to it.
func TestDirectoryAdminPasswordPolicy(t *testing.T) {
	h := newPWHarness(t, nil)
	src := &leakedSource{}
	h.withBreach(src, false, "Password1!", "letmein123")

	resp, out := h.dirAdminDo("PUT", dirAdmin+"/password-policy", `{"min_length":10,"max_length":64,"history":3}`)
	h.want("set policy", resp, out, http.StatusOK, "")
	if field(out, "source") != "tenant" || field(out, "policy", "min_length") != 10.0 || field(out, "policy", "history") != 3.0 {
		t.Fatalf("policy: %v", out)
	}
	h.expectAudit("directory_written", "")

	for _, c := range []struct {
		name, method, path, body, code string
	}{
		{"short create", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password":"tooshort"}`, password.ReasonTooShort},
		{"long create", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password":"` + strings.Repeat("ü", 65) + `"}`, password.ReasonTooLong},
		{"username create", "POST", dirAdmin + "/users", `{"id":"u-x","username":"xavier.long","password":"Xavier.Long"}`, password.ReasonMatchesUser},
		{"email create", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","email":"xavier@example.com","password":"XAVIER@example.com"}`, password.ReasonMatchesUser},
		{"breached create", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password":"letmein123"}`, password.ReasonBreached},
		{"short set", "PUT", dirAdmin + "/users/u-alice/password", `{"password":"short"}`, password.ReasonTooShort},
		{"email local part", "PUT", dirAdmin + "/users/u-alice/password", `{"password":"alice"}`, password.ReasonTooShort},
		{"email set", "PUT", dirAdmin + "/users/u-alice/password", `{"password":"Alice@Example.com"}`, password.ReasonMatchesUser},
		{"breached set", "PUT", dirAdmin + "/users/u-alice/password", `{"password":"Password1!"}`, password.ReasonBreached},
		{"current set", "PUT", dirAdmin + "/users/u-alice/password", `{"password":"` + alicePassword + `"}`, password.ReasonReused},
	} {
		resp, out := h.dirAdminDo(c.method, c.path, c.body)
		h.want(c.name, resp, out, http.StatusBadRequest, c.code)
		if msg, _ := field(out, "error", "message").(string); msg == "" {
			t.Errorf("%s: no message in %v", c.name, out)
		}
		h.expectAudit("directory_request_rejected", c.code)
	}
	if _, err := h.dl.Users.User(tenant.Default, "u-x"); err == nil {
		t.Error("a create refused by the policy left its user")
	}
	if _, err := h.dl.Users.UserByUsername(tenant.Default, "xavier.long"); err == nil {
		t.Error("a create refused by the policy left its username claimed")
	}
	// Refused passwords are in no log line or audit record.
	for _, pw := range []string{"tooshort", "Xavier.Long", "letmein123", "Password1!", alicePassword} {
		if strings.Contains(h.logs.String(), pw) {
			t.Errorf("logs hold the refused password %q", pw)
		}
	}

	// History: alice's next two passwords, then her first is refused,
	// and the one before history ran out is not.
	for _, pw := range []string{"a second passphrase", "a third passphrase"} {
		resp, out := h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"`+pw+`"}`)
		h.want("change to "+pw, resp, out, http.StatusOK, "")
	}
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"`+alicePassword+`"}`)
	h.want("first password again", resp, out, http.StatusBadRequest, password.ReasonReused)
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"a fourth passphrase"}`)
	h.want("fourth", resp, out, http.StatusOK, "")
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"`+alicePassword+`"}`)
	h.want("first password, four back", resp, out, http.StatusOK, "")

	// An imported hash is not held to the policy: its password is not
	// known.
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-dave/password",
		`{"hash":"pbkdf2_sha256$1000$c2FsdA$ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U="}`)
	h.want("import", resp, out, http.StatusOK, "")

	// A create that passes makes the user and its password.
	resp, out = h.dirAdminDo("POST", dirAdmin+"/users", `{"id":"u-x","username":"x","password":"a fine passphrase"}`)
	h.want("good create", resp, out, http.StatusCreated, "")
	if field(out, "password", "algorithm") != "argon2id" {
		t.Fatalf("good create: %v", out)
	}
}

// TestDirectoryAdminBreachUnavailable: a breached-password source that
// cannot be read lets a password through with a warning, or refuses it
// with 503 when the check fails closed.
func TestDirectoryAdminBreachUnavailable(t *testing.T) {
	h := newPWHarness(t, nil)
	src := &leakedSource{}
	h.withBreach(src, false)
	src.err = errors.New("range API answered 500")
	resp, out := h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"checked by nobody"}`)
	h.want("failing open", resp, out, http.StatusOK, "")
	if !strings.Contains(h.logs.String(), "breached-password check unavailable") {
		t.Fatalf("no warning in the logs:\n%s", h.logs.String())
	}
	if strings.Contains(h.logs.String(), "checked by nobody") {
		t.Fatal("the warning holds the password")
	}

	h.withBreach(src, true)
	src.err = errors.New("range API answered 500")
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-alice/password", `{"password":"refused while down"}`)
	h.want("failing closed", resp, out, http.StatusServiceUnavailable, "breach_check_unavailable")
	resp, out = h.dirAdminDo("POST", dirAdmin+"/users", `{"id":"u-x","username":"x","password":"refused while down"}`)
	h.want("failing closed on create", resp, out, http.StatusServiceUnavailable, "breach_check_unavailable")
	if _, err := h.dl.Users.User(tenant.Default, "u-x"); err == nil {
		t.Error("a create refused while the check was down left its user")
	}
	h.expectAudit("directory_request_rejected", "breach_check_unavailable")
	// The password allowed unchecked is the one that stayed.
	if _, err := h.dl.Passwords.Verify(context.Background(), tenant.Default, "u-alice", "checked by nobody"); err != nil {
		t.Errorf("the password allowed unchecked: %v", err)
	}
}

// TestDirectoryAdminPolicyCalls: the tenant's password policy is read,
// set and reset through the API, defaults fill members left out, and
// bad policies are refused.
func TestDirectoryAdminPolicyCalls(t *testing.T) {
	h := newPWHarness(t, nil)
	resp, out := h.dirAdminDo("GET", dirAdmin+"/password-policy", "")
	h.want("default", resp, out, http.StatusOK, "")
	if field(out, "source") != "gateway" || field(out, "tenant") != "default" || field(out, "policy", "min_length") != 8.0 ||
		field(out, "policy", "max_length") != 128.0 || field(out, "policy", "history") != 0.0 {
		t.Fatalf("default policy: %v", out)
	}
	// An empty body is the defaults, as the tenant's own.
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/password-policy", `{}`)
	h.want("empty", resp, out, http.StatusOK, "")
	if field(out, "source") != "tenant" || field(out, "policy", "min_length") != 8.0 {
		t.Fatalf("empty policy: %v", out)
	}
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/password-policy", `{"min_length":15}`)
	h.want("min 15", resp, out, http.StatusOK, "")
	if field(out, "policy", "min_length") != 15.0 || field(out, "policy", "max_length") != 128.0 {
		t.Fatalf("min 15: %v", out)
	}
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-bob/password", `{"password":"fourteen chars"}`)
	h.want("14 under min 15", resp, out, http.StatusBadRequest, password.ReasonTooShort)
	if msg, _ := field(out, "error", "message").(string); !strings.Contains(msg, "at least 15 characters") {
		t.Errorf("refusal does not say the minimum: %v", out)
	}
	for _, c := range []struct{ name, body string }{
		{"short max", `{"max_length":32}`},
		{"min above max", `{"min_length":100,"max_length":80}`},
		{"long history", `{"history":25}`},
		{"unknown member", `{"min_length":8,"symbols":true}`},
		{"not JSON", `min_length`},
	} {
		resp, out := h.dirAdminDo("PUT", dirAdmin+"/password-policy", c.body)
		h.want(c.name, resp, out, http.StatusBadRequest, "invalid_argument")
	}
	resp, out = h.dirAdminDo("DELETE", dirAdmin+"/password-policy", "")
	h.want("reset", resp, out, http.StatusOK, "")
	if field(out, "source") != "gateway" || field(out, "policy", "min_length") != 8.0 {
		t.Fatalf("after reset: %v", out)
	}
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-bob/password", `{"password":"fourteen chars"}`)
	h.want("14 under the default", resp, out, http.StatusOK, "")

	for _, c := range []struct {
		name, method, path string
		status             int
		code               string
	}{
		{"bad tenant", "GET", "/admin/tenants/Acme/password-policy", http.StatusBadRequest, "invalid_argument"},
		{"unknown tenant", "GET", "/admin/tenants/acme/password-policy", http.StatusNotFound, "tenant_not_found"},
		{"unknown tenant set", "PUT", "/admin/tenants/acme/password-policy", http.StatusNotFound, "tenant_not_found"},
		{"unknown tenant reset", "DELETE", "/admin/tenants/acme/password-policy", http.StatusNotFound, "tenant_not_found"},
	} {
		body := ""
		if c.method == "PUT" {
			body = `{"min_length":9}`
		}
		resp, out := h.dirAdminDo(c.method, c.path, body)
		h.want(c.name, resp, out, c.status, c.code)
	}
	// A stored policy that does not decode is an error, not the default.
	if _, err := h.ts.Update(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{`), directory.PasswordPolicyRow)
	}); err != nil {
		t.Fatal(err)
	}
	resp, out = h.dirAdminDo("GET", dirAdmin+"/password-policy", "")
	h.want("corrupt policy", resp, out, http.StatusBadRequest, "invalid_argument")
	// Without a directory there is no policy to show.
	h2 := newHarness(t, harnessOpts{adminToken: "directory-admin-token"})
	if resp, out := h2.adminDo("GET", dirAdmin+"/password-policy", "directory-admin-token", ""); resp.StatusCode != http.StatusNotFound || errCode(out) != "not_found" {
		t.Fatalf("no directory: %d %v", resp.StatusCode, out)
	}
}
