package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const dirAdmin = "/admin/tenants/default"

// dirAdminDo calls the admin API of h's gateway with a JSON body.
func (h *pwHarness) dirAdminDo(method, path, body string) (*http.Response, map[string]any) {
	h.t.Helper()
	admin := httptest.NewServer(h.srv.AdminHandler())
	defer admin.Close()
	req, _ := http.NewRequest(method, admin.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// want fails unless the call answered status, and for an error, code.
func (h *pwHarness) want(what string, resp *http.Response, out map[string]any, status int, code string) {
	h.t.Helper()
	if resp.StatusCode != status || errCode(out) != code {
		h.t.Fatalf("%s: %d %v, want %d %q", what, resp.StatusCode, out, status, code)
	}
}

func field(out map[string]any, path ...string) any {
	var v any = out
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}

// TestDirectoryAdmin: users and groups made through the admin API sign
// in on the hosted page with the groups the API gave them, an imported
// bcrypt hash is replaced at its first sign-in and the API shows it, and
// every write is audited without the password.
func TestDirectoryAdmin(t *testing.T) {
	h := newPWHarness(t, nil)

	// Groups: ops inside eng, so ops's members are in eng too.
	resp, out := h.dirAdminDo("POST", dirAdmin+"/groups", `{"id":"ops","display_name":"Operations","description":"On call"}`)
	h.want("create ops", resp, out, http.StatusCreated, "")
	if field(out, "group", "display_name") != "Operations" || field(out, "group", "description") != "On call" {
		t.Fatalf("created group %v", out)
	}
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/groups/eng/members/group/ops", "")
	h.want("ops into eng", resp, out, http.StatusNoContent, "")
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/groups/eng/members/group/ops", "")
	h.want("ops into eng again", resp, out, http.StatusNoContent, "")

	// frank with a password, gina with a bcrypt hash from another system.
	resp, out = h.dirAdminDo("POST", dirAdmin+"/users",
		`{"id":"u-frank","username":"Frank","email":"Frank@Example.com","email_verified":true,"display_name":"Frank","attributes":{"desk":"4b"},"password":"a password frank chose"}`)
	h.want("create frank", resp, out, http.StatusCreated, "")
	if field(out, "user", "username") != "frank" || field(out, "user", "email") != "frank@example.com" ||
		field(out, "user", "attributes", "desk") != "4b" || field(out, "password", "algorithm") != "argon2id" ||
		field(out, "password", "current") != true {
		t.Fatalf("created frank: %v", out)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("gina's old password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	resp, out = h.dirAdminDo("POST", dirAdmin+"/users", `{"username":"gina","password_hash":"`+string(hash)+`"}`)
	h.want("create gina", resp, out, http.StatusCreated, "")
	gina, _ := field(out, "user", "id").(string)
	if len(gina) != 32 || field(out, "password", "algorithm") != "bcrypt" || field(out, "password", "imported") != true ||
		field(out, "password", "current") != false {
		t.Fatalf("created gina: %v", out)
	}
	for _, u := range []string{"users/u-frank", "users/" + gina} {
		resp, out = h.dirAdminDo("PUT", dirAdmin+"/groups/ops/members/user/"+strings.TrimPrefix(u, "users/"), "")
		h.want("into ops", resp, out, http.StatusNoContent, "")
	}

	resp, out = h.dirAdminDo("GET", dirAdmin+"/users/"+gina, "")
	h.want("get gina", resp, out, http.StatusOK, "")
	if g, _ := out["groups"].([]any); len(g) != 2 || g[0] != "eng" || g[1] != "ops" {
		t.Fatalf("gina's groups: %v", out["groups"])
	}

	// Both sign in, through nested groups; gina's hash is replaced.
	b := h.browser()
	if resp, body := b.signIn("frank@example.com", "a password frank chose"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("frank: %d %s", resp.StatusCode, body)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != "u-frank" ||
		resp.Header.Get("X-Auth-Email") != "frank@example.com" || resp.Header.Get("X-Auth-Groups") != "eng,ops" {
		t.Fatalf("frank: %d %v", resp.StatusCode, resp.Header)
	}
	b = h.browser()
	if resp, body := b.signIn("gina", "gina's old password"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("gina: %d %s", resp.StatusCode, body)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != gina {
		t.Fatalf("gina: %d %v", resp.StatusCode, resp.Header)
	}
	resp, out = h.dirAdminDo("GET", dirAdmin+"/users/"+gina, "")
	h.want("get gina", resp, out, http.StatusOK, "")
	if field(out, "password", "algorithm") != "argon2id" || field(out, "password", "imported") != false ||
		field(out, "password", "current") != true {
		t.Fatalf("gina after sign-in: %v", out)
	}

	// A new password replaces the old one.
	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-frank/password", `{"password":"frank's second password"}`)
	h.want("set frank's password", resp, out, http.StatusOK, "")
	if resp, _ := h.browser().signIn("frank", "a password frank chose"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("frank's old password: %d", resp.StatusCode)
	}
	if resp, _ := h.browser().signIn("frank", "frank's second password"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("frank's new password: %d", resp.StatusCode)
	}

	// Disabled, frank cannot sign in; enabled again, he can.
	resp, out = h.dirAdminDo("PATCH", dirAdmin+"/users/u-frank", `{"disabled":true,"display_name":"Frank B."}`)
	h.want("disable frank", resp, out, http.StatusOK, "")
	if field(out, "user", "disabled") != true || field(out, "user", "display_name") != "Frank B." ||
		field(out, "user", "email") != "frank@example.com" {
		t.Fatalf("disabled frank: %v", out)
	}
	if resp, _ := h.browser().signIn("frank", "frank's second password"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled frank: %d", resp.StatusCode)
	}
	resp, out = h.dirAdminDo("PATCH", dirAdmin+"/users/u-frank", `{"disabled":false}`)
	h.want("enable frank", resp, out, http.StatusOK, "")
	if resp, _ := h.browser().signIn("frank", "frank's second password"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("enabled frank: %d", resp.StatusCode)
	}

	// Out of ops, gina is in neither group.
	resp, out = h.dirAdminDo("DELETE", dirAdmin+"/groups/ops/members/user/"+gina, "")
	h.want("gina out of ops", resp, out, http.StatusNoContent, "")
	resp, out = h.dirAdminDo("GET", dirAdmin+"/users/"+gina, "")
	h.want("get gina", resp, out, http.StatusOK, "")
	if g, _ := out["groups"].([]any); len(g) != 0 {
		t.Fatalf("gina's groups after removal: %v", out["groups"])
	}

	// Without a password, gina cannot sign in.
	resp, out = h.dirAdminDo("DELETE", dirAdmin+"/users/"+gina+"/password", "")
	h.want("remove gina's password", resp, out, http.StatusNoContent, "")
	resp, out = h.dirAdminDo("GET", dirAdmin+"/users/"+gina, "")
	h.want("get gina", resp, out, http.StatusOK, "")
	if v, ok := out["password"]; !ok || v != nil {
		t.Fatalf("gina without a password: %v", out)
	}
	if resp, _ := h.browser().signIn("gina", "gina's old password"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("gina without a password: %d", resp.StatusCode)
	}

	// The group shows its direct members; listing pages by ID.
	resp, out = h.dirAdminDo("GET", dirAdmin+"/groups/eng", "")
	h.want("get eng", resp, out, http.StatusOK, "")
	if m, _ := out["members"].([]any); len(m) != 3 || m[0] != "user:u-bob" || m[1] != "group:devs" || m[2] != "group:ops" {
		t.Fatalf("eng's members: %v", out["members"])
	}
	resp, out = h.dirAdminDo("GET", dirAdmin+"/users?limit=2", "")
	h.want("first page", resp, out, http.StatusOK, "")
	if l, _ := out["users"].([]any); len(l) != 2 || out["next"] == "" {
		t.Fatalf("first page: %v", out)
	}
	var all []string
	for after := ""; ; {
		resp, out = h.dirAdminDo("GET", dirAdmin+"/users?limit=3&after="+after, "")
		h.want("page", resp, out, http.StatusOK, "")
		for _, u := range out["users"].([]any) {
			all = append(all, u.(map[string]any)["id"].(string))
		}
		if after, _ = out["next"].(string); after == "" {
			break
		}
	}
	if len(all) != 7 || all[0] != gina || all[6] != "u-frank" {
		t.Fatalf("every user: %v", all)
	}
	resp, out = h.dirAdminDo("GET", dirAdmin+"/groups", "")
	if l, _ := out["groups"].([]any); resp.StatusCode != http.StatusOK || len(l) != 4 {
		t.Fatalf("groups: %d %v", resp.StatusCode, out)
	}

	// Deleting removes the user, its password and its memberships.
	resp, out = h.dirAdminDo("DELETE", dirAdmin+"/users/u-frank", "")
	h.want("delete frank", resp, out, http.StatusNoContent, "")
	resp, out = h.dirAdminDo("GET", dirAdmin+"/users/u-frank", "")
	h.want("deleted frank", resp, out, http.StatusNotFound, "not_found")
	if m, _ := h.dl.Users.Members(tenant.Default, "ops"); len(m) != 0 {
		t.Fatalf("ops after frank went: %v", m)
	}
	resp, out = h.dirAdminDo("DELETE", dirAdmin+"/groups/ops", "")
	h.want("delete ops", resp, out, http.StatusNoContent, "")

	for _, e := range []string{"user.create", "password.set", "password.import", "member.add", "member.remove",
		"user.update", "password.remove", "user.delete", "group.create", "group.delete"} {
		kind, op, _ := strings.Cut(e, ".")
		found := false
		for _, line := range strings.Split(h.logs.String(), "\n") {
			if strings.Contains(line, `"event":"directory_written"`) && strings.Contains(line, `"kind":"`+kind+`"`) &&
				strings.Contains(line, `"op":"`+op+`"`) {
				found = true
			}
		}
		if !found {
			t.Errorf("no directory_written %s in the logs", e)
		}
	}
	for _, secret := range []string{"a password frank chose", "frank's second password", string(hash)} {
		if strings.Contains(h.logs.String(), secret) {
			t.Errorf("the logs hold a password or hash: %q", secret)
		}
	}
}

// TestDirectoryAdminRefusals: each malformed or conflicting write is
// refused with its reason, audited, and leaves nothing behind.
func TestDirectoryAdminRefusals(t *testing.T) {
	h := newPWHarness(t, nil)
	for _, c := range []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"not JSON", "POST", dirAdmin + "/users", "", http.StatusBadRequest, "invalid_argument"},
		{"unknown member", "POST", dirAdmin + "/users", `{"username":"x","secret":1}`, http.StatusBadRequest, "invalid_argument"},
		{"no username", "POST", dirAdmin + "/users", `{"id":"u-x"}`, http.StatusBadRequest, "invalid_argument"},
		{"taken username", "POST", dirAdmin + "/users", `{"username":"ALICE"}`, http.StatusConflict, "already_exists"},
		{"taken email", "POST", dirAdmin + "/users", `{"username":"x","email":"bob@example.com"}`, http.StatusConflict, "already_exists"},
		{"password and hash", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password":"p","password_hash":"$2a$"}`, http.StatusBadRequest, "invalid_argument"},
		{"unknown hash", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password_hash":"$md5$abc"}`, http.StatusBadRequest, "unsupported_hash"},
		{"costly hash", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password_hash":"$2a$31$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"}`, http.StatusBadRequest, "hash_too_costly"},
		{"long password", "POST", dirAdmin + "/users", `{"id":"u-x","username":"x","password":"` + strings.Repeat("p", 1025) + `"}`, http.StatusBadRequest, "invalid_argument"},
		{"no password", "PUT", dirAdmin + "/users/u-alice/password", `{}`, http.StatusBadRequest, "invalid_argument"},
		{"password of nobody", "PUT", dirAdmin + "/users/u-nobody/password", `{"password":"long enough"}`, http.StatusNotFound, "not_found"},
		{"hash of nobody", "PUT", dirAdmin + "/users/u-nobody/password", `{"hash":"$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"}`, http.StatusNotFound, "not_found"},
		{"remove password of nobody", "DELETE", dirAdmin + "/users/u-nobody/password", "", http.StatusNotFound, "not_found"},
		{"get nobody", "GET", dirAdmin + "/users/u-nobody", "", http.StatusNotFound, "not_found"},
		{"update nobody", "PATCH", dirAdmin + "/users/u-nobody", `{"disabled":true}`, http.StatusNotFound, "not_found"},
		{"update to a taken name", "PATCH", dirAdmin + "/users/u-bob", `{"username":"alice"}`, http.StatusConflict, "already_exists"},
		{"delete nobody", "DELETE", dirAdmin + "/users/u-nobody", "", http.StatusNotFound, "not_found"},
		{"bad limit", "GET", dirAdmin + "/users?limit=0", "", http.StatusBadRequest, "invalid_argument"},
		{"big limit", "GET", dirAdmin + "/groups?limit=1001", "", http.StatusBadRequest, "invalid_argument"},
		{"long after", "GET", dirAdmin + "/users?after=" + strings.Repeat("a", 65), "", http.StatusBadRequest, "invalid_argument"},
		{"taken group", "POST", dirAdmin + "/groups", `{"id":"eng"}`, http.StatusConflict, "already_exists"},
		{"bad group ID", "POST", dirAdmin + "/groups", `{"id":"a b"}`, http.StatusBadRequest, "invalid_argument"},
		{"get no group", "GET", dirAdmin + "/groups/none", "", http.StatusNotFound, "not_found"},
		{"delete no group", "DELETE", dirAdmin + "/groups/none", "", http.StatusNotFound, "not_found"},
		{"cycle", "PUT", dirAdmin + "/groups/devs/members/group/eng", "", http.StatusConflict, "nesting_cycle"},
		{"bad kind", "PUT", dirAdmin + "/groups/eng/members/robot/r2", "", http.StatusBadRequest, "invalid_argument"},
		{"no such member", "PUT", dirAdmin + "/groups/eng/members/user/u-nobody", "", http.StatusNotFound, "not_found"},
		{"not a member", "DELETE", dirAdmin + "/groups/eng/members/user/u-alice", "", http.StatusNotFound, "not_found"},
		{"bad tenant", "GET", "/admin/tenants/Acme/users", "", http.StatusBadRequest, "invalid_argument"},
		{"unknown tenant", "GET", "/admin/tenants/acme/users", "", http.StatusNotFound, "tenant_not_found"},
		{"unknown tenant write", "POST", "/admin/tenants/acme/groups", `{"id":"x"}`, http.StatusNotFound, "tenant_not_found"},
	} {
		resp, out := h.dirAdminDo(c.method, c.path, c.body)
		h.want(c.name, resp, out, c.status, c.code)
	}
	// Nothing was left behind by a refused create.
	if _, err := h.dl.Users.User(tenant.Default, "u-x"); err == nil {
		t.Error("a refused create left user u-x")
	}
	if u, _, _ := h.dl.Users.Users(tenant.Default, directory.Page{}); len(u) != 5 {
		t.Errorf("%d users after refusals", len(u))
	}
	h.expectAudit("directory_request_rejected", "unsupported_hash")
	h.expectAudit("directory_request_rejected", "nesting_cycle")
	h.expectAudit("directory_request_rejected", "already_exists")
}

// TestDirectoryAdminSchemaAndNesting: the tenant's attribute schema and
// the nesting limit hold through the API, and an imported PBKDF2 hash
// shows its digest.
func TestDirectoryAdminSchemaAndNesting(t *testing.T) {
	h := newPWHarness(t, nil)
	if err := h.dl.Users.SetSchema(tenant.Default, directory.KindUser, directory.Schema{
		Attributes: map[string]directory.Attribute{"desk": {Type: "string", MaxLength: 4}}}); err != nil {
		t.Fatal(err)
	}
	resp, out := h.dirAdminDo("POST", dirAdmin+"/users", `{"id":"u-x","username":"x","attributes":{"desk":"too long"}}`)
	h.want("attribute too long", resp, out, http.StatusBadRequest, "attributes_invalid")
	resp, out = h.dirAdminDo("PATCH", dirAdmin+"/users/u-alice", `{"attributes":{"floor":3}}`)
	h.want("attribute not in the schema", resp, out, http.StatusBadRequest, "attributes_invalid")
	resp, out = h.dirAdminDo("PATCH", dirAdmin+"/users/u-alice", `{"attributes":{"desk":"4b"},"email":"alice@example.org"}`)
	h.want("attribute in the schema", resp, out, http.StatusOK, "")
	if field(out, "user", "attributes", "desk") != "4b" || field(out, "user", "email_verified") != false {
		t.Fatalf("alice after the change: %v", out)
	}

	// A chain of MaxDepth groups takes no more.
	prev := ""
	for i := range directory.MaxDepth + 1 {
		id := "g" + string(rune('a'+i))
		resp, out = h.dirAdminDo("POST", dirAdmin+"/groups", `{"id":"`+id+`"}`)
		h.want("create "+id, resp, out, http.StatusCreated, "")
		if prev != "" {
			resp, out = h.dirAdminDo("PUT", dirAdmin+"/groups/"+prev+"/members/group/"+id, "")
			want, code := http.StatusNoContent, ""
			if i == directory.MaxDepth {
				want, code = http.StatusConflict, "nesting_too_deep"
			}
			h.want("nest "+id, resp, out, want, code)
		}
		prev = id
	}

	resp, out = h.dirAdminDo("PUT", dirAdmin+"/users/u-dave/password",
		`{"hash":"pbkdf2_sha256$1000$c2FsdA$ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U="}`)
	h.want("import PBKDF2", resp, out, http.StatusOK, "")
	if field(out, "password", "algorithm") != "pbkdf2" || field(out, "password", "digest") != "sha256" {
		t.Fatalf("dave's PBKDF2 hash: %v", out)
	}
	resp, out = h.dirAdminDo("GET", dirAdmin+"/groups?limit=2&after=ga", "")
	h.want("groups after ga", resp, out, http.StatusOK, "")
	if l, _ := out["groups"].([]any); len(l) != 2 || field(l[0].(map[string]any), "id") != "gb" {
		t.Fatalf("groups after ga: %v", out)
	}
	h.expectAudit("directory_request_rejected", "attributes_invalid")
}

// TestDirectoryAdminCreateRollback: a create whose password cannot be
// stored removes the user it made.
func TestDirectoryAdminCreateRollback(t *testing.T) {
	h := newPWHarness(t, nil)
	// Parameters the store cannot read make Set fail after the user is
	// created.
	if _, err := h.ts.Update(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, []byte(`{"time":"x"}`), directory.PasswordParamsRow)
	}); err != nil {
		t.Fatal(err)
	}
	resp, out := h.dirAdminDo("POST", dirAdmin+"/users", `{"id":"u-x","username":"x","password":"long enough"}`)
	h.want("create with broken parameters", resp, out, http.StatusBadRequest, "invalid_argument")
	if _, err := h.dl.Users.User(tenant.Default, "u-x"); err == nil {
		t.Error("the user stayed without its password")
	}
	if _, err := h.dl.Users.UserByUsername(tenant.Default, "x"); err == nil {
		t.Error("the username stayed claimed")
	}
}

// TestDirectoryAdminWithoutDirectory: a gateway that keeps no directory
// says so.
func TestDirectoryAdminWithoutDirectory(t *testing.T) {
	h := newHarness(t, harnessOpts{adminToken: "directory-admin-token"})
	resp, out := h.adminDo("GET", dirAdmin+"/users", "directory-admin-token", "")
	if resp.StatusCode != http.StatusNotFound || errCode(out) != "not_found" {
		t.Fatalf("no directory: %d %v", resp.StatusCode, out)
	}
	if resp, _ := h.adminDo("GET", dirAdmin+"/users", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without the admin token: %d", resp.StatusCode)
	}
}
