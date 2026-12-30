package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The directory admin API: a tenant's users, their passwords, groups and
// group members, on the admin listener. It needs Options.Directory.

// maxDirectoryBody bounds the body of a directory write: a record's
// attributes take at most directory.MaxAttributesSize as JSON, and the
// rest of it is small.
const maxDirectoryBody = 64 << 10

// directoryRoutes registers the directory admin API:
//
//	GET    /admin/tenants/{tenant}/users                               a page of users (?after=ID&limit=N)
//	POST   /admin/tenants/{tenant}/users                               create one (body: a user, with "password" or "password_hash")
//	GET    /admin/tenants/{tenant}/users/{id}                          one, with its groups and how its password is stored
//	PATCH  /admin/tenants/{tenant}/users/{id}                          change the members the body names
//	DELETE /admin/tenants/{tenant}/users/{id}                          delete one, its password and memberships
//	PUT    /admin/tenants/{tenant}/users/{id}/password                 set ({"password"}) or import ({"hash"}) its password
//	DELETE /admin/tenants/{tenant}/users/{id}/password                 remove it
//	GET    /admin/tenants/{tenant}/groups                              a page of groups
//	POST   /admin/tenants/{tenant}/groups                              create one
//	GET    /admin/tenants/{tenant}/groups/{id}                         one, with its direct members
//	DELETE /admin/tenants/{tenant}/groups/{id}                         delete one
//	PUT    /admin/tenants/{tenant}/groups/{id}/members/{kind}/{member} add a user or group
//	DELETE /admin/tenants/{tenant}/groups/{id}/members/{kind}/{member} remove one
//	GET    /admin/tenants/{tenant}/password-policy                     the tenant's password policy
//	PUT    /admin/tenants/{tenant}/password-policy                     give it one of its own
//	DELETE /admin/tenants/{tenant}/password-policy                     go back to the gateway's
func (s *Server) directoryRoutes() {
	users, groups := "/admin/tenants/{tenant}/users", "/admin/tenants/{tenant}/groups"
	s.route(s.adminMux, "GET "+users, s.adminOnly(s.handleListUsers))
	s.route(s.adminMux, "POST "+users, s.adminOnly(s.handleCreateUser))
	s.route(s.adminMux, "GET "+users+"/{id}", s.adminOnly(s.handleGetUser))
	s.route(s.adminMux, "PATCH "+users+"/{id}", s.adminOnly(s.handleUpdateUser))
	s.route(s.adminMux, "DELETE "+users+"/{id}", s.adminOnly(s.handleDeleteUser))
	s.route(s.adminMux, "PUT "+users+"/{id}/password", s.adminOnly(s.handleSetPassword))
	s.route(s.adminMux, "DELETE "+users+"/{id}/password", s.adminOnly(s.handleRemovePassword))
	s.route(s.adminMux, "GET "+groups, s.adminOnly(s.handleListGroups))
	s.route(s.adminMux, "POST "+groups, s.adminOnly(s.handleCreateGroup))
	s.route(s.adminMux, "GET "+groups+"/{id}", s.adminOnly(s.handleGetGroup))
	s.route(s.adminMux, "DELETE "+groups+"/{id}", s.adminOnly(s.handleDeleteGroup))
	s.route(s.adminMux, "PUT "+groups+"/{id}/members/{kind}/{member}", s.adminOnly(s.handleAddMember))
	s.route(s.adminMux, "DELETE "+groups+"/{id}/members/{kind}/{member}", s.adminOnly(s.handleRemoveGroupMember))
	policy := "/admin/tenants/{tenant}/password-policy"
	s.route(s.adminMux, "GET "+policy, s.adminOnly(s.handleGetPasswordPolicy))
	s.route(s.adminMux, "PUT "+policy, s.adminOnly(s.handleSetPasswordPolicy))
	s.route(s.adminMux, "DELETE "+policy, s.adminOnly(s.handleResetPasswordPolicy))
}

// dirCall is one directory admin call: the directory, the tenant the
// path names, and what it does, for its audit records.
type dirCall struct {
	dl     *DirectoryLogin
	tenant string
	kind   string // user, group, member, password, password_policy
	op     string
	id     string
}

// directoryCall returns the directory and the tenant the path names, or
// writes why the call cannot be served: 404 on a gateway that keeps no
// directory, 400 for a malformed tenant ID.
func (s *Server) directoryCall(w http.ResponseWriter, r *http.Request, kind, op string) (*dirCall, bool) {
	dl := s.opts.Directory
	if dl == nil {
		writeError(w, r, http.StatusNotFound, "not_found", "this gateway keeps no user directory; it needs a data directory, or tenancy")
		return nil, false
	}
	tid := r.PathValue("tenant")
	if len(tid) > tenant.MaxIDLen || tenant.In(tid).Validate() != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "tenant must be a tenant ID in lowercase letters, digits and inner hyphens")
		return nil, false
	}
	return &dirCall{dl: dl, tenant: tid, kind: kind, op: op, id: r.PathValue("id")}, true
}

// subject is the audit subject of the call: the user, or the group.
func (c *dirCall) subject() string {
	switch c.kind {
	case "group", "member":
		return "group:" + c.id
	case "password_policy":
		return "tenant:" + c.tenant
	}
	return "user:" + c.id
}

// written audits a change the call made.
func (s *Server) dirWritten(ctx context.Context, c *dirCall, p audit.DirectoryWritten) {
	p.Kind, p.ID, p.Op = c.kind, c.id, c.op
	attrs := []slog.Attr{slog.String("kind", c.kind), slog.String("id", c.id), slog.String("op", c.op)}
	if p.Member != "" {
		attrs = append(attrs, slog.String("member", p.Member))
	}
	if p.Algorithm != "" {
		attrs = append(attrs, slog.String("algorithm", p.Algorithm))
	}
	s.audit(ctx, audit.Envelope{Tenant: c.tenant, Actor: "admin", Subject: c.subject(),
		Action: "directory_" + c.kind + "." + c.op}, p, attrs...)
}

// dirRefused answers an error of the call. A write (op set) the
// directory or password store refused is audited; errors of the tenant
// registry and of storage are answered as an admin call in the tenant is.
func (s *Server) dirRefused(w http.ResponseWriter, r *http.Request, c *dirCall, err error) {
	status, reason := directoryRefusal(err)
	if c.op != "" && status != 0 {
		s.audit(r.Context(), audit.Envelope{Tenant: c.tenant, Actor: "admin", Subject: c.subject(),
			Action: "directory_" + c.kind + "." + c.op, Decision: audit.Deny},
			audit.DirectoryRequestRejected{Kind: c.kind, ID: c.id, Op: c.op, Reason: reason, Error: audit.Clean(err.Error(), 1024)},
			slog.String("kind", c.kind), slog.String("id", c.id), slog.String("op", c.op),
			slog.String("reason", reason), slog.String("error", err.Error()))
	}
	if status == 0 {
		s.adminRefuse(w, r, tenant.In(c.tenant), err)
		return
	}
	writeError(w, r, status, reason, err.Error())
}

// directoryRefusal is the status and reason of an error of the
// directory or the password store; 0 for any other. A password the
// tenant's policy refuses answers with the policy's reason.
func directoryRefusal(err error) (int, string) {
	var pe *password.PolicyError
	switch {
	case errors.As(err, &pe):
		return http.StatusBadRequest, pe.Reason
	case errors.Is(err, breach.ErrUnavailable):
		return http.StatusServiceUnavailable, "breach_check_unavailable"
	case errors.Is(err, directory.ErrSchema):
		return http.StatusBadRequest, "attributes_invalid"
	case errors.Is(err, directory.ErrInvalid), errors.Is(err, password.ErrInvalid):
		return http.StatusBadRequest, "invalid_argument"
	case errors.Is(err, password.ErrUnsupported):
		return http.StatusBadRequest, "unsupported_hash"
	case errors.Is(err, password.ErrTooCostly):
		return http.StatusBadRequest, "hash_too_costly"
	case errors.Is(err, directory.ErrNotFound), errors.Is(err, password.ErrNotFound), errors.Is(err, password.ErrNoPassword):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, directory.ErrExists):
		return http.StatusConflict, "already_exists"
	case errors.Is(err, directory.ErrCycle):
		return http.StatusConflict, "nesting_cycle"
	case errors.Is(err, directory.ErrTooDeep):
		return http.StatusConflict, "nesting_too_deep"
	case errors.Is(err, directory.ErrBusy):
		return http.StatusConflict, "busy"
	}
	return 0, ""
}

// readDirectoryBody reads a JSON body of a directory write into v,
// strictly, or writes why it cannot.
func readDirectoryBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := readJSONBody(w, r, maxDirectoryBody)
	if !ok {
		return false
	}
	if err := decodeStrict(body, v); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
		return false
	}
	return true
}

// page reads ?after= and ?limit=, or writes why they are refused.
func page(w http.ResponseWriter, r *http.Request) (directory.Page, bool) {
	q := r.URL.Query()
	p := directory.Page{After: q.Get("after")}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > directory.MaxPage {
			writeError(w, r, http.StatusBadRequest, "invalid_argument", "limit must be 1-"+strconv.Itoa(directory.MaxPage))
			return p, false
		}
		p.Limit = n
	}
	if len(p.After) > directory.MaxIDLen {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "after must be an ID")
		return p, false
	}
	return p, true
}

// userJSON is a user as the admin API shows it.
func userJSON(u directory.User) map[string]any {
	out := map[string]any{"id": u.ID, "username": u.Username, "disabled": u.Disabled,
		"created": u.Created.Format(time.RFC3339), "updated": u.Updated.Format(time.RFC3339)}
	if u.Email != "" {
		out["email"], out["email_verified"] = u.Email, u.EmailVerified
	}
	if u.DisplayName != "" {
		out["display_name"] = u.DisplayName
	}
	if len(u.Attributes) > 0 {
		out["attributes"] = u.Attributes
	}
	return out
}

// groupJSON is a group as the admin API shows it.
func groupJSON(g directory.Group) map[string]any {
	out := map[string]any{"id": g.ID, "created": g.Created.Format(time.RFC3339), "updated": g.Updated.Format(time.RFC3339)}
	if g.DisplayName != "" {
		out["display_name"] = g.DisplayName
	}
	if g.Description != "" {
		out["description"] = g.Description
	}
	if len(g.Attributes) > 0 {
		out["attributes"] = g.Attributes
	}
	return out
}

// passwordJSON is how a user's password is stored, never the hash.
func passwordJSON(st password.Status) map[string]any {
	out := map[string]any{"algorithm": string(st.Algorithm), "imported": st.Imported, "current": st.Current,
		"updated": st.Updated.Format(time.RFC3339)}
	if st.Digest != "" {
		out["digest"] = st.Digest
	}
	return out
}

// newPassword is a password given in a write: a plain one to hash, or a
// hash from another system to import. At most one is set.
type newPassword struct {
	Password string `json:"password,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

// check refuses a password that cannot be stored, before anything is
// written: both or (when required) neither given, a plain password that
// is not 1 to password.MaxLen bytes of UTF-8, or a hash Parse refuses.
func (np newPassword) check(required bool) error {
	switch {
	case np.Password != "" && np.Hash != "":
		return errors.Join(password.ErrInvalid, errors.New("give a password or a hash, not both"))
	case np.Password == "" && np.Hash == "":
		if required {
			return errors.Join(password.ErrInvalid, errors.New("give a password or a hash"))
		}
	case np.Hash != "":
		_, err := password.Parse(np.Hash, password.DefaultLimits)
		return err
	case len(np.Password) > password.MaxLen || !utf8.ValidString(np.Password):
		return errors.Join(password.ErrInvalid, errors.New("a password is valid UTF-8 of 1 to "+strconv.Itoa(password.MaxLen)+" bytes"))
	}
	return nil
}

// storePassword sets or imports np as user id's password and audits it.
// A plain password is held to the tenant's password policy; an imported
// hash cannot be, since its password is not known.
func (s *Server) storePassword(ctx context.Context, c *dirCall, np newPassword) error {
	pc := *c
	pc.kind = "password"
	if np.Hash != "" {
		if err := c.dl.Passwords.Import(c.tenant, c.id, np.Hash); err != nil {
			return err
		}
		h, _ := password.Parse(np.Hash, password.DefaultLimits)
		pc.op = "import"
		s.dirWritten(ctx, &pc, audit.DirectoryWritten{Algorithm: string(h.Algorithm)})
		return nil
	}
	ch, err := c.dl.Passwords.Change(ctx, c.tenant, c.id, np.Password)
	if ch.Breach.Err != nil {
		// Allowed unchecked: passwords.breach.on_error is "allow".
		s.log.WarnContext(ctx, "breached-password check unavailable; password allowed unchecked",
			slog.String("tenant", c.tenant), slog.String("user", c.id), slog.String("error", ch.Breach.Err.Error()))
	}
	if err != nil {
		return err
	}
	pc.op = "set"
	s.dirWritten(ctx, &pc, audit.DirectoryWritten{})
	return nil
}

// handleListUsers: GET /admin/tenants/{tenant}/users.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "user", "")
	if !ok {
		return
	}
	p, ok := page(w, r)
	if !ok {
		return
	}
	list, next, err := c.dl.Users.Users(c.tenant, p)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, u := range list {
		out = append(out, userJSON(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": c.tenant, "users": out, "next": next})
}

// handleCreateUser: POST /admin/tenants/{tenant}/users with a user, and
// optionally its password ("password") or an imported hash
// ("password_hash"). The password is checked before the user is created,
// and the user is removed again if it cannot be stored, so a create
// either makes both or neither.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "user", "create")
	if !ok {
		return
	}
	var in struct {
		ID            string         `json:"id"`
		Username      string         `json:"username"`
		Email         string         `json:"email"`
		EmailVerified bool           `json:"email_verified"`
		DisplayName   string         `json:"display_name"`
		Disabled      bool           `json:"disabled"`
		Attributes    map[string]any `json:"attributes"`
		Password      string         `json:"password"`
		PasswordHash  string         `json:"password_hash"`
	}
	if !readDirectoryBody(w, r, &in) {
		return
	}
	c.id = in.ID
	np := newPassword{Password: in.Password, Hash: in.PasswordHash}
	if err := np.check(false); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	u, err := c.dl.Users.CreateUser(c.tenant, directory.User{ID: in.ID, Username: in.Username, Email: in.Email,
		EmailVerified: in.EmailVerified, DisplayName: in.DisplayName, Disabled: in.Disabled, Attributes: in.Attributes})
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	c.id = u.ID
	if np != (newPassword{}) {
		if err := s.storePassword(r.Context(), c, np); err != nil {
			if derr := c.dl.Users.DeleteUser(c.tenant, u.ID); derr != nil {
				err = errors.Join(err, derr)
			}
			s.dirRefused(w, r, c, err)
			return
		}
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	out := map[string]any{"tenant": c.tenant, "user": userJSON(u)}
	if st, err := c.dl.Passwords.Status(c.tenant, u.ID); err == nil {
		out["password"] = passwordJSON(st)
	}
	writeJSON(w, http.StatusCreated, out)
}

// handleGetUser: GET /admin/tenants/{tenant}/users/{id}: the user, every
// group it is in (through nested groups too, as sign-in sees them), and
// how its password is stored ("password": null without one).
func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "user", "")
	if !ok {
		return
	}
	u, err := c.dl.Users.User(c.tenant, c.id)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	groups, err := c.dl.Users.GroupsOf(c.tenant, directory.UserMember(u.ID), true)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	out := map[string]any{"tenant": c.tenant, "user": userJSON(u), "groups": nonNil(groups), "password": nil}
	consents, err := c.dl.Users.Consents(c.tenant, u.ID)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	if len(consents) > 0 {
		// The documents the user accepted at registration, and when.
		out["consents"] = consents
	}
	switch st, err := c.dl.Passwords.Status(c.tenant, u.ID); {
	case err == nil:
		out["password"] = passwordJSON(st)
	case !errors.Is(err, password.ErrNoPassword):
		s.dirRefused(w, r, c, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleUpdateUser: PATCH /admin/tenants/{tenant}/users/{id} changes the
// members the body names and leaves the rest; "attributes" replaces them
// all. Disabling a user stops its sign-ins; sessions it already has last
// until they end or are revoked (POST /admin/sessions/revoke).
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "user", "update")
	if !ok {
		return
	}
	var in struct {
		Username      *string         `json:"username"`
		Email         *string         `json:"email"`
		EmailVerified *bool           `json:"email_verified"`
		DisplayName   *string         `json:"display_name"`
		Disabled      *bool           `json:"disabled"`
		Attributes    *map[string]any `json:"attributes"`
	}
	if !readDirectoryBody(w, r, &in) {
		return
	}
	u, err := c.dl.Users.UpdateUser(c.tenant, c.id, func(u *directory.User) error {
		if in.Username != nil {
			u.Username = *in.Username
		}
		if in.Email != nil {
			u.Email = *in.Email
		}
		if in.EmailVerified != nil {
			u.EmailVerified = *in.EmailVerified
		}
		if in.DisplayName != nil {
			u.DisplayName = *in.DisplayName
		}
		if in.Disabled != nil {
			u.Disabled = *in.Disabled
		}
		if in.Attributes != nil {
			u.Attributes = *in.Attributes
		}
		return nil
	})
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	writeJSON(w, http.StatusOK, map[string]any{"tenant": c.tenant, "user": userJSON(u)})
}

// handleDeleteUser: DELETE /admin/tenants/{tenant}/users/{id}.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "user", "delete")
	if !ok {
		return
	}
	if err := c.dl.Users.DeleteUser(c.tenant, c.id); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	w.WriteHeader(http.StatusNoContent)
}

// handleSetPassword: PUT /admin/tenants/{tenant}/users/{id}/password
// {"password": "..."} hashes and stores a password; {"hash": "..."}
// imports a hash from another system, replaced at the user's next
// sign-in.
func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "password", "set")
	if !ok {
		return
	}
	var np newPassword
	if !readDirectoryBody(w, r, &np) {
		return
	}
	if np.Hash != "" {
		c.op = "import"
	}
	if err := np.check(true); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	if err := s.storePassword(r.Context(), c, np); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	st, err := c.dl.Passwords.Status(c.tenant, c.id)
	if err != nil {
		c.op = "" // stored: nothing more to audit
		s.dirRefused(w, r, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": c.tenant, "user": c.id, "password": passwordJSON(st)})
}

// handleRemovePassword: DELETE /admin/tenants/{tenant}/users/{id}/password.
// The user can no longer sign in with a password.
func (s *Server) handleRemovePassword(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "password", "remove")
	if !ok {
		return
	}
	if _, err := c.dl.Users.User(c.tenant, c.id); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	if err := c.dl.Passwords.Remove(c.tenant, c.id); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	w.WriteHeader(http.StatusNoContent)
}

// handleListGroups: GET /admin/tenants/{tenant}/groups.
func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "group", "")
	if !ok {
		return
	}
	p, ok := page(w, r)
	if !ok {
		return
	}
	list, next, err := c.dl.Users.Groups(c.tenant, p)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, g := range list {
		out = append(out, groupJSON(g))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": c.tenant, "groups": out, "next": next})
}

// handleCreateGroup: POST /admin/tenants/{tenant}/groups
// {"id", "display_name", "description", "attributes"}.
func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "group", "create")
	if !ok {
		return
	}
	var body struct {
		ID          string         `json:"id"`
		DisplayName string         `json:"display_name"`
		Description string         `json:"description"`
		Attributes  map[string]any `json:"attributes"`
	}
	if !readDirectoryBody(w, r, &body) {
		return
	}
	in := directory.Group{ID: body.ID, DisplayName: body.DisplayName, Description: body.Description, Attributes: body.Attributes}
	c.id = in.ID
	g, err := c.dl.Users.CreateGroup(c.tenant, in)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": c.tenant, "group": groupJSON(g)})
}

// handleGetGroup: GET /admin/tenants/{tenant}/groups/{id}: the group and
// its direct members, each "user:<id>" or "group:<id>".
func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "group", "")
	if !ok {
		return
	}
	g, err := c.dl.Users.Group(c.tenant, c.id)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	members, err := c.dl.Users.Members(c.tenant, c.id)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.String())
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": c.tenant, "group": groupJSON(g), "members": out})
}

// handleDeleteGroup: DELETE /admin/tenants/{tenant}/groups/{id}.
func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "group", "delete")
	if !ok {
		return
	}
	if err := c.dl.Users.DeleteGroup(c.tenant, c.id); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	w.WriteHeader(http.StatusNoContent)
}

// memberOf returns the member the path names, or writes why it is
// refused.
func memberOf(w http.ResponseWriter, r *http.Request) (directory.Member, bool) {
	m := directory.Member{Kind: r.PathValue("kind"), ID: r.PathValue("member")}
	if m.Kind != directory.KindUser && m.Kind != directory.KindGroup {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", `kind must be "user" or "group"`)
		return m, false
	}
	return m, true
}

// handleAddMember: PUT /admin/tenants/{tenant}/groups/{id}/members/
// {kind}/{member}. Adding a member that is already there is not an
// error.
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	s.changeMember(w, r, "add", func(c *dirCall, m directory.Member) error {
		err := c.dl.Users.AddMember(c.tenant, c.id, m)
		if errors.Is(err, directory.ErrExists) {
			return nil
		}
		return err
	})
}

// handleRemoveGroupMember: DELETE /admin/tenants/{tenant}/groups/{id}/
// members/{kind}/{member}.
func (s *Server) handleRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	s.changeMember(w, r, "remove", func(c *dirCall, m directory.Member) error {
		return c.dl.Users.RemoveMember(c.tenant, c.id, m)
	})
}

func (s *Server) changeMember(w http.ResponseWriter, r *http.Request, op string, fn func(*dirCall, directory.Member) error) {
	c, ok := s.directoryCall(w, r, "member", op)
	if !ok {
		return
	}
	m, ok := memberOf(w, r)
	if !ok {
		return
	}
	if err := fn(c, m); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{Member: m.String()})
	w.WriteHeader(http.StatusNoContent)
}

// policyJSON is a tenant's password policy as the admin API shows it.
func policyJSON(tenantID string, tp password.TenantPolicy) map[string]any {
	source := "gateway"
	if tp.Own {
		source = "tenant"
	}
	return map[string]any{"tenant": tenantID, "source": source, "policy": map[string]any{
		"min_length": tp.Policy.MinLength, "max_length": tp.Policy.MaxLength, "history": tp.Policy.History}}
}

// handleGetPasswordPolicy: GET /admin/tenants/{tenant}/password-policy:
// the policy new passwords are held to, and whether it is the tenant's
// own ("source": "tenant") or the gateway's passwords.policy.
func (s *Server) handleGetPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "password_policy", "")
	if !ok {
		return
	}
	s.answerPolicy(w, r, c, http.StatusOK)
}

// handleSetPasswordPolicy: PUT /admin/tenants/{tenant}/password-policy
// {"min_length", "max_length", "history"} gives the tenant a policy of
// its own; a member left out takes its default (8, 128, 0), not the
// gateway's.
func (s *Server) handleSetPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "password_policy", "set")
	if !ok {
		return
	}
	var p password.Policy
	if !readDirectoryBody(w, r, &p) {
		return
	}
	if p == (password.Policy{}) {
		// The zero policy would read as a reset; store its resolved form.
		p = p.Resolved()
	}
	if err := c.dl.Passwords.SetPolicy(c.tenant, p); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	c.op = ""
	s.answerPolicy(w, r, c, http.StatusOK)
}

// handleResetPasswordPolicy: DELETE /admin/tenants/{tenant}/password-policy:
// the tenant goes back to the gateway's policy.
func (s *Server) handleResetPasswordPolicy(w http.ResponseWriter, r *http.Request) {
	c, ok := s.directoryCall(w, r, "password_policy", "remove")
	if !ok {
		return
	}
	if err := c.dl.Passwords.SetPolicy(c.tenant, password.Policy{}); err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	s.dirWritten(r.Context(), c, audit.DirectoryWritten{})
	c.op = ""
	s.answerPolicy(w, r, c, http.StatusOK)
}

func (s *Server) answerPolicy(w http.ResponseWriter, r *http.Request, c *dirCall, status int) {
	tp, err := c.dl.Passwords.Policy(c.tenant)
	if err != nil {
		s.dirRefused(w, r, c, err)
		return
	}
	writeJSON(w, status, policyJSON(c.tenant, tp))
}
