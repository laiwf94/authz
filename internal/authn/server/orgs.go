package server

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Organization members and invitations: the admin API that keeps them
// (/admin/tenants/{tenant}/orgs/{org}/members and /invitations) and the
// page at the organization's address where a user signs in and accepts
// an invitation (/invitation). Both need Tenancy.Orgs.

// purposeOrgAccept seals the accept form's CSRF token, bound to the
// session viewing the page and the invitation it shows.
const purposeOrgAccept = "org_accept"

// Limits of the organization API and page.
const (
	// maxInviteToken bounds the token of an invitation link: a sealed
	// token is about 200 bytes.
	maxInviteToken = 1024
	// maxOrgBody bounds the body of a member or invitation write.
	maxOrgBody = 16 << 10
)

// orgRoutes registers the organization admin API:
//
//	GET    /admin/tenants/{tenant}/orgs/{org}/members                     the members
//	PUT    /admin/tenants/{tenant}/orgs/{org}/members/{provider}/{sub}    store one (body: {"roles", "email"})
//	DELETE /admin/tenants/{tenant}/orgs/{org}/members/{provider}/{sub}    remove one
//	GET    /admin/tenants/{tenant}/orgs/{org}/invitations                 the invitations, in every state
//	POST   /admin/tenants/{tenant}/orgs/{org}/invitations                 make one (body: {"email", "roles", "ttl_seconds", "invited_by"})
//	GET    /admin/tenants/{tenant}/orgs/{org}/invitations/{id}            one
//	DELETE /admin/tenants/{tenant}/orgs/{org}/invitations/{id}            revoke one
//
// and the accept page on the public listener:
//
//	GET  /invitation?token=T[&provider=P]   show the invitation; with provider, sign in there first
//	POST /invitation/accept                 accept it (form: token, csrf)
func (s *Server) orgRoutes() {
	base := "/admin/tenants/{tenant}/orgs/{org}"
	s.route(s.adminMux, "GET "+base+"/members", s.adminOnly(s.handleListMembers))
	s.route(s.adminMux, "PUT "+base+"/members/{provider}/{subject...}", s.adminOnly(s.handlePutMember))
	s.route(s.adminMux, "DELETE "+base+"/members/{provider}/{subject...}", s.adminOnly(s.handleRemoveMember))
	s.route(s.adminMux, "GET "+base+"/invitations", s.adminOnly(s.handleListInvitations))
	s.route(s.adminMux, "POST "+base+"/invitations", s.adminOnly(s.handleInvite))
	s.route(s.adminMux, "GET "+base+"/invitations/{id}", s.adminOnly(s.handleGetInvitation))
	s.route(s.adminMux, "DELETE "+base+"/invitations/{id}", s.adminOnly(s.handleRevokeInvitation))

	s.route(s.public, "GET /invitation", s.limited(s.handleInvitationPage))
	s.route(s.public, "POST /invitation/accept", s.limited(s.handleAcceptInvitation))
}

// orgStore returns the organization store, the organization the path
// names and where it is served, or writes why the call cannot be served:
// 404 without Tenancy.Orgs, 400 for a malformed scope, and the tenant
// registry's refusal for an organization that is missing or disabled, or
// whose tenant is.
func (s *Server) orgStore(w http.ResponseWriter, r *http.Request) (*orgs.Store, tenant.Resolution, bool) {
	var st *orgs.Store
	if t := s.opts.Tenancy; t != nil {
		st = t.Orgs
	}
	if st == nil {
		writeError(w, r, http.StatusNotFound, "not_found", "this gateway keeps no organization members; they need tenancy")
		return nil, tenant.Resolution{}, false
	}
	tid, oid := r.PathValue("tenant"), r.PathValue("org")
	sc := tenant.InOrg(tid, oid)
	if len(tid) > tenant.MaxIDLen || len(oid) > tenant.MaxIDLen || sc.Validate() != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "tenant and org must be IDs in lowercase letters, digits and inner hyphens")
		return nil, tenant.Resolution{}, false
	}
	res, err := s.opts.Tenancy.Resolver.Address(sc)
	if err != nil {
		s.adminRefuse(w, r, sc, err)
		return nil, tenant.Resolution{}, false
	}
	return st, res, true
}

// orgRefused answers an organization store error of an admin call in
// scope sc and, for a write (kind member or invitation, op its action),
// audits the refusal. Errors of the tenant registry are refused as an
// admin call in the scope is.
func (s *Server) orgRefused(w http.ResponseWriter, r *http.Request, sc tenant.Scope, kind, id, op string, err error) {
	status, reason := 0, ""
	switch {
	case errors.Is(err, orgs.ErrInvalid):
		status, reason = http.StatusBadRequest, "invalid_argument"
	case errors.Is(err, orgs.ErrNotFound):
		status, reason = http.StatusNotFound, "not_found"
	case errors.Is(err, orgs.ErrAccepted):
		status, reason = http.StatusConflict, "already_accepted"
	}
	if op != "" {
		why := reason
		if why == "" {
			_, why = tenant.RefusalOf(err)
		}
		s.audit(r.Context(), audit.Envelope{Tenant: sc.String(), Actor: "admin", Subject: kind + ":" + id,
			Action: "org_" + kind + "." + op, Decision: audit.Deny},
			audit.OrgRequestRejected{Kind: kind, ID: id, Reason: why, Error: audit.Clean(err.Error(), 1024)},
			slog.String("kind", kind), slog.String("id", id), slog.String("reason", why), slog.String("error", err.Error()))
	}
	if status == 0 {
		s.adminRefuse(w, r, sc, err)
		return
	}
	writeError(w, r, status, reason, strings.TrimPrefix(err.Error(), "orgs: "))
}

// memberJSON is a member as the admin API shows it.
func memberJSON(m orgs.Member) map[string]any {
	out := map[string]any{"provider": m.Provider, "sub": m.Subject, "roles": nonNil(m.Roles),
		"added": m.Added.UTC().Format(time.RFC3339)}
	if m.Email != "" {
		out["email"] = m.Email
	}
	if m.Invitation != "" {
		out["invitation"] = m.Invitation
	}
	return out
}

// invitationJSON is an invitation as the admin API shows it, with its
// state at now.
func invitationJSON(in orgs.Invitation, now time.Time) map[string]any {
	out := map[string]any{"id": in.ID, "state": in.State(now), "roles": nonNil(in.Roles),
		"created": in.Created.UTC().Format(time.RFC3339), "expires": in.Expires.UTC().Format(time.RFC3339)}
	if in.Email != "" {
		out["email"] = in.Email
	}
	if in.InvitedBy != "" {
		out["invited_by"] = in.InvitedBy
	}
	if !in.Accepted.IsZero() {
		out["accepted"] = in.Accepted.UTC().Format(time.RFC3339)
		out["accepted_by"] = map[string]any{"provider": in.AcceptedBy.Provider, "sub": in.AcceptedBy.Subject, "email": in.AcceptedBy.Email}
	}
	if !in.Revoked.IsZero() {
		out["revoked"] = in.Revoked.UTC().Format(time.RFC3339)
	}
	return out
}

// handleListMembers: GET /admin/tenants/{tenant}/orgs/{org}/members.
func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	list, err := st.Members(res.Scope)
	if err != nil {
		s.orgRefused(w, r, res.Scope, "member", "", "", err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, m := range list {
		out = append(out, memberJSON(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "members": out})
}

// memberPath returns the provider and subject of the path, or writes why
// they are refused.
func memberPath(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	p, sub := r.PathValue("provider"), r.PathValue("subject")
	if p == "" || sub == "" || len(p) > orgs.MaxUserLen || len(sub) > orgs.MaxUserLen {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "name a provider and a subject of 1-255 bytes")
		return "", "", false
	}
	return p, sub, true
}

// handlePutMember: PUT /admin/tenants/{tenant}/orgs/{org}/members/
// {provider}/{sub} {"roles": [...], "email": "..."} makes the user a
// member with exactly those roles. The provider must be one the tenant
// is served with: a member of another provider could never sign in as
// one.
func (s *Server) handlePutMember(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	pid, sub, ok := memberPath(w, r)
	if !ok {
		return
	}
	body, ok := readOrgBody(w, r)
	if !ok {
		return
	}
	var in struct {
		Roles []string `json:"roles"`
		Email string   `json:"email"`
	}
	if err := decodeStrict(body, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	id := pid + "/" + sub
	rt, err := s.runtimeFor(r.Context(), res.Scope.Tenant)
	if err != nil {
		s.adminRefuse(w, r, res.Scope, err)
		return
	}
	if rt.providers[pid] == nil {
		s.orgRefused(w, r, res.Scope, "member", id, "put", errors.Join(orgs.ErrInvalid,
			errors.New("the tenant has no provider "+quote(pid))))
		return
	}
	m, err := st.PutMember(res.Scope, orgs.Member{Provider: pid, Subject: sub, Email: in.Email, Roles: in.Roles})
	if err != nil {
		s.orgRefused(w, r, res.Scope, "member", id, "put", err)
		return
	}
	s.audit(r.Context(), audit.Envelope{Tenant: res.Scope.String(), Actor: "admin", Subject: "member:" + id, Action: "org_member.put"},
		audit.OrgMemberWritten{Provider: pid, Subject: sub, Op: "put", Roles: m.Roles},
		slog.String("provider", pid), slog.String("sub", sub), slog.Any("roles", m.Roles))
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "member": memberJSON(m)})
}

// handleRemoveMember: DELETE /admin/tenants/{tenant}/orgs/{org}/members/
// {provider}/{sub}.
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	pid, sub, ok := memberPath(w, r)
	if !ok {
		return
	}
	id := pid + "/" + sub
	if err := st.RemoveMember(res.Scope, pid, sub); err != nil {
		s.orgRefused(w, r, res.Scope, "member", id, "remove", err)
		return
	}
	s.audit(r.Context(), audit.Envelope{Tenant: res.Scope.String(), Actor: "admin", Subject: "member:" + id, Action: "org_member.remove"},
		audit.OrgMemberWritten{Provider: pid, Subject: sub, Op: "remove"},
		slog.String("provider", pid), slog.String("sub", sub))
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "removed": map[string]string{"provider": pid, "sub": sub}})
}

// handleListInvitations: GET /admin/tenants/{tenant}/orgs/{org}/
// invitations, the oldest first, each with its state. Tokens are never
// shown again after the invitation is made.
func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	list, err := st.Invitations(res.Scope)
	if err != nil {
		s.orgRefused(w, r, res.Scope, "invitation", "", "", err)
		return
	}
	now := s.now()
	out := make([]map[string]any, 0, len(list))
	for _, in := range list {
		out = append(out, invitationJSON(in, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "invitations": out})
}

// handleGetInvitation: GET /admin/tenants/{tenant}/orgs/{org}/
// invitations/{id}.
func (s *Server) handleGetInvitation(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	in, err := st.Invitation(res.Scope, r.PathValue("id"))
	if err != nil {
		s.orgRefused(w, r, res.Scope, "invitation", "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "invitation": invitationJSON(in, s.now())})
}

// invitationURL is the accept page of an invitation's token at the
// organization's address.
func invitationURL(public, tok string) string {
	return public + "/invitation?" + url.Values{"token": {tok}}.Encode()
}

// handleInvite: POST /admin/tenants/{tenant}/orgs/{org}/invitations
// {"email", "roles", "ttl_seconds", "invited_by"} makes an invitation and
// answers 201 with it, its token and the link to its accept page at the
// organization's address. The token is shown only here.
func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	body, ok := readOrgBody(w, r)
	if !ok {
		return
	}
	var in struct {
		Email      string   `json:"email"`
		Roles      []string `json:"roles"`
		TTLSeconds int64    `json:"ttl_seconds"`
		InvitedBy  string   `json:"invited_by"`
	}
	if err := decodeStrict(body, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > int64(orgs.MaxInviteTTL/time.Second) {
		s.orgRefused(w, r, res.Scope, "invitation", "", "create", errors.Join(orgs.ErrInvalid,
			errors.New("ttl_seconds must be between 1 and "+strconv.FormatInt(int64(orgs.MaxInviteTTL/time.Second), 10)+", or 0 for the default")))
		return
	}
	inv, tok, err := st.Invite(res.Scope, orgs.InviteOptions{Email: in.Email, Roles: in.Roles,
		TTL: time.Duration(in.TTLSeconds) * time.Second, InvitedBy: in.InvitedBy})
	if err != nil {
		s.orgRefused(w, r, res.Scope, "invitation", "", "create", err)
		return
	}
	s.audit(r.Context(), audit.Envelope{Tenant: res.Scope.String(), Actor: "admin", Subject: "invitation:" + inv.ID, Action: "org_invitation.create"},
		audit.OrgInvitationWritten{ID: inv.ID, Op: "create", Email: inv.Email, Roles: inv.Roles, Expires: inv.Expires.Unix()},
		slog.String("id", inv.ID), slog.String("email", inv.Email), slog.Any("roles", inv.Roles), slog.Time("expires", inv.Expires))
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org,
		"invitation": invitationJSON(inv, s.now()), "token": tok, "url": invitationURL(res.PublicURL, tok)})
}

// handleRevokeInvitation: DELETE /admin/tenants/{tenant}/orgs/{org}/
// invitations/{id} revokes a pending (or expired) invitation; revoking
// it again answers the same. An accepted invitation is 409.
func (s *Server) handleRevokeInvitation(w http.ResponseWriter, r *http.Request) {
	st, res, ok := s.orgStore(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	in, err := st.Revoke(res.Scope, id)
	if err != nil {
		s.orgRefused(w, r, res.Scope, "invitation", printableASCII(id, 64), "revoke", err)
		return
	}
	s.audit(r.Context(), audit.Envelope{Tenant: res.Scope.String(), Actor: "admin", Subject: "invitation:" + in.ID, Action: "org_invitation.revoke"},
		audit.OrgInvitationWritten{ID: in.ID, Op: "revoke", Email: in.Email, Roles: in.Roles},
		slog.String("id", in.ID))
	writeJSON(w, http.StatusOK, map[string]any{"tenant": res.Scope.Tenant, "org": res.Scope.Org, "invitation": invitationJSON(in, s.now())})
}

// readOrgBody reads a JSON body of at most maxOrgBody bytes, or writes
// why it is refused.
func readOrgBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	return readJSONBody(w, r, maxOrgBody)
}

// readJSONBody reads a JSON body of at most limit bytes, or writes why
// it cannot.
func readJSONBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "Content-Type must be application/json")
		return nil, false
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, limit)); err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "invalid_argument", "request body is too large or unreadable")
		return nil, false
	}
	return buf.Bytes(), true
}

// invitationPage is what the accept page needs of a request: the
// organization store, the organization the token names, and its
// invitation.
type invitationPage struct {
	st  *orgs.Store
	sc  tenant.Scope
	inv orgs.Invitation
	org string // display name, or the organization's ID
}

// openInvitation opens the token of an accept page request at here, or
// writes the page that says why it cannot be accepted. A request at
// another address than the organization's is sent there.
func (s *Server) openInvitation(w http.ResponseWriter, r *http.Request, here *site, tok string) (*invitationPage, bool) {
	var st *orgs.Store
	if t := s.opts.Tenancy; t != nil {
		st = t.Orgs
	}
	if st == nil {
		s.errorPage(w, r, http.StatusNotFound, "Page not found", "This gateway does not keep organization invitations.", "")
		return nil, false
	}
	if tok == "" || len(tok) > maxInviteToken {
		s.errorPage(w, r, http.StatusBadRequest, "Invitation not valid", "This invitation link is incomplete. Open the link you were sent again.", "")
		return nil, false
	}
	// The link is sent to its organization's address, or refused, before
	// its invitation is read: a page served in another scope reads none
	// of that organization's rows, so says nothing of the invitation's
	// state (#91).
	sc, err := st.LinkScope(tok)
	if err != nil {
		s.invitationRefusedPage(w, r, err)
		return nil, false
	}
	if here.scope != sc {
		res, err := s.opts.Tenancy.Resolver.Address(sc)
		if err == nil && res.PublicURL != here.public && res.Source != tenant.SourceLoginHint {
			http.Redirect(w, r, invitationURL(res.PublicURL, tok), http.StatusSeeOther)
			return nil, false
		}
		if err != nil {
			s.invitationRefusedPage(w, r, err)
			return nil, false
		}
		s.errorPage(w, r, http.StatusBadRequest, "Invitation not valid here",
			"This invitation is for an organization that is not served at this address.", "")
		return nil, false
	}
	sc, inv, err := st.Open(tok)
	if err != nil {
		s.invitationRefusedPage(w, r, err)
		return nil, false
	}
	org, err := st.Organization(sc)
	if err != nil {
		s.invitationRefusedPage(w, r, err)
		return nil, false
	}
	name := org.DisplayName
	if name == "" {
		name = org.ID
	}
	return &invitationPage{st: st, sc: sc, inv: inv, org: name}, true
}

// invitationRefusal is the reason, status and page text of an
// invitation that cannot be accepted.
func invitationRefusal(err error) (reason string, status int, heading, msg string) {
	switch {
	case errors.Is(err, orgs.ErrInvalidToken):
		return "invalid_token", http.StatusNotFound, "Invitation not valid", "This invitation link is not valid. Ask whoever invited you for a new one."
	case errors.Is(err, orgs.ErrExpired):
		return "expired", http.StatusGone, "Invitation expired", "This invitation has expired. Ask whoever invited you for a new one."
	case errors.Is(err, orgs.ErrAccepted):
		return "already_accepted", http.StatusGone, "Invitation already used", "This invitation has already been accepted."
	case errors.Is(err, orgs.ErrRevoked):
		return "revoked", http.StatusGone, "Invitation withdrawn", "This invitation was withdrawn. Ask whoever invited you for a new one."
	case errors.Is(err, orgs.ErrWrongUser):
		return "wrong_user", http.StatusForbidden, "Invitation for another account",
			"This invitation is for another email address. Sign in with the account it was sent to."
	case errors.Is(err, orgs.ErrInvalid):
		return "invalid_argument", http.StatusBadRequest, "Invitation not accepted", "This invitation cannot be accepted by this account."
	case errors.Is(err, tenant.ErrDisabled):
		return "tenant_disabled", http.StatusForbidden, "Organization disabled", "This organization is disabled."
	case errors.Is(err, tenant.ErrNotFound):
		return "invalid_token", http.StatusNotFound, "Invitation not valid", "This invitation link is not valid. Ask whoever invited you for a new one."
	}
	return "unavailable", http.StatusServiceUnavailable, "Try again later", "The invitation cannot be read right now. Please try again."
}

func (s *Server) invitationRefusedPage(w http.ResponseWriter, r *http.Request, err error) {
	reason, status, heading, msg := invitationRefusal(err)
	if reason == "unavailable" {
		s.log.ErrorContext(r.Context(), "reading an invitation", "request_id", requestIDFrom(r.Context()), "error", err.Error())
	}
	s.errorPage(w, r, status, heading, msg, "")
}

// handleInvitationPage: GET /invitation?token=T at the organization's
// address shows the invitation. A signed-in user gets a form to accept
// it; anyone else, and a user signed in with an account the invitation
// is not for, the tenant's providers to sign in with. With provider=P
// the user is sent to sign in at P, and comes back here.
func (s *Server) handleInvitationPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	q := r.URL.Query()
	tok := q.Get("token")
	pg, ok := s.openInvitation(w, r, here, tok)
	if !ok {
		return
	}
	back := invitationURL(here.public, tok)
	if pid := q.Get("provider"); pid != "" {
		p := rt.providers[pid]
		if p == nil {
			s.errorPage(w, r, http.StatusBadRequest, "Sign-in option not available", "This organization does not accept that identity provider.", back)
			return
		}
		s.beginLogin(w, r, rt, here, p, &loginState{Provider: p.id, Return: back, State: oidc.RandomToken(),
			Expires: s.now().Add(loginTTL).Unix()}, nil)
		return
	}
	data := map[string]any{"Title": "Join " + pg.org, "Org": pg.org, "Roles": strings.Join(pg.inv.Roles, ", "),
		"Email": pg.inv.Email, "Expires": pg.inv.Expires.UTC().Format(pageTime)}
	sess, _ := s.liveSession(r, rt, here)
	if sess != nil {
		data["User"] = displayUser(sess)
		if pg.inv.Email != "" && !strings.EqualFold(pg.inv.Email, sess.Identity.Email) {
			data["Wrong"] = true
		} else {
			data["AcceptURL"] = here.public + "/invitation/accept"
			data["Token"] = tok
			data["CSRF"] = s.keys.Seal(here.purpose(purposeOrgAccept), acceptBinding(sess, pg.inv.ID))
		}
	}
	if sess == nil || data["Wrong"] != nil {
		ids := make([]string, 0, len(rt.providers))
		for id := range rt.providers {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		links := make([]providerLink, 0, len(ids))
		for _, id := range ids {
			links = append(links, providerLink{Name: rt.providers[id].display,
				URL: here.public + "/invitation?" + url.Values{"token": {tok}, "provider": {id}}.Encode()})
		}
		data["Providers"] = links
	}
	renderPage(w, http.StatusOK, "invite", data)
}

// acceptBinding is what the accept form's CSRF token seals: the session
// and the invitation, so the form accepts only that invitation, only for
// that session.
func acceptBinding(sess *session.Session, id string) []byte {
	return []byte(sess.ID + "\x00" + id)
}

// handleAcceptInvitation: POST /invitation/accept with form fields token
// and csrf makes the signed-in user a member of the organization with
// the invitation's roles (orgs.Store.Accept), and audits it either way.
func (s *Server) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		writeError(w, r, http.StatusUnsupportedMediaType, "invalid_argument", "accepting an invitation needs a form POST")
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, here.origin) {
		writeError(w, r, http.StatusForbidden, "permission_denied", "cross-origin request refused")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBody)
	if err := r.ParseForm(); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "bad form")
		return
	}
	tok := r.PostForm.Get("token")
	reject := func(sess *session.Session, id, reason string, err error) {
		env := audit.Envelope{Subject: "invitation", Action: "org_invitation.accept", Decision: audit.Deny}
		p := audit.OrgRequestRejected{Kind: "accept", ID: id, Reason: reason}
		attrs := []slog.Attr{slog.String("reason", reason), slog.String("invitation", id)}
		if id != "" {
			env.Subject = "invitation:" + id
		}
		if sess != nil {
			env.Actor, p.Provider = sess.Identity.Subject, sess.Identity.Provider
			attrs = append(attrs, slog.String("provider", sess.Identity.Provider), slog.String("sub", sess.Identity.Subject))
		}
		if err != nil {
			p.Error = audit.Clean(err.Error(), 1024)
			attrs = append(attrs, slog.String("error", err.Error()))
		}
		s.audit(r.Context(), env, p, attrs...)
		s.m.Counter("wicket_org_invitations_accepted_total", `result="failure",reason="`+reason+`"`, "Invitations accepted on the accept page, by result.").Inc()
	}
	var (
		st *orgs.Store
		sc tenant.Scope
		id string
	)
	if t := s.opts.Tenancy; t != nil && t.Orgs != nil && tok != "" && len(tok) <= maxInviteToken {
		st = t.Orgs
		var inv orgs.Invitation
		var err error
		// Another scope's link is refused before its invitation is read,
		// as on the invitation page.
		if sc, err = st.LinkScope(tok); err == nil && sc != here.scope {
			reject(nil, "", "invalid_token", nil)
			s.errorPage(w, r, http.StatusBadRequest, "Invitation not valid", "This invitation link is not valid here. Open the link you were sent again.", "")
			return
		}
		if sc, inv, err = st.Open(tok); err != nil {
			reason, status, heading, msg := invitationRefusal(err)
			reject(nil, "", reason, err)
			s.errorPage(w, r, status, heading, msg, "")
			return
		}
		id = inv.ID
	}
	if st == nil || sc != here.scope {
		reject(nil, id, "invalid_token", nil)
		s.errorPage(w, r, http.StatusBadRequest, "Invitation not valid", "This invitation link is not valid here. Open the link you were sent again.", "")
		return
	}
	sess, err := s.liveSession(r, rt, here)
	if err != nil {
		reject(nil, id, "not_signed_in", nil)
		s.errorPage(w, r, http.StatusUnauthorized, "You are not signed in", "Sign in, then accept the invitation.", invitationURL(here.public, tok))
		return
	}
	bound, err := s.keys.Open(here.purpose(purposeOrgAccept), r.PostForm.Get("csrf"))
	if err != nil || subtle.ConstantTimeCompare(bound, acceptBinding(sess, id)) != 1 {
		reject(sess, id, "csrf_token_invalid", nil)
		writeError(w, r, http.StatusForbidden, "permission_denied", "invalid token; open the invitation again")
		return
	}
	_, m, err := st.Accept(tok, orgs.User{Provider: sess.Identity.Provider, Subject: sess.Identity.Subject, Email: sess.Identity.Email})
	if err != nil {
		reason, status, heading, msg := invitationRefusal(err)
		reject(sess, id, reason, err)
		if reason == "unavailable" {
			s.log.ErrorContext(r.Context(), "accepting an invitation", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		}
		s.errorPage(w, r, status, heading, msg, "")
		return
	}
	s.audit(r.Context(), audit.Envelope{Actor: sess.Identity.Subject, Subject: "invitation:" + id, Action: "org_invitation.accept", Decision: audit.Allow},
		audit.OrgInvitationAccepted{ID: id, Provider: m.Provider, Email: m.Email, Roles: m.Roles},
		slog.String("invitation", id), slog.String("provider", m.Provider), slog.String("sub", m.Subject), slog.Any("roles", m.Roles))
	s.m.Counter("wicket_org_invitations_accepted_total", `result="success",reason="ok"`, "Invitations accepted on the accept page, by result.").Inc()
	org := sc.Org
	if o, err := st.Organization(sc); err == nil && o.DisplayName != "" {
		org = o.DisplayName
	}
	renderPage(w, http.StatusOK, "joined", map[string]any{"Title": "You joined " + org, "Org": org,
		"User": displayUser(sess), "Roles": strings.Join(m.Roles, ", ")})
}
