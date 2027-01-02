package server

import (
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// DirectoryLogin signs in the users of each tenant's own directory, on a
// hosted page with a username and a password, for the apps that list a
// provider of type "password". All three are required.
type DirectoryLogin struct {
	Users     *directory.Directory
	Passwords *password.Store
	// Lockout counts failures per username and per client address, and
	// throttles both (the configuration's passwords.lockout).
	Lockout *lockout.Store
	// Emails keeps the email verification and change-of-email links;
	// with Mail and MailFrom it turns them on (email.go). Without all
	// three no link is sent and the pages that use them answer 404.
	Emails *emailtoken.Store
	// Mail delivers the links, from the address MailFrom.
	Mail     mail.Sender
	MailFrom string
	// Templates write the messages, in the language the account names or
	// the request accepts; nil is mail.Builtin().
	Templates *mail.Templates
}

func (d *DirectoryLogin) valid() bool {
	return d.Users != nil && d.Passwords != nil && d.Lockout != nil
}

// Reasons a password sign-in is refused, in audit records and metrics.
const (
	reasonBadCredentials = "bad_credentials"
	reasonLockedOut      = "locked_out"
	reasonMissingFields  = "missing_credentials"
)

// The messages the form shows. One message covers every wrong username
// and password, so the page does not say which usernames exist.
const (
	msgBadCredentials = "That username and password don't match. Check them and try again."
	msgLockedOut      = "Too many failed sign-ins. Wait a while, then try again."
	msgMissingFields  = "Enter your username and password."
)

// maxUsernameField bounds the username field; longer is no user's.
const maxUsernameField = directory.MaxEmailLen

// passwordAction is where a password provider's form posts.
func passwordAction(here *site, providerID string) string {
	return here.public + "/login/password/" + providerID
}

// tenantOf is the directory tenant of a site: its tenant, or the default
// tenant without tenancy. An organization signs in its tenant's users.
func tenantOf(here *site) string {
	if here.scope.Tenant == "" {
		return tenant.Default
	}
	return here.scope.Tenant
}

// passwordForm shows password provider p's form for the login st, which
// it keeps in a new login cookie: msg, when set, says why the last try
// was refused, and username is what it was made with.
func (s *Server) passwordForm(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, status int, msg, username string) {
	st.Kind = config.ProviderPassword
	s.setLoginCookie(w, r, here, st, http.SameSiteLaxMode)
	w.Header().Set("Content-Security-Policy", formPolicy)
	data := map[string]any{"Title": "Sign in", "Provider": p.display,
		"Action": passwordAction(here, p.id), "State": st.State, "Error": msg, "Username": username}
	if p.reg != nil {
		data["Register"] = registerURL(here.public, p.id, st.App, st.Return)
	}
	s.recoveryLinks(data, here, p, st)
	renderPage(w, status, "password", data)
}

// retryState is a new login with the same app, return address and
// step-up as st, for the form shown again after a refusal.
func (s *Server) retryState(st *loginState) *loginState {
	n := *st
	n.State, n.Expires = oidc.RandomToken(), s.now().Add(loginTTL).Unix()
	return &n
}

// handlePasswordLogin checks a password provider's form:
// POST /login/password/{provider} with state, username and password.
// A wrong username, a wrong password, a user without a password and a
// disabled user all read the same, and take as long as one another: each
// refusal waits out the tenant's pace (password.Store.Pace) from the
// start of the check, so a user whose hash is slower or faster to check
// than the decoy is not told apart either. Each counts against the
// client address and against the account the name belongs to, or the
// name itself when it belongs to none; either counter locked, or as many
// tries under way as would lock it, refuses the try before the password
// is checked.
func (s *Server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	pid := r.PathValue("provider")
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		s.loginFailed(w, r, rt, pid, "", "malformed_request", errors.New("the password form needs a form POST"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		s.loginFailed(w, r, rt, pid, "", "malformed_request", err)
		return
	}
	st, reason := s.takeLoginState(w, r, here, config.ProviderPassword, pid, r.PostForm.Get("state"), http.SameSiteLaxMode)
	if st == nil {
		s.loginFailed(w, r, rt, pid, "", reason, nil)
		return
	}
	p := rt.providers[pid]
	dl := s.opts.Directory
	if p == nil || p.kind != config.ProviderPassword || dl == nil {
		s.loginFailed(w, r, rt, pid, st.App, "provider_removed", nil)
		return
	}
	username, pw := r.PostForm.Get("username"), r.PostForm.Get("password")
	username = strings.TrimSpace(username)
	if username == "" || pw == "" || len(username) > maxUsernameField {
		s.passwordRefused(w, r, here, p, st, "", reasonMissingFields, nil, http.StatusBadRequest, msgMissingFields, username)
		return
	}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	start := time.Now()
	u, err := s.directoryUser(dl, tn, username)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
		return
	}
	try := lockout.Attempt{Username: username, Addr: ip}
	actor := ""
	if u != nil {
		// The username and the email address of one user count together.
		try.Account, actor = u.ID, u.ID
	}
	pol := rt.cfg.Passwords.Lockout.Policy()
	// Begin counts the tries already under way, so a burst sent at once
	// gets no more guesses than tries sent one after another.
	ls, release, err := dl.Lockout.Begin(tn, try, pol)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
		return
	}
	if ls.Locked {
		s.lockedOut(w, r, here, p, st, actor, ls, false, username)
		return
	}
	// Released once the outcome is counted, or else on the way out.
	defer release()
	ok := false
	if u == nil || u.Disabled {
		err = dl.Passwords.Decoy(r.Context(), tn, pw)
	} else {
		var res password.Result
		res, err = dl.Passwords.Verify(r.Context(), tn, u.ID, pw)
		switch {
		case err == nil:
			ok = true
			if res.Rehashed {
				s.log.InfoContext(r.Context(), "password rehashed with the tenant's parameters", "request_id", requestIDFrom(r.Context()),
					"tenant", tn, "user", u.ID)
			}
		case errors.Is(err, password.ErrRehash):
			ok = true
			s.log.WarnContext(r.Context(), "password matched but its new hash was not stored", "request_id", requestIDFrom(r.Context()),
				"tenant", tn, "user", u.ID, "error", err.Error())
			err = nil
		case errors.Is(err, password.ErrMismatch), errors.Is(err, password.ErrNoPassword):
			err = nil
		}
	}
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
		return
	}
	if !ok {
		ls, err := dl.Lockout.Fail(tn, try, pol)
		release()
		if err != nil {
			s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
			return
		}
		// Only a client that went away stops the wait short, and it
		// reads no answer.
		_ = dl.Passwords.Wait(r.Context(), tn, start)
		if ls.Locked {
			s.lockedOut(w, r, here, p, st, actor, ls, true, username)
			return
		}
		s.passwordRefused(w, r, here, p, st, actor, reasonBadCredentials, nil, http.StatusUnauthorized, msgBadCredentials, username)
		return
	}
	err = dl.Lockout.Succeed(tn, try)
	release()
	if err != nil {
		// The sign-in stands; the counter runs out with its window.
		s.log.WarnContext(r.Context(), "clearing the sign-in failure counter", "request_id", requestIDFrom(r.Context()),
			"tenant", tn, "user", u.ID, "error", err.Error())
	}
	id, err := s.directoryIdentity(dl, tn, p, u)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
		return
	}
	// 303 turns the form's POST into a GET of the return URL.
	s.finishLogin(w, r, rt, here, st, id, session.Extra{AuthTime: s.now()}, http.StatusSeeOther)
}

// directoryUser finds the user a sign-in names, by username or, for a
// name with an @, by email address. It returns nil when there is none,
// including for a name no user could have.
func (s *Server) directoryUser(dl *DirectoryLogin, tn, name string) (*directory.User, error) {
	u, err := dl.Users.UserByUsername(tn, name)
	if errors.Is(err, directory.ErrNotFound) || errors.Is(err, directory.ErrInvalid) {
		if !strings.Contains(name, "@") {
			return nil, nil
		}
		u, err = dl.Users.UserByEmail(tn, name)
		if errors.Is(err, directory.ErrNotFound) || errors.Is(err, directory.ErrInvalid) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// directoryIdentity is the session identity of directory user u signed
// in with p: the user's ID as subject, the email address only once it is
// verified, the display name (or else the username), every group the user
// is in through nesting, and the claim preferred_username when an app's
// claim condition reads it.
func (s *Server) directoryIdentity(dl *DirectoryLogin, tn string, p *provider, u *directory.User) (policy.Identity, error) {
	groups, err := dl.Users.GroupsOf(tn, directory.UserMember(u.ID), true)
	if err != nil {
		return policy.Identity{}, err
	}
	id := policy.Identity{Provider: p.id, Subject: u.ID, Name: u.DisplayName, Groups: groups}
	if id.Name == "" {
		id.Name = u.Username
	}
	if u.EmailVerified {
		id.Email = u.Email
	}
	if slices.Contains(p.claims, "preferred_username") {
		id.Claims = map[string][]string{"preferred_username": {u.Username}}
	}
	return id, nil
}

// lockedOut refuses a try while the username or the address is locked,
// saying when to try again. checked says the try's password was checked
// (and was wrong) before the lock: the audit record tells a guess that
// locked the account from the tries refused unchecked.
func (s *Server) lockedOut(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, actor string, ls lockout.Status,
	checked bool, username string) {
	wait := max(ls.Until.Sub(s.now()), time.Second)
	w.Header().Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
	s.passwordRefused(w, r, here, p, st, actor, reasonLockedOut, []slog.Attr{slog.String("locked", ls.By),
		slog.Time("until", ls.Until.UTC()), slog.Bool("checked", checked)}, http.StatusTooManyRequests, msgLockedOut, username)
}

// passwordRefused audits and counts a refused try, then shows the form
// again with msg, for a new login like st.
func (s *Server) passwordRefused(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, actor, reason string,
	extra []slog.Attr, status int, msg, username string) {
	ip := clientIP(r, s.opts.TrustedProxies)
	attrs := append([]slog.Attr{slog.String("reason", reason), slog.String("provider", p.id), slog.String("app", st.App),
		slog.String("client_ip", ip)}, extra...)
	env := audit.Envelope{Actor: actor, Action: "login", Decision: audit.Deny}
	if st.App != "" {
		env.Subject = "app:" + st.App
	}
	s.audit(r.Context(), env, audit.LoginFailed{Reason: reason, Provider: p.id, App: st.App, ClientIP: ip}, attrs...)
	s.m.Counter("wicket_logins_total", `result="failure",reason="`+reason+`"`, "Completed logins by result.").Inc()
	s.passwordForm(w, r, here, p, s.retryState(st), status, msg, username)
}
