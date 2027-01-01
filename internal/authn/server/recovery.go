package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/ratelimit"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Account recovery by email, for the users of a password provider with a
// "recovery" member (docs/DIRECTORY.md, "Password reset and magic
// links"). The sign-in form links to a request form, GET /reset/{provider}
// or GET /magic/{provider}, which asks for a username or email address.
// Its answer reads the same whether the name is anyone's or not, and is
// given before the user is looked up: the link is made and mailed after
// the answer, so how long the answer takes says nothing either. Requests
// are limited per client address (recovery.requests_per_hour) and one
// user gets at most one link of each kind a minute.
//
// A reset link opens GET /reset-password, a form for the new password;
// POST /reset-password holds the password to the tenant's policy and
// stores it in the commit that uses the link up, then ends every session
// of the user, clears its sign-in lockout and tells its address. A magic
// link opens GET /magic-link, which asks the holder to confirm (mail
// scanners fetch links); POST /magic-link uses it up and signs the user
// in to the app the request came from.

// Login cookie kinds of the request forms.
const (
	kindRecoverReset = "recover_reset"
	kindRecoverMagic = "recover_magic"
)

// Reasons a recovery request or link is refused, besides the email
// links', in audit records and metrics.
const (
	reasonRateLimited  = "rate_limited"
	reasonNoAccount    = "no_account"
	reasonNoEmail      = "no_email"
	reasonUserDisabled = "user_disabled"
	reasonRecoveryOff  = "recovery_off"
	reasonMismatch     = "passwords_differ"
)

// recoveryTimeout bounds the work a request does after its answer:
// finding the user, storing the link and handing the mail on.
const recoveryTimeout = 30 * time.Second

const (
	msgRecoverName    = "Enter your username or email address."
	msgRecoverLimited = "Too many requests from your network. Wait a while, then try again."
)

// recoveryOf is p's recovery when p is a password provider that recovers
// accounts and the gateway sends mail, else nil.
func (s *Server) recoveryOf(p *provider) *config.Recovery {
	if p == nil || p.kind != config.ProviderPassword || p.cfg.Recovery == nil || !s.opts.Directory.mailing() {
		return nil
	}
	return p.cfg.Recovery
}

// recoverPath is the request form of purpose.
func recoverPath(purpose string) string {
	if purpose == emailtoken.Magic {
		return "/magic/"
	}
	return "/reset/"
}

// recoverURL is provider providerID's request form of purpose, for a
// login to app appID that returns to rd.
func recoverURL(base, purpose, providerID, appID, rd string) string {
	q := url.Values{"app": {appID}}
	if rd != "" {
		q.Set("rd", rd)
	}
	return base + recoverPath(purpose) + providerID + "?" + q.Encode()
}

// recoveryLinks adds to a sign-in form's data the links to p's request
// forms, when p recovers accounts.
func (s *Server) recoveryLinks(data map[string]any, here *site, p *provider, st *loginState) {
	rc := s.recoveryOf(p)
	if rc == nil {
		return
	}
	data["Forgot"] = recoverURL(here.public, emailtoken.Reset, p.id, st.App, st.Return)
	if rc.MagicLink {
		data["Magic"] = recoverURL(here.public, emailtoken.Magic, p.id, st.App, st.Return)
	}
}

// handleRecoverPage shows provider {provider}'s request form for purpose:
// GET /reset/{provider} or GET /magic/{provider}, with app and rd. Like
// the sign-in form, it is bound to this browser by a sealed, single-use
// login cookie.
func (s *Server) handleRecoverPage(purpose string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rt := s.runtimeOf(r)
		here := s.site(r, rt)
		a, rd, ok := s.loginTarget(w, r, rt, r.URL.Query())
		if !ok {
			return
		}
		pid := r.PathValue("provider")
		p := rt.providers[pid]
		rc := s.recoveryOf(p)
		if rc == nil || !contains(a.providers, pid) || (purpose == emailtoken.Magic && !rc.MagicLink) {
			s.errorPage(w, r, http.StatusNotFound, "Not available",
				"This application does not offer that here. Ask its owner for help with your account.", loginURL(here.public, a.id, rd, ""))
			return
		}
		st := &loginState{Provider: p.id, App: a.id, Return: rd, State: oidc.RandomToken(), Expires: s.now().Add(loginTTL).Unix()}
		s.recoverForm(w, r, here, p, st, purpose, http.StatusOK, "", "")
	}
}

// recoverForm shows p's request form of purpose for the login st, which
// it keeps in a new login cookie, saying msg when set.
func (s *Server) recoverForm(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, purpose string,
	status int, msg, name string) {
	st.Kind = kindRecoverReset
	data := map[string]any{"Title": "Reset your password", "Heading": "Reset your password",
		"Text":   "Enter your username or email address, and we will email you a link to choose a new password.",
		"Button": "Email me a reset link"}
	if purpose == emailtoken.Magic {
		st.Kind = kindRecoverMagic
		data = map[string]any{"Title": "Sign in with an email link", "Heading": "Sign in with an email link",
			"Text":   "Enter your username or email address, and we will email you a link that signs you in.",
			"Button": "Email me a sign-in link"}
	}
	s.setLoginCookie(w, r, here, st, http.SameSiteLaxMode)
	w.Header().Set("Content-Security-Policy", formPolicy)
	data["Action"], data["State"], data["Error"], data["Username"] = here.public+recoverPath(purpose)+p.id, st.State, msg, name
	data["SignIn"] = loginURL(here.public, st.App, st.Return, p.id)
	renderPage(w, status, "recover", data)
}

// handleRecover takes a request for a link of purpose: POST
// /reset/{provider} or POST /magic/{provider} with state and username.
// Once the form is checked and the client address is within its limit,
// the answer is the same page whatever the name, and the link is made and
// mailed after it.
func (s *Server) handleRecover(purpose string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rt := s.runtimeOf(r)
		here := s.site(r, rt)
		pid := r.PathValue("provider")
		if !s.formPost(w, r, here) {
			return
		}
		kind := kindRecoverReset
		if purpose == emailtoken.Magic {
			kind = kindRecoverMagic
		}
		st, reason := s.takeLoginState(w, r, here, kind, pid, r.PostForm.Get("state"), http.SameSiteLaxMode)
		if st == nil {
			s.loginFailed(w, r, rt, pid, "", reason, nil)
			return
		}
		p := rt.providers[pid]
		rc := s.recoveryOf(p)
		if rc == nil || (purpose == emailtoken.Magic && !rc.MagicLink) {
			s.loginFailed(w, r, rt, pid, st.App, reasonRecoveryOff, nil)
			return
		}
		name := strings.TrimSpace(r.PostForm.Get("username"))
		if name == "" || len(name) > maxUsernameField {
			s.recoverForm(w, r, here, p, s.retryState(st), purpose, http.StatusBadRequest, msgRecoverName, name)
			return
		}
		tn := tenantOf(here)
		ip := clientIP(r, s.opts.TrustedProxies)
		n := rc.Requests()
		lim := ratelimit.Limit{Rate: float64(n) / 3600, Burst: n}
		if ok, wait := s.recovery.Take(ratelimit.Key(here.public, pid, ip), lim); !ok {
			s.emailRejected(r.Context(), tn, "", purpose, reasonRateLimited, ip, nil)
			retryAfter(w, s.now(), s.now().Add(wait))
			s.recoverForm(w, r, here, p, s.retryState(st), purpose, http.StatusTooManyRequests, msgRecoverLimited, name)
			return
		}
		s.recoverLater(r.Context(), here, p.id, st, purpose, name, ip)
		msg := "If an account matches " + name + ", we sent a link to its email address. It works once, within " +
			minutes(emailtoken.ResetTTL) + "."
		if purpose == emailtoken.Magic {
			msg = "If an account matches " + name + ", we sent a sign-in link to its email address. It works once, within " +
				minutes(emailtoken.MagicTTL) + "."
		}
		renderPage(w, http.StatusOK, "recoversent", map[string]any{"Title": "Check your email", "Message": msg,
			"SignIn": loginURL(here.public, st.App, st.Return, p.id)})
	}
}

func minutes(d time.Duration) string {
	return strconv.Itoa(int(d/time.Minute)) + " minutes"
}

// recoverLater finds the user name names and mails it a link of purpose,
// after the request is answered. Server.Close waits for it.
func (s *Server) recoverLater(ctx context.Context, here *site, pid string, st *loginState, purpose, name, ip string) {
	ctx = context.WithoutCancel(ctx)
	to := emailtoken.Target{Provider: pid, App: st.App, Return: st.Return}
	s.mailWG.Add(1)
	go func() {
		defer s.mailWG.Done()
		ctx, cancel := context.WithTimeout(ctx, recoveryTimeout)
		defer cancel()
		s.recover(ctx, here, to, purpose, name, ip)
	}()
}

// recover mails the user name names a link of purpose leading to to,
// auditing a request that sends nothing.
func (s *Server) recover(ctx context.Context, here *site, to emailtoken.Target, purpose, name, ip string) {
	dl := s.opts.Directory
	tn := tenantOf(here)
	u, err := s.directoryUser(dl, tn, name)
	if err != nil {
		s.log.ErrorContext(ctx, "finding the user of a recovery request", "request_id", requestIDFrom(ctx), "tenant", tn,
			"error", err.Error())
		return
	}
	if u == nil {
		s.emailRejected(ctx, tn, "", purpose, reasonNoAccount, ip, nil)
		return
	}
	l, err := dl.Emails.Recover(tn, u.ID, purpose, to)
	var soon *emailtoken.TooSoonError
	switch {
	case err == nil:
	case errors.As(err, &soon):
		s.emailRejected(ctx, tn, u.ID, purpose, reasonTooSoon, ip, nil)
		return
	case errors.Is(err, emailtoken.ErrNoEmail):
		s.emailRejected(ctx, tn, u.ID, purpose, reasonNoEmail, ip, nil)
		return
	case errors.Is(err, emailtoken.ErrDisabled):
		s.emailRejected(ctx, tn, u.ID, purpose, reasonUserDisabled, ip, nil)
		return
	default:
		s.log.ErrorContext(ctx, "storing a recovery link", "request_id", requestIDFrom(ctx), "tenant", tn, "user", u.ID,
			"error", err.Error())
		return
	}
	s.log.InfoContext(ctx, "recovery link sent", "request_id", requestIDFrom(ctx), "tenant", tn, "user", u.ID,
		"purpose", purpose, "client_ip", ip)
	_ = s.send(ctx, dl, recoveryMessage(here, dl.MailFrom, *u, l))
}

// recoveryMessage is the message that carries recovery link l to user u.
func recoveryMessage(here *site, from string, u directory.User, l emailtoken.Link) mail.Message {
	name := u.DisplayName
	if name == "" {
		name = u.Username
	}
	until := l.Expires.UTC().Format(pageTime)
	m := mail.Message{From: from, To: l.Email, Tenant: tenantOf(here)}
	if l.Purpose == emailtoken.Magic {
		m.Kind, m.Subject = mail.KindMagic, "Your sign-in link"
		m.Text = "Hello " + name + ",\n\nTo sign in to your account " + u.Username + ", open this link:\n\n" +
			here.public + "/magic-link?" + url.Values{"token": {l.Token}}.Encode() + "\n\nThe link works once, until " + until +
			".\n\nIf you did not ask to sign in, ignore this message. Nobody can sign in with it but the holder of this mailbox.\n"
		return m
	}
	m.Kind, m.Subject = mail.KindReset, "Reset your password"
	m.Text = "Hello " + name + ",\n\nSomeone asked to reset the password of your account " + u.Username +
		". To choose a new password, open this link:\n\n" + here.public + "/reset-password?" + url.Values{"token": {l.Token}}.Encode() +
		"\n\nThe link works once, until " + until + ". Choosing a new password signs you out everywhere.\n\n" +
		"If you did not ask for this, ignore this message; your password has not changed.\n"
	return m
}

// resetNotice tells user u's address that its password was reset.
func resetNotice(here *site, from string, u directory.User, at time.Time) mail.Message {
	return mail.Message{From: from, To: u.Email, Tenant: tenantOf(here), Kind: mail.KindResetNotice,
		Subject: "Your password was changed",
		Text: "Hello,\n\nThe password of your account " + u.Username + " was changed with a reset link at " +
			at.UTC().Format(pageTime) + ", and every session of the account was signed out.\n\n" +
			"If you did not make this change, tell your administrator right away.\n"}
}

// recoveryRefusal is what the page says about a recovery link that err
// refuses, with the reason in audit records and metrics.
func recoveryRefusal(err error) (status int, reason, heading, msg string) {
	switch {
	case errors.Is(err, emailtoken.ErrExpired):
		return http.StatusGone, reasonLinkExpired, "This link has expired", "Ask for a new link from the sign-in page."
	case errors.Is(err, emailtoken.ErrStale):
		return http.StatusConflict, reasonEmailStale, "This link is out of date",
			"The account's email address changed after the link was sent. Ask for a new link from the sign-in page."
	case errors.Is(err, emailtoken.ErrDisabled):
		return http.StatusForbidden, reasonUserDisabled, "This account is disabled", "Ask your administrator to enable it."
	case errors.Is(err, emailtoken.ErrInvalidToken), errors.Is(err, emailtoken.ErrInvalid), errors.Is(err, password.ErrNotFound):
		return http.StatusBadRequest, reasonInvalidLink, "This link doesn't work",
			"It may have been used already, or replaced by a newer link. Ask for a new one from the sign-in page."
	}
	return http.StatusInternalServerError, "internal_error", "Something went wrong", "Please try again in a moment."
}

// linkFailed audits, counts and shows the refusal of a recovery link of
// purpose.
func (s *Server) linkFailed(w http.ResponseWriter, r *http.Request, tn, purpose, ip string, err error) {
	status, reason, heading, msg := recoveryRefusal(err)
	if status == http.StatusInternalServerError {
		s.log.ErrorContext(r.Context(), "using a recovery link", "request_id", requestIDFrom(r.Context()), "error", err.Error())
	}
	s.emailRejected(r.Context(), tn, "", purpose+"_link", reason, ip, err)
	s.errorPage(w, r, status, heading, msg, "")
}

// openRecovery reads the recovery link of purpose that tok is, without
// using it, and the provider it is for, which must still recover
// accounts (and for a magic link, send them). It answers the refusal.
func (s *Server) openRecovery(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, purpose, tok string) (emailtoken.Pending,
	*provider, bool) {
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	pd, err := s.opts.Directory.Emails.OpenRecovery(tn, purpose, tok)
	if err != nil {
		s.linkFailed(w, r, tn, purpose, ip, err)
		return pd, nil, false
	}
	p := rt.providers[pd.Target.Provider]
	rc := s.recoveryOf(p)
	if rc == nil || (purpose == emailtoken.Magic && !rc.MagicLink) {
		s.emailRejected(r.Context(), tn, pd.User, purpose+"_link", reasonRecoveryOff, ip, nil)
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service no longer offers that. Ask your administrator for help.", "")
		return pd, nil, false
	}
	return pd, p, true
}

// handleResetPage shows the form a reset link opens: GET
// /reset-password?token=. Nothing is used up here.
func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if !s.opts.Directory.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tok := r.URL.Query().Get("token")
	pd, _, ok := s.openRecovery(w, r, rt, here, emailtoken.Reset, tok)
	if !ok {
		return
	}
	s.resetForm(w, here, tok, pd, http.StatusOK, "")
}

// resetForm shows the new password form of the reset link tok, saying
// msg when set.
func (s *Server) resetForm(w http.ResponseWriter, here *site, tok string, pd emailtoken.Pending, status int, msg string) {
	w.Header().Set("Content-Security-Policy", formPolicy)
	renderPage(w, status, "resetpassword", map[string]any{"Title": "Choose a new password", "Email": pd.Email,
		"Action": here.public + "/reset-password", "Token": tok, "Error": msg, "Expires": pd.Expires.UTC().Format(pageTime)})
}

// handleReset sets a new password with a reset link: POST
// /reset-password with token, password and confirm. The password is held
// to the tenant's policy and stored in the commit that uses the link up,
// so the link works once and a password refused leaves it working. Then
// every session of the user ends, its sign-in lockout is cleared and its
// address is told.
func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if !s.formPost(w, r, here) {
		return
	}
	dl := s.opts.Directory
	if !dl.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	tok, pw := r.PostForm.Get("token"), r.PostForm.Get("password")
	pd, p, ok := s.openRecovery(w, r, rt, here, emailtoken.Reset, tok)
	if !ok {
		return
	}
	switch {
	case pw == "":
		s.resetForm(w, here, tok, pd, http.StatusBadRequest, "Choose a new password.")
		return
	case pw != r.PostForm.Get("confirm"):
		s.emailRejected(r.Context(), tn, pd.User, "reset_link", reasonMismatch, ip, nil)
		s.resetForm(w, here, tok, pd, http.StatusBadRequest, "The two passwords don't match. Type the same password twice.")
		return
	}
	rd, err := dl.Emails.Redeem(tn, emailtoken.Reset, tok)
	if err != nil {
		s.linkFailed(w, r, tn, emailtoken.Reset, ip, err)
		return
	}
	var (
		u  directory.User
		to emailtoken.Target
	)
	ch, err := dl.Passwords.ChangeWith(r.Context(), tn, rd.User, pw, func(tx *tenant.Tx) error {
		var err error
		u, to, err = rd.In(tx)
		return err
	})
	if ch.Breach.Err != nil {
		s.log.WarnContext(r.Context(), "breached-password check unavailable; password allowed unchecked",
			slog.String("tenant", tn), slog.String("error", ch.Breach.Err.Error()))
	}
	var pe *password.PolicyError
	switch {
	case err == nil:
	case errors.As(err, &pe):
		s.emailRejected(r.Context(), tn, pd.User, "reset_link", pe.Reason, ip, nil)
		s.resetForm(w, here, tok, pd, http.StatusBadRequest, policyMessage(pe))
		return
	case errors.Is(err, breach.ErrUnavailable):
		s.emailRejected(r.Context(), tn, pd.User, "reset_link", reasonBreachDown, ip, err)
		s.resetForm(w, here, tok, pd, http.StatusServiceUnavailable, msgBreachDown)
		return
	case errors.Is(err, password.ErrInvalid):
		s.resetForm(w, here, tok, pd, http.StatusBadRequest, "Choose a password of at most 1,024 bytes.")
		return
	default:
		s.linkFailed(w, r, tn, emailtoken.Reset, ip, err)
		return
	}
	ended := s.endUserSessions(r.Context(), rt, here, u.ID)
	if err := dl.Lockout.Succeed(tn, lockout.Attempt{Username: u.Username, Account: u.ID, Addr: ip}); err != nil {
		s.log.WarnContext(r.Context(), "clearing the sign-in failure counter", "request_id", requestIDFrom(r.Context()),
			"tenant", tn, "user", u.ID, "error", err.Error())
	}
	s.audit(r.Context(), audit.Envelope{Tenant: tn, Actor: u.ID, Subject: "user:" + u.ID, Action: "password.reset", Decision: audit.Allow},
		audit.PasswordReset{Provider: p.id, Sessions: ended, ClientIP: ip},
		slog.String("user", u.ID), slog.String("provider", p.id), slog.Int("sessions", ended), slog.String("client_ip", ip))
	s.m.Counter("wicket_email_links_total", `result="success",reason="reset"`, "Email links followed, by result.").Inc()
	// The password stands if the notice cannot be sent; send logs it.
	_ = s.send(r.Context(), dl, resetNotice(here, dl.MailFrom, u, s.now()))
	data := map[string]any{"Title": "Your password is changed", "Ended": ended}
	if a := rt.apps[to.App]; a != nil && contains(a.providers, p.id) {
		data["SignIn"] = loginURL(here.public, a.id, to.Return, p.id)
	}
	renderPage(w, http.StatusOK, "passwordreset", data)
}

// endUserSessions ends every session of directory user id at the tenant
// of here, through each password provider: at the site's store and at
// every other open store of the tenant (its organizations'). It returns
// how many it ended.
func (s *Server) endUserSessions(ctx context.Context, rt *runtime, here *site, id string) int {
	stores := []*session.Store{here.sessions}
	if s.tenants != nil {
		tn := tenantOf(here)
		s.tenants.each(func(sc tenant.Scope, e *scopeStore) {
			t := sc.Tenant
			if t == "" {
				t = tenant.Default
			}
			if t == tn && e.sessions != here.sessions {
				stores = append(stores, e.sessions)
			}
		})
	}
	ended := 0
	for pid, p := range rt.providers {
		if p.kind != config.ProviderPassword {
			continue
		}
		for _, st := range stores {
			n, err := st.RevokeSubject(pid, id)
			ended += n
			if err != nil {
				s.log.ErrorContext(ctx, "ending the sessions of a user whose password was reset", "request_id", requestIDFrom(ctx),
					"user", id, "error", err.Error())
			}
		}
	}
	return ended
}

// handleMagicPage shows what a magic link does and asks its holder to
// confirm: GET /magic-link?token=. Nothing is used up here.
func (s *Server) handleMagicPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if !s.opts.Directory.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tok := r.URL.Query().Get("token")
	pd, _, ok := s.openRecovery(w, r, rt, here, emailtoken.Magic, tok)
	if !ok {
		return
	}
	renderPage(w, http.StatusOK, "confirmmagic", map[string]any{"Title": "Sign in", "Email": pd.Email,
		"Action": here.public + "/magic-link", "Token": tok, "Expires": pd.Expires.UTC().Format(pageTime)})
}

// handleMagic signs in with a magic link: POST /magic-link with token.
// The link is used up, the address verified, and the user signed in to
// the app the request came from, with a new session.
func (s *Server) handleMagic(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if !s.formPost(w, r, here) {
		return
	}
	dl := s.opts.Directory
	if !dl.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	tok := r.PostForm.Get("token")
	pd, p, ok := s.openRecovery(w, r, rt, here, emailtoken.Magic, tok)
	if !ok {
		return
	}
	// The app must still exist, list the provider and allow the return
	// address; loginTarget answers the refusal.
	a, ret, ok := s.loginTarget(w, r, rt, url.Values{"app": {pd.Target.App}, "rd": {pd.Target.Return}})
	if !ok {
		return
	}
	if !contains(a.providers, p.id) {
		s.emailRejected(r.Context(), tn, pd.User, "magic_link", reasonRecoveryOff, ip, nil)
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This application no longer lets you sign in this way.", "")
		return
	}
	rd, err := dl.Emails.Redeem(tn, emailtoken.Magic, tok)
	if err != nil {
		s.linkFailed(w, r, tn, emailtoken.Magic, ip, err)
		return
	}
	u, _, err := rd.Use()
	if err != nil {
		s.linkFailed(w, r, tn, emailtoken.Magic, ip, err)
		return
	}
	id, err := s.directoryIdentity(dl, tn, p, &u)
	if err != nil {
		s.loginFailed(w, r, rt, p.id, a.id, "internal_error", err)
		return
	}
	s.m.Counter("wicket_email_links_total", `result="success",reason="magic"`, "Email links followed, by result.").Inc()
	st := &loginState{Kind: config.ProviderPassword, Provider: p.id, App: a.id, Return: ret}
	// 303 turns the form's POST into a GET of the return URL.
	s.finishLogin(w, r, rt, here, st, id, session.Extra{AuthTime: s.now()}, http.StatusSeeOther)
}
