package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// purposeAccountEmail seals the account email page's CSRF token, bound to
// the session viewing the page like the sessions page's.
const purposeAccountEmail = "account_email"

// Reasons an email link or a request for one is refused, in audit
// records and metrics.
const (
	reasonInvalidLink = "invalid_link"
	reasonLinkExpired = "link_expired"
	reasonEmailStale  = "email_stale"
	reasonTooSoon     = "too_soon"
	reasonCSRF        = "csrf_token_invalid"
)

// mailing reports whether d sends email links: it has a link store, a
// sender and a From address.
func (d *DirectoryLogin) mailing() bool {
	return d != nil && d.Emails != nil && d.Mail != nil && d.MailFrom != ""
}

// verifyURL is the page a link of token opens, at the site's own public
// URL: the configured address of the tenant, never the Host the request
// that asked for the link named.
func verifyURL(here *site, token string) string {
	return here.public + "/verify-email?" + url.Values{"token": {token}}.Encode()
}

// greeting is the name a message to u greets: the display name, or the
// username.
func greeting(u directory.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

// linkLetter is the kind and the data of the message that carries link l
// to user u.
func linkLetter(here *site, u directory.User, l emailtoken.Link) (kind string, d mail.Data) {
	d = mail.Data{Name: greeting(u), Username: u.Username, Email: l.Email, Link: verifyURL(here, l.Token), Expires: l.Expires.UTC()}
	if l.Purpose == emailtoken.Verify {
		return mail.KindVerify, d
	}
	return mail.KindChange, d
}

// mailLanguages are the languages a message to u is written in, most
// wanted first: the one the account names in its "locale" attribute (as
// OpenID Connect's claim of that name does), then those the request that
// causes the message accepts (acceptLanguage, its Accept-Language).
func mailLanguages(u *directory.User, acceptLanguage string) []string {
	var out []string
	if u != nil {
		if l, ok := u.Attributes["locale"].(string); ok && l != "" {
			out = append(out, l)
		}
	}
	return append(out, mail.Negotiate(acceptLanguage)...)
}

// templates are the templates d writes its messages from.
func (d *DirectoryLogin) templates() *mail.Templates {
	if d.Templates != nil {
		return d.Templates
	}
	return mail.Builtin()
}

// compose writes the message of kind to the address to from data, for the
// site's tenant, in the first of langs the templates have.
func (d *DirectoryLogin) compose(here *site, langs []string, kind, to string, data mail.Data) (mail.Message, error) {
	tn := tenantOf(here)
	subject, text, _, err := d.templates().Render(tn, langs, kind, data)
	if err != nil {
		return mail.Message{}, err
	}
	return mail.Message{From: d.MailFrom, To: to, Subject: subject, Text: text, Kind: kind, Tenant: tn}, nil
}

// mail writes the message of kind to the address to from data, in the
// first of langs the templates have, and sends it.
func (s *Server) mail(ctx context.Context, dl *DirectoryLogin, here *site, langs []string, kind, to string, data mail.Data) error {
	m, err := dl.compose(here, langs, kind, to, data)
	if err != nil {
		s.log.ErrorContext(ctx, "writing email", "request_id", requestIDFrom(ctx), "tenant", tenantOf(here), "kind", kind,
			"error", err.Error())
		s.m.Counter("wicket_emails_total", `kind="`+kind+`",result="failure"`, "Emails handed to the sender, by kind.").Inc()
		return err
	}
	return s.send(ctx, dl, m)
}

// send hands m to the directory's sender, logging and counting the
// outcome by kind.
func (s *Server) send(ctx context.Context, dl *DirectoryLogin, m mail.Message) error {
	err := dl.Mail.Send(ctx, m)
	result := "success"
	if err != nil {
		result = "failure"
		s.log.ErrorContext(ctx, "sending email", "request_id", requestIDFrom(ctx), "tenant", m.Tenant, "kind", m.Kind,
			"error", err.Error())
	}
	s.m.Counter("wicket_emails_total", `kind="`+m.Kind+`",result="`+result+`"`, "Emails handed to the sender, by kind.").Inc()
	return err
}

// sendLink issues user u a link of purpose (for email, with a change)
// and mails it, in the account's language or one the request accepts
// (acceptLanguage).
func (s *Server) sendLink(ctx context.Context, dl *DirectoryLogin, here *site, u directory.User, purpose, email, acceptLanguage string) error {
	l, err := dl.Emails.Issue(tenantOf(here), u.ID, purpose, email)
	if err != nil {
		return err
	}
	kind, data := linkLetter(here, u, l)
	return s.mail(ctx, dl, here, mailLanguages(&u, acceptLanguage), kind, l.Email, data)
}

// verifyAfterRegistration mails a newly registered user with an address
// a verification link. The registration stands whatever happens: the
// user can ask for another link from the account email page.
func (s *Server) verifyAfterRegistration(ctx context.Context, dl *DirectoryLogin, here *site, u directory.User, acceptLanguage string) {
	if u.Email == "" || !dl.mailing() {
		return
	}
	if err := s.sendLink(ctx, dl, here, u, emailtoken.Verify, "", acceptLanguage); err != nil {
		s.log.WarnContext(ctx, "verification link not sent after registration", "request_id", requestIDFrom(ctx),
			"tenant", tenantOf(here), "user", u.ID, "error", err.Error())
	}
}

// linkRefusal is what the page says about a link that err refuses, with
// the reason in audit records and metrics.
func linkRefusal(err error) (status int, reason, heading, msg string) {
	switch {
	case errors.Is(err, emailtoken.ErrExpired):
		return http.StatusGone, reasonLinkExpired, "This link has expired",
			"Sign in and ask for a new link from your account's email page."
	case errors.Is(err, emailtoken.ErrStale):
		return http.StatusConflict, reasonEmailStale, "This link is out of date",
			"The account's email address changed after the link was sent. Sign in and ask for a new link."
	case errors.Is(err, emailtoken.ErrTaken):
		return http.StatusConflict, reasonEmailTaken, "That address is in use",
			"Another account uses this email address now, so the change can't be made."
	case errors.Is(err, emailtoken.ErrInvalidToken), errors.Is(err, emailtoken.ErrInvalid):
		return http.StatusBadRequest, reasonInvalidLink, "This link doesn't work",
			"It may have been used already, or replaced by a newer link. Sign in and ask for a new one."
	}
	return http.StatusInternalServerError, "internal_error", "Something went wrong", "Please try again in a moment."
}

// handleVerifyEmailPage shows what a mailed link does and asks its holder
// to confirm: GET /verify-email?token=. Nothing is used up here, since
// mail scanners and link previews fetch links nobody clicked; the page's
// button posts the token to POST /verify-email.
func (s *Server) handleVerifyEmailPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	dl := s.opts.Directory
	if !dl.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tok := r.URL.Query().Get("token")
	p, err := dl.Emails.Open(tenantOf(here), tok)
	if err != nil {
		status, reason, heading, msg := linkRefusal(err)
		if status == http.StatusInternalServerError {
			s.log.ErrorContext(r.Context(), "opening an email link", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		}
		s.m.Counter("wicket_email_links_total", `result="failure",reason="`+reason+`"`, "Email links followed, by result.").Inc()
		s.errorPage(w, r, status, heading, msg, "")
		return
	}
	heading, verb := "Confirm your email address", "Confirm "+p.Email
	if p.Purpose == emailtoken.Change {
		heading, verb = "Confirm your new email address", "Change to "+p.Email
	}
	renderPage(w, http.StatusOK, "confirmemail", map[string]any{"Title": heading, "Heading": heading, "Email": p.Email,
		"Change": p.Purpose == emailtoken.Change, "Action": here.public + "/verify-email", "Token": tok, "Button": verb,
		"Expires": p.Expires.UTC().Format(pageTime)})
}

// handleVerifyEmail uses a mailed link: POST /verify-email with token. A
// verification link marks the address verified; a change-of-email link
// moves the user to the new address, verified, and tells the old address.
// The link is used up in the same commit, so it works once.
func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	dl := s.opts.Directory
	if !s.formPost(w, r, here) {
		return
	}
	if !dl.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available", "This service does not send email links.", "")
		return
	}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	res, err := dl.Emails.Use(tn, r.PostForm.Get("token"))
	if err != nil {
		status, reason, heading, msg := linkRefusal(err)
		s.emailRejected(r.Context(), tn, "", "link", reason, ip, err)
		s.errorPage(w, r, status, heading, msg, "")
		return
	}
	u := res.User
	action := "email." + res.Purpose
	s.audit(r.Context(), audit.Envelope{Tenant: tn, Actor: u.ID, Subject: "user:" + u.ID, Action: action, Decision: audit.Allow},
		audit.EmailConfirmed{Purpose: res.Purpose, Email: u.Email, Previous: res.Previous, ClientIP: ip},
		slog.String("user", u.ID), slog.String("purpose", res.Purpose), slog.String("client_ip", ip))
	s.m.Counter("wicket_email_links_total", `result="success",reason="`+res.Purpose+`"`, "Email links followed, by result.").Inc()
	if res.Previous != "" {
		// The change stands if the notice cannot be sent; send logs it.
		_ = s.mail(r.Context(), dl, here, mailLanguages(&u, r.Header.Get("Accept-Language")), mail.KindChangedNotice, res.Previous,
			mail.Data{Name: greeting(u), Username: u.Username, Email: u.Email, Previous: res.Previous, At: s.now().UTC()})
	}
	heading := "Your email address is confirmed"
	if res.Purpose == emailtoken.Change {
		heading = "Your email address is changed"
	}
	renderPage(w, http.StatusOK, "emailconfirmed", map[string]any{"Title": heading, "Heading": heading, "Email": u.Email})
}

// formPost checks that r is a same-origin form POST of at most
// MaxFormBody bytes and parses it, or answers the refusal.
func (s *Server) formPost(w http.ResponseWriter, r *http.Request, here *site) bool {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		writeError(w, r, http.StatusUnsupportedMediaType, "invalid_argument", "this needs a form POST")
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, here.origin) {
		writeError(w, r, http.StatusForbidden, "permission_denied", "cross-origin request refused")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "bad form")
		return false
	}
	return true
}

// emailRejected audits and counts a refused link or request of kind:
// "link" is an email verification or change link, "reset_link" and
// "magic_link" recovery links, and any other kind a request for a link.
func (s *Server) emailRejected(ctx context.Context, tn, user, kind, reason, ip string, err error) {
	env := audit.Envelope{Tenant: tn, Actor: user, Action: "email." + kind, Decision: audit.Deny}
	link := kind == "link" || strings.HasSuffix(kind, "_link")
	switch {
	case kind == "link":
		env.Action = "email.verify"
	case link:
		env.Action = "email." + strings.TrimSuffix(kind, "_link")
	}
	if user != "" {
		env.Subject = "user:" + user
	}
	rec := audit.EmailRequestRejected{Kind: kind, Reason: reason, ClientIP: ip}
	attrs := []slog.Attr{slog.String("kind", kind), slog.String("reason", reason), slog.String("client_ip", ip)}
	if user != "" {
		attrs = append(attrs, slog.String("user", user))
	}
	if err != nil && reason != reasonInvalidLink {
		rec.Error = audit.Clean(err.Error(), 1024)
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	s.audit(ctx, env, rec, attrs...)
	if link {
		s.m.Counter("wicket_email_links_total", `result="failure",reason="`+reason+`"`, "Email links followed, by result.").Inc()
		return
	}
	s.m.Counter("wicket_email_requests_total", `kind="`+kind+`",reason="`+reason+`"`,
		"Requests for email links refused, by kind and reason.").Inc()
}

// accountUser is the directory user signed in to the session r carries,
// with the provider it signed in with, or why there is none: not signed
// in, signed in with a provider of another kind, or email links off.
func (s *Server) accountUser(w http.ResponseWriter, r *http.Request, rt *runtime, here *site) (*session.Session, directory.User, bool) {
	dl := s.opts.Directory
	sess, err := s.liveSession(r, rt, here)
	if err != nil {
		s.errorPage(w, r, http.StatusUnauthorized, "You are not signed in",
			"Sign in to an application first, then come back to manage your email address.", "")
		return nil, directory.User{}, false
	}
	p := rt.providers[sess.Identity.Provider]
	if p == nil || p.kind != config.ProviderPassword || !dl.mailing() {
		s.errorPage(w, r, http.StatusNotFound, "Not available",
			"Your account's email address is managed where you signed in, not here.", "")
		return nil, directory.User{}, false
	}
	u, err := dl.Users.User(tenantOf(here), sess.Identity.Subject)
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			s.errorPage(w, r, http.StatusNotFound, "Account not found", "Your account no longer exists.", "")
		} else {
			s.log.ErrorContext(r.Context(), "reading the signed-in user", "request_id", requestIDFrom(r.Context()), "error", err.Error())
			s.errorPage(w, r, http.StatusInternalServerError, "Something went wrong", "Please try again in a moment.", "")
		}
		return nil, directory.User{}, false
	}
	return sess, u, true
}

// accountPage shows the account email page for user u in session sess,
// saying msg (an error when bad).
func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, here *site, sess *session.Session, u directory.User, status int,
	msg string, bad bool) {
	dl := s.opts.Directory
	pending, ok, err := dl.Emails.Outstanding(tenantOf(here), u.ID, emailtoken.Change)
	if err != nil {
		s.log.ErrorContext(r.Context(), "reading an outstanding email change", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		ok = false
	}
	data := map[string]any{"Title": "Your email address", "User": displayUser(sess), "Email": u.Email, "Verified": u.EmailVerified,
		"Action": here.public + "/account/email", "CSRF": s.keys.Seal(here.purpose(purposeAccountEmail), []byte(sess.ID))}
	if bad {
		data["Error"] = msg
	} else if msg != "" {
		data["Notice"] = msg
	}
	if ok {
		data["Pending"], data["PendingExpires"] = pending.Email, pending.Expires.UTC().Format(pageTime)
	}
	w.Header().Set("Content-Security-Policy", formPolicy)
	renderPage(w, status, "accountemail", data)
}

// handleAccountEmailPage shows a signed-in directory user its email
// address, whether it is verified, any change waiting for its link, and
// forms to send a new verification link and to change the address:
// GET /account/email.
func (s *Server) handleAccountEmailPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	sess, u, ok := s.accountUser(w, r, rt, here)
	if !ok {
		return
	}
	s.accountPage(w, r, here, sess, u, http.StatusOK, "", false)
}

// handleAccountEmail is POST /account/email with csrf and action:
// "resend" mails a new verification link; "change" with new_email and the
// current password mails a change-of-email link to the new address;
// "cancel" withdraws a change waiting for its link.
func (s *Server) handleAccountEmail(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	if !s.formPost(w, r, here) {
		return
	}
	sess, u, ok := s.accountUser(w, r, rt, here)
	if !ok {
		return
	}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	action := r.PostForm.Get("action")
	tok, err := s.keys.Open(here.purpose(purposeAccountEmail), r.PostForm.Get("csrf"))
	if err != nil || subtle.ConstantTimeCompare(tok, []byte(sess.ID)) != 1 {
		kind := action
		if kind != "resend" && kind != "change" && kind != "cancel" {
			kind = "change"
		}
		s.emailRejected(r.Context(), tn, u.ID, kind, reasonCSRF, ip, nil)
		writeError(w, r, http.StatusForbidden, "permission_denied", "invalid token; reload the email page")
		return
	}
	dl := s.opts.Directory
	switch action {
	case "resend":
		err := s.sendLink(r.Context(), dl, here, u, emailtoken.Verify, "", r.Header.Get("Accept-Language"))
		var soon *emailtoken.TooSoonError
		switch {
		case err == nil:
			s.accountPage(w, r, here, sess, u, http.StatusOK, "We sent a new link to "+u.Email+". Open it to confirm your address.", false)
		case errors.As(err, &soon):
			s.emailRejected(r.Context(), tn, u.ID, "resend", reasonTooSoon, ip, nil)
			retryAfter(w, s.now(), soon.Retry)
			s.accountPage(w, r, here, sess, u, http.StatusTooManyRequests,
				"We sent a link moments ago. Check your mail, or wait a minute and ask again.", true)
		case errors.Is(err, emailtoken.ErrVerified):
			s.accountPage(w, r, here, sess, u, http.StatusOK, "Your address is confirmed already.", false)
		case errors.Is(err, emailtoken.ErrNoEmail):
			s.accountPage(w, r, here, sess, u, http.StatusBadRequest, "Your account has no email address to confirm. Add one below.", true)
		default:
			s.accountPage(w, r, here, sess, u, http.StatusServiceUnavailable, "We couldn't send the link just now. Please try again in a moment.", true)
		}
	case "change":
		s.changeEmail(w, r, rt, here, sess, u, ip)
	case "cancel":
		if err := dl.Emails.Revoke(tn, u.ID, emailtoken.Change); err != nil {
			s.log.ErrorContext(r.Context(), "cancelling an email change", "request_id", requestIDFrom(r.Context()), "error", err.Error())
			s.accountPage(w, r, here, sess, u, http.StatusInternalServerError, "Something went wrong. Please try again.", true)
			return
		}
		s.accountPage(w, r, here, sess, u, http.StatusOK, "The change is cancelled; its link no longer works.", false)
	default:
		s.accountPage(w, r, here, sess, u, http.StatusBadRequest, "Choose what to do.", true)
	}
}

// changeEmail mails a change-of-email link to the address the form asks
// for, once the user's current password is checked under the sign-in
// lockout: a session left open is not enough to move the account's mail,
// and its recovery, elsewhere. The page reads the same whether another
// account holds the new address or not; it gets no link then, and the
// link would be refused when used.
func (s *Server) changeEmail(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, sess *session.Session, u directory.User, ip string) {
	dl := s.opts.Directory
	tn := tenantOf(here)
	email := strings.TrimSpace(r.PostForm.Get("new_email"))
	pw := r.PostForm.Get("password")
	switch {
	case email == "" || !validEmail(email):
		s.accountPage(w, r, here, sess, u, http.StatusBadRequest, "Enter an email address like name@example.com.", true)
		return
	case pw == "":
		s.accountPage(w, r, here, sess, u, http.StatusBadRequest, "Enter your current password to change your address.", true)
		return
	}
	try := lockout.Attempt{Username: u.Username, Account: u.ID, Addr: ip}
	pol := rt.cfg.Passwords.Lockout.Policy()
	ls, release, err := dl.Lockout.Begin(tn, try, pol)
	if err != nil {
		s.accountFailed(w, r, here, sess, u, err)
		return
	}
	if ls.Locked {
		s.emailRejected(r.Context(), tn, u.ID, "change", reasonLockedOut, ip, nil)
		retryAfter(w, s.now(), ls.Until)
		s.accountPage(w, r, here, sess, u, http.StatusTooManyRequests, msgLockedOut, true)
		return
	}
	// Released once the outcome is counted, or else on the way out.
	defer release()
	start := time.Now()
	_, err = dl.Passwords.Verify(r.Context(), tn, u.ID, pw)
	switch {
	case err == nil, errors.Is(err, password.ErrRehash):
	case errors.Is(err, password.ErrMismatch), errors.Is(err, password.ErrNoPassword):
		ls, ferr := dl.Lockout.Fail(tn, try, pol)
		release()
		if ferr != nil {
			s.accountFailed(w, r, here, sess, u, ferr)
			return
		}
		_ = dl.Passwords.Wait(r.Context(), tn, start)
		s.emailRejected(r.Context(), tn, u.ID, "change", reasonBadCredentials, ip, nil)
		if ls.Locked {
			retryAfter(w, s.now(), ls.Until)
			s.accountPage(w, r, here, sess, u, http.StatusTooManyRequests, msgLockedOut, true)
			return
		}
		s.accountPage(w, r, here, sess, u, http.StatusUnauthorized, "That password isn't right. Your address has not changed.", true)
		return
	default:
		s.accountFailed(w, r, here, sess, u, err)
		return
	}
	if err := dl.Lockout.Succeed(tn, try); err != nil {
		s.log.WarnContext(r.Context(), "clearing the sign-in failure counter", "request_id", requestIDFrom(r.Context()),
			"tenant", tn, "user", u.ID, "error", err.Error())
	}
	release()
	sent := "If " + email + " can be used, we sent a link to it. Open it within an hour to finish the change."
	other, err := dl.Users.UserByEmail(tn, email)
	switch {
	case err == nil && other.ID == u.ID:
		s.accountPage(w, r, here, sess, u, http.StatusOK, "That is your address already.", false)
		return
	case err == nil:
		// Another account holds it: no link, and the same page.
		s.log.InfoContext(r.Context(), "email change to a taken address; no link sent", "request_id", requestIDFrom(r.Context()),
			"tenant", tn, "user", u.ID)
		s.accountPage(w, r, here, sess, u, http.StatusOK, sent, false)
		return
	case !errors.Is(err, directory.ErrNotFound):
		s.accountFailed(w, r, here, sess, u, err)
		return
	}
	err = s.sendLink(r.Context(), dl, here, u, emailtoken.Change, email, r.Header.Get("Accept-Language"))
	var soon *emailtoken.TooSoonError
	switch {
	case err == nil:
		s.accountPage(w, r, here, sess, u, http.StatusOK, sent, false)
	case errors.As(err, &soon):
		s.emailRejected(r.Context(), tn, u.ID, "change", reasonTooSoon, ip, nil)
		retryAfter(w, s.now(), soon.Retry)
		s.accountPage(w, r, here, sess, u, http.StatusTooManyRequests,
			"We sent a link moments ago. Check your mail, or wait a minute and ask again.", true)
	case errors.Is(err, emailtoken.ErrSameEmail):
		s.accountPage(w, r, here, sess, u, http.StatusOK, "That is your address already.", false)
	default:
		s.accountPage(w, r, here, sess, u, http.StatusServiceUnavailable, "We couldn't send the link just now. Please try again in a moment.", true)
	}
}

// accountFailed logs err and shows the page saying something went wrong.
func (s *Server) accountFailed(w http.ResponseWriter, r *http.Request, here *site, sess *session.Session, u directory.User, err error) {
	s.log.ErrorContext(r.Context(), "account email request", "request_id", requestIDFrom(r.Context()), "error", err.Error())
	s.accountPage(w, r, here, sess, u, http.StatusInternalServerError, "Something went wrong. Please try again in a moment.", true)
}

// retryAfter sets Retry-After to the whole seconds from now to until, at
// least one.
func retryAfter(w http.ResponseWriter, now, until time.Time) {
	wait := max(until.Sub(now), time.Second)
	w.Header().Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
}
