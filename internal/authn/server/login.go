package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// callbackTimeout bounds all back-channel calls of one callback (discovery,
// token, JWKS, userinfo); the public server's write timeout is longer.
const callbackTimeout = 25 * time.Second

// maxLoginCookies bounds pending logins per browser, so a page that makes a
// browser start many logins can't fill its cookie jar and push the session
// cookie out.
const maxLoginCookies = 5

// Seal purposes: a value sealed for one use can't be opened as another.
const (
	purposeSession = "session"
	purposeLogin   = "login"
	purposeLogout  = "logout"
)

// loginState is what the browser carries, sealed, between starting a login
// and the identity provider's answer. It binds the answer to this browser:
// state (or RelayState), nonce, PKCE verifier and SAML request ID only ever
// exist here and at the provider.
type loginState struct {
	Kind      string `json:"k"`
	Provider  string `json:"p"`
	App       string `json:"a"`
	Return    string `json:"r"`
	State     string `json:"s"`
	Nonce     string `json:"n,omitempty"`
	Verifier  string `json:"v,omitempty"`
	RequestID string `json:"i,omitempty"`
	Expires   int64  `json:"e"`
	// StepUp names the path rule a step-up login is for, and MaxAge (in
	// seconds, 0 for none) and ACR are what it asked the provider for: the
	// answer must satisfy them before a session is made.
	StepUp string   `json:"u,omitempty"`
	MaxAge int64    `json:"m,omitempty"`
	ACR    []string `json:"c,omitempty"`
}

// stepUp is the requirement a login asked for, or nil.
func (st *loginState) stepUp() *policy.StepUp {
	if st.StepUp == "" {
		return nil
	}
	return &policy.StepUp{MaxAge: time.Duration(st.MaxAge) * time.Second, ACRValues: st.ACR}
}

const loginCookiePrefix = "__Host-wicket-login-"

// loginCookieName derives a per-login cookie name from the state, so several
// logins in different tabs don't overwrite each other.
func loginCookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return loginCookiePrefix + hex.EncodeToString(sum[:8])
}

func sessionCookieName(rt *runtime) string {
	if rt.cfg.CookieDomain == "" {
		return "__Host-wicket"
	}
	return "__Secure-wicket"
}

func (s *Server) setLoginCookie(w http.ResponseWriter, r *http.Request, here *site, st *loginState, sameSite http.SameSite) {
	var pending []string
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, loginCookiePrefix) {
			pending = append(pending, c.Name)
		}
	}
	if len(pending) >= maxLoginCookies {
		for _, name := range pending {
			clearCookie(w, name, "", http.SameSiteLaxMode)
		}
	}
	b, _ := json.Marshal(st)
	http.SetCookie(w, &http.Cookie{Name: loginCookieName(st.State), Value: s.keys.Seal(here.purpose(purposeLogin), b), Path: "/",
		MaxAge: int(loginTTL.Seconds()), Secure: true, HttpOnly: true, SameSite: sameSite})
}

func clearCookie(w http.ResponseWriter, name, domain string, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Domain: domain, MaxAge: -1, Secure: true,
		HttpOnly: true, SameSite: sameSite})
}

// takeLoginState opens the login cookie for state, checks that it matches,
// and marks the state used so it can complete only one login. A login
// started at another tenant's site does not open here.
func (s *Server) takeLoginState(w http.ResponseWriter, r *http.Request, here *site, kind, providerID, state string, sameSite http.SameSite) (*loginState, string) {
	if state == "" || len(state) > 128 {
		return nil, "state_missing"
	}
	name := loginCookieName(state)
	c, err := r.Cookie(name)
	if err != nil {
		return nil, "state_cookie_missing"
	}
	clearCookie(w, name, "", sameSite)
	b, err := s.keys.Open(here.purpose(purposeLogin), c.Value)
	if err != nil {
		return nil, "state_cookie_invalid"
	}
	var st loginState
	if json.Unmarshal(b, &st) != nil {
		return nil, "state_cookie_invalid"
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(state)) != 1 {
		return nil, "state_mismatch"
	}
	if st.Kind != kind || st.Provider != providerID {
		return nil, "state_wrong_provider"
	}
	exp := time.Unix(st.Expires, 0)
	if !s.now().Before(exp) {
		return nil, "login_expired"
	}
	if !s.used.Claim("state\x00"+state, exp) {
		return nil, "state_replayed"
	}
	return &st, ""
}

// handleLogin starts a login: GET /login?app=ID&rd=URL[&provider=ID]
// [&step_up=RULE]. step_up names the app's path rule ("paths[3]") whose
// requirement the provider is asked for, and the answer must meet.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	q := r.URL.Query()
	a, rd, ok := s.loginTarget(w, r, rt, q)
	if !ok {
		return
	}
	stepRule := q.Get("step_up")
	var su *policy.StepUp
	if stepRule != "" {
		if su = a.policy.StepUpRule(stepRule); su == nil {
			s.errorPage(w, r, http.StatusBadRequest, "Sign-in link out of date", "This sign-in link asks for a check the application no longer makes. Open the page again.", loginURL(here.public, a.id, rd, ""))
			return
		}
	}
	pid := q.Get("provider")
	if pid == "" && len(a.providers) == 1 {
		pid = a.providers[0]
	}
	if pid == "" {
		links := make([]providerLink, 0, len(a.providers))
		for _, id := range a.providers {
			links = append(links, providerLink{Name: rt.providers[id].display, URL: stepUpLoginURL(here.public, a.id, rd, id, stepRule)})
		}
		renderPage(w, http.StatusOK, "choose", map[string]any{"Title": "Sign in", "Providers": links})
		return
	}
	if !contains(a.providers, pid) {
		s.errorPage(w, r, http.StatusBadRequest, "Sign-in option not available", "This application does not accept that identity provider.", loginURL(here.public, a.id, rd, ""))
		return
	}
	p := rt.providers[pid]
	st := &loginState{Provider: p.id, App: a.id, Return: rd, State: oidc.RandomToken(), Expires: s.now().Add(loginTTL).Unix()}
	if su != nil {
		st.StepUp, st.MaxAge, st.ACR = stepRule, max(su.MaxAgeSeconds(), 0), su.ACRValues
	}
	if p.kind == config.ProviderPassword {
		s.passwordForm(w, r, here, p, st, http.StatusOK, "", "")
		return
	}
	s.beginLogin(w, r, rt, here, p, st, su)
}

// loginTarget is the app a sign-in link names (?app=) and the address to
// return to (?rd=, or the app's default), or false once it has shown the
// page that says why the link is refused.
func (s *Server) loginTarget(w http.ResponseWriter, r *http.Request, rt *runtime, q url.Values) (*app, string, bool) {
	a := rt.apps[q.Get("app")]
	if a == nil {
		s.errorPage(w, r, http.StatusBadRequest, "Unknown application", "This sign-in link does not name an application this gateway protects.", "")
		return nil, "", false
	}
	rd := a.defaultURL
	if v := q.Get("rd"); v != "" {
		var err error
		if rd, err = rt.redirects.Validate(v); err != nil {
			s.audit(r.Context(), audit.Envelope{Subject: "app:" + a.id, Action: "login", Decision: audit.Deny},
				audit.LoginRejected{Reason: "return_url_not_allowed", App: a.id},
				slog.String("reason", "return_url_not_allowed"), slog.String("app", a.id))
			s.errorPage(w, r, http.StatusBadRequest, "Return address not allowed", "The page asked to send you to an address this gateway does not protect.", "")
			return nil, "", false
		}
	}
	return a, rd, true
}

// beginLogin sends the browser to provider p with a new login whose
// state is st, asking for what step-up su needs when it is not nil, and
// keeps st in the browser's login cookie for the answer.
func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, p *provider, st *loginState, su *policy.StepUp) {
	var target string
	var err error
	sameSite := http.SameSiteLaxMode
	switch p.kind {
	case config.ProviderOIDC:
		st.Kind, st.Nonce, st.Verifier = config.ProviderOIDC, oidc.RandomToken(), oidc.RandomToken()
		o := oidc.AuthOptions{MaxAge: -1}
		if su != nil {
			o = oidc.AuthOptions{MaxAge: su.MaxAgeSeconds(), ACRValues: su.ACRValues}
		}
		o.RedirectURL = here.callbackURL(rt, p.id)
		var ar *oidc.AuthRequest
		if ar, err = p.oidc.AuthorizationRequest(r.Context(), st.State, st.Nonce, st.Verifier, o); err == nil {
			target = ar.URL
			if ar.Fallback != nil {
				// par_fallback "redirect": the provider's PAR endpoint
				// gave no answer, so the request goes through the browser.
				s.log.WarnContext(r.Context(), "pushed authorization request failed; sending the request through the browser",
					"provider", p.id, "reason", reasonOf(ar.Fallback), "error", ar.Fallback.Error())
			}
		}
	case config.ProviderSAML:
		var sp *saml.SP
		if sp, err = here.samlSP(rt, p); err != nil {
			break
		}
		// The IdP answers with a cross-site POST, which carries only
		// SameSite=None cookies. The cookie is still Secure, HttpOnly,
		// sealed and single-use.
		st.Kind, st.RequestID, sameSite = config.ProviderSAML, saml.NewRequestID(), http.SameSiteNoneMode
		// SAML has no max_age: a step-up for age forces a fresh
		// authentication, and the AuthnInstant is checked on return.
		var o saml.AuthnOptions
		if su != nil {
			o = saml.AuthnOptions{ForceAuthn: su.MaxAge > 0, ClassRefs: su.ACRValues}
		}
		target, err = sp.AuthnRequestURLWith(st.RequestID, st.State, o)
	}
	if err != nil {
		s.loginFailed(w, r, rt, p.id, st.App, reasonOf(err), err)
		return
	}
	s.setLoginCookie(w, r, here, st, sameSite)
	http.Redirect(w, r, target, http.StatusFound)
}

// loginURL is the login address under base, a site's public URL.
func loginURL(base, appID, rd, providerID string) string {
	return stepUpLoginURL(base, appID, rd, providerID, "")
}

// stepUpLoginURL is loginURL for a login that steps up for a path rule.
func stepUpLoginURL(base, appID, rd, providerID, rule string) string {
	q := url.Values{"app": {appID}}
	if rd != "" {
		q.Set("rd", rd)
	}
	if providerID != "" {
		q.Set("provider", providerID)
	}
	if rule != "" {
		q.Set("step_up", rule)
	}
	return base + "/login?" + q.Encode()
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func reasonOf(err error) string {
	var oe *oidc.Error
	var se *saml.Error
	switch {
	case errors.As(err, &oe):
		return oe.Reason
	case errors.As(err, &se):
		return se.Reason
	case errors.Is(err, session.ErrFull):
		return "session_store_full"
	case errors.Is(err, session.ErrUnavailable):
		return "session_store_unavailable"
	case errors.Is(err, session.ErrExpired):
		return "idp_session_ended"
	}
	return "internal_error"
}

// loginFailed audits a failed login and shows a page with a fresh start.
// The detailed error goes to the log, never to the browser.
func (s *Server) loginFailed(w http.ResponseWriter, r *http.Request, rt *runtime, providerID, appID, reason string, err error) {
	ip := clientIP(r, s.opts.TrustedProxies)
	attrs := []slog.Attr{slog.String("reason", reason), slog.String("provider", providerID), slog.String("app", appID),
		slog.String("client_ip", ip)}
	p := audit.LoginFailed{Reason: reason, Provider: providerID, App: appID, ClientIP: ip}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
		p.Error = err.Error()
	}
	env := audit.Envelope{Action: "login", Decision: audit.Deny}
	if appID != "" {
		env.Subject = "app:" + appID
	}
	s.audit(r.Context(), env, p, attrs...)
	s.m.Counter("wicket_logins_total", `result="failure",reason="`+reason+`"`, "Completed logins by result.").Inc()
	retry := ""
	if a := rt.apps[appID]; a != nil {
		here := s.site(r, rt)
		retry = loginURL(here.public, a.id, a.defaultURL, "")
	}
	status := http.StatusBadRequest
	switch reason {
	case oidc.ReasonDiscovery, oidc.ReasonJWKS, oidc.ReasonTokenExchange, oidc.ReasonUserinfo, oidc.ReasonPAR,
		saml.ReasonMetadataExpired:
		status = http.StatusBadGateway
	case "session_store_full", "session_store_unavailable":
		status = http.StatusServiceUnavailable
	case "internal_error":
		status = http.StatusInternalServerError
	case reasonStepUpNotMet:
		status = http.StatusForbidden
	}
	s.errorPage(w, r, status, "Sign-in failed", "We couldn't complete your sign-in. Please try again; if it keeps happening, give the reference below to your administrator.", retry)
}

// handleCallback finishes an OpenID Connect login:
// GET /callback/{provider}?code=...&state=...
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	pid := r.PathValue("provider")
	q := r.URL.Query()
	st, reason := s.takeLoginState(w, r, here, config.ProviderOIDC, pid, q.Get("state"), http.SameSiteLaxMode)
	if st == nil {
		s.loginFailed(w, r, rt, pid, "", reason, nil)
		return
	}
	if e := q.Get("error"); e != "" {
		s.loginFailed(w, r, rt, pid, st.App, "idp_error", errors.New("provider returned error "+printableASCII(e, 64)))
		return
	}
	p := rt.providers[pid]
	if p == nil || p.oidc == nil {
		s.loginFailed(w, r, rt, pid, st.App, "provider_removed", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), callbackTimeout)
	defer cancel()
	res, err := p.oidc.ExchangeAt(ctx, q.Get("code"), st.Verifier, st.Nonce, here.callbackURL(rt, pid))
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, reasonOf(err), err)
		return
	}
	s.finishLogin(w, r, rt, here, st, res.Identity, session.Extra{Refresh: res.RefreshToken, SID: res.SessionID,
		AuthTime: res.AuthTime, ACR: res.ACR}, http.StatusFound)
}

// handleACS finishes a SAML login: POST /saml/{provider}/acs.
func (s *Server) handleACS(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	pid := r.PathValue("provider")
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		s.loginFailed(w, r, rt, pid, "", "malformed_response", errors.New("ACS needs a form POST"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		s.loginFailed(w, r, rt, pid, "", "malformed_response", err)
		return
	}
	st, reason := s.takeLoginState(w, r, here, config.ProviderSAML, pid, r.PostForm.Get("RelayState"), http.SameSiteNoneMode)
	if st == nil {
		s.loginFailed(w, r, rt, pid, "", reason, nil)
		return
	}
	p := rt.providers[pid]
	if p == nil || p.saml == nil {
		s.loginFailed(w, r, rt, pid, st.App, "provider_removed", nil)
		return
	}
	sp, err := here.samlSP(rt, p)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, reasonOf(err), err)
		return
	}
	res, err := sp.ParseResponse(r.PostForm.Get("SAMLResponse"), st.RequestID)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, reasonOf(err), err)
		return
	}
	// 303 turns the IdP's POST into a GET of the return URL.
	// The SessionIndex is kept and indexed like an OpenID Connect sid, so a
	// LogoutRequest naming it ends this session.
	s.finishLogin(w, r, rt, here, st, res.Identity, session.Extra{NotAfter: res.SessionNotOnOrAfter, SID: res.SessionIndex,
		AuthTime: res.AuthnInstant, ACR: res.AuthnContextClassRef}, http.StatusSeeOther)
}

// reasonStepUpNotMet is a step-up login whose provider answered with an
// authentication older or weaker than the rule asked for. The user gets a
// page instead of being sent back, so a provider that ignores max_age or
// acr_values cannot make a redirect loop.
const reasonStepUpNotMet = "step_up_not_satisfied"

// finishLogin replaces any existing session with a new one (a fresh id at
// every login prevents session fixation) and returns the user to the app.
// A refresh token (extra.Refresh, in the clear) is kept, sealed, only for a
// provider that revalidates. A step-up login must first satisfy what it
// asked for, by the same test forward-auth applies.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, st *loginState, id policy.Identity, extra session.Extra, status int) {
	if su := st.stepUp(); su != nil {
		if ok, why := su.Satisfied(policy.Auth{Time: extra.AuthTime, ACR: extra.ACR}, s.now()); !ok {
			s.loginFailed(w, r, rt, st.Provider, st.App, reasonStepUpNotMet,
				fmt.Errorf("%s: the provider's answer does not meet %s of rule %s (auth_time %s, acr %q)",
					why, su.Challenge(), st.StepUp, authTimeText(extra.AuthTime), printableASCII(extra.ACR, 64)))
			return
		}
		extra.StepUp = st.StepUp
	}
	refresh := extra.Refresh
	if old, _ := s.currentSession(r, here); old != nil {
		if _, err := here.sessions.Revoke(old.ID); err != nil {
			s.log.ErrorContext(r.Context(), "revoking the previous session", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		}
	}
	sealed := ""
	if p := rt.providers[id.Provider]; p != nil && p.reval.enabled() {
		if refresh != "" {
			sealed = s.sealRefresh(here.tag, id.Provider, id.Subject, refresh)
		} else {
			s.log.WarnContext(r.Context(), "the provider issued no usable refresh token; the session can't be revalidated and follows on_failure",
				"request_id", requestIDFrom(r.Context()), "provider", id.Provider)
		}
	}
	extra.Refresh = sealed
	extra.Device, extra.IP = s.deviceOf(r)
	secret, sess, err := here.sessions.CreateWith(id, extra)
	if err != nil {
		s.loginFailed(w, r, rt, st.Provider, st.App, reasonOf(err), err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: here.cookie, Value: s.keys.Seal(here.purpose(purposeSession), []byte(secret)),
		Path: "/", Domain: here.domain, Expires: sess.ExpiresAt, Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode})
	ip := clientIP(r, s.opts.TrustedProxies)
	// A login an invitation page started is for no app.
	subject := "invitation"
	if st.App != "" {
		subject = "app:" + st.App
	}
	s.audit(r.Context(), audit.Envelope{Actor: id.Subject, Subject: subject, Action: "login", Decision: audit.Allow},
		audit.LoginSucceeded{Provider: id.Provider, App: st.App, Session: sess.ID, Email: id.Email, ClientIP: ip},
		slog.String("provider", id.Provider), slog.String("app", st.App),
		slog.String("sub", id.Subject), slog.String("email", id.Email), slog.String("session", sess.ID),
		slog.String("client_ip", ip))
	s.m.Counter("wicket_logins_total", `result="success",reason="ok"`, "Completed logins by result.").Inc()
	http.Redirect(w, r, st.Return, status)
}

func authTimeText(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}

// currentSession returns the session named by the request's cookie for
// the site, or nil.
func (s *Server) currentSession(r *http.Request, here *site) (*session.Session, error) {
	c, err := r.Cookie(here.cookie)
	if err != nil {
		return nil, err
	}
	secret, err := s.keys.Open(here.purpose(purposeSession), c.Value)
	if err != nil {
		return nil, err
	}
	return here.sessions.Lookup(string(secret))
}

// tenantRemoved says the session belongs to a tenant that a reload took
// out of its provider's allow-list. Such a session is treated as signed
// out, like one whose provider an app no longer lists.
func tenantRemoved(rt *runtime, sess *session.Session) bool {
	p := rt.providers[sess.Identity.Provider]
	return p != nil && p.oidc != nil && !p.oidc.TenantAllowed(sess.Identity.Subject)
}

// liveSession is currentSession for a request that needs a user in good
// standing: a session of a tenant no longer allowed is ended, audited as
// tenant_not_allowed and counted, and the request has no session.
func (s *Server) liveSession(r *http.Request, rt *runtime, here *site) (*session.Session, error) {
	sess, err := s.currentSession(r, here)
	if err != nil || !tenantRemoved(rt, sess) {
		return sess, err
	}
	s.endSession(r.Context(), here.sessions, &provider{id: sess.Identity.Provider}, session.Due{ID: sess.ID, Subject: sess.Identity.Subject},
		reasonTenantNotAllowed, errTenantRemoved)
	return nil, errTenantRemoved
}

var errTenantRemoved = errors.New("the session's tenant is no longer in the provider's allow-list")

// handleSAMLMetadata serves GET /saml/{provider}/metadata: the service
// provider of the scope the request resolved to, so each tenant's address
// publishes its own entity ID, ACS and SLO.
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	p := rt.providers[r.PathValue("provider")]
	if p == nil || p.saml == nil {
		writeError(w, r, http.StatusNotFound, "not_found", "no such SAML provider")
		return
	}
	sp, err := s.site(r, rt).samlSP(rt, p)
	var md []byte
	if err == nil {
		md, err = sp.Metadata()
	}
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Write(md)
}

// printableASCII keeps visible ASCII only, at most n bytes, for values
// echoed into logs.
func printableASCII(s string, n int) string {
	b := make([]byte, 0, min(len(s), n))
	for i := 0; i < len(s) && len(b) < n; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b = append(b, s[i])
		}
	}
	return string(b)
}
