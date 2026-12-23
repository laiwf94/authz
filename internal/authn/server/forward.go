package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// Identity headers sent to the proxy on success. The proxy copies them to
// the upstream request; it must also strip any copies the client sent.
const (
	HeaderUser     = "X-Auth-User"
	HeaderEmail    = "X-Auth-Email"
	HeaderGroups   = "X-Auth-Groups"
	HeaderProvider = "X-Auth-Provider"
	HeaderToken    = "X-Auth-Token"
	HeaderRedirect = "X-Auth-Redirect"
)

// handleAuth is the forward-auth endpoint for nginx auth_request and
// Traefik ForwardAuth. The original request is described by
// X-Original-URL, or X-Forwarded-Proto/-Host/-Uri; X-Forwarded-Method gives
// its method. The app comes from ?app= or from the original host.
//
// Responses: 200 with identity headers; 401 when not signed in (with
// X-Auth-Redirect naming the login URL, or a 302 to it when ?redirect=1 and
// the request is a browser navigation); 403 when signed in but not allowed.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	orig := originalURL(r)
	s.forwardAuth(w, r, orig, r.URL.Query().Get("app"), r.URL.Query().Get("redirect") == "1")
}

// handleEnvoyAuth is the endpoint for Envoy's HTTP ext_authz service with
// path_prefix "/auth/envoy": Envoy appends the original path and keeps the
// original Host header. Denied responses are passed to the client, so
// browsers get a redirect directly. The path keeps its raw form, so the
// route rules see what Envoy sent and refuse an encoded slash or backslash
// the way they do on the nginx and Traefik endpoint.
func (s *Server) handleEnvoyAuth(w http.ResponseWriter, r *http.Request) {
	u := &url.URL{
		Scheme:   "https",
		Host:     r.Host,
		Path:     strings.TrimPrefix(r.URL.Path, "/auth/envoy"),
		RawPath:  strings.TrimPrefix(r.URL.EscapedPath(), "/auth/envoy"),
		RawQuery: r.URL.RawQuery,
	}
	if u.Path == "" {
		u.Path, u.RawPath = "/", ""
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p == "http" {
		u.Scheme = "http"
	}
	s.forwardAuth(w, r, u, "", true)
}

// originalURL reconstructs the URL the client asked the proxy for.
func originalURL(r *http.Request) *url.URL {
	if v := r.Header.Get("X-Original-URL"); v != "" {
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return u
		}
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto != "http" {
		proto = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		return nil
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if uri == "" || uri[0] != '/' {
		uri = "/"
	}
	u, err := url.Parse(proto + "://" + host + uri)
	if err != nil {
		return nil
	}
	return u
}

// originalMethod is the method of the original request: X-Forwarded-Method
// (Traefik), X-Original-Method (nginx, when the location sets it), or the
// method of the auth request itself (Envoy, and nginx by default).
func originalMethod(r *http.Request) string {
	if m := r.Header.Get("X-Forwarded-Method"); m != "" {
		return m
	}
	if m := r.Header.Get("X-Original-Method"); m != "" {
		return m
	}
	return r.Method
}

// isNavigation guesses whether the original request came from a browser
// page load (which can follow a redirect to a login page) rather than an
// API call or a script.
func isNavigation(r *http.Request) bool {
	method := originalMethod(r)
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	if r.Header.Get("X-Requested-With") != "" {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func (s *Server) forwardAuth(w http.ResponseWriter, r *http.Request, orig *url.URL, appID string, redirect bool) {
	// The decision's span; the session lookup, the rule's decision and the
	// relationship check it makes are its children. Each is also timed into
	// authz_stage_duration_seconds, recorded or not.
	defer s.stages.forwardAuth.Since(time.Now(), false)
	if ctx, sp := trace.Start(r.Context(), "authn.forward_auth"); sp != nil {
		defer sp.End()
		r = r.WithContext(ctx)
		if orig != nil {
			sp.SetString("authn.host", printableASCII(orig.Host, 128))
		}
	}
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	host := ""
	if orig != nil {
		host = orig.Host
	}
	a := rt.appFor(appID, host)
	if a != nil {
		trace.SpanFromContext(r.Context()).SetString("authn.app", a.id)
	}
	if a == nil {
		// Misconfiguration or a probe: deny by default.
		s.decision(r.Context(), "forbidden")
		h := printableASCII(host, 128)
		s.audit(r.Context(), audit.Envelope{Subject: "host:" + h, Action: "access", Decision: audit.Deny},
			audit.AccessDenied{Reason: "unknown_app", Host: h},
			slog.String("reason", "unknown_app"), slog.String("host", h))
		writeError(w, r, http.StatusForbidden, "permission_denied", "no application is configured for this host")
		return
	}
	path := ""
	if orig != nil {
		path = orig.EscapedPath()
	}
	m := a.policy.Match(originalMethod(r), path)
	if m.Bad {
		s.decision(r.Context(), "forbidden")
		s.audit(r.Context(), audit.Envelope{Subject: "app:" + a.id, Action: "access", Decision: audit.Deny},
			audit.AccessDenied{Reason: policy.DeniedBadPath, App: a.id},
			slog.String("reason", policy.DeniedBadPath), slog.String("app", a.id),
			slog.String("path", printableASCII(path, 256)))
		writeError(w, r, http.StatusForbidden, "permission_denied", "the request path is ambiguous")
		return
	}
	if a.bearer != nil {
		if c, present := readAccessCredential(r); present {
			c.cert = s.forwardedCert(r, a)
			s.forwardBearer(w, r, rt, here, a, &m, c, requestFor(r, orig))
			return
		}
	}
	_, ssp := trace.Start(r.Context(), "authn.session")
	sessStart := time.Now()
	sess, err := s.liveSession(r, rt, here)
	s.stages.session.Since(sessStart, false)
	if ssp != nil {
		ssp.SetBool("authn.signed_in", err == nil)
		ssp.End()
	}
	if m.Public {
		// Anyone may open a public path. A signed-in user's identity is
		// still passed on, so a public page can greet them.
		s.decision(r.Context(), "public")
		if err != nil || !slices.Contains(a.providers, sess.Identity.Provider) {
			w.WriteHeader(http.StatusOK)
			return
		}
	} else if err != nil {
		s.decision(r.Context(), "unauthenticated")
		rd := ""
		if orig != nil {
			rd, _ = rt.redirects.Validate(orig.String())
		}
		// A step-up path asks for its requirement at the first sign-in
		// too, so one login is enough.
		stepRule := ""
		if a.policy.StepUp(&m) != nil {
			stepRule = a.policy.RuleName(m.Rule)
		}
		login := stepUpLoginURL(here.public, a.id, rd, "", stepRule)
		w.Header().Set(HeaderRedirect, login)
		if redirect && isNavigation(r) {
			http.Redirect(w, r, login, http.StatusFound)
			return
		}
		w.Header().Set("WWW-Authenticate", `Cookie realm="wicket"`)
		if a.bearer != nil {
			// An API client learns it may send a token instead, as a
			// DPoP-bound one with a proof signed with these algorithms.
			if !a.bearer.dpop.required {
				w.Header().Add("WWW-Authenticate", bearerChallenge("", "", ""))
			}
			w.Header().Add("WWW-Authenticate", tokenChallenge(a, true, "", "", ""))
		}
		writeError(w, r, http.StatusUnauthorized, "unauthenticated", "sign in at the URL in the X-Auth-Redirect header")
		return
	} else if d := s.authorize(r.Context(), a, &m, sess, here.sessions); !d.Allowed {
		reason := d.Reason
		attrs := []slog.Attr{slog.String("reason", reason), slog.String("app", a.id),
			slog.String("provider", sess.Identity.Provider), slog.String("sub", sess.Identity.Subject),
			slog.String("session", sess.ID)}
		if m.Rule >= 0 {
			attrs = append(attrs, slog.String("rule", a.policy.RuleName(m.Rule)))
		}
		if c := d.Check; c != nil {
			attrs = append(attrs, slog.String("check", checkText(c)))
			if c.Err != nil {
				attrs = append(attrs, slog.String("error", c.Err.Error()))
			}
		}
		if policy.IsStepUp(reason) {
			s.stepUp(w, r, rt, here, a, &m, sess, orig, redirect, d.StepUp, reason, attrs)
			return
		}
		if policy.Unavailable(reason) {
			// An outage, not a denial: the engine or the organization's
			// members could not be read.
			s.decision(r.Context(), "unavailable")
			s.log.LogAttrs(r.Context(), slog.LevelError, unavailableText(reason), append(attrs,
				slog.String("request_id", requestIDFrom(r.Context())))...)
			writeError(w, r, http.StatusServiceUnavailable, "unavailable", "the access check could not be made; try again")
			return
		}
		s.decision(r.Context(), "forbidden")
		s.audit(r.Context(), audit.Envelope{Actor: sess.Identity.Subject, Subject: "app:" + a.id, Action: "access", Decision: audit.Deny},
			audit.AccessDenied{Reason: reason, App: a.id, Provider: sess.Identity.Provider, Session: sess.ID},
			attrs...)
		if isNavigation(r) {
			renderPage(w, http.StatusForbidden, "forbidden", map[string]any{"Title": "No access", "User": displayUser(sess),
				"LogoutURL": here.public + "/logout", "CSRF": s.keys.Seal(here.purpose(purposeLogout), []byte(sess.ID)),
				"RequestID": requestIDFrom(r.Context())})
			return
		}
		msg := "this account may not use this application"
		if reason == policy.StepUpLoop {
			msg = "the identity provider did not give the sign-in this page needs"
		}
		writeError(w, r, http.StatusForbidden, "permission_denied", msg)
		return
	}
	tok, err := s.upstreamToken(rt, here.public, sess, a.id)
	if err != nil {
		s.log.ErrorContext(r.Context(), "signing upstream token", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if !m.Public {
		s.decision(r.Context(), "allowed")
	}
	s.writeIdentity(w, r, &sess.Identity, tok)
}

// writeIdentity answers 200 with the identity headers and upstream token.
func (s *Server) writeIdentity(w http.ResponseWriter, r *http.Request, id *policy.Identity, tok string) {
	h := w.Header()
	h.Set(HeaderUser, headerValue(id.Subject))
	h.Set(HeaderEmail, headerValue(id.Email))
	groups := make([]string, len(id.Groups))
	for i, g := range id.Groups {
		groups[i] = headerValue(g)
	}
	h.Set(HeaderGroups, strings.Join(groups, ","))
	h.Set(HeaderProvider, id.Provider)
	h.Set(HeaderToken, tok)
	// A proxy that traces sent a traceparent; answer with one for it to copy
	// upstream with the identity headers, carrying the same trace ID and
	// tracestate with the gateway's own span as the parent. Without one the
	// response is unchanged, as wicket wrote it.
	if _, ok := logging.ParseTraceparent(r.Header.Get(logging.HeaderTraceparent)); ok {
		trace.Inject(r.Context(), h)
	}
	w.WriteHeader(http.StatusOK)
}

// requester is who a request is decided for: a session's user, or, for
// an explanation, an identity the admin API describes.
type requester struct {
	id *policy.Identity
	// auth is how the user signed in, for step-up rules; stepUp and
	// created are the session's step-up rule and creation time, for loop
	// protection ("" and zero without a session).
	auth    policy.Auth
	stepUp  string
	created time.Time
	// token is the session's consistency token, session its ID ("" for
	// none) and sessions its store: the snapshot a check read is kept
	// there.
	token    string
	session  string
	sessions *session.Store
	// bearer says the identity is an access token's (tokenRequester): it
	// is answered with Bearer challenges and never sent to sign in.
	bearer bool
}

func sessionRequester(sess *session.Session, store *session.Store) requester {
	return requester{id: &sess.Identity, auth: sess.Auth(), stepUp: sess.StepUp(), created: sess.CreatedAt,
		token: sess.ConsistencyToken(), session: sess.ID, sessions: store}
}

// authorize decides a signed-in request: the path rule, then the rule's
// step-up requirement, and for a relationship rule a check of the
// in-process engine at least as fresh as the session's previous one. The
// snapshot the check read is kept in the session for the next. A user the
// rule refuses is refused before any step-up, and a user who must step up
// is sent to do so before the engine is asked.
func (s *Server) authorize(ctx context.Context, a *app, m *policy.Match, sess *session.Session, store *session.Store) policy.Decision {
	return s.decide(ctx, a, m, sessionRequester(sess, store), -1)
}

// decide is authorize for any requester. With traceNodes >= 0 it explains
// instead: the check is traced (to at most traceNodes nodes, the default
// when 0) when the engine can explain, and nothing is changed: no token is
// kept and no metric counted. The decision is the same either way.
func (s *Server) decide(ctx context.Context, a *app, m *policy.Match, q requester, traceNodes int) (d policy.Decision) {
	ctx, sp := trace.Start(ctx, "authn.decide")
	if traceNodes < 0 {
		// Explaining counts nothing, so it is not timed either.
		defer func(start time.Time) {
			s.stages.decide.Since(start, policy.Unavailable(d.Reason))
		}(time.Now())
	}
	if sp != nil {
		if m.Rule >= 0 {
			sp.SetString("authn.rule", a.policy.RuleName(m.Rule))
		}
		defer func() {
			sp.SetBool("authn.allowed", d.Allowed)
			if d.Reason != "" {
				sp.SetString("authn.reason", d.Reason)
			}
			if policy.Unavailable(d.Reason) {
				sp.Fail(d.Reason)
			}
			sp.End()
		}()
	}
	explain := traceNodes >= 0
	if q.id != nil && q.id.Org == nil && a.policy.NeedsOrg(m) {
		mem, err := s.membership(ctx, q.id)
		if err != nil {
			if !explain {
				s.log.ErrorContext(ctx, "reading organization membership", "request_id", requestIDFrom(ctx),
					"app", a.id, "provider", q.id.Provider, "sub", q.id.Subject, "error", err.Error())
			}
			return policy.Decision{Reason: policy.OrgUnavailable}
		}
		q.id = withMembership(q.id, mem)
	}
	ok, reason := a.policy.Evaluate(m, q.id)
	if !ok && reason != policy.CheckRequired {
		return policy.Decision{Allowed: false, Reason: reason}
	}
	if su := a.policy.StepUp(m); su != nil {
		if fresh, why := su.Satisfied(q.auth, s.now()); !fresh {
			if q.stepUp != "" && q.stepUp == a.policy.RuleName(m.Rule) && su.IsStepUpLoop(q.auth, q.created, s.now()) {
				why = policy.StepUpLoop
			}
			return policy.Decision{Reason: why, StepUp: su}
		}
	}
	if reason != policy.CheckRequired {
		return policy.Decision{Allowed: ok, Reason: reason}
	}
	var eng policy.Checker
	var engErr error
	if s.opts.Engine == nil {
		engErr = errors.New("no authorization engine: run the gateway under authz run with its serve part")
	} else if e, err := s.opts.Engine(ctx); err != nil {
		engErr = err
	} else {
		eng = e
	}
	if explain {
		d = a.policy.AuthorizeExplain(ctx, m, q.id, eng, q.token, traceNodes)
	} else {
		d = a.policy.Authorize(ctx, m, q.id, eng, q.token)
	}
	if c := d.Check; c != nil {
		if engErr != nil && d.Reason == policy.CheckUnavailable {
			c.Err = engErr
		}
		if explain {
			return d
		}
		if c.Err == nil && q.session != "" && q.sessions != nil {
			q.sessions.SetConsistency(q.session, uint64(c.Result.At.Revision), c.Result.At.Token)
		}
		s.m.Counter("wicket_relationship_checks_total", `result="`+d.Reason+`"`, "Relationship checks made by path rules, by result.").Inc()
	}
	return d
}

// stepUp answers a signed-in request whose sign-in is too old or too weak
// for its rule: the user is sent to sign in again with the same provider,
// asking for the rule's max_age and acr_values, and returned to the
// original URL (its path and query; a request body cannot be replayed, so
// a non-GET request gets the challenge and the client decides). A browser
// navigation with ?redirect=1 is redirected; anything else gets 401 with
// an insufficient_user_authentication challenge (RFC 9470) and the login
// URL in X-Auth-Redirect.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, a *app, m *policy.Match, sess *session.Session,
	orig *url.URL, redirect bool, su *policy.StepUp, reason string, attrs []slog.Attr) {
	s.decision(r.Context(), "step_up")
	s.m.Counter("wicket_step_ups_total", `reason="`+reason+`"`, "Requests sent to sign in again for a path rule's step-up, by reason.").Inc()
	attrs = append(attrs, slog.String("request_id", requestIDFrom(r.Context())))
	if au := sess.Auth(); !au.Time.IsZero() {
		attrs = append(attrs, slog.Time("auth_time", au.Time))
	}
	if acr := sess.Auth().ACR; acr != "" {
		attrs = append(attrs, slog.String("acr", acr))
	}
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "step-up required", attrs...)
	rd := ""
	if orig != nil {
		rd, _ = rt.redirects.Validate(orig.String())
	}
	login := stepUpLoginURL(here.public, a.id, rd, sess.Identity.Provider, a.policy.RuleName(m.Rule))
	w.Header().Set(HeaderRedirect, login)
	if redirect && isNavigation(r) {
		http.Redirect(w, r, login, http.StatusFound)
		return
	}
	w.Header().Set("WWW-Authenticate", `Cookie realm="wicket", error="insufficient_user_authentication", `+
		`error_description="a more recent or stronger sign-in is required", `+su.Challenge())
	writeError(w, r, http.StatusUnauthorized, "step_up_required", "sign in again at the URL in the X-Auth-Redirect header")
}

// checkText is a check for logs: resource#permission@subject.
func checkText(c *policy.CheckTrace) string {
	q := c.Request
	return q.ResourceType + ":" + q.ResourceID + "#" + q.Permission + "@" + q.Subject.String()
}

// decision counts a forward-auth decision and records it on the request's
// forward-auth span.
func (s *Server) decision(ctx context.Context, d string) {
	trace.SpanFromContext(ctx).SetString("authn.decision", d)
	s.m.Counter("wicket_auth_decisions_total", `decision="`+d+`"`, "Forward-auth decisions.").Inc()
}

func displayUser(sess *session.Session) string {
	if sess.Identity.Email != "" {
		return sess.Identity.Email
	}
	return sess.Identity.Subject
}

// headerValue percent-encodes everything outside printable ASCII, and '%'
// and ',' (the group separator), so a value can never break a header or the
// group list. Upstreams decode with any URL-unescape function.
func headerValue(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '%' || c == ',' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// upstreamClaims is the JWT given to upstreams, so they can verify the
// identity instead of trusting headers.
type upstreamClaims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	Subject   string   `json:"sub"`
	Email     string   `json:"email,omitempty"`
	Name      string   `json:"name,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Provider  string   `json:"idp"`
	SessionID string   `json:"sid,omitempty"` // none for a token caller
	// ClientID and Scope are an access token caller's client_id and
	// scope (RFC 9068), so an upstream can tell a client from a session.
	ClientID  string `json:"client_id,omitempty"`
	Scope     string `json:"scope,omitempty"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	Expiry    int64  `json:"exp"`
}

// upstreamToken returns a short-lived ES256 token for this session and app,
// issued by issuer (the site's public URL), reusing one until half its
// lifetime has passed.
func (s *Server) upstreamToken(rt *runtime, issuer string, sess *session.Session, appID string) (string, error) {
	id := &sess.Identity
	return s.cachedUpstream(rt, issuer, issuer+"\x00"+sess.ID+"\x00"+appID, sess.ExpiresAt, upstreamClaims{Audience: appID, Subject: id.Subject,
		Email: id.Email, Name: id.Name, Groups: id.Groups, Provider: id.Provider, SessionID: sess.ID})
}

// cachedUpstream signs c, valid for the upstream token lifetime but not
// past notAfter, or returns the token signed for key until half its
// lifetime has passed. It sets the issuer and the time claims; key must
// start with the issuer, so scopes never share a cached token.
func (s *Server) cachedUpstream(rt *runtime, issuer, key string, notAfter time.Time, c upstreamClaims) (string, error) {
	now := s.now()
	sg := s.upstreamKeys().signer
	s.tokenMu.Lock()
	if t, ok := s.tokens[key]; ok && now.Before(t.refresh) && t.signer == sg {
		s.tokenMu.Unlock()
		return t.value, nil
	}
	s.tokenMu.Unlock()
	ttl := time.Duration(rt.cfg.UpstreamTokenTTL)
	exp := now.Add(ttl)
	if notAfter.Before(exp) {
		exp = notAfter
	}
	c.Issuer, c.IssuedAt, c.NotBefore, c.Expiry = issuer, now.Unix(), now.Unix(), exp.Unix()
	tok, err := sg.Sign(c)
	if err != nil {
		return "", err
	}
	s.tokenMu.Lock()
	if len(s.tokens) >= maxTokenCache {
		clear(s.tokens)
	}
	s.tokens[key] = cachedToken{value: tok, refresh: now.Add(exp.Sub(now) / 2), signer: sg}
	s.tokenMu.Unlock()
	return tok, nil
}

// authnStages time forward-auth's stages into authz_stage_duration_seconds:
// the whole decision, the session lookup, and the rule's decision with the
// relationship check it makes (an error when the engine could not answer).
type authnStages struct {
	forwardAuth, session, decide *metrics.Stage
}

// unavailableText is the log message of a request refused because its
// access check could not be made (policy.Unavailable).
func unavailableText(reason string) string {
	if reason == policy.OrgUnavailable {
		return "organization membership could not be read"
	}
	return "relationship check failed"
}
