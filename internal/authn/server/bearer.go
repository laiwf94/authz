package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// The bearer path of forward-auth (#85). An app with bearer.audiences
// takes OAuth access tokens as well as sessions: a request whose
// Authorization header carries a Bearer credential is decided for the
// token alone, and the session cookie, if any, is not read. A token is
// verified by the app's OpenID Connect provider whose issuer its iss
// names (oidc.Provider.VerifyAccessToken), then decided by the same path
// rules, step-up requirements and relationship checks as a session. A
// token caller is never redirected: every refusal is a challenge in the
// Bearer scheme (RFC 6750 section 3), with a 401 rather than the 400
// RFC 6750 suggests for a malformed request, because nginx's auth_request
// passes only 401 and 403 on to the client.

// Reasons for access tokens refused before or after the provider's
// verification, beside those of oidc.VerifyAccessToken.
const (
	// ReasonBearerRequest is an Authorization header that is not one
	// well-formed Bearer credential (RFC 6750 section 2.1).
	ReasonBearerRequest = "bearer_request_invalid"
	// ReasonBearerIssuer is a token whose iss names none of the app's
	// OpenID Connect providers.
	ReasonBearerIssuer = oidc.ReasonAccessTokenPrefix + "unknown_issuer"
	// ReasonBearerBound is a DPoP-bound token presented as a plain
	// bearer token, or a certificate-bound one on an app that is not
	// forwarded client certificates (no bearer.mtls): without the DPoP
	// proof or the client certificate it is bound to, it could be a
	// stolen one.
	ReasonBearerBound = oidc.ReasonAccessTokenPrefix + "sender_constrained"
	// ReasonBearerValid is the bearer metric's result for a verified token.
	ReasonBearerValid = "valid"
)

// maxBearerCredential bounds the token of an Authorization header.
const maxBearerCredential = jose.MaxTokenBytes

// bearerApp is what an app with bearer.audiences needs to verify tokens.
type bearerApp struct {
	opts oidc.AccessOptions
	// byIssuer are the app's OpenID Connect providers by issuer; when two
	// share one, the first the app lists verifies.
	byIssuer map[string]*provider
	// templates are the app's multi-tenant providers, in the app's order.
	// A token whose iss no provider lists goes to the first whose issuer
	// template it fits, which refuses it as from a tenant not allowed.
	templates []*provider
	// introspect, when set, is asked about every token that is not an
	// RFC 9068 JWT (bearer.introspect).
	introspect *provider
	// dpop is how DPoP proofs are checked (bearer.dpop).
	dpop dpopSettings
	// mtls is how certificate-bound tokens are checked (bearer.mtls).
	mtls mtlsSettings
}

// bearerCredential reads the request's Bearer credential. present is false
// when there is no Authorization header or it uses another scheme; bad is
// set when the header is present but not exactly one well-formed Bearer
// credential.
func bearerCredential(r *http.Request) (token string, present, bad bool) {
	return schemeCredential(r, "Bearer")
}

// schemeCredential is bearerCredential for the Bearer or the DPoP scheme
// (RFC 9449 section 7.1), whose credential has the same syntax.
func schemeCredential(r *http.Request, want string) (token string, present, bad bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) == 0 {
		return "", false, false
	}
	isBearer := func(v string) bool {
		scheme, _, _ := strings.Cut(v, " ")
		return strings.EqualFold(scheme, want)
	}
	if len(vals) > 1 {
		for _, v := range vals {
			if isBearer(v) {
				return "", true, true
			}
		}
		return "", false, false
	}
	v := vals[0]
	if !isBearer(v) {
		return "", false, false
	}
	_, tok, _ := strings.Cut(v, " ")
	tok = strings.TrimLeft(tok, " ")
	if !isB64Token(tok) || len(tok) > maxBearerCredential {
		return "", true, true
	}
	return tok, true, false
}

// isB64Token reports whether s is an RFC 6750 b64token:
// 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=".
func isB64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

// bearerResult is an access token checked for an app: the verified token
// and its provider, or why it was refused.
type bearerResult struct {
	token    *oidc.AccessToken
	provider string
	reason   string // "" when the token is valid
	outage   bool   // the provider's keys or introspection could not be had
	err      error
	// introspected is set when the provider was asked about the token;
	// cached when its answer was reused.
	introspected, cached bool
	// dpop says the answer is in the DPoP scheme: the token came as a
	// DPoP credential, or the app takes DPoP-bound tokens only.
	dpop bool
}

// verifyBearer checks a Bearer or DPoP credential for an app, a DPoP one
// with its proof for request rq. It changes nothing but the DPoP replay
// cache: the caller counts and logs the result.
func (s *Server) verifyBearer(ctx context.Context, a *app, c accessCred, rq proofRequest) bearerResult {
	res := s.verifyToken(ctx, a, c.token, c.bad)
	res.dpop = c.dpop || a.bearer.dpop.required
	if res.token == nil {
		return res
	}
	cnf := res.token.Claims.Confirmation
	reason := ""
	switch {
	case c.dpop:
		reason = s.checkDPoP(a, c, cnf, rq)
	case cnf != nil && cnf.JKT != "":
		reason = ReasonBearerBound
	case a.bearer.dpop.required:
		reason = ReasonBearerDPoPRequired
	default:
		reason = checkCertificate(a, cnf, c.cert)
	}
	if reason != "" {
		res.token, res.reason, res.outage = nil, reason, reason == ReasonDPoPReplayFull
	}
	return res
}

// verifyToken checks the access token of a credential.
func (s *Server) verifyToken(ctx context.Context, a *app, raw string, bad bool) bearerResult {
	if bad {
		return bearerResult{reason: ReasonBearerRequest}
	}
	// An RFC 9068 JWT is verified with the keys of the provider its iss
	// names; that provider's verification then checks iss exactly, so
	// this unverified read decides nothing else. Any other token is
	// introspected, on an app that says by whom.
	t, err := jose.Parse(raw)
	if a.bearer.introspect != nil && (err != nil || !jose.IsAccessTokenType(t.Header.Typ)) {
		p := a.bearer.introspect
		at, cached, err := p.oidc.IntrospectAccessToken(ctx, raw, a.bearer.opts)
		res := checkedBearer(p, at, err)
		res.introspected, res.cached = true, cached
		return res
	}
	var iss struct {
		Iss string `json:"iss"`
	}
	if err != nil || json.Unmarshal(t.Payload, &iss) != nil {
		return bearerResult{reason: oidc.ReasonAccessTokenPrefix + jose.ReasonMalformedToken, err: err}
	}
	p := a.bearer.byIssuer[iss.Iss]
	for _, tp := range a.bearer.templates {
		if p != nil {
			break
		}
		if tp.oidc.TemplateIssuer(iss.Iss) {
			p = tp
		}
	}
	if p == nil {
		return bearerResult{reason: ReasonBearerIssuer}
	}
	at, err := p.oidc.VerifyAccessToken(ctx, raw, a.bearer.opts)
	return checkedBearer(p, at, err)
}

// checkedBearer is the result of a provider's check of a token.
func checkedBearer(p *provider, at *oidc.AccessToken, err error) bearerResult {
	if err != nil {
		res := bearerResult{provider: p.id, reason: oidc.ReasonAccessTokenPrefix + jose.ReasonMalformed, err: err}
		var oe *oidc.Error
		if errors.As(err, &oe) {
			res.reason = oe.Reason
		}
		res.outage = res.reason == oidc.ReasonJWKS || res.reason == oidc.ReasonDiscovery || res.reason == oidc.ReasonIntrospection
		return res
	}
	return bearerResult{token: at, provider: p.id}
}

// tokenRequester is who a verified token is decided for. It has no
// session: no consistency token is kept and no step-up loop is tracked.
func tokenRequester(at *oidc.AccessToken) requester {
	return requester{id: &at.Identity, auth: at.Auth, bearer: true}
}

// bearerChallenge is the WWW-Authenticate value for a token caller.
func bearerChallenge(code, desc, extra string) string {
	return schemeChallenge("Bearer", code, desc, extra)
}

// tokenChallenge is the challenge for a token caller of app a, in the
// DPoP scheme with the proof algorithms the app accepts when dpop is set.
func tokenChallenge(a *app, dpop bool, code, desc, extra string) string {
	if !dpop {
		return bearerChallenge(code, desc, extra)
	}
	if extra != "" {
		extra += ", "
	}
	return schemeChallenge("DPoP", code, desc, extra+a.bearer.dpop.algsParam)
}

func schemeChallenge(scheme, code, desc, extra string) string {
	c := scheme + ` realm="wicket"`
	if code != "" {
		c += `, error="` + code + `"`
	}
	if desc != "" {
		c += `, error_description="` + desc + `"`
	}
	if extra != "" {
		c += ", " + extra
	}
	return c
}

// bearerAnswer is forward-auth's answer to a token caller: its status, the
// decision it counts under and the challenge it sends. res is the
// verification; d the policy's decision on a verified token.
type bearerAnswer struct {
	status    int
	decision  string
	challenge string
	// nonce asks for a DPoP-Nonce header with a fresh nonce.
	nonce bool
}

// refusedBearer answers a token that failed verification.
func refusedBearer(a *app, res bearerResult) bearerAnswer {
	ch := func(code, desc string) string { return tokenChallenge(a, res.dpop, code, desc, "") }
	switch {
	case res.outage:
		return bearerAnswer{status: http.StatusServiceUnavailable, decision: "unavailable"}
	case res.reason == ReasonBearerRequest:
		desc := "the Authorization header must hold one Bearer token"
		if res.dpop {
			desc = "the Authorization header must hold one DPoP token"
		}
		return bearerAnswer{status: http.StatusUnauthorized, decision: "unauthenticated", challenge: ch("invalid_request", desc)}
	case jose.IsDPoPNonceReason(res.reason):
		// RFC 9449 section 9: the client retries with the nonce in the
		// DPoP-Nonce header.
		return bearerAnswer{status: http.StatusUnauthorized, decision: "unauthenticated",
			challenge: ch("use_dpop_nonce", "the DPoP proof must carry the nonce in the DPoP-Nonce header: "+res.reason), nonce: true}
	case jose.IsDPoPReason(res.reason):
		return bearerAnswer{status: http.StatusUnauthorized, decision: "unauthenticated",
			challenge: ch("invalid_dpop_proof", "the DPoP proof was refused: "+res.reason)}
	}
	return bearerAnswer{status: http.StatusUnauthorized, decision: "unauthenticated",
		challenge: ch("invalid_token", "the access token was refused: "+res.reason)}
}

// decidedBearer answers a verified token the policy decided, in the DPoP
// scheme when dpop is set.
func decidedBearer(a *app, m *policy.Match, d policy.Decision, dpop bool) bearerAnswer {
	switch {
	case d.Allowed:
		return bearerAnswer{status: http.StatusOK, decision: "allowed"}
	case policy.IsStepUp(d.Reason):
		// RFC 9470: the client gets a new token from a fresher or stronger
		// sign-in with these parameters.
		return bearerAnswer{status: http.StatusUnauthorized, decision: "step_up", challenge: tokenChallenge(a, dpop,
			"insufficient_user_authentication", "a more recent or stronger sign-in is required", d.StepUp.Challenge())}
	case d.Reason == policy.CheckUnavailable:
		return bearerAnswer{status: http.StatusServiceUnavailable, decision: "unavailable"}
	case d.Reason == policy.DeniedScope:
		extra := ""
		if sc := a.policy.RuleScopes(m); len(sc) > 0 {
			extra = `scope="` + strings.Join(sc, " ") + `"`
		}
		return bearerAnswer{status: http.StatusForbidden, decision: "forbidden", challenge: tokenChallenge(a, dpop,
			"insufficient_scope", "the access token lacks a scope this request needs", extra)}
	}
	return bearerAnswer{status: http.StatusForbidden, decision: "forbidden"}
}

// forwardBearer is forwardAuth for a request with a Bearer or DPoP
// credential on an app that accepts tokens.
func (s *Server) forwardBearer(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, a *app, m *policy.Match, c accessCred, rq proofRequest) {
	ctx := r.Context()
	res := s.verifyBearer(ctx, a, c, rq)
	raw := c.token
	result := res.reason
	if result == "" {
		result = ReasonBearerValid
	}
	s.m.Counter("wicket_bearer_tokens_total", `result="`+result+`"`, "Access tokens presented to forward-auth, by result.").Inc()
	if res.introspected {
		source := "provider"
		if res.cached {
			source = "cache"
		}
		s.m.Counter("wicket_bearer_introspections_total", `source="`+source+`"`,
			"Access tokens checked by introspection, by where the answer came from.").Inc()
	}
	if m.Public {
		// A public path takes anyone; a valid token's identity is passed
		// on, as a signed-in user's is, and a refused one is ignored.
		s.decision(r.Context(), "public")
		if res.token == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.allowBearer(w, r, rt, here, a, raw, res.token)
		return
	}
	if res.token == nil {
		ans := refusedBearer(a, res)
		s.decision(r.Context(), ans.decision)
		attrs := []slog.Attr{slog.String("reason", res.reason), slog.String("app", a.id),
			slog.String("request_id", requestIDFrom(ctx))}
		if res.provider != "" {
			attrs = append(attrs, slog.String("provider", res.provider))
		}
		if res.err != nil {
			attrs = append(attrs, slog.String("error", res.err.Error()))
		}
		if ans.status == http.StatusServiceUnavailable {
			msg := "access token keys unavailable"
			switch {
			case res.reason == ReasonDPoPReplayFull:
				msg = "DPoP replay cache full"
			case res.introspected:
				msg = "access token introspection unavailable"
			}
			s.log.LogAttrs(ctx, slog.LevelError, msg, attrs...)
			writeError(w, r, ans.status, "unavailable", "the access token could not be checked; try again")
			return
		}
		s.log.LogAttrs(ctx, slog.LevelInfo, "access token refused", attrs...)
		w.Header().Set("WWW-Authenticate", ans.challenge)
		if ans.nonce {
			w.Header().Set("DPoP-Nonce", s.newDPoPNonce())
		}
		writeError(w, r, ans.status, "unauthenticated", "the access token was refused")
		return
	}
	at := res.token
	d := s.decide(ctx, a, m, tokenRequester(at), -1)
	if d.Allowed {
		s.decision(r.Context(), "allowed")
		s.allowBearer(w, r, rt, here, a, raw, at)
		return
	}
	ans := decidedBearer(a, m, d, res.dpop)
	s.decision(r.Context(), ans.decision)
	id := &at.Identity
	attrs := []slog.Attr{slog.String("reason", d.Reason), slog.String("app", a.id),
		slog.String("provider", id.Provider), slog.String("sub", id.Subject), slog.String("client_id", id.ClientID)}
	if m.Rule >= 0 {
		attrs = append(attrs, slog.String("rule", a.policy.RuleName(m.Rule)))
	}
	if c := d.Check; c != nil {
		attrs = append(attrs, slog.String("check", checkText(c)))
		if c.Err != nil {
			attrs = append(attrs, slog.String("error", c.Err.Error()))
		}
	}
	if ans.challenge != "" {
		w.Header().Set("WWW-Authenticate", ans.challenge)
	}
	switch ans.decision {
	case "step_up":
		s.m.Counter("wicket_step_ups_total", `reason="`+d.Reason+`"`, "Requests sent to sign in again for a path rule's step-up, by reason.").Inc()
		s.log.LogAttrs(ctx, slog.LevelInfo, "step-up required", append(attrs, slog.String("request_id", requestIDFrom(ctx)))...)
		writeError(w, r, ans.status, "step_up_required", "get a token from a more recent or stronger sign-in")
	case "unavailable":
		s.log.LogAttrs(ctx, slog.LevelError, "relationship check failed", append(attrs,
			slog.String("request_id", requestIDFrom(ctx)))...)
		writeError(w, r, ans.status, "unavailable", "the access check could not be made; try again")
	default:
		s.audit(ctx, audit.Envelope{Actor: id.Subject, Subject: "app:" + a.id, Action: "access", Decision: audit.Deny},
			audit.AccessDenied{Reason: d.Reason, App: a.id, Provider: id.Provider, ClientID: id.ClientID}, attrs...)
		msg := "this token may not be used for this request"
		if d.Reason == policy.DeniedScope {
			msg = "the access token lacks a scope this request needs"
		}
		writeError(w, r, ans.status, "permission_denied", msg)
	}
}

// allowBearer answers 200 for a token caller: the identity headers a
// session's user gets, and an upstream token naming the client and its
// scopes instead of a session.
func (s *Server) allowBearer(w http.ResponseWriter, r *http.Request, rt *runtime, here *site, a *app, raw string, at *oidc.AccessToken) {
	tok, err := s.bearerUpstreamToken(rt, here.public, raw, at, a.id)
	if err != nil {
		s.log.ErrorContext(r.Context(), "signing upstream token", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	s.writeIdentity(w, r, &at.Identity, tok)
}

// bearerUpstreamToken is upstreamToken for a token caller. It lives no
// longer than the access token, and is reused while that token is
// presented, keyed by the token's hash: a token is never kept.
func (s *Server) bearerUpstreamToken(rt *runtime, issuer, raw string, at *oidc.AccessToken, appID string) (string, error) {
	sum := sha256.Sum256([]byte(raw))
	id := &at.Identity
	return s.cachedUpstream(rt, issuer, issuer+"\x00at\x00"+hex.EncodeToString(sum[:])+"\x00"+appID, at.Expiry, upstreamClaims{
		Audience: appID, Subject: id.Subject, Email: id.Email, Name: id.Name, Groups: id.Groups,
		Provider: id.Provider, ClientID: id.ClientID, Scope: strings.Join(id.Scopes, " ")})
}
