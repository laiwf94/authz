package server

import (
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// DPoP at forward-auth (#85, RFC 9449). A client holding a DPoP-bound
// token sends it as Authorization: DPoP <token>, with a DPoP header
// carrying a proof it signed for this one request. The token is verified
// as a Bearer token is; then the proof (jose.VerifyDPoPProof) against the
// original request's method and URL, the token's hash and, on an app with
// bearer.dpop.nonce, a nonce the gateway gave out; then that the proof's
// key is the one the token's cnf.jkt names; then, for a token bound to a
// client certificate as well, that certificate (mtls.go); and last that
// the proof's jti was not seen before. Only a request that passed every other check uses
// up a place in the replay cache.

// Reasons for DPoP requests, beside jose's ReasonDPoP reasons.
const (
	// ReasonDPoPProofHeader is a DPoP request without exactly one DPoP
	// header (RFC 9449 section 4.3, check 1).
	ReasonDPoPProofHeader = "dpop_proof_header"
	// ReasonDPoPKeyMismatch is a proof signed by another key than the
	// one the token is bound to: a stolen token with the thief's proof.
	ReasonDPoPKeyMismatch = "dpop_key_mismatch"
	// ReasonDPoPReplay is a proof whose jti was seen before.
	ReasonDPoPReplay = "dpop_replay"
	// ReasonDPoPReplayFull is a proof that could not be remembered
	// because the replay cache is full of live proofs: answered 503, so
	// a replay is never let through for want of room.
	ReasonDPoPReplayFull = "dpop_replay_cache_full"
	// ReasonBearerNotBound is a token sent as Authorization: DPoP that
	// is not DPoP-bound (no cnf.jkt).
	ReasonBearerNotBound = oidc.ReasonAccessTokenPrefix + "not_dpop_bound"
	// ReasonBearerDPoPRequired is a plain bearer token on an app with
	// bearer.dpop.required.
	ReasonBearerDPoPRequired = oidc.ReasonAccessTokenPrefix + "dpop_required"
)

// Defaults for DPoP checks.
const (
	DefaultDPoPNonceLifetime = 5 * time.Minute
	// DefaultDPoPReplayEntries bounds the proofs remembered at once,
	// across apps: at the default max_age of a minute, about 3,300 DPoP
	// requests a second. Each takes about 80 bytes.
	DefaultDPoPReplayEntries = 200_000
	// dpopRoutineSweep is how often expired proofs are dropped even when
	// the cache is not full, so its memory follows the live proofs.
	dpopRoutineSweep = 30 * time.Second
)

const purposeDPoPNonce = "dpop_nonce"

// dpopSettings are an app's bearer.dpop settings.
type dpopSettings struct {
	required  bool
	nonce     bool
	nonceLife time.Duration
	maxAge    time.Duration
	skew      time.Duration
	// algs are the proof algorithms accepted; algsParam the challenge's
	// algs parameter (RFC 9449 section 7.1).
	algs      []string
	algsParam string
}

func newDPoPSettings(required, nonce bool, nonceLife, maxAge, skew time.Duration, algs []string) dpopSettings {
	if len(algs) == 0 {
		algs = jose.SupportedAlgorithms
	}
	if nonceLife <= 0 {
		nonceLife = DefaultDPoPNonceLifetime
	}
	if maxAge <= 0 {
		maxAge = jose.DefaultDPoPMaxAge
	}
	return dpopSettings{required: required, nonce: nonce, nonceLife: nonceLife, maxAge: maxAge, skew: skew,
		algs: algs, algsParam: `algs="` + strings.Join(algs, " ") + `"`}
}

// accessCred is the access token credential of a request: a Bearer one,
// or a DPoP one with its proof.
type accessCred struct {
	token string
	bad   bool
	// dpop is set for Authorization: DPoP; proof is then the one DPoP
	// header, or proofBad is set when there is not exactly one.
	dpop     bool
	proof    string
	proofBad bool
	// cert is the client certificate the proxy forwarded, for a token
	// bound to one (bearer.mtls).
	cert clientCert
}

// readAccessCredential reads a Bearer or DPoP credential. present is false
// when the request has neither: no Authorization header, or another
// scheme only.
func readAccessCredential(r *http.Request) (accessCred, bool) {
	if tok, present, bad := bearerCredential(r); present {
		return accessCred{token: tok, bad: bad}, true
	}
	tok, present, bad := schemeCredential(r, "DPoP")
	if !present {
		return accessCred{}, false
	}
	c := accessCred{token: tok, bad: bad, dpop: true}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || proofs[0] == "" || len(proofs[0]) > jose.MaxTokenBytes {
		c.proofBad = true
	} else {
		c.proof = proofs[0]
	}
	return c, true
}

// proofRequest is the request a DPoP proof must name.
type proofRequest struct {
	method string
	url    string
}

// requestFor is the original request forward-auth decides: its method
// and its URL, "" when the proxy did not say.
func requestFor(r *http.Request, orig *url.URL) proofRequest {
	q := proofRequest{method: originalMethod(r)}
	if orig != nil {
		q.url = orig.String()
	}
	return q
}

// checkDPoP checks the proof of a DPoP request whose token verified, and
// that the token is bound to the proof's key. It returns the reason the
// request is refused, "" when it is not.
func (s *Server) checkDPoP(a *app, c accessCred, cnf *jose.Confirmation, rq proofRequest) string {
	if cnf == nil || cnf.JKT == "" {
		return ReasonBearerNotBound
	}
	if c.proofBad {
		return ReasonDPoPProofHeader
	}
	d := &a.bearer.dpop
	now := s.now()
	e := jose.DPoPExpect{Method: rq.method, URL: rq.url, AccessToken: c.token, Algorithms: d.algs,
		Now: now, Skew: d.skew, MaxAge: d.maxAge}
	if d.nonce {
		e.Nonce = func(n string) bool { return s.dpopNonceValid(n, d.nonceLife, d.skew, now) }
	}
	p, err := jose.VerifyDPoPProof(c.proof, e)
	if err != nil {
		return jose.DPoPReason(err)
	}
	if p.JKT != cnf.JKT {
		return ReasonDPoPKeyMismatch
	}
	// A token bound to a certificate as well needs it too, checked
	// before the proof takes a place in the replay cache.
	if r := checkCertificate(a, cnf, c.cert); r != "" {
		return r
	}
	sum := sha256.Sum256([]byte(p.JKT + "\x00" + p.JTI))
	switch fresh, full := s.dpopSeen.claim(sum, p.Expires, now); {
	case full:
		return ReasonDPoPReplayFull
	case !fresh:
		return ReasonDPoPReplay
	}
	return ""
}

// newDPoPNonce is a nonce for a client to put in its next proofs: the
// time it was given out, sealed, so any gateway sharing the keys accepts
// it and none keeps state for it.
func (s *Server) newDPoPNonce() string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(s.now().Unix()))
	return s.keys.Seal(purposeDPoPNonce, b[:])
}

// dpopNonceValid reports whether n is a nonce this gateway gave out less
// than life ago.
func (s *Server) dpopNonceValid(n string, life, skew time.Duration, now time.Time) bool {
	b, err := s.keys.Open(purposeDPoPNonce, n)
	if err != nil || len(b) != 8 {
		return false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(b)), 0)
	return !now.Add(skew).Before(issued) && now.Before(issued.Add(life))
}

// dpopReplay remembers the proofs accepted until each would be refused as
// stale anyway, keyed by the hash of the proof's key thumbprint and jti.
// When it is full of live proofs it refuses to take more rather than
// forget one that could then be replayed.
type dpopReplay struct {
	max int

	mu   sync.Mutex
	seen map[[32]byte]int64 // expiry, Unix nanoseconds
	// sweepAt is the earliest a full cache is swept again: sweeps of a
	// full cache are a second apart, so a flood costs one pass over the
	// map a second, not one a request.
	// routineAt is the next sweep of a cache that is not full.
	sweepAt, routineAt int64
}

func newDPoPReplay(max int) *dpopReplay {
	return &dpopReplay{max: max, seen: map[[32]byte]int64{}}
}

// claim records k until exp. fresh is false for a proof seen before;
// full when there is no room for it.
func (c *dpopReplay) claim(k [32]byte, exp, now time.Time) (fresh, full bool) {
	n := now.UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.seen[k]; ok && n <= e {
		return false, false
	}
	if (len(c.seen) >= c.max && n >= c.sweepAt) || n >= c.routineAt {
		c.sweep(n)
	}
	if len(c.seen) >= c.max {
		return false, true
	}
	c.seen[k] = exp.UnixNano()
	return true, false
}

func (c *dpopReplay) sweep(n int64) {
	for k, e := range c.seen {
		if e < n {
			delete(c.seen, k)
		}
	}
	c.sweepAt = n + int64(time.Second)
	c.routineAt = n + int64(dpopRoutineSweep)
}

// len is the number of proofs remembered.
func (c *dpopReplay) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
