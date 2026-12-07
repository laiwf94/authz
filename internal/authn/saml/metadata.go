package saml

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
)

// IdPMetadata is what the SP needs from an identity provider's metadata.
type IdPMetadata struct {
	// ValidUntil is the earliest validUntil of the EntityDescriptor and
	// its IDPSSODescriptor; zero when neither sets one. Logins stop once
	// it passes (SP.idpAt).
	ValidUntil time.Time
	// CacheDuration is the shortest cacheDuration of the two; zero when
	// neither sets one. A refresh comes no later than this after the
	// copy was fetched.
	CacheDuration time.Duration
	// Signed is true when the document was accepted on its signature
	// (VerifyIdPMetadata).
	Signed bool

	EntityID           string
	SSOURL             string // HTTP-Redirect SingleSignOnService
	Certs              []*x509.Certificate
	WantRequestsSigned bool
	// SingleLogout holds the SingleLogoutService endpoints by binding
	// (HTTP-Redirect and HTTP-POST; others are ignored). Empty when the
	// IdP offers no single logout.
	SingleLogout map[string]Endpoint
}

// ParseIdPMetadata reads an EntityDescriptor with an IDPSSODescriptor. The
// document is trusted as configuration: it must come from a file the
// operator controls or an https URL.
func ParseIdPMetadata(b []byte) (*IdPMetadata, error) {
	doc, err := parseStrict(b)
	if err != nil {
		return nil, fmt.Errorf("saml metadata: %w", err)
	}
	ed := doc.Root()
	if !is(ed, NSMetadata, "EntityDescriptor") {
		return nil, errors.New("saml metadata: root must be md:EntityDescriptor")
	}
	return parseEntity(ed)
}

// parseEntity reads the metadata of an md:EntityDescriptor.
func parseEntity(ed *etree.Element) (*IdPMetadata, error) {
	m := &IdPMetadata{EntityID: attr(ed, "entityID")}
	if m.EntityID == "" {
		return nil, errors.New("saml metadata: entityID is missing")
	}
	idp, err := child(ed, NSMetadata, "IDPSSODescriptor")
	if err != nil || idp == nil {
		return nil, errors.New("saml metadata: need exactly one IDPSSODescriptor")
	}
	if !strings.Contains(attr(idp, "protocolSupportEnumeration"), NSProtocol) {
		return nil, errors.New("saml metadata: IdP does not support SAML 2.0")
	}
	for _, el := range []*etree.Element{ed, idp} {
		if v := attr(el, "validUntil"); v != "" {
			t, err := parseDateTime(v)
			if err != nil {
				return nil, fmt.Errorf("saml metadata: %s validUntil: %w", el.Tag, err)
			}
			if m.ValidUntil.IsZero() || t.Before(m.ValidUntil) {
				m.ValidUntil = t
			}
		}
		if v := attr(el, "cacheDuration"); v != "" {
			d, err := parseDuration(v)
			if err != nil {
				return nil, fmt.Errorf("saml metadata: %s cacheDuration: %w", el.Tag, err)
			}
			if m.CacheDuration == 0 || d < m.CacheDuration {
				m.CacheDuration = d
			}
		}
	}
	m.WantRequestsSigned = attr(idp, "WantAuthnRequestsSigned") == "true"
	for _, kd := range children(idp, NSMetadata, "KeyDescriptor") {
		if use := attr(kd, "use"); use != "" && use != "signing" {
			continue
		}
		ki, _ := child(kd, NSDSig, "KeyInfo")
		if ki == nil {
			continue
		}
		for _, xd := range children(ki, NSDSig, "X509Data") {
			for _, xc := range children(xd, NSDSig, "X509Certificate") {
				t, err := text(xc)
				if err != nil {
					return nil, fmt.Errorf("saml metadata: %w", err)
				}
				cert, err := ParseCertificate(t)
				if err != nil {
					return nil, fmt.Errorf("saml metadata: %w", err)
				}
				m.Certs = append(m.Certs, cert)
			}
		}
	}
	if len(m.Certs) == 0 {
		return nil, errors.New("saml metadata: no signing certificate")
	}
	for _, sso := range children(idp, NSMetadata, "SingleSignOnService") {
		if attr(sso, "Binding") == BindingRedirect {
			m.SSOURL = attr(sso, "Location")
			break
		}
	}
	u, err := url.Parse(m.SSOURL)
	if m.SSOURL == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("saml metadata: need an https SingleSignOnService with the HTTP-Redirect binding")
	}
	// url.Parse lower-cases the scheme it checked; keep that form, so the
	// URL logins are sent to is the one that passed ("httPs://" was kept
	// as written, #230).
	m.SSOURL = u.String()
	for _, slo := range children(idp, NSMetadata, "SingleLogoutService") {
		b := attr(slo, "Binding")
		if b != BindingRedirect && b != BindingPOST {
			continue
		}
		if _, dup := m.SingleLogout[b]; dup {
			continue // the first endpoint for a binding is the one used
		}
		var ep Endpoint
		for _, f := range []struct {
			dst      *string
			name     string
			optional bool
		}{{&ep.Location, "Location", false}, {&ep.ResponseLocation, "ResponseLocation", true}} {
			v := attr(slo, f.name)
			if v == "" && f.optional {
				continue
			}
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return nil, fmt.Errorf("saml metadata: SingleLogoutService %s must be an https URL", f.name)
			}
			*f.dst = u.String()
		}
		if m.SingleLogout == nil {
			m.SingleLogout = map[string]Endpoint{}
		}
		m.SingleLogout[b] = ep
	}
	return m, nil
}

// ParseCertificate decodes a base64 DER certificate as found in XML.
func ParseCertificate(b64 string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
	if err != nil {
		return nil, errors.New("certificate is not base64")
	}
	return x509.ParseCertificate(der)
}

// FetchIdPMetadata downloads and parses metadata from an https URL.
func FetchIdPMetadata(ctx context.Context, client *http.Client, u string) (*IdPMetadata, error) {
	b, err := fetchMetadata(ctx, client, u)
	if err != nil {
		return nil, err
	}
	return ParseIdPMetadata(b)
}

// fetchMetadata downloads a metadata document from an https URL, within
// ten seconds and MaxXMLBytes.
func fetchMetadata(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" {
		return nil, errors.New("saml metadata URL must be https")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching saml metadata: %w", err)
	}
	defer resp.Body.Close()
	// A response that completes after the deadline is no answer: the
	// transport can still deliver one the server wrote only because it saw
	// the client give up, such as an empty 200 (#234).
	late := func() error {
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("fetching saml metadata: %w", cerr)
		}
		return nil
	}
	if err := late(); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching saml metadata: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxXMLBytes+1))
	if lerr := late(); lerr != nil {
		return nil, lerr
	}
	if err != nil {
		return nil, fmt.Errorf("fetching saml metadata: %w", err)
	}
	return b, nil
}

// Reasons a metadata document is refused, by VerifyIdPMetadata and
// RefreshMetadata. Each is an *Error.
const (
	ReasonMetadataFetch     = "metadata_fetch_failed"
	ReasonMetadataMalformed = "metadata_malformed"
	ReasonMetadataUnsigned  = "metadata_unsigned"
	ReasonMetadataSignature = "metadata_signature_invalid"
	ReasonMetadataExpired   = "metadata_expired"
	// ReasonMetadataStale is a copy whose validUntil is earlier than the
	// one in use: an older document replayed, or an update that moves the
	// expiry backwards.
	ReasonMetadataStale = "metadata_stale"
	// ReasonMetadataEntity is a copy for another entityID.
	ReasonMetadataEntity = "metadata_entity_changed"
	// ReasonMetadataIncompatible is a copy that asks for signed requests
	// from an SP configured not to sign them.
	ReasonMetadataIncompatible = "metadata_incompatible"
)

// VerifyIdPMetadata reads a metadata document that must carry an
// enveloped signature on its md:EntityDescriptor by one of signers, and
// must not have expired at now. The signature is held to the same strict
// shape as a response's (one Reference to the root's own unique ID,
// exclusive canonicalization, SHA-2), and the metadata is read only from
// the bytes the signature covers. A signer's certificate must be valid at
// now.
func VerifyIdPMetadata(b []byte, signers []*x509.Certificate, now time.Time) (*IdPMetadata, error) {
	if len(signers) == 0 {
		return nil, errors.New("saml metadata: no certificate to verify the signature with")
	}
	doc, err := parseStrict(b)
	if err != nil {
		return nil, fail(ReasonMetadataMalformed, "%v", err)
	}
	ed := doc.Root()
	if !is(ed, NSMetadata, "EntityDescriptor") {
		return nil, fail(ReasonMetadataMalformed, "root must be md:EntityDescriptor")
	}
	verified, err := verifySigned(ed, ed, signers, now)
	switch {
	case errors.Is(err, errNoSignature):
		return nil, fail(ReasonMetadataUnsigned, "the metadata has no signature on its EntityDescriptor")
	case err != nil:
		return nil, &Error{Reason: ReasonMetadataSignature, Err: err}
	}
	m, err := parseEntity(verified)
	if err != nil {
		return nil, &Error{Reason: ReasonMetadataMalformed, Err: err}
	}
	if !m.ValidUntil.IsZero() && !now.Before(m.ValidUntil) {
		return nil, fail(ReasonMetadataExpired, "validUntil %s has passed", m.ValidUntil.UTC().Format(time.RFC3339))
	}
	m.Signed = true
	return m, nil
}

// FetchVerifiedIdPMetadata downloads metadata from an https URL and
// reads it with VerifyIdPMetadata. A download that fails is an *Error with
// ReasonMetadataFetch.
func FetchVerifiedIdPMetadata(ctx context.Context, client *http.Client, u string, signers []*x509.Certificate, now time.Time) (*IdPMetadata, error) {
	b, err := fetchMetadata(ctx, client, u)
	if err != nil {
		return nil, &Error{Reason: ReasonMetadataFetch, Err: err}
	}
	return VerifyIdPMetadata(b, signers, now)
}

// parseDateTime reads an xs:dateTime. SAML requires a time zone; one
// without is refused rather than guessed.
func parseDateTime(v string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v))
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not a dateTime with a time zone", v)
	}
	return t, nil
}

// maxCacheDuration bounds a parsed cacheDuration; anything longer is
// refused as nonsense rather than overflowing.
const maxCacheDuration = 10 * 365 * 24 * time.Hour

// parseDuration reads a non-negative xs:duration (PnYnMnDTnHnMnS, with a
// fractional seconds part). A year counts as 365 days and a month as 30,
// which only matters for durations far longer than any refresh period.
func parseDuration(v string) (time.Duration, error) {
	bad := fmt.Errorf("%q is not a non-negative xs:duration", v)
	s, ok := strings.CutPrefix(strings.TrimSpace(v), "P")
	if !ok || s == "" || strings.HasSuffix(s, "T") {
		return 0, bad
	}
	const day = 24 * time.Hour
	units := []struct {
		c      byte
		d      time.Duration
		inTime bool
	}{{'Y', 365 * day, false}, {'M', 30 * day, false}, {'D', day, false},
		{'H', time.Hour, true}, {'M', time.Minute, true}, {'S', time.Second, true}}
	var total float64
	inTime, next, seen := false, 0, false
	for len(s) > 0 {
		if s[0] == 'T' {
			if inTime {
				return 0, bad
			}
			inTime, s = true, s[1:]
			for next < len(units) && !units[next].inTime {
				next++
			}
			continue
		}
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
			i++
		}
		if i == 0 || i == len(s) || i > 20 {
			return 0, bad
		}
		num, c := s[:i], s[i]
		s = s[i+1:]
		for next < len(units) && (units[next].c != c || units[next].inTime != inTime) {
			next++
		}
		if next == len(units) {
			return 0, bad
		}
		if strings.Contains(num, ".") && c != 'S' {
			return 0, bad
		}
		n, err := strconv.ParseFloat(num, 64)
		if err != nil {
			return 0, bad
		}
		total += n * float64(units[next].d)
		next++
		seen = true
	}
	if !seen {
		return 0, bad
	}
	if total > float64(maxCacheDuration) {
		return 0, fmt.Errorf("%q is longer than %s", v, maxCacheDuration)
	}
	return time.Duration(total), nil
}

// Refresh limits.
const (
	// MinMetadataRefresh is the shortest period between refreshes,
	// whatever cacheDuration or validUntil ask for, and the first retry
	// after a failure.
	MinMetadataRefresh = time.Minute
	// MaxMetadataRefresh is the longest configured period.
	MaxMetadataRefresh = 7 * 24 * time.Hour
)

// RefreshConfig says where the identity provider's metadata is fetched
// again from and whose signature it must carry.
type RefreshConfig struct {
	URL    string
	Client *http.Client
	// Signers are the certificates a fetched copy must be signed by.
	// They are trust anchors configured by the operator, never taken from
	// the metadata itself.
	Signers []*x509.Certificate
	// Every is the period between refreshes (MinMetadataRefresh to
	// MaxMetadataRefresh). A copy's cacheDuration shortens it, and so does
	// its validUntil: the next refresh comes by the time half of the
	// copy's remaining validity has passed.
	Every time.Duration
}

// refresher holds the refresh schedule of one SP.
type refresher struct {
	cfg RefreshConfig

	mu       sync.Mutex // one refresh at a time; guards the fields below
	next     time.Time
	failures int
}

func newRefresher(cfg RefreshConfig, initial *IdPMetadata, now time.Time) (*refresher, error) {
	switch {
	case cfg.Client == nil:
		return nil, errors.New("saml: metadata refresh needs an HTTP client")
	case len(cfg.Signers) == 0:
		return nil, errors.New("saml: metadata refresh needs the certificates the metadata is signed with")
	case cfg.Every < MinMetadataRefresh || cfg.Every > MaxMetadataRefresh:
		return nil, fmt.Errorf("saml: metadata refresh period must be between %s and %s", MinMetadataRefresh, MaxMetadataRefresh)
	}
	if p, err := url.Parse(cfg.URL); err != nil || p.Scheme != "https" || p.Host == "" {
		return nil, errors.New("saml metadata URL must be https")
	}
	r := &refresher{cfg: cfg}
	r.next = now.Add(r.period(initial, now))
	return r, nil
}

// period is how long a copy fetched at now is used before the next
// refresh.
func (r *refresher) period(md *IdPMetadata, now time.Time) time.Duration {
	d := r.cfg.Every
	if md.CacheDuration > 0 && md.CacheDuration < d {
		d = md.CacheDuration
	}
	if !md.ValidUntil.IsZero() {
		if half := md.ValidUntil.Sub(now) / 2; half < d {
			d = half
		}
	}
	return max(d, MinMetadataRefresh)
}

// retry is how long after the n-th failure in a row the next attempt
// comes: MinMetadataRefresh doubling, at most the refresh period, and
// never past half of what remains of the copy in use.
func (r *refresher) retry(md *IdPMetadata, n int, now time.Time) time.Duration {
	d := MinMetadataRefresh
	for i := 1; i < n && d < r.cfg.Every; i++ {
		d *= 2
	}
	return min(d, r.period(md, now))
}

// MetadataRefreshing reports whether the SP refreshes its metadata.
func (sp *SP) MetadataRefreshing() bool { return sp.refresh != nil }

// NextMetadataRefresh is when RefreshMetadata is next due; zero when the
// SP does not refresh.
func (sp *SP) NextMetadataRefresh() time.Time {
	if sp.refresh == nil {
		return time.Time{}
	}
	sp.refresh.mu.Lock()
	defer sp.refresh.mu.Unlock()
	return sp.refresh.next
}

// RefreshResult is what one refresh did.
type RefreshResult struct {
	// Changed is true when the accepted copy differs from the one it
	// replaced; false when it was the same document again.
	Changed bool
	// Next is when the next refresh is due.
	Next time.Time
}

// RefreshMetadata fetches the identity provider's metadata again and,
// if VerifyIdPMetadata accepts it, it is for the same entityID, its
// validUntil is not earlier than the copy in use and it does not ask for
// signed requests this SP won't send, puts it in use. Any failure keeps
// the copy in use (the last good one) and schedules a retry; the error is
// an *Error with one of the ReasonMetadata reasons. Refreshes of one SP
// do not overlap.
func (sp *SP) RefreshMetadata(ctx context.Context) (RefreshResult, error) {
	r := sp.refresh
	if r == nil {
		return RefreshResult{}, errors.New("saml: metadata refresh is not configured")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	md, err := sp.fetchVerified(ctx, r)
	now := sp.cfg.Now()
	if err != nil {
		r.failures++
		r.next = now.Add(r.retry(sp.idp(), r.failures, now))
		return RefreshResult{Next: r.next}, err
	}
	changed := !md.same(sp.idp())
	r.failures = 0
	sp.md.Store(md)
	r.next = now.Add(r.period(md, now))
	return RefreshResult{Changed: changed, Next: r.next}, nil
}

func (sp *SP) fetchVerified(ctx context.Context, r *refresher) (*IdPMetadata, error) {
	b, err := fetchMetadata(ctx, r.cfg.Client, r.cfg.URL)
	if err != nil {
		return nil, &Error{Reason: ReasonMetadataFetch, Err: err}
	}
	now := sp.cfg.Now()
	md, err := VerifyIdPMetadata(b, r.cfg.Signers, now)
	if err != nil {
		return nil, err
	}
	cur := sp.idp()
	switch {
	case md.EntityID != cur.EntityID:
		return nil, fail(ReasonMetadataEntity, "entityID %q is not %q", md.EntityID, cur.EntityID)
	case !cur.ValidUntil.IsZero() && (md.ValidUntil.IsZero() || md.ValidUntil.Before(cur.ValidUntil)):
		got := "none"
		if !md.ValidUntil.IsZero() {
			got = md.ValidUntil.UTC().Format(time.RFC3339)
		}
		return nil, fail(ReasonMetadataStale, "validUntil %s is earlier than the copy in use, %s",
			got, cur.ValidUntil.UTC().Format(time.RFC3339))
	case md.WantRequestsSigned && !sp.cfg.SignRequests:
		return nil, fail(ReasonMetadataIncompatible, "the identity provider now wants signed requests; set sign_requests and an SP key")
	}
	return md, nil
}

// same reports whether two copies say the same things: an SP built from
// either would behave the same.
func (m *IdPMetadata) same(o *IdPMetadata) bool {
	return m.EntityID == o.EntityID && m.SSOURL == o.SSOURL && m.WantRequestsSigned == o.WantRequestsSigned &&
		m.ValidUntil.Equal(o.ValidUntil) && m.CacheDuration == o.CacheDuration && m.Signed == o.Signed &&
		maps.Equal(m.SingleLogout, o.SingleLogout) &&
		slices.EqualFunc(m.Certs, o.Certs, func(a, b *x509.Certificate) bool { return a.Equal(b) })
}
