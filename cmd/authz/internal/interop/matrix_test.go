//go:build interop

package interop

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

// postedResponse decodes the browser's last posted SAMLResponse.
func (b *browser) postedResponse() string {
	b.w.t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b.samlResponse)
	if b.samlResponse == "" || err != nil {
		b.w.t.Fatalf("%s: no SAMLResponse was posted (%v)", b.name, err)
	}
	return string(raw)
}

var (
	// signatureRe finds a ds:Signature element under any prefix, and
	// algorithmRe an EncryptionMethod's algorithm.
	signatureRe = regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?Signature[\s>]`)
	algorithmRe = regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?EncryptionMethod\s+Algorithm="([^"]+)"`)
	assertionRe = regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?Assertion[\s>]`)
)

// wantSignedResponse requires the posted response to carry its own
// signature and a signed assertion, in the clear.
func (b *browser) wantSignedResponse() {
	b.w.t.Helper()
	resp := b.postedResponse()
	if strings.Contains(resp, "EncryptedAssertion") {
		b.w.t.Fatalf("%s: the assertion was encrypted:\n%s", b.name, resp)
	}
	at := assertionRe.FindStringIndex(resp)
	if at == nil {
		b.w.t.Fatalf("%s: no assertion in the response:\n%s", b.name, resp)
	}
	if !signatureRe.MatchString(resp[:at[0]]) || !signatureRe.MatchString(resp[at[0]:]) {
		b.w.t.Fatalf("%s: want a signed response and a signed assertion:\n%s", b.name, resp)
	}
}

// wantEncryptedResponse requires the posted response to carry its
// assertion only encrypted, and returns the algorithms it was encrypted
// with (content, then key transport).
func (b *browser) wantEncryptedResponse() []string {
	b.w.t.Helper()
	resp := b.postedResponse()
	if !strings.Contains(resp, "EncryptedAssertion") || assertionRe.MatchString(resp) {
		b.w.t.Fatalf("%s: want an encrypted assertion and no assertion in the clear:\n%s", b.name, resp)
	}
	var algs []string
	for _, m := range algorithmRe.FindAllStringSubmatch(resp, -1) {
		algs = append(algs, m[1])
	}
	if len(algs) < 2 {
		b.w.t.Fatalf("%s: want the content and key transport algorithms named:\n%s", b.name, resp)
	}
	return algs
}

// wantPKCE requires the last sign-in's authorization request to have gone
// through the browser with an S256 code challenge.
func (b *browser) wantPKCE() {
	b.w.t.Helper()
	if b.authorize == nil {
		b.w.t.Fatalf("%s: the login did not send the browser to the provider", b.name)
	}
	q := b.authorize.Query()
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("redirect_uri") == "" {
		b.w.t.Fatalf("%s: authorization request without an S256 challenge: %s", b.name, b.authorize)
	}
}

// wantPushed requires the last sign-in's authorization request to have
// been pushed (RFC 9126): the browser carried only the client and the
// request_uri.
func (b *browser) wantPushed(client string) {
	b.w.t.Helper()
	if b.authorize == nil {
		b.w.t.Fatalf("%s: the login did not send the browser to the provider", b.name)
	}
	q := b.authorize.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"client_id", "request_uri"}) || q.Get("client_id") != client ||
		!strings.HasPrefix(q.Get("request_uri"), "urn:ietf:params:oauth:request_uri:") {
		b.w.t.Fatalf("%s: want only client_id %s and a pushed request_uri, the browser went to %s", b.name, client, b.authorize)
	}
}

// pemCert is a certificate's DER as base64, the way it appears in
// metadata and signatures.
func pemCert(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

// containsCert reports whether doc names the certificate, ignoring the
// line breaks a provider may put in base64.
func containsCert(doc string, der []byte) bool {
	flat := strings.NewReplacer("\n", "", "\r", "", " ", "", "\t", "").Replace(doc)
	return strings.Contains(flat, pemCert(der))
}
