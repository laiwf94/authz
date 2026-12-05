package fakeidp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// private_key_jwt (OpenID Connect Core 1.0 section 9, RFC 7523): a client
// registered with a JWKSURI proves who it is with a JWT signed by one of
// the keys published there, as an enterprise provider checks it: the keys
// are fetched again when an assertion names a kid the cached set lacks,
// the audience is the issuer or the token endpoint, and a jti is accepted
// once.

// AssertionType is RFC 7523's client_assertion_type for a JWT.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// maxAssertionLifetime bounds exp - now for a client assertion.
const maxAssertionLifetime = 10 * time.Minute

// assertionAlgs are the algorithms a client assertion may use.
var assertionAlgs = []string{"RS256", "PS256", "ES256", "EdDSA"}

// clientKeySet is a client's JWK Set as last fetched.
type clientKeySet struct {
	uri string
	set *jose.KeySet
}

// assertionClient checks the client assertion of a request whose form
// carries one and returns the client it authenticates, or the reason it
// fails.
func (i *IdP) assertionClient(ctx context.Context, clientID, typ, raw string) (string, error) {
	if typ != AssertionType {
		return "", fmt.Errorf("client_assertion_type %q", typ)
	}
	tok, err := jose.Parse(raw)
	if err != nil {
		return "", err
	}
	var c struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		JTI string          `json:"jti"`
		Exp int64           `json:"exp"`
		Iat int64           `json:"iat"`
	}
	if err := json.Unmarshal(tok.Payload, &c); err != nil {
		return "", fmt.Errorf("claims: %v", err)
	}
	if c.Iss == "" || c.Sub != c.Iss || (clientID != "" && clientID != c.Iss) {
		return "", fmt.Errorf("iss %q, sub %q and client_id %q must name one client", c.Iss, c.Sub, clientID)
	}
	cl := i.client(c.Iss)
	if cl == nil || cl.JWKSURI == "" {
		return "", fmt.Errorf("client %q does not use private_key_jwt", c.Iss)
	}
	var auds []string
	if json.Unmarshal(c.Aud, &auds) != nil {
		var one string
		if json.Unmarshal(c.Aud, &one) != nil {
			return "", fmt.Errorf("aud is neither a string nor an array")
		}
		auds = []string{one}
	}
	if !slices.Contains(auds, i.cfg.Issuer) && !slices.Contains(auds, i.cfg.Issuer+"/token") {
		return "", fmt.Errorf("aud %v names neither the issuer nor the token endpoint", auds)
	}
	now := i.cfg.Now()
	exp := time.Unix(c.Exp, 0)
	switch {
	case !now.Before(exp):
		return "", fmt.Errorf("expired")
	case exp.Sub(now) > maxAssertionLifetime:
		return "", fmt.Errorf("exp is more than %s away", maxAssertionLifetime)
	case c.Iat > now.Add(time.Minute).Unix():
		return "", fmt.Errorf("iat is in the future")
	case c.JTI == "":
		return "", fmt.Errorf("no jti")
	}
	key, err := i.clientKey(ctx, cl, tok.Header.Kid, tok.Header.Alg)
	if err != nil {
		return "", err
	}
	if err := tok.Verify(key, assertionAlgs); err != nil {
		return "", err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	for j, until := range i.assertionJTIs {
		if !now.Before(until) {
			delete(i.assertionJTIs, j)
		}
	}
	k := c.Iss + " " + c.JTI
	if _, seen := i.assertionJTIs[k]; seen {
		return "", fmt.Errorf("jti %q was already used", c.JTI)
	}
	i.assertionJTIs[k] = exp
	i.assertions++
	return c.Iss, nil
}

// clientKey finds the key kid of cl's JWK Set, fetching the set again
// when the cached one lacks it.
func (i *IdP) clientKey(ctx context.Context, cl *Client, kid, alg string) (jose.Key, error) {
	find := func(set *jose.KeySet) (jose.Key, bool) {
		for _, k := range set.Keys {
			if k.ID == kid && k.Fits(alg) {
				return k, true
			}
		}
		return jose.Key{}, false
	}
	i.mu.Lock()
	cached := i.clientKeys[cl.ID]
	hc := i.cfg.BackchannelClient
	i.mu.Unlock()
	if cached != nil && cached.uri == cl.JWKSURI {
		if k, ok := find(cached.set); ok {
			return k, nil
		}
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cl.JWKSURI, nil)
	if err != nil {
		return jose.Key{}, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return jose.Key{}, fmt.Errorf("fetching the client's keys: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return jose.Key{}, fmt.Errorf("fetching the client's keys: status %d", resp.StatusCode)
	}
	set, err := jose.ParseKeySet(b)
	if err != nil {
		return jose.Key{}, fmt.Errorf("the client's keys: %v", err)
	}
	i.mu.Lock()
	i.clientKeys[cl.ID] = &clientKeySet{uri: cl.JWKSURI, set: set}
	i.clientKeyFetches++
	i.mu.Unlock()
	if k, ok := find(set); ok {
		return k, nil
	}
	return jose.Key{}, fmt.Errorf("no key %q for %s in the client's keys", kid, alg)
}

// ClientAssertions is the number of client assertions accepted.
func (i *IdP) ClientAssertions() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.assertions
}

// ClientKeyFetches is the number of times a client's JWK Set was fetched.
func (i *IdP) ClientKeyFetches() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.clientKeyFetches
}

// SetClientJWKSURI sets a registered client's JWKSURI, switching it to
// private_key_jwt (or back, with ""), for a test whose relying party
// starts after the IdP. It reports whether the client exists.
func (i *IdP) SetClientJWKSURI(clientID, uri string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	for n := range i.cfg.Clients {
		if i.cfg.Clients[n].ID == clientID {
			i.cfg.Clients[n].JWKSURI = uri
			delete(i.clientKeys, clientID)
			return true
		}
	}
	return false
}
