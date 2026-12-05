package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/laiwf94/authz/internal/platform/keys"
)

// private_key_jwt client authentication (OpenID Connect Core 1.0 section 9,
// RFC 7523 sections 2.2 and 3): instead of a shared secret the relying party
// proves who it is with a short-lived JWT signed by a key on a ring. The
// provider verifies it against the keys the gateway publishes at
// /jwks/client, so a rotation needs no change at the provider: the ring
// publishes its next key a whole rotation period before it signs.

// Client authentication methods beyond the shared-secret ones in oidc.go.
const (
	PrivateKeyJWT = "private_key_jwt"
	// AssertionType is RFC 7523's client_assertion_type for a JWT.
	AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// AssertionLifetime is how long a client assertion is valid: long
	// enough for clock skew between the gateway and the provider, short
	// enough that one seen in transit is of little use.
	AssertionLifetime = time.Minute
)

// Values of Config.AssertionAudience.
const (
	// AudienceTokenEndpoint puts the provider's token endpoint in aud, as
	// OpenID Connect Core section 9 says and every provider accepts.
	AudienceTokenEndpoint = "token_endpoint"
	// AudienceIssuer puts the provider's issuer in aud, which RFC 7523bis
	// recommends: an assertion meant for one provider can't be replayed at
	// another that names the same token endpoint in its metadata.
	AudienceIssuer = "issuer"
)

// ClientKeyAlgs are the ring algorithms a client assertion may be signed
// with.
var ClientKeyAlgs = []keys.Alg{keys.ES256, keys.RS256, keys.EdDSA}

// ReasonClientAssertion is a client assertion that could not be made.
const ReasonClientAssertion = "client_assertion_failed"

// checkClientKeys validates the private_key_jwt settings of cfg.
func checkClientKeys(cfg *Config) error {
	if cfg.ClientKeys == nil {
		return errors.New("private_key_jwt needs a client key ring")
	}
	alg := cfg.ClientKeys.Alg()
	ok := false
	for _, a := range ClientKeyAlgs {
		ok = ok || a == alg
	}
	if !ok {
		return fmt.Errorf("the client key ring holds %s keys; private_key_jwt signs with ES256, RS256 or EdDSA", alg)
	}
	if cfg.ClientSecret != "" {
		return errors.New("a client secret is never sent with private_key_jwt; remove it")
	}
	switch cfg.AssertionAudience {
	case "":
		cfg.AssertionAudience = AudienceTokenEndpoint
	case AudienceTokenEndpoint, AudienceIssuer:
	default:
		return fmt.Errorf("assertion audience %q is not one of token_endpoint, issuer", cfg.AssertionAudience)
	}
	return nil
}

// checkClientAuthMetadata refuses a provider whose discovery document says
// it can't take the client authentication this relying party is set up
// for. An absent list says nothing, as many providers leave it out.
func checkClientAuthMetadata(cfg *Config, m *Metadata) error {
	if cfg.ClientAuth != PrivateKeyJWT {
		return nil
	}
	if len(m.TokenEndpointAuthMethods) > 0 && !contains(m.TokenEndpointAuthMethods, PrivateKeyJWT) {
		return fmt.Errorf("provider does not accept private_key_jwt (token_endpoint_auth_methods_supported: %s)",
			printable(fmt.Sprint(m.TokenEndpointAuthMethods), 128))
	}
	alg := string(cfg.ClientKeys.Alg())
	if len(m.TokenEndpointAuthSigningAlgs) > 0 && !contains(m.TokenEndpointAuthSigningAlgs, alg) {
		return fmt.Errorf("provider does not accept %s client assertions (token_endpoint_auth_signing_alg_values_supported: %s)",
			alg, printable(fmt.Sprint(m.TokenEndpointAuthSigningAlgs), 128))
	}
	return nil
}

// assertionClaims are the claims of a client assertion (RFC 7523 section 3).
type assertionClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	JTI string `json:"jti"`
	Iat int64  `json:"iat"`
	Nbf int64  `json:"nbf"`
	Exp int64  `json:"exp"`
}

// ClientAssertion returns a client assertion for one request to the
// provider: iss and sub the client id, aud the token endpoint or the issuer,
// a fresh jti, valid for AssertionLifetime, signed by the client ring's
// current key and naming it in kid.
func (p *Provider) ClientAssertion(ctx context.Context) (string, error) {
	if p.cfg.ClientAuth != PrivateKeyJWT {
		return "", fail(ReasonClientAssertion, "client_auth is %s, not private_key_jwt", p.cfg.ClientAuth)
	}
	aud := p.cfg.Issuer
	if p.cfg.AssertionAudience == AudienceTokenEndpoint {
		m, err := p.Discover(ctx)
		if err != nil {
			return "", err
		}
		aud = m.TokenEndpoint
	}
	return signAssertion(p.cfg.ClientKeys.Current(), p.cfg.ClientID, aud, p.cfg.Now())
}

func signAssertion(k *keys.Key, clientID, aud string, now time.Time) (string, error) {
	hb, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{string(k.Alg()), k.ID(), "JWT"})
	if err != nil {
		return "", fail(ReasonClientAssertion, "%v", err)
	}
	t := now.Unix()
	pb, err := json.Marshal(assertionClaims{Iss: clientID, Sub: clientID, Aud: aud, JTI: RandomToken(),
		Iat: t, Nbf: t, Exp: now.Add(AssertionLifetime).Unix()})
	if err != nil {
		return "", fail(ReasonClientAssertion, "%v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig, err := k.Sign([]byte(input))
	if err != nil {
		return "", fail(ReasonClientAssertion, "signing with key %s: %v", k.ID(), err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// addAssertion puts the client's id and a fresh assertion on form.
func (p *Provider) addAssertion(ctx context.Context, form url.Values) error {
	a, err := p.ClientAssertion(ctx)
	if err != nil {
		return err
	}
	form.Set("client_id", p.cfg.ClientID)
	form.Set("client_assertion_type", AssertionType)
	form.Set("client_assertion", a)
	return nil
}

// ClientJWKS returns the public keys of the client rings as a JWK Set, for
// providers to fetch: each ring's current, next and still-overlapping
// retired keys. Rings are listed once however often they are passed.
func ClientJWKS(now time.Time, rings ...*keys.Ring) []byte {
	seen := make(map[*keys.Ring]bool, len(rings))
	uniq := rings[:0:0]
	for _, r := range rings {
		if r != nil && !seen[r] {
			seen[r] = true
			uniq = append(uniq, r)
		}
	}
	return keys.JWKS(now, uniq...)
}
