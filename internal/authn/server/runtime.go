package server

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/keyfile"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/redirect"
	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// runtime is everything built from one configuration file. A reload builds
// a new one and swaps it in atomically; requests in flight keep the one
// they started with.
type runtime struct {
	cfg        *config.Config
	public     *url.URL
	providers  map[string]*provider
	apps       map[string]*app
	appsByHost map[string]*app
	redirects  *redirect.Validator
	// clientRings are the key rings of the providers that authenticate
	// with private_key_jwt, published at /jwks/client.
	clientRings []*keys.Ring
	// def is the default site (Server.defaultSite), set by Reload.
	def *site
}

type provider struct {
	id, kind, display string
	oidc              *oidc.Provider
	saml              *saml.SP
	postLogout        string
	reval             revalidation
	// cfg, claims and ring are what it was built from, so a tenant's
	// runtime takes the provider of the runtime it is built over when
	// they are the same (buildOptions.reuse).
	cfg    config.Provider
	claims []string
	ring   *keys.Ring
	// reg is a password provider's registration, or nil.
	reg *registration
}

type app struct {
	id         string
	providers  []string
	policy     *policy.Policy
	defaultURL string
	// bearer is set when the app accepts access tokens (bearer.audiences).
	bearer *bearerApp
}

// buildOptions carries what tests replace.
type buildOptions struct {
	// httpClient returns the back-channel client for a provider; nil uses
	// one built from the provider's ca_file.
	httpClient func(p *config.Provider) (*http.Client, error)
	now        func() time.Time
	replay     *saml.ReplayCache
	// clientKeys returns the client key ring for an algorithm
	// (Options.ClientKeys); nil refuses private_key_jwt providers.
	clientKeys func(alg keys.Alg) (*keys.Ring, error)
	// directory says the server signs in directory users, which a
	// password provider needs.
	directory bool
	// reuse is the runtime a tenant's runtime is built over: each of its
	// providers whose configuration and claims are the same is taken as
	// it is, with its metadata, discovery and caches, instead of being
	// built again.
	reuse *runtime
}

func buildRuntime(ctx context.Context, cfg *config.Config, o buildOptions) (*runtime, error) {
	rt := &runtime{cfg: cfg, public: cfg.Public, providers: map[string]*provider{}, apps: map[string]*app{},
		appsByHost: map[string]*app{}}
	skew := time.Duration(cfg.ClockSkew)
	// The apps first: a provider's logins keep the claims that the claim
	// conditions of the apps accepting it read, and no others.
	pols := make([]*policy.Policy, len(cfg.Apps))
	claims := map[string][]string{}
	for i := range cfg.Apps {
		ac := &cfg.Apps[i]
		pol, err := ac.Policy()
		if err != nil {
			return nil, fmt.Errorf("app %s: %w", ac.ID, err)
		}
		pols[i] = pol
		names := pol.ClaimNames()
		for _, pid := range ac.Providers {
			for _, n := range names {
				if !slices.Contains(claims[pid], n) {
					claims[pid] = append(claims[pid], n)
				}
			}
		}
	}
	for i := range cfg.Providers {
		pc := &cfg.Providers[i]
		if p := o.reuse.sameProvider(pc, claims[pc.ID]); p != nil {
			rt.providers[pc.ID] = p
			if p.ring != nil && !slices.Contains(rt.clientRings, p.ring) {
				rt.clientRings = append(rt.clientRings, p.ring)
			}
			continue
		}
		client, err := providerClient(pc, o)
		if err != nil {
			return nil, fmt.Errorf("provider %s: %w", pc.ID, err)
		}
		p := &provider{id: pc.ID, kind: pc.Type, display: pc.DisplayName, postLogout: pc.PostLogoutRedirectURL,
			cfg: *pc, claims: claims[pc.ID]}
		switch pc.Type {
		case config.ProviderOIDC:
			var ring *keys.Ring
			if pc.ClientAuth == oidc.PrivateKeyJWT {
				if ring, err = clientRing(pc, o); err != nil {
					return nil, fmt.Errorf("provider %s: %w", pc.ID, err)
				}
				if !slices.Contains(rt.clientRings, ring) {
					rt.clientRings = append(rt.clientRings, ring)
				}
				p.ring = ring
			}
			p.oidc, err = oidc.New(oidc.Config{
				ID: pc.ID, Issuer: pc.Issuer, IssuerTemplate: pc.IssuerTemplate, Tenants: pc.Tenants, TenantClaim: pc.TenantClaim, ClientID: pc.ClientID, ClientSecret: pc.ClientSecret,
				ClientAuth: pc.ClientAuth, ClientKeys: ring, AssertionAudience: pc.ClientAssertionAudience,
				PAR: pc.PAR, PARFallback: pc.PARFallback, RedirectURL: cfg.PublicURL + "/callback/" + pc.ID, Scopes: pc.Scopes,
				Algorithms: pc.Algorithms, EmailClaim: pc.EmailClaim, NameClaim: pc.NameClaim,
				GroupsClaim: pc.GroupsClaim, UseUserinfo: pc.Userinfo, TrustedAudiences: pc.TrustedAudiences,
				Claims: claims[pc.ID], Skew: skew, HTTPClient: client, Now: o.now,
				Introspection: oidc.Introspection{Endpoint: pc.Introspection.Endpoint,
					CacheTTL: time.Duration(pc.Introspection.CacheTTL), NegativeTTL: time.Duration(pc.Introspection.NegativeTTL),
					MaxEntries: pc.Introspection.CacheEntries},
			})
			p.reval = revalidationOf(pc.Revalidate)
		case config.ProviderSAML:
			p.saml, err = buildSAML(ctx, cfg, pc, client, skew, claims[pc.ID], o)
		case config.ProviderPassword:
			if !o.directory {
				err = errors.New("password sign-in needs a user directory, which this gateway runs without")
			} else if pc.Registration != nil {
				p.reg, err = newRegistration(pc.Registration, client)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("provider %s: %w", pc.ID, err)
		}
		rt.providers[pc.ID] = p
	}
	var hosts []string
	for i, ac := range cfg.Apps {
		a := &app{id: ac.ID, providers: ac.Providers, defaultURL: ac.DefaultURL, policy: pols[i]}
		if ac.Bearer.Enabled() {
			dp := ac.Bearer.DPoP
			a.bearer = &bearerApp{opts: oidc.AccessOptions{Audiences: ac.Bearer.Audiences,
				MaxLifetime: time.Duration(ac.Bearer.MaxLifetime)}, byIssuer: map[string]*provider{},
				dpop: newDPoPSettings(dp.Required, dp.Nonce, time.Duration(dp.NonceLifetime), time.Duration(dp.MaxAge), skew, dp.Algorithms),
				mtls: newMTLSSettings(ac.Bearer.MTLS)}
			for _, pid := range ac.Providers {
				if p := rt.providers[pid]; p != nil && p.oidc != nil {
					for _, iss := range p.oidc.Issuers() {
						if _, dup := a.bearer.byIssuer[iss]; !dup {
							a.bearer.byIssuer[iss] = p
						}
					}
					if p.oidc.MultiTenant() {
						a.bearer.templates = append(a.bearer.templates, p)
					}
				}
			}
			if p := rt.providers[ac.Bearer.Introspect]; p != nil && p.oidc != nil {
				a.bearer.introspect = p
			}
		}
		rt.apps[a.id] = a
		for _, h := range ac.Hosts {
			rt.appsByHost[h] = a
			hosts = append(hosts, h)
		}
	}
	var err error
	if rt.redirects, err = redirect.New(append(hosts, cfg.RedirectHosts...), cfg.Public); err != nil {
		return nil, err
	}
	for _, a := range rt.apps {
		if _, err := rt.redirects.Validate(a.defaultURL); err != nil {
			return nil, fmt.Errorf("app %s: default_url host is not an app host or redirect host", a.id)
		}
	}
	return rt, nil
}

// sameProvider is rt's provider built from the same configuration as pc
// with the same claims, or nil. rt may be nil.
func (rt *runtime) sameProvider(pc *config.Provider, claims []string) *provider {
	if rt == nil {
		return nil
	}
	p := rt.providers[pc.ID]
	if p == nil || !slices.Equal(p.claims, claims) || !reflect.DeepEqual(&p.cfg, pc) {
		return nil
	}
	return p
}

// clientRing is the key ring a private_key_jwt provider signs its client
// assertions with.
func clientRing(pc *config.Provider, o buildOptions) (*keys.Ring, error) {
	alg := keys.Alg(pc.ClientKeyAlgorithm())
	if o.clientKeys == nil {
		return nil, fmt.Errorf("client_auth private_key_jwt needs a client key ring; set the gateway's keys_file")
	}
	r, err := o.clientKeys(alg)
	if err != nil {
		return nil, fmt.Errorf("client key ring: %w", err)
	}
	if r == nil || r.Alg() != alg {
		return nil, fmt.Errorf("client key ring: no %s ring", alg)
	}
	return r, nil
}

func providerClient(pc *config.Provider, o buildOptions) (*http.Client, error) {
	if o.httpClient != nil {
		return o.httpClient(pc)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if pc.CAFile != "" {
		pool, _, err := keyfile.CAPool(pc.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		// The file replaces the system roots: the provider is pinned to
		// the private CA.
		tr.TLSClientConfig.RootCAs = pool
	}
	return oidc.NewHTTPClient(tr), nil
}

func buildSAML(ctx context.Context, cfg *config.Config, pc *config.Provider, client *http.Client, skew time.Duration, claims []string, o buildOptions) (*saml.SP, error) {
	var signers []*x509.Certificate
	if pc.IdPMetadataSigningCertFile != "" {
		var err error
		if _, signers, err = keyfile.CAPool(pc.IdPMetadataSigningCertFile); err != nil {
			return nil, fmt.Errorf("idp_metadata_signing_cert_file: %w", err)
		}
	}
	now := time.Now
	if o.now != nil {
		now = o.now
	}
	var md *saml.IdPMetadata
	var err error
	switch {
	case pc.IdPMetadataFile != "":
		b, rerr := os.ReadFile(pc.IdPMetadataFile)
		if rerr != nil {
			return nil, fmt.Errorf("idp_metadata_file: %w", rerr)
		}
		if signers != nil {
			md, err = saml.VerifyIdPMetadata(b, signers, now())
		} else {
			md, err = saml.ParseIdPMetadata(b)
		}
	case signers != nil:
		md, err = saml.FetchVerifiedIdPMetadata(ctx, client, pc.IdPMetadataURL, signers, now())
	default:
		md, err = saml.FetchIdPMetadata(ctx, client, pc.IdPMetadataURL)
	}
	if err != nil {
		return nil, err
	}
	var refresh *saml.RefreshConfig
	if pc.IdPMetadataRefresh > 0 {
		refresh = &saml.RefreshConfig{URL: pc.IdPMetadataURL, Client: client, Signers: signers,
			Every: time.Duration(pc.IdPMetadataRefresh)}
	}
	var key *rsa.PrivateKey
	var cert *x509.Certificate
	if pc.SPKeyFile != "" {
		if key, cert, err = keyfile.KeyPair(pc.SPKeyFile, pc.SPCertFile); err != nil {
			return nil, fmt.Errorf("sp_key_file, sp_cert_file: %w", err)
		}
	}
	entityID := pc.EntityID
	if entityID == "" {
		entityID = cfg.PublicURL + "/saml/" + pc.ID + "/metadata"
	}
	emailAttr, groupsAttr := pc.EmailAttribute, pc.GroupsAttribute
	if emailAttr == "" {
		emailAttr = "email"
	}
	if groupsAttr == "" {
		groupsAttr = "groups"
	}
	return saml.New(saml.Config{
		ProviderID: pc.ID, EntityID: entityID, ACSURL: cfg.PublicURL + "/saml/" + pc.ID + "/acs", IdP: md,
		SLOURL: cfg.PublicURL + "/saml/" + pc.ID + "/slo", Key: key, Cert: cert,
		SignRequests: pc.SignRequests, NameIDFormat: pc.NameIDFormat,
		EmailAttr: emailAttr, NameAttr: pc.NameAttribute, GroupsAttr: groupsAttr, Claims: claims, Skew: skew, Now: o.now,
		Replay: o.replay, Refresh: refresh,
	})
}

// appFor finds the app by explicit id, or else by host.
func (rt *runtime) appFor(id, host string) *app {
	if id != "" {
		return rt.apps[id]
	}
	h := strings.ToLower(host)
	if a := rt.appsByHost[h]; a != nil {
		return a
	}
	// "host:443" and "host" name the same https origin.
	if strings.HasSuffix(h, ":443") {
		return rt.appsByHost[strings.TrimSuffix(h, ":443")]
	}
	return rt.appsByHost[h+":443"]
}
