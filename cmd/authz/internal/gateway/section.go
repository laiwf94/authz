package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/authn/check"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/server"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/seal"
)

// SectionName is the name of the gateway section of the platform
// configuration file: $.gateway.
const SectionName = "gateway"

// Settings is the gateway section. It holds what wicket read from its
// WICKET_ variables and, inline, the members of wicket's JSON file
// (public_url, session, providers, apps and the rest), so a wicket file
// moves into the section unchanged:
//
//	{"gateway": {"cookie_keys": {"file": "/run/secrets/cookie-keys"},
//	             "public_url": "https://auth.example.com",
//	             "providers": [...], "apps": [...]}}
type Settings struct {
	// Addr is WICKET_ADDR.
	Addr string `json:"addr"`
	// AdminAddr is WICKET_ADMIN_ADDR.
	AdminAddr string `json:"admin_addr"`
	// AdminToken is WICKET_ADMIN_TOKEN.
	AdminToken pcfg.Secret `json:"admin_token"`
	// CookieKeys is WICKET_COOKIE_KEYS: comma-separated 64-hex-character
	// keys, the first sealing.
	CookieKeys pcfg.Secret `json:"cookie_keys"`
	// SessionFile is WICKET_SESSION_FILE.
	SessionFile string `json:"session_file"`
	// DataDir is WICKET_DATA_DIR: the directory holding the tenant
	// registry and every tenant's sessions in a disk store. Exclusive with
	// session_file. Empty keeps them in memory.
	DataDir string `json:"data_dir"`
	// SigningKeys is WICKET_SIGNING_KEYS: PEM files with P-256 keys.
	SigningKeys []string `json:"signing_keys"`
	// KeysFile is WICKET_KEYS_FILE: the process's ring file
	// (internal/platform/keys). Cookies are sealed from its A256GCM
	// "session" ring and upstream tokens signed from its ES256 "upstream"
	// ring, both created when the file lacks them (from cookie_keys and
	// signing_keys when those are set) and rotated on their schedules.
	KeysFile string `json:"keys_file"`
	// CookieRotateEvery is WICKET_COOKIE_ROTATE_EVERY: how long a cookie
	// key on the session ring stays current; 0 never rotates it.
	CookieRotateEvery pcfg.Duration `json:"cookie_rotate_every"`
	// CookieOverlap is WICKET_COOKIE_OVERLAP: how long a retired cookie key
	// keeps opening cookies.
	CookieOverlap pcfg.Duration `json:"cookie_overlap"`
	// SigningRotateEvery is WICKET_SIGNING_ROTATE_EVERY: how long a signing
	// key on the upstream ring stays current; 0 never rotates it.
	SigningRotateEvery pcfg.Duration `json:"signing_rotate_every"`
	// SigningOverlap is WICKET_SIGNING_OVERLAP: how long a retired signing
	// key stays published.
	SigningOverlap pcfg.Duration `json:"signing_overlap"`
	// ClientRotateEvery is WICKET_CLIENT_ROTATE_EVERY: how long a key on
	// the client rings, which sign the private_key_jwt assertions of
	// providers, stays current; 0 never rotates it.
	ClientRotateEvery pcfg.Duration `json:"client_rotate_every"`
	// ClientOverlap is WICKET_CLIENT_OVERLAP: how long a retired client key
	// stays published at /jwks/client.
	ClientOverlap pcfg.Duration `json:"client_overlap"`
	// TrustedProxies is WICKET_TRUSTED_PROXIES.
	TrustedProxies []string `json:"trusted_proxies"`
	// LoginRate is WICKET_LOGIN_RATE.
	LoginRate int `json:"login_rate"`
	// LogLevel is WICKET_LOG_LEVEL.
	LogLevel string `json:"log_level"`
	// AuditLog is WICKET_AUDIT_LOG.
	AuditLog string `json:"audit_log"`
	// AuditRotateBytes is WICKET_AUDIT_ROTATE_BYTES; 0 sets no size limit.
	AuditRotateBytes int64 `json:"audit_rotate_bytes"`
	// AuditRotateAge is WICKET_AUDIT_ROTATE_AGE; 0 sets no age limit.
	AuditRotateAge pcfg.Duration `json:"audit_rotate_age"`
	// AuditShip is the WICKET_AUDIT_SHIP_ variables: the sink audit_log
	// is shipped to (part.ShipSettings).
	AuditShip part.ShipSettings `json:"audit_ship"`
	// TLSCert and TLSKey are WICKET_TLS_CERT and WICKET_TLS_KEY: PEM files
	// both listeners serve TLS with. Empty serves plain HTTP.
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// TLSClientCA is WICKET_TLS_CLIENT_CA: PEM CAs client certificates must
	// chain to.
	TLSClientCA string `json:"tls_client_ca"`
	// DrainDelay is WICKET_DRAIN_DELAY.
	DrainDelay pcfg.Duration `json:"drain_delay"`
	// DrainTimeout is WICKET_DRAIN_TIMEOUT.
	DrainTimeout pcfg.Duration `json:"drain_timeout"`
	// Follow is WICKET_FOLLOW: the public base URL of a leader, another
	// gateway with data_dir and replication_keys. Set, this gateway is its
	// follower: it answers forward-auth from a copy of the leader's
	// sessions and redirects every write to the leader. It needs
	// replication_keys and the leader's cookie_keys and signing_keys, and
	// takes no data_dir, session_file or keys_file. With the leader's
	// tenancy section it serves every tenant and organization.
	Follow string `json:"follow"`
	// ReplicationKeys is WICKET_REPLICATION_KEYS: comma-separated keys of
	// at least 16 characters. On a leader, the keys followers may present
	// to stream its sessions from /v1/replication and send their touches;
	// on a follower the first is the one it presents.
	ReplicationKeys pcfg.Secret `json:"replication_keys"`
	// FollowMaxLag is WICKET_FOLLOW_MAX_LAG: on a follower, how far behind
	// its leader it may be, in time, before the admin /readyz answers 503,
	// so a load balancer stops sending it forward-auth until it catches
	// up. The lag is how long ago the leader was last known to be at a
	// revision the follower has applied (wicket_replication_lag_seconds).
	// 0s, the default, never fails readiness for lag; otherwise at least
	// 2s, twice the leader's heartbeat.
	FollowMaxLag pcfg.Duration `json:"follow_max_lag"`
	// MailDir is WICKET_MAIL_DIR: a directory each email to a directory
	// user (verification and change-of-email links) is written to as an
	// .eml file, for a mail transfer agent to pick up. With mail_from it
	// turns those links on; smtp_addr is the other way to send them.
	MailDir string `json:"mail_dir"`
	// MailFrom is WICKET_MAIL_FROM: the From address of those emails.
	MailFrom string `json:"mail_from"`
	// MailTemplates is WICKET_MAIL_TEMPLATES: a directory of overrides of
	// those emails' built-in templates, <lang>.tmpl for every tenant and
	// <tenant>/<lang>.tmpl for one. MailLanguage is WICKET_MAIL_LANGUAGE:
	// the language, one of the built-in ones, an email is written in when
	// neither the account's locale nor the request asks for one the
	// templates have; en by default.
	MailTemplates string `json:"mail_templates"`
	MailLanguage  string `json:"mail_language"`
	// SMTPAddr is WICKET_SMTP_ADDR: host:port of a submission server that
	// delivers those emails instead of mail_dir, from a queue kept in the
	// store. SMTPSecurity is WICKET_SMTP_SECURITY: starttls (the default),
	// tls or none (a relay on a loopback address only). SMTPUsername and
	// SMTPPassword (WICKET_SMTP_USERNAME, WICKET_SMTP_PASSWORD) sign in
	// with AUTH PLAIN, over TLS only.
	SMTPAddr     string      `json:"smtp_addr"`
	SMTPSecurity string      `json:"smtp_security"`
	SMTPUsername string      `json:"smtp_username"`
	SMTPPassword pcfg.Secret `json:"smtp_password"`
	// DKIMDomain, DKIMSelector and DKIMKeyFile (WICKET_DKIM_DOMAIN,
	// WICKET_DKIM_SELECTOR, WICKET_DKIM_KEY_FILE) sign each queued email
	// with DKIM, with the PEM RSA or Ed25519 key published at
	// selector._domainkey.domain.
	DKIMDomain   string `json:"dkim_domain"`
	DKIMSelector string `json:"dkim_selector"`
	DKIMKeyFile  string `json:"dkim_key_file"`

	// The members of wicket's file (WICKET_CONFIG), checked by wicket's
	// own rules.
	PublicURL        string            `json:"public_url"`
	CookieDomain     string            `json:"cookie_domain"`
	Session          SessionTimeouts   `json:"session"`
	ClockSkew        pcfg.Duration     `json:"clock_skew"`
	RedirectHosts    []string          `json:"redirect_hosts"`
	UpstreamTokenTTL pcfg.Duration     `json:"upstream_token_ttl"`
	Providers        []config.Provider `json:"providers"`
	Apps             []config.App      `json:"apps"`
	Tenancy          config.Tenancy    `json:"tenancy"`
	Passwords        config.Passwords  `json:"passwords"`
}

// SessionTimeouts is wicket's "session" member.
type SessionTimeouts struct {
	IdleTimeout     pcfg.Duration `json:"idle_timeout"`
	AbsoluteTimeout pcfg.Duration `json:"absolute_timeout"`
}

// File returns the wicket configuration document the section holds, as
// wicket's config.Parse reads it. Zero durations are written as "0s",
// which wicket reads as its default.
func (s *Settings) File() []byte {
	b, err := json.Marshal(wicketFile{
		PublicURL: s.PublicURL, CookieDomain: s.CookieDomain,
		Session:   s.Session,
		ClockSkew: s.ClockSkew, RedirectHosts: s.RedirectHosts, UpstreamTokenTTL: s.UpstreamTokenTTL,
		Providers: s.Providers, Apps: s.Apps,
	}.withTenancy(s.Tenancy).withPasswords(s.Passwords))
	if err != nil {
		panic("gateway: encoding the wicket document: " + err.Error())
	}
	return b
}

// wicketFile is config.Config's wire form.
type wicketFile struct {
	PublicURL        string            `json:"public_url"`
	CookieDomain     string            `json:"cookie_domain,omitempty"`
	Session          SessionTimeouts   `json:"session"`
	ClockSkew        pcfg.Duration     `json:"clock_skew"`
	RedirectHosts    []string          `json:"redirect_hosts,omitempty"`
	UpstreamTokenTTL pcfg.Duration     `json:"upstream_token_ttl"`
	Providers        []config.Provider `json:"providers,omitempty"`
	Apps             []config.App      `json:"apps,omitempty"`
	Tenancy          *config.Tenancy   `json:"tenancy,omitempty"`
	Passwords        *config.Passwords `json:"passwords,omitempty"`
}

// withTenancy is f with the tenancy section, when it is set.
func (f wicketFile) withTenancy(t config.Tenancy) wicketFile {
	if t.Enabled() {
		f.Tenancy = &t
	}
	return f
}

// withPasswords is f with the passwords section, when any of it is set.
func (f wicketFile) withPasswords(p config.Passwords) wicketFile {
	if p != (config.Passwords{}) {
		f.Passwords = &p
	}
	return f
}

// SectionOptions configure the gateway section's checks.
type SectionOptions struct {
	// Check is passed to wicket's checks: Getenv resolves
	// client_secret_env, and Online also fetches provider metadata, as
	// "authz gateway check -online" does.
	Check check.Options
	// Context bounds the online checks; nil is context.Background().
	Context context.Context
}

// Section describes the gateway section with wicket's defaults and every
// rule "authz gateway" and "authz gateway check" apply.
func Section(o SectionOptions) pcfg.Section {
	if o.Context == nil {
		o.Context = context.Background()
	}
	return pcfg.NewSection(SectionName, defaultSettings, func(s *Settings, c *pcfg.Checker) {
		checkSettings(o, s, c)
	})
}

func defaultSettings(s *Settings) {
	s.Addr = ":4180"
	s.AdminAddr = "127.0.0.1:4181"
	s.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
	s.LoginRate = server.DefaultLoginRate
	s.LogLevel = "info"
	s.DrainTimeout = pcfg.Duration(httpserver.DefaultDrainTimeout)
	s.CookieRotateEvery, s.CookieOverlap = pcfg.Duration(DefaultCookiePolicy.RotateEvery), pcfg.Duration(DefaultCookiePolicy.Overlap)
	s.SigningRotateEvery, s.SigningOverlap = pcfg.Duration(DefaultSigningPolicy.RotateEvery), pcfg.Duration(DefaultSigningPolicy.Overlap)
	s.ClientRotateEvery, s.ClientOverlap = pcfg.Duration(DefaultClientPolicy.RotateEvery), pcfg.Duration(DefaultClientPolicy.Overlap)
}

func (s *Settings) cookiePolicy() keys.Policy {
	return keys.Policy{RotateEvery: time.Duration(s.CookieRotateEvery), Overlap: time.Duration(s.CookieOverlap)}
}

func (s *Settings) signingPolicy() keys.Policy {
	return keys.Policy{RotateEvery: time.Duration(s.SigningRotateEvery), Overlap: time.Duration(s.SigningOverlap)}
}

func (s *Settings) clientPolicy() keys.Policy {
	return keys.Policy{RotateEvery: time.Duration(s.ClientRotateEvery), Overlap: time.Duration(s.ClientOverlap)}
}

func checkSettings(o SectionOptions, s *Settings, c *pcfg.Checker) {
	if _, _, err := net.SplitHostPort(s.Addr); err != nil {
		c.Errorf(c.Field("addr"), "%v", err)
	}
	_, _, adminErr := net.SplitHostPort(s.AdminAddr)
	if adminErr != nil {
		c.Errorf(c.Field("admin_addr"), "%v", adminErr)
	}
	tok := s.AdminToken.Value()
	switch {
	case s.AdminToken.IsSet() && len(tok) < 16 && (tok != "" || blankSecret(s.AdminToken)):
		c.Errorf(c.Field("admin_token"), "must be at least 16 characters")
	case !s.AdminToken.IsSet() && adminErr == nil && !isLoopback(s.AdminAddr):
		c.Errorf(c.Field("admin_addr"), "%q is not a loopback address; set admin_token to expose the admin API", s.AdminAddr)
	}

	if !s.CookieKeys.IsSet() {
		if s.KeysFile == "" {
			c.Errorf(c.Field("cookie_keys"), "is required (run: authz gateway genkey), or keys_file")
		}
	} else if v := s.CookieKeys.Value(); v != "" || blankSecret(s.CookieKeys) {
		n := 0
		for i, k := range strings.Split(v, ",") {
			if k = strings.TrimSpace(k); k == "" {
				continue
			}
			n++
			if b, err := hex.DecodeString(k); err != nil || len(b) != seal.KeySize {
				c.Errorf(c.Field("cookie_keys"), "entry %d is not 64 hex characters (run: authz gateway genkey)", i+1)
			}
		}
		if n == 0 {
			c.Errorf(c.Field("cookie_keys"), "holds no key (run: authz gateway genkey)")
		}
	}

	for i, f := range s.SigningKeys {
		if _, err := loadSigners([]string{f}); err != nil {
			c.Errorf(pcfg.IndexPath(c.Field("signing_keys"), i), "%v", err)
		}
	}
	checkKeys(s, c)
	for i, p := range s.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			c.Errorf(pcfg.IndexPath(c.Field("trusted_proxies"), i), "%q is not a CIDR", p)
		}
	}
	if s.LoginRate < 1 || s.LoginRate > 100_000 {
		c.Errorf(c.Field("login_rate"), "must be 1-100000")
	}
	if err := new(slog.Level).UnmarshalText([]byte(s.LogLevel)); err != nil {
		c.Errorf(c.Field("log_level"), "%q is not debug, info, warn or error", s.LogLevel)
	}
	part.CheckAuditRotation(c, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge)
	if field, msg := mailProblem(s.MailDir, strings.TrimSpace(s.MailFrom), s.smtpSettings()); field != "" {
		c.Errorf(c.Field(field), "%s", msg)
	} else if field, msg := templatesProblem(s.MailTemplates, strings.TrimSpace(s.MailLanguage),
		s.MailDir != "" || strings.TrimSpace(s.SMTPAddr) != ""); field != "" {
		c.Errorf(c.Field(field), "%s", msg)
	}
	part.CheckAuditShip(c, s.AuditLog, s.AuditShip)

	checkHTTP(s, c)
	checkStorage(s, c)
	follow := strings.TrimSpace(s.Follow)
	for _, p := range replicationProblems(follow, splitList(s.ReplicationKeys.Value()), s.DataDir, s.SessionFile, s.KeysFile, len(s.SigningKeys), time.Duration(s.FollowMaxLag)) {
		c.Errorf(c.Field(p[0]), "%s", p[1])
	}

	// Wicket's own checks, offline or online, with their paths moved under
	// the section: $.providers[0].issuer is $.gateway.providers[0].issuer.
	r := check.Bytes(o.Context, s.File(), o.Check)
	for _, p := range r.Problems {
		path := c.Path + strings.TrimPrefix(p.Path, "$")
		if p.Severity == config.SeverityWarning {
			c.Warnf(path, "%s", p.Message)
		} else {
			c.Errorf(path, "%s", p.Message)
		}
	}
}

// checkStorage applies the rules of data_dir: a directory, and not with
// session_file, as tenancy is not either.
func checkStorage(s *Settings, c *pcfg.Checker) {
	if s.DataDir != "" {
		if fi, err := os.Stat(s.DataDir); err == nil && !fi.IsDir() {
			c.Errorf(c.Field("data_dir"), "%s exists and is not a directory", s.DataDir)
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			c.Errorf(c.Field("data_dir"), "%v", err)
		}
	}
	if s.SessionFile == "" {
		return
	}
	switch {
	case s.DataDir != "":
		c.Errorf(c.Field("session_file"), "set data_dir or session_file, not both: data_dir holds the sessions")
	case s.Tenancy.Enabled():
		c.Errorf(c.Field("session_file"), "cannot hold the sessions of tenants; use data_dir with tenancy")
	}
}

// checkKeys applies the rules of the keys_file rings: the file must be
// usable, and each ring's rotation a policy the ring accepts.
func checkKeys(s *Settings, c *pcfg.Checker) {
	if err := s.cookiePolicy().Check(); err != nil {
		c.Errorf(c.Field("cookie_overlap"), "%s", policyError(err))
	}
	if err := s.signingPolicy().Check(); err != nil {
		c.Errorf(c.Field("signing_overlap"), "%s", policyError(err))
	}
	if err := s.clientPolicy().Check(); err != nil {
		c.Errorf(c.Field("client_overlap"), "%s", policyError(err))
	}
	if s.KeysFile == "" {
		return
	}
	if err := keys.CheckFile(s.KeysFile, cookieSpec(s.cookiePolicy()), signingSpec(s.signingPolicy())); err != nil {
		c.Errorf(c.Field("keys_file"), "%v", err)
	}
	abs := time.Duration(s.Session.AbsoluteTimeout)
	if abs == 0 {
		abs = config.DefaultAbsolute
	}
	ttl := time.Duration(s.UpstreamTokenTTL)
	if ttl == 0 {
		ttl = config.DefaultTokenTTL
	}
	for _, w := range keyPolicyWarnings(s.cookiePolicy(), s.signingPolicy(), abs, ttl) {
		field, msg, _ := strings.Cut(w, " ")
		c.Warnf(c.Field(field), "%s", msg)
	}
}

// checkHTTP applies the rules httpserver.FromEnv and httpserver.Listen
// apply to the WICKET_TLS_* and WICKET_DRAIN_* settings, loading the TLS
// files.
func checkHTTP(s *Settings, c *pcfg.Checker) {
	switch {
	case s.TLSCert != "" && s.TLSKey != "":
		if err := s.tlsFiles().Check(); err != nil {
			c.Errorf(c.Field("tls_cert"), "%s", strings.TrimPrefix(err.Error(), "httpserver: "))
		}
	case s.TLSCert != "" || s.TLSKey != "":
		c.Errorf(c.Field("tls_cert"), "tls_cert and tls_key must be set together")
	case s.TLSClientCA != "":
		c.Errorf(c.Field("tls_client_ca"), "needs tls_cert and tls_key")
	}
	if time.Duration(s.DrainDelay) > time.Hour {
		c.Errorf(c.Field("drain_delay"), "must be at most 1h")
	}
	if d := time.Duration(s.DrainTimeout); d == 0 || d > time.Hour {
		c.Errorf(c.Field("drain_timeout"), "must be more than 0s and at most 1h")
	}
}

func (s *Settings) tlsFiles() *httpserver.TLSFiles {
	if s.TLSCert == "" || s.TLSKey == "" {
		return nil
	}
	return &httpserver.TLSFiles{CertFile: s.TLSCert, KeyFile: s.TLSKey, ClientCAFile: s.TLSClientCA}
}

// blankSecret reports a secret set directly, by an environment override,
// to nothing but white space. An empty file or variable reference is
// reported by the loader instead.
func blankSecret(s pcfg.Secret) bool {
	return s.IsSet() && s.Value() == "" && s.File == "" && s.Env == ""
}
