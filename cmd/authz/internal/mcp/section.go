package mcp

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/policy"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// SectionName is the name of the mcp section of the platform configuration
// file: $.mcp.
const SectionName = "mcp"

// Settings is the mcp section. Each member is one of the TOOLGATE_
// variables under its AUTHZ_MCP_ name in lower case, so AUTHZ_MCP_ADDR
// overrides $.mcp.addr exactly as it stands in for TOOLGATE_ADDR today:
//
//	{"mcp": {"admin_token": {"file": "/run/secrets/mcp-admin-token"},
//	         "config": "/etc/authz/agents.json", "policy": "/etc/authz/policy.json",
//	         "audit_log": "/var/lib/authz/mcp-audit.log",
//	         "audit_key": {"file": "/run/secrets/mcp-audit-key"}}}
type Settings struct {
	// Addr is TOOLGATE_ADDR.
	Addr string `json:"addr"`
	// AdminAddr is TOOLGATE_ADMIN_ADDR.
	AdminAddr string `json:"admin_addr"`
	// AdminToken is TOOLGATE_ADMIN_TOKEN.
	AdminToken pcfg.Secret `json:"admin_token"`
	// AdminPreviousToken is TOOLGATE_ADMIN_PREVIOUS_TOKEN: during a
	// rotation, the admin token being replaced, accepted until
	// AdminPreviousUntil.
	AdminPreviousToken pcfg.Secret `json:"admin_previous_token"`
	// AdminPreviousUntil is TOOLGATE_ADMIN_PREVIOUS_UNTIL: the RFC 3339
	// time the previous admin token stops working.
	AdminPreviousUntil string `json:"admin_previous_until"`
	// Config is TOOLGATE_CONFIG: agents, upstreams and limits.
	Config string `json:"config"`
	// Policy is TOOLGATE_POLICY.
	Policy string `json:"policy"`
	// AuditLog is TOOLGATE_AUDIT_LOG.
	AuditLog string `json:"audit_log"`
	// AuditRotateBytes is AUTHZ_MCP_AUDIT_ROTATE_BYTES; 0 sets no size limit.
	AuditRotateBytes int64 `json:"audit_rotate_bytes"`
	// AuditRotateAge is AUTHZ_MCP_AUDIT_ROTATE_AGE; 0 sets no age limit.
	AuditRotateAge pcfg.Duration `json:"audit_rotate_age"`
	// AuditResultSync is AUTHZ_MCP_AUDIT_RESULT_SYNC: before_answer (the
	// default) fsyncs the record that ends a tool call before the agent
	// is answered; after_answer answers once it is written and fsyncs it
	// just after, so a power loss can lose it (docs/DESIGN.md, "When the
	// result record is fsynced").
	AuditResultSync string `json:"audit_result_sync"`
	// AuditPreallocate is AUTHZ_MCP_AUDIT_PREALLOCATE: off (the default),
	// on, or a step in bytes by which the audit log grows its active
	// segment ahead of its records (audit.Options.Preallocate), so a
	// record's fsync commits its data alone (docs/DESIGN.md, "Preallocating
	// the active segment").
	AuditPreallocate string `json:"audit_preallocate"`
	// AuditShip is the AUTHZ_MCP_AUDIT_SHIP_ variables: the sink the audit
	// log is shipped to (part.ShipSettings).
	AuditShip part.ShipSettings `json:"audit_ship"`
	// AuditKey is TOOLGATE_AUDIT_KEY.
	AuditKey pcfg.Secret `json:"audit_key"`
	// AuditKeyID is TOOLGATE_AUDIT_KEY_ID: the audit key's name, written
	// as args_key beside every args_hmac. Empty writes no args_key.
	AuditKeyID string `json:"audit_key_id"`
	// AuditPreviousKeys is TOOLGATE_AUDIT_PREVIOUS_KEYS: the audit keys
	// the audit key replaced, id:<64 hex>[,id:<64 hex>...], kept so that
	// "authz mcp audit args" can check digests written under them.
	AuditPreviousKeys pcfg.Secret `json:"audit_previous_keys"`
	// StateDir is TOOLGATE_STATE_DIR.
	StateDir string `json:"state_dir"`
	// DataDir is AUTHZ_MCP_DATA_DIR: the directory of the disk store
	// holding the pins and approvals in place of state_dir's files, which
	// are moved into it the first time it opens (see datadir.go).
	DataDir string `json:"data_dir"`
	// ReplicationKeys is AUTHZ_MCP_REPLICATION_KEYS: comma-separated keys
	// of at least 16 characters. With data_dir, the gateway serves its
	// disk store to followers presenting one of them at
	// /v1/replication on the agent listener.
	ReplicationKeys pcfg.Secret `json:"replication_keys"`
	// Follow is AUTHZ_MCP_FOLLOW: the agent base URL of a leader. The
	// gateway is then its follower: it streams the leader's pins and
	// approvals, presents the first of replication_keys, and sends its
	// pins and approval requests to the leader (see follower.go).
	Follow string `json:"follow"`
	// FollowMaxLag is AUTHZ_MCP_FOLLOW_MAX_LAG: on a follower, how far
	// behind its leader it may be, in time, before the admin /readyz
	// answers 503, so a load balancer stops sending it agents until it
	// catches up. The lag is how long ago the leader was last known to be
	// at a revision the follower has applied
	// (toolgate_replication_lag_seconds). 0s, the default, never fails
	// readiness for lag; otherwise at least 2s, twice the leader's
	// heartbeat.
	FollowMaxLag pcfg.Duration `json:"follow_max_lag"`
	// SigningKeys is TOOLGATE_SIGNING_KEYS: kid=<64 hex>[,kid=<64 hex>...].
	SigningKeys pcfg.Secret `json:"signing_keys"`
	// KeysFile is TOOLGATE_KEYS_FILE: the process's ring file
	// (internal/platform/keys). Agent tokens are signed and verified on its
	// HS256 "agent" ring, created when the file lacks it (from
	// signing_keys when those are set) and rotated on its schedule.
	KeysFile string `json:"keys_file"`
	// SigningRotateEvery is TOOLGATE_SIGNING_ROTATE_EVERY: how long a
	// signing key on the agent ring stays current; 0 never rotates it.
	SigningRotateEvery pcfg.Duration `json:"signing_rotate_every"`
	// SigningOverlap is TOOLGATE_SIGNING_OVERLAP: how long a retired
	// signing key keeps verifying tokens.
	SigningOverlap pcfg.Duration `json:"signing_overlap"`
	// AllowedOrigins is TOOLGATE_ALLOWED_ORIGINS.
	AllowedOrigins []string `json:"allowed_origins"`
	// PolicyPoll is TOOLGATE_POLICY_POLL; 0 disables polling.
	PolicyPoll pcfg.Duration `json:"policy_poll"`
	// LogLevel is TOOLGATE_LOG_LEVEL.
	LogLevel string `json:"log_level"`
	// TLSCert and TLSKey are TOOLGATE_TLS_CERT and TOOLGATE_TLS_KEY: PEM
	// files both listeners serve TLS with. Empty serves plain HTTP.
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// TLSClientCA is TOOLGATE_TLS_CLIENT_CA: CAs client certificates must
	// chain to.
	TLSClientCA string `json:"tls_client_ca"`
	// DrainDelay is TOOLGATE_DRAIN_DELAY.
	DrainDelay pcfg.Duration `json:"drain_delay"`
	// DrainTimeout is TOOLGATE_DRAIN_TIMEOUT.
	DrainTimeout pcfg.Duration `json:"drain_timeout"`
	// Issuers are external issuers of signed agent tokens, after those of
	// the agents config, which may list them too: each with its issuer,
	// audience, pinned jwks_uri, algorithms, claims, max_ttl_seconds,
	// private_networks and ca_file (gateway.IssuerConfig). They have no
	// AUTHZ_MCP_ variable.
	Issuers []gateway.IssuerConfig `json:"issuers"`

	// What the check built from the files the section names, so the
	// gateway starts, and reloads, from exactly what was checked.
	agents *gateway.Config
	auth   *identity.Authenticator
	// The issuers' CA files as the check read them, by path.
	cas map[string][]byte
}

// Section describes the mcp section with toolgate's defaults and the rules
// "authz mcp" applies before it starts, including reading the agents
// config and the policy. getenv resolves the upstream credentials the
// agents config names in credential_env; nil skips them.
func Section(getenv func(string) string) pcfg.Section {
	return pcfg.NewSection(SectionName, defaultSettings, func(s *Settings, c *pcfg.Checker) {
		checkSettings(getenv, s, c)
	})
}

func defaultSettings(s *Settings) {
	s.Addr = "127.0.0.1:8080"
	s.AdminAddr = "127.0.0.1:8081"
	s.PolicyPoll = pcfg.Duration(defaultPolicyPoll)
	s.LogLevel = "info"
	s.DrainTimeout = pcfg.Duration(httpserver.DefaultDrainTimeout)
	s.SigningRotateEvery, s.SigningOverlap = pcfg.Duration(DefaultSigningPolicy.RotateEvery), pcfg.Duration(DefaultSigningPolicy.Overlap)
}

func (s *Settings) signingPolicy() keys.Policy {
	return keys.Policy{RotateEvery: time.Duration(s.SigningRotateEvery), Overlap: time.Duration(s.SigningOverlap)}
}

func checkSettings(getenv func(string) string, s *Settings, c *pcfg.Checker) {
	if _, _, err := net.SplitHostPort(s.Addr); err != nil {
		c.Errorf(c.Field("addr"), "%v", err)
	}
	if _, _, err := net.SplitHostPort(s.AdminAddr); err != nil {
		c.Errorf(c.Field("admin_addr"), "%v", err)
	}
	if !s.AdminToken.IsSet() {
		c.Errorf(c.Field("admin_token"), "is required")
	} else if v := s.AdminToken.Value(); (v != "" || blankSecret(s.AdminToken)) && len(v) < 32 {
		c.Errorf(c.Field("admin_token"), "must be at least 32 characters")
	}
	if _, _, err := previousAdminToken(s.AdminToken.Value(), s.AdminPreviousToken.Value(), s.AdminPreviousUntil); err != nil {
		member, msg := previousMember(err)
		c.Errorf(c.Field(member), "%s", msg)
	}

	var gc *gateway.Config
	if s.Config == "" {
		c.Errorf(c.Field("config"), "is required")
	} else if src, err := c.ReadFile(s.Config, gateway.MaxConfigBytes); err != nil {
		c.Errorf(c.Field("config"), "%v", err)
	} else if gc, err = gateway.ParseConfig(src, getenv); err != nil {
		c.Errorf(c.Field("config"), "%s: %s", s.Config, strings.TrimPrefix(err.Error(), "config: "))
	}
	if s.Policy == "" {
		c.Errorf(c.Field("policy"), "is required")
	} else if src, err := c.ReadFile(s.Policy, policy.MaxBytes); err != nil {
		c.Errorf(c.Field("policy"), "%v", err)
	} else if _, err := policy.Parse(src); err != nil {
		c.Errorf(c.Field("policy"), "%s: %s", s.Policy, strings.TrimPrefix(err.Error(), "policy: "))
	}
	if s.AuditLog == "" {
		c.Errorf(c.Field("audit_log"), "is required")
	}
	part.CheckAuditRotation(c, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge)
	part.CheckAuditShip(c, s.AuditLog, s.AuditShip)
	if _, err := parseResultSync(s.AuditResultSync); err != nil {
		c.Errorf(c.Field("audit_result_sync"), "%v", err)
	}
	if _, err := parsePreallocate(s.AuditPreallocate); err != nil {
		c.Errorf(c.Field("audit_preallocate"), "%v", err)
	}
	if !s.AuditKey.IsSet() {
		c.Errorf(c.Field("audit_key"), "is required")
	} else if v := s.AuditKey.Value(); v != "" || blankSecret(s.AuditKey) {
		if k, err := hex.DecodeString(v); err != nil || len(k) != 32 {
			c.Errorf(c.Field("audit_key"), "must be 64 hex characters")
		} else if _, err := auditKeys(k, s.AuditKeyID, s.AuditPreviousKeys.Value()); err != nil {
			member, msg := auditKeyMember(err)
			c.Errorf(c.Field(member), "%s", msg)
		}
	}
	if s.StateDir != "" {
		if fi, err := os.Stat(s.StateDir); err == nil && !fi.IsDir() {
			c.Errorf(c.Field("state_dir"), "%s exists and is not a directory", s.StateDir)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			c.Errorf(c.Field("state_dir"), "%v", err)
		}
	}
	if s.DataDir != "" {
		if fi, err := os.Stat(s.DataDir); err == nil && !fi.IsDir() {
			c.Errorf(c.Field("data_dir"), "%s exists and is not a directory", s.DataDir)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			c.Errorf(c.Field("data_dir"), "%v", err)
		} else if s.StateDir != "" && filepath.Clean(s.DataDir) == filepath.Clean(s.StateDir) {
			c.Errorf(c.Field("data_dir"), "must not be state_dir: the disk store needs a directory of its own")
		}
	}
	for _, p := range replicationProblems(strings.TrimSpace(s.Follow), splitList(s.ReplicationKeys.Value()), s.DataDir, time.Duration(s.FollowMaxLag)) {
		c.Errorf(c.Field(p[0]), "%s", p[1])
	}
	var keys map[string][]byte
	var active string
	keysOK := true
	if v := s.SigningKeys.Value(); v != "" || blankSecret(s.SigningKeys) {
		var err error
		keys, active, err = parseKeys(v)
		switch {
		case err != nil:
			keysOK = false
			c.Errorf(c.Field("signing_keys"), "%s", strings.TrimPrefix(err.Error(), legacyPrefix+"SIGNING_KEYS "))
		case len(keys) == 0:
			keysOK = false
			c.Errorf(c.Field("signing_keys"), "holds no key")
		}
	}
	if all := checkIssuers(s, gc, c); all != nil && keysOK {
		// The agents config and the signing keys must make an
		// authenticator, as they must when the gateway starts.
		auth, err := all.NewAuthenticator(keys, active)
		if err != nil {
			path := c.Field("config")
			if len(keys) > 0 {
				path = c.Field("signing_keys")
			}
			c.Errorf(path, "%v", err)
		} else {
			s.agents, s.auth = all, auth
		}
	}
	checkKeys(s, gc, c)
	if err := new(slog.Level).UnmarshalText([]byte(s.LogLevel)); err != nil {
		c.Errorf(c.Field("log_level"), "%q is not debug, info, warn or error", s.LogLevel)
	}
	checkHTTP(s, c)
}

// checkIssuers checks the issuers of the section and reads the CA files
// of every issuer, the agents config's too, so they are watched with the
// rest. It returns gc with the section's issuers added, or nil when they
// are not valid.
func checkIssuers(s *Settings, gc *gateway.Config, c *pcfg.Checker) *gateway.Config {
	ok := true
	for i, ic := range s.Issuers {
		if err := ic.Check(); err != nil {
			ok = false
			c.Errorf(pcfg.IndexPath(c.Field("issuers"), i), "%v", err)
		}
	}
	if ok {
		if err := gateway.CheckIssuers(s.Issuers); err != nil {
			ok = false
			c.Errorf(c.Field("issuers"), "%v", err)
		}
	}
	if gc == nil {
		return nil
	}
	s.cas = map[string][]byte{}
	read := func(path, ca string) {
		if _, done := s.cas[ca]; ca == "" || done {
			return
		}
		b, err := c.ReadFile(ca, gateway.MaxCAFileBytes)
		if err == nil {
			_, err = gateway.ParseCA(b)
		}
		if err != nil {
			ok = false
			c.Errorf(path, "ca_file %s: %v", ca, err)
			return
		}
		s.cas[ca] = b
	}
	for _, ic := range gc.Issuers {
		read(c.Field("config"), ic.CAFile)
	}
	for i, ic := range s.Issuers {
		read(pcfg.IndexPath(c.Field("issuers"), i), ic.CAFile)
	}
	if !ok {
		return nil
	}
	all, err := gc.WithIssuers(s.Issuers)
	if err != nil {
		c.Errorf(c.Field("issuers"), "with those of %s: %v", s.Config, err)
		return nil
	}
	return all
}

// checkKeys applies the rules of the keys_file agent ring: the file must
// be usable, the rotation a policy the ring accepts, and the agents config
// must have the tokens section signed tokens need.
func checkKeys(s *Settings, gc *gateway.Config, c *pcfg.Checker) {
	p := s.signingPolicy()
	if err := p.Check(); err != nil {
		c.Errorf(c.Field("signing_overlap"), "%s", policyError(err))
	}
	if s.KeysFile == "" {
		return
	}
	if err := keys.CheckFile(s.KeysFile, agentSpec(p)); err != nil {
		c.Errorf(c.Field("keys_file"), "%v", err)
	}
	if gc == nil {
		return
	}
	if gc.Tokens == nil {
		c.Errorf(c.Field("keys_file"), "the agents config %s has no tokens section, which signed agent tokens need", s.Config)
		return
	}
	for _, w := range keyPolicyWarnings(p, gc.MaxTokenTTL()) {
		field, msg, _ := strings.Cut(w, " ")
		c.Warnf(c.Field(field), "%s", msg)
	}
}

// checkHTTP applies the rules httpserver.FromEnv and httpserver.Listen
// apply to the TLS and drain settings, loading the TLS files.
func checkHTTP(s *Settings, c *pcfg.Checker) {
	switch {
	case s.TLSCert != "" && s.TLSKey != "":
		f := httpserver.TLSFiles{CertFile: s.TLSCert, KeyFile: s.TLSKey, ClientCAFile: s.TLSClientCA}
		if err := f.Check(); err != nil {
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

// defaultPolicyPoll is how often the policy file is checked by default.
const defaultPolicyPoll = 2 * time.Second

// blankSecret reports a secret set directly, by an environment override,
// to nothing but white space. An empty file or variable reference is
// reported by the loader instead.
func blankSecret(s pcfg.Secret) bool {
	return s.IsSet() && s.Value() == "" && s.File == "" && s.Env == ""
}
