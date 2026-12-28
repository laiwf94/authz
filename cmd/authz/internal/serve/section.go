package serve

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"strings"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/ratelimit"
)

// SectionName is the name of the serve section of the platform
// configuration file: $.serve.
const SectionName = "serve"

// Settings is the serve section. Each member is one of the GRANTD_
// variables, under the name the platform's AUTHZ_SERVE_ variable gives it:
//
//	{"serve": {"addr": ":8080", "data_dir": "/var/lib/authz",
//	           "api_keys": {"file": "/run/secrets/api-keys"},
//	           "token_key": {"file": "/run/secrets/token-key"}}}
type Settings struct {
	// Addr is GRANTD_ADDR.
	Addr string `json:"addr"`
	// DataDir is GRANTD_DATA_DIR; empty keeps data in memory only.
	DataDir string `json:"data_dir"`
	// Storage is GRANTD_STORAGE: how data_dir holds the data, "log" (a
	// write-ahead log replayed into memory) or "disk" (a disk store read
	// in place). "disk" needs data_dir.
	Storage string `json:"storage"`
	// APIKeys is GRANTD_API_KEYS: comma-separated bearer keys.
	APIKeys pcfg.Secret `json:"api_keys"`
	// TokenKey is GRANTD_TOKEN_KEY: 64 hex characters, or a comma-separated
	// list newest first.
	TokenKey pcfg.Secret `json:"token_key"`
	// KeysFile is GRANTD_KEYS_FILE: the process's ring file
	// (internal/platform/keys). Consistency tokens are MACed from its
	// "consistency" ring, which is created when the file lacks it and
	// rotates on TokenRotateEvery, keeping retired keys for TokenOverlap.
	// It replaces token_key, and like it keeps tokens valid across
	// restarts.
	KeysFile string `json:"keys_file"`
	// TokenRotateEvery is GRANTD_TOKEN_ROTATE_EVERY: how long a consistency
	// token key stays current on the keys_file ring; 0 never rotates it.
	TokenRotateEvery pcfg.Duration `json:"token_rotate_every"`
	// TokenOverlap is GRANTD_TOKEN_OVERLAP: how long a retired consistency
	// token key keeps verifying.
	TokenOverlap pcfg.Duration `json:"token_overlap"`
	// CacheSize is GRANTD_CACHE_SIZE; 0 disables the cache.
	CacheSize int `json:"cache_size"`
	// Retention is GRANTD_RETENTION.
	Retention int64 `json:"retention"`
	// LogLevel is GRANTD_LOG_LEVEL.
	LogLevel string `json:"log_level"`
	// AuditLog is GRANTD_AUDIT_LOG.
	AuditLog string `json:"audit_log"`
	// AuditChecks is GRANTD_AUDIT_CHECKS.
	AuditChecks bool `json:"audit_checks"`
	// AuditRotateBytes is GRANTD_AUDIT_ROTATE_BYTES; 0 sets no size limit.
	AuditRotateBytes int64 `json:"audit_rotate_bytes"`
	// AuditRotateAge is GRANTD_AUDIT_ROTATE_AGE; 0 sets no age limit.
	AuditRotateAge pcfg.Duration `json:"audit_rotate_age"`
	// AuditShip is the GRANTD_AUDIT_SHIP_ variables: the sink audit_log
	// is shipped to (part.ShipSettings).
	AuditShip part.ShipSettings `json:"audit_ship"`
	// Events is the event stream: webhook subscriptions to relationship
	// changes (EventsSettings). It has no GRANTD_ variable.
	Events EventsSettings `json:"events"`
	// KeyRate is GRANTD_KEY_RATE: requests per second per API key; 0 sets
	// no limit.
	KeyRate float64 `json:"key_rate"`
	// KeyBurst is GRANTD_KEY_BURST; 0 means the rate rounded up, at least 1.
	KeyBurst int `json:"key_burst"`
	// MaxPendingWrites is GRANTD_MAX_PENDING_WRITES: writes that may wait
	// for the store at once; -1 sets no limit.
	MaxPendingWrites int `json:"max_pending_writes"`
	// TLSCert and TLSKey are GRANTD_TLS_CERT and GRANTD_TLS_KEY: PEM files
	// the API serves TLS with. Empty serves plain HTTP.
	TLSCert string `json:"tls_cert"`
	TLSKey  string `json:"tls_key"`
	// TLSClientCA is GRANTD_TLS_CLIENT_CA: CAs client certificates must
	// chain to.
	TLSClientCA string `json:"tls_client_ca"`
	// DrainDelay is GRANTD_DRAIN_DELAY.
	DrainDelay pcfg.Duration `json:"drain_delay"`
	// DrainTimeout is GRANTD_DRAIN_TIMEOUT.
	DrainTimeout pcfg.Duration `json:"drain_timeout"`
	// Follow is GRANTD_FOLLOW: the base URL of a leader, another authz
	// serve with storage "disk" and replication_keys. Set, this server is
	// its follower: it streams the leader's store into a copy, serves
	// reads from the copy and redirects writes to the leader. The copy is
	// in memory, or with storage "disk" in data_dir, where a restart finds
	// it. It needs replication_keys and the leader's token_key, and takes
	// no keys_file or events.
	Follow string `json:"follow"`
	// FollowWait is GRANTD_FOLLOW_WAIT: on a follower, how long a read
	// whose consistency token (or watch token) is newer than the revision
	// the follower has applied waits for the stream to bring it before it
	// is answered 307 to the same path on the leader. A fully_consistent
	// read goes to the leader at once. 0s redirects at once; at most 1m.
	// A leader does not use it.
	FollowWait pcfg.Duration `json:"follow_wait"`
	// FollowMaxLag is GRANTD_FOLLOW_MAX_LAG: on a follower, how far
	// behind its leader it may be, in time, before /readyz answers 503,
	// so a load balancer stops sending it reads until it catches up. The
	// lag is how long ago the leader was last known to be at a revision
	// the follower has applied (grantd_replication_lag_seconds). 0s, the
	// default, never fails readiness for lag; otherwise at least 2s.
	FollowMaxLag pcfg.Duration `json:"follow_max_lag"`
	// ReplicationKeys is GRANTD_REPLICATION_KEYS: comma-separated bearer
	// keys, each at least 16 characters. On a leader (storage "disk") the
	// keys followers may present to stream its store from /v1/replication;
	// on a follower the first is the one it presents.
	ReplicationKeys pcfg.Secret `json:"replication_keys"`
}

// OtherSections are the sections of the platform file that belong to the
// other long-running subcommands. "authz serve -config" reads past them, so
// one file can configure every subcommand and a problem in another's
// section does not stop this one.
var OtherSections = []string{"gateway", "mcp"}

// Schema is what "authz serve -config" reads: its own section, with the
// others skipped.
func Schema() *pcfg.Schema {
	secs := []pcfg.Section{Section()}
	for _, name := range OtherSections {
		secs = append(secs, pcfg.Skip(name))
	}
	return pcfg.MustSchema(secs...)
}

// Section describes the serve section, with grantd's defaults and the
// rules "authz serve" applies before it starts.
func Section() pcfg.Section {
	return pcfg.NewSection(SectionName, defaultSettings, checkSettings)
}

func defaultSettings(s *Settings) {
	s.Addr = ":8080"
	s.Storage = StorageLog
	s.CacheSize = 100_000
	s.Retention = store.DefaultRetention
	s.LogLevel = "info"
	s.TokenRotateEvery = pcfg.Duration(DefaultTokenPolicy.RotateEvery)
	s.TokenOverlap = pcfg.Duration(DefaultTokenPolicy.Overlap)
	s.DrainTimeout = pcfg.Duration(httpserver.DefaultDrainTimeout)
	s.MaxPendingWrites = api.DefaultMaxPendingWrites
	s.FollowWait = pcfg.Duration(api.DefaultFollowerWait)
}

func checkSettings(s *Settings, c *pcfg.Checker) {
	if _, _, err := net.SplitHostPort(s.Addr); err != nil {
		c.Errorf(c.Field("addr"), "%v", err)
	}
	switch {
	case s.Storage != StorageLog && s.Storage != StorageDisk:
		c.Errorf(c.Field("storage"), "must be %q or %q, not %q", StorageLog, StorageDisk, s.Storage)
	case s.Storage == StorageDisk && s.DataDir == "":
		c.Errorf(c.Field("storage"), "%q needs data_dir", StorageDisk)
	}
	if s.DataDir != "" {
		if fi, err := os.Stat(s.DataDir); err == nil && !fi.IsDir() {
			c.Errorf(c.Field("data_dir"), "%s exists and is not a directory", s.DataDir)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			c.Errorf(c.Field("data_dir"), "%v", err)
		} else if err := checkLayout(s.DataDir, s.Storage, strings.TrimSpace(s.Follow) != ""); err != nil {
			c.Errorf(c.Field("data_dir"), "%v", err)
		}
	}
	switch keys := splitList(s.APIKeys.Value()); {
	case !s.APIKeys.IsSet():
		c.Errorf(c.Field("api_keys"), "is required (comma-separated bearer keys, each at least %d characters)", api.MinKeyLength)
	case len(keys) == 0:
		// The loader reports an empty file or variable reference itself;
		// a list of commas, or a blank override, is left to report here.
		if s.APIKeys.Value() != "" || blank(s.APIKeys) {
			c.Errorf(c.Field("api_keys"), "holds no key")
		}
	default:
		for i, k := range keys {
			if len(k) < api.MinKeyLength {
				c.Errorf(c.Field("api_keys"), "key %d is %d characters; each key must be at least %d", i+1, len(k), api.MinKeyLength)
			}
		}
	}
	switch {
	case s.TokenKey.IsSet() && s.KeysFile != "":
		c.Errorf(c.Field("token_key"), "set token_key or keys_file, not both")
	case s.TokenKey.IsSet():
		if v := s.TokenKey.Value(); v != "" || blank(s.TokenKey) {
			if _, err := tokenKeys(v); err != nil {
				c.Errorf(c.Field("token_key"), "%v", err)
			}
		}
	case s.KeysFile != "":
		if err := keys.CheckFile(s.KeysFile, tokenSpec(s.tokenPolicy())); err != nil {
			c.Errorf(c.Field("keys_file"), "%v", err)
		}
	case s.DataDir != "":
		c.Errorf(c.Field("token_key"), "is required with data_dir, so tokens stay valid across restarts (or keys_file, which keeps them on a key ring)")
	}
	if err := s.tokenPolicy().Check(); err != nil {
		c.Errorf(c.Field("token_overlap"), "%s", strings.TrimPrefix(err.Error(), "keys: "))
	}
	if s.CacheSize < 0 {
		c.Errorf(c.Field("cache_size"), "must not be negative (0 disables the cache)")
	}
	if s.Retention < 1 {
		c.Errorf(c.Field("retention"), "must be at least 1")
	}
	if err := new(slog.Level).UnmarshalText([]byte(s.LogLevel)); err != nil {
		c.Errorf(c.Field("log_level"), "%q is not debug, info, warn or error", s.LogLevel)
	}
	if s.AuditChecks && s.AuditLog == "" {
		c.Errorf(c.Field("audit_checks"), "needs audit_log")
	}
	part.CheckAuditRotation(c, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge)
	part.CheckAuditShip(c, s.AuditLog, s.AuditShip)
	checkEvents(c, s.Events)
	if s.KeyRate < 0 {
		c.Errorf(c.Field("key_rate"), "must not be negative (0 sets no limit)")
	}
	switch {
	case s.KeyBurst < 0:
		c.Errorf(c.Field("key_burst"), "must not be negative (0 means the rate rounded up)")
	case s.KeyBurst > 0 && !(s.KeyRate > 0):
		c.Errorf(c.Field("key_burst"), "needs key_rate")
	}
	if s.MaxPendingWrites < 1 && s.MaxPendingWrites != -1 {
		c.Errorf(c.Field("max_pending_writes"), "must be a positive number of writes, or -1 for no limit")
	}
	if d := time.Duration(s.FollowWait); d < 0 || d > MaxFollowWait {
		c.Errorf(c.Field("follow_wait"), "must be from 0s to %v", MaxFollowWait)
	}
	checkHTTP(s, c)
	for _, p := range replicationProblems(strings.TrimSpace(s.Follow), splitList(s.ReplicationKeys.Value()), s.Storage, s.DataDir,
		s.TokenKey.IsSet(), s.KeysFile, len(s.Events.Subscriptions) > 0, time.Duration(s.FollowMaxLag)) {
		c.Errorf(c.Field(p.field), "%s", p.msg)
	}
}

// checkHTTP applies the rules httpserver.FromEnv and httpserver.Listen
// apply to the TLS and drain settings, loading the TLS files.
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

// settingsConfig is the configuration a checked section starts the server
// with, the same one loadConfig builds from the GRANTD_ variables.
func settingsConfig(s *Settings) (config, error) {
	c := config{addr: s.Addr, dataDir: s.DataDir, storage: s.Storage, auditLog: s.AuditLog, auditChk: s.AuditChecks, cacheSize: s.CacheSize,
		retention: store.Revision(s.Retention), apiKeys: splitList(s.APIKeys.Value()),
		auditRot: part.AuditRotation(s.AuditRotateBytes, s.AuditRotateAge), maxPending: s.MaxPendingWrites}
	if len(c.apiKeys) == 0 {
		return c, errors.New("$.serve.api_keys holds no key")
	}
	var err error
	if c.auditShip, err = s.AuditShip.Ship(s.AuditLog); err != nil {
		return c, fmt.Errorf("$.serve.%v", err)
	}
	if c.events, err = s.Events.config(); err != nil {
		return c, err
	}
	c.keysFile, c.tokenPolicy = s.KeysFile, s.tokenPolicy()
	if s.TokenKey.IsSet() {
		ks, err := tokenKeys(s.TokenKey.Value())
		if err != nil {
			return c, fmt.Errorf("$.serve.token_key: %v", err)
		}
		c.tokenKey, c.oldTokens = ks[0], ks[1:]
	}
	if err := c.logLevel.UnmarshalText([]byte(s.LogLevel)); err != nil {
		return c, fmt.Errorf("$.serve.log_level: %v", err)
	}
	c.http = httpserver.Options{TLS: s.tlsFiles(), DrainDelay: time.Duration(s.DrainDelay), DrainTimeout: time.Duration(s.DrainTimeout)}
	c.follow, c.replKeys = strings.TrimSpace(s.Follow), splitList(s.ReplicationKeys.Value())
	c.followWait = time.Duration(s.FollowWait)
	c.followMaxLag = time.Duration(s.FollowMaxLag)
	if s.KeyRate > 0 {
		c.keyLimit = ratelimit.Limit{Rate: s.KeyRate, Burst: int(min(math.Ceil(s.KeyRate), math.MaxInt32))}
		if s.KeyBurst > 0 {
			c.keyLimit.Burst = s.KeyBurst
		}
	}
	return c, nil
}

func (s *Settings) tokenPolicy() keys.Policy {
	return keys.Policy{RotateEvery: time.Duration(s.TokenRotateEvery), Overlap: time.Duration(s.TokenOverlap)}
}

// tokenKeys reads a token key list: one key, or a comma-separated list
// newest first, each 64 hex characters and none repeated.
func tokenKeys(v string) ([][]byte, error) {
	var out [][]byte
	seen := map[string]bool{}
	for i, part := range strings.Split(v, ",") {
		k, err := hex.DecodeString(strings.TrimSpace(part))
		if err != nil || len(k) != token.KeySize {
			return nil, fmt.Errorf("entry %d is not 64 hex characters", i+1)
		}
		if seen[string(k)] {
			return nil, fmt.Errorf("entry %d repeats an earlier key", i+1)
		}
		seen[string(k)] = true
		out = append(out, k)
	}
	return out, nil
}

func splitList(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// blank reports a secret set directly, by an environment override, to
// nothing but white space. An empty file or variable reference is reported
// by the loader instead.
func blank(s pcfg.Secret) bool {
	return s.IsSet() && s.Value() == "" && s.File == "" && s.Env == ""
}
