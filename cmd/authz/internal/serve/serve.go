// Package serve implements "authz serve", the authorization service that
// was the grantd command. It keeps grantd's environment variables and
// behaviour unchanged:
//
//	GRANTD_ADDR        listen address (default ":8080")
//	GRANTD_DATA_DIR    directory for the write-ahead log; empty keeps data in memory only
//	GRANTD_STORAGE     how GRANTD_DATA_DIR holds the data: "log" (the default), a write-ahead
//	                   log replayed into memory at start, or "disk", a disk store of sorted
//	                   segments read in place, for more relationships than fit in memory
//	GRANTD_API_KEYS    comma-separated bearer keys, each at least 16 characters (required)
//	GRANTD_TOKEN_KEY   64 hex characters used to sign consistency tokens; required with GRANTD_DATA_DIR.
//	                   A comma-separated list rotates: the first key signs, the rest still verify
//	GRANTD_KEYS_FILE   the process's key ring file, instead of GRANTD_TOKEN_KEY: consistency
//	                   tokens are signed from its rotating "consistency" ring
//	GRANTD_TOKEN_ROTATE_EVERY  rotation period of that ring (default 24h; 0s never)
//	GRANTD_TOKEN_OVERLAP       how long its retired keys verify (default 168h)
//	GRANTD_CACHE_SIZE  check results kept across requests (default 100000; 0 disables)
//	GRANTD_RETENTION   revisions of history kept for snapshot reads and watch (default 100000)
//	GRANTD_LOG_LEVEL   debug, info, warn or error (default info)
//	GRANTD_AUDIT_LOG   the platform's hash-chained audit log for schema changes and
//	                   relationship writes; empty keeps no audit log. It may be the
//	                   same file authz gateway and authz mcp write
//	GRANTD_AUDIT_CHECKS true also records every answered check as a decision
//	                   record in GRANTD_AUDIT_LOG (default false)
//	GRANTD_AUDIT_ROTATE_BYTES  start a new segment of GRANTD_AUDIT_LOG once it
//	                   holds this many bytes (at least 4096; default 0, no limit)
//	GRANTD_AUDIT_ROTATE_AGE    start a new segment once its first record is this
//	                   old (at least 1m; default 0, no limit). Every process
//	                   writing one audit file must set the same limits
//	GRANTD_AUDIT_SHIP_URL  ship GRANTD_AUDIT_LOG, in order and in batches, to the
//	                   append-only sink at this http or https URL (authz-sink, a SIEM
//	                   collector); with GRANTD_AUDIT_SHIP_LOG, the name the sink keeps
//	                   it under, and GRANTD_AUDIT_SHIP_SECRET (or _SECRET_FILE), the
//	                   signing secret. GRANTD_AUDIT_SHIP_PREVIOUS_SECRET signs too while
//	                   the sink's secret is rotated, GRANTD_AUDIT_SHIP_CA_FILE replaces
//	                   the system's CAs, GRANTD_AUDIT_SHIP_PRIVATE_NETWORKS lets the
//	                   egress guard reach the sink's private addresses,
//	                   GRANTD_AUDIT_SHIP_SINK names the position file
//	                   (FILE.shipped.<sink>, default "sink") and GRANTD_AUDIT_SHIP_INTERVAL
//	                   is how often new records are looked for (default 1s)
//	GRANTD_KEY_RATE    requests per second allowed per API key; 0 or empty (the
//	                   default) sets no limit. Requests over it get 429 and Retry-After
//	GRANTD_KEY_BURST   requests an API key may make at once above the rate
//	                   (default: the rate rounded up, at least 1)
//	GRANTD_MAX_PENDING_WRITES  writes (relationship writes, filter deletes,
//	                   schema writes) that may wait for the store at once
//	                   (default 1024; -1 sets no limit). A write over it gets
//	                   429 resource_exhausted and Retry-After at once
//	GRANTD_TLS_CERT    PEM certificate chain; with GRANTD_TLS_KEY the API serves TLS 1.2+
//	GRANTD_TLS_KEY     and picks up renewed files without a restart
//	GRANTD_TLS_CLIENT_CA PEM CAs; when set, clients must present a certificate one signed
//	GRANTD_DRAIN_DELAY after SIGTERM, how long /readyz answers 503 while requests are
//	                   still accepted (default 0s)
//	GRANTD_DRAIN_TIMEOUT how long in-flight requests may finish after that (default 20s)
//	GRANTD_FOLLOW      the leader's base URL: this server is its read-only follower
//	GRANTD_REPLICATION_KEYS  bearer keys followers present at /v1/replication;
//	                   on a follower the first is the one it presents
//	GRANTD_FOLLOW_WAIT on a follower, how long a read whose consistency token is
//	                   newer than the follower's revision waits for the stream
//	                   before it is redirected to the leader (default 500ms, at
//	                   most 1m; 0s redirects at once)
//	GRANTD_FOLLOW_MAX_LAG on a follower, how far behind its leader it may be
//	                   before /readyz answers 503 (default 0s: no limit;
//	                   otherwise at least 2s)
//
// GRANTD_API_KEYS, GRANTD_TOKEN_KEY and GRANTD_REPLICATION_KEYS can instead
// be read from the file named by GRANTD_API_KEYS_FILE, GRANTD_TOKEN_KEY_FILE
// or GRANTD_REPLICATION_KEYS_FILE, which must pass pcfg.CheckSecretMode;
// setting a secret and its _FILE variable both is an error.
package serve

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/ratelimit"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// Summary is the one-line description shown in "authz help".
const Summary = "run the authorization (relationships and checks) API"

const usage = `usage: authz serve [-config file]
       authz serve promote [-config file] [-leader url]

Runs the authorization API: schema, relationships, checks, lookups and watch.
"promote" makes a stopped follower's copy on disk the leader and fences the
old leader; "authz serve promote -h" says how.

  -config file  read the serve section of the platform configuration file
                (default: $AUTHZ_CONFIG). Every member can be overridden by
                its AUTHZ_SERVE_ variable. The file and the secret files it
                names are watched: api_keys and log_level changes apply
                within seconds, an invalid change is refused and the running
                configuration kept, and the other members apply on restart.
                Its events member delivers relationship changes as signed
                webhooks to the subscriptions it lists; the bus is kept in
                data_dir/events. There is no GRANTD_ variable for it.

Without a file, configuration comes from the environment, as grantd's did:

  GRANTD_ADDR        listen address (default ":8080")
  GRANTD_DATA_DIR    directory for the write-ahead log; empty keeps data in memory only
  GRANTD_STORAGE     how GRANTD_DATA_DIR holds the data: "log" (the default), a write-ahead
                     log replayed into memory at start, or "disk", a disk store of sorted
                     segments read in place, for more relationships than fit in memory.
                     Each refuses a directory the other wrote
  GRANTD_API_KEYS    comma-separated bearer keys, each at least 16 characters (required)
  GRANTD_TOKEN_KEY   64 hex characters used to sign consistency tokens; required with GRANTD_DATA_DIR.
                     A comma-separated list rotates: the first key signs, the rest still verify
  GRANTD_KEYS_FILE   the process's key ring file, instead of GRANTD_TOKEN_KEY: consistency
                     tokens are signed from its "consistency" ring, created when missing,
                     which rotates on its own and is saved after every rotation
  GRANTD_TOKEN_ROTATE_EVERY  how long a token key on that ring stays current (default 24h;
                     0s never rotates it)
  GRANTD_TOKEN_OVERLAP  how long a retired token key keeps verifying (default 168h)
  GRANTD_CACHE_SIZE  check results kept across requests (default 100000; 0 disables)
  GRANTD_RETENTION   revisions of history kept for snapshot reads and watch (default 100000)
  GRANTD_LOG_LEVEL   debug, info, warn or error (default info)
  GRANTD_AUDIT_LOG   hash-chained audit log of schema changes and relationship writes;
                     empty keeps none. It may be the file authz gateway and authz mcp
                     write, which makes one chain
  GRANTD_AUDIT_CHECKS true also records every answered check as a decision record
                     in GRANTD_AUDIT_LOG, before the answer (default false)
  GRANTD_AUDIT_ROTATE_BYTES  start a new segment of GRANTD_AUDIT_LOG once it holds
                     this many bytes (at least 4096; default 0, no limit)
  GRANTD_AUDIT_ROTATE_AGE    start a new segment once its first record is this old,
                     such as 24h (at least 1m; default 0, no limit). Every process
                     writing one audit file must set the same limits; "authz audit
                     verify" checks the segments as one chain
  GRANTD_AUDIT_SHIP_URL  ship GRANTD_AUDIT_LOG in order, in batches, to the append-only
                     sink at this http or https URL (authz-sink, a SIEM collector),
                     through the egress guard; the sink's acknowledged position is
                     kept in GRANTD_AUDIT_LOG.shipped.<sink>, so a restart ships on
  GRANTD_AUDIT_SHIP_LOG  the name the sink keeps the log under (required with the URL)
  GRANTD_AUDIT_SHIP_SECRET  the secret every request to the sink is signed with, at
                     least 32 bytes (required with the URL; or _SECRET_FILE)
  GRANTD_AUDIT_SHIP_PREVIOUS_SECRET  signs as well while the sink's secret is rotated
                     (or _PREVIOUS_SECRET_FILE)
  GRANTD_AUDIT_SHIP_CA_FILE  PEM CAs the sink's certificate must chain to
  GRANTD_AUDIT_SHIP_PRIVATE_NETWORKS  comma-separated private ranges the egress guard
                     lets the shipper reach (it refuses private addresses otherwise)
  GRANTD_AUDIT_SHIP_SINK  the sink's name in the position file (default "sink")
  GRANTD_AUDIT_SHIP_INTERVAL  how often new records are looked for (default 1s)
  GRANTD_KEY_RATE    requests per second allowed per API key; 0 or empty (the default)
                     sets no limit. Requests over it get 429 and Retry-After
  GRANTD_KEY_BURST   requests an API key may make at once above the rate
                     (default: the rate rounded up, at least 1)
  GRANTD_MAX_PENDING_WRITES  writes (relationship writes, filter deletes, schema
                     writes) that may wait for the store at once (default 1024;
                     -1 sets no limit). A write over it gets 429 resource_exhausted
                     and Retry-After at once
  GRANTD_TLS_CERT    PEM certificate chain; with GRANTD_TLS_KEY the API serves TLS 1.2+
  GRANTD_TLS_KEY     and picks up renewed files without a restart
  GRANTD_TLS_CLIENT_CA  PEM CAs; when set, clients must present a certificate one signed
  GRANTD_DRAIN_DELAY    after SIGTERM, how long /readyz answers 503 while requests
                        are still accepted (default 0s)
  GRANTD_DRAIN_TIMEOUT  how long in-flight requests may then finish (default 20s)
  GRANTD_FOLLOW      the leader's base URL: this server is its read-only follower
  GRANTD_REPLICATION_KEYS  bearer keys followers present at /v1/replication;
                     on a follower the first is the one it presents
  GRANTD_FOLLOW_WAIT on a follower, how long a read whose consistency token is
                     newer than the follower's revision waits for the stream
                     before it is redirected to the leader (default 500ms, at
                     most 1m; 0s redirects at once)
  GRANTD_FOLLOW_MAX_LAG on a follower, how far behind its leader it may be
                     before /readyz answers 503 (default 0s: no limit;
                     otherwise at least 2s)

GRANTD_API_KEYS, GRANTD_TOKEN_KEY and GRANTD_REPLICATION_KEYS can be read from
the file named by GRANTD_API_KEYS_FILE, GRANTD_TOKEN_KEY_FILE or
GRANTD_REPLICATION_KEYS_FILE instead; setting both is an error. Each must be
a regular file other users can neither change nor read (mode 0600, or 0640
for the service's group); a looser mode stops the start.

Logs are JSON lines on standard output. SIGINT or SIGTERM drains requests
and stops. "authz check -serve" validates this environment, and
"authz check -config file" the file, without starting.
`

// Run is the "authz serve" subcommand. It serves until ctx ends and returns
// the process exit code: 0 after a clean shutdown, 1 when the server cannot
// start or fails, 2 for a usage error.
func Run(ctx context.Context, args []string, getenv func(string) string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	file := fs.String("config", "", "platform configuration file (default $AUTHZ_CONFIG)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 && fs.Arg(0) == "promote" {
		return promoteCmd(ctx, fs.Args()[1:], getenv, stdout, stderr)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "authz serve: unexpected argument %q; configuration comes from -config or the environment\n", fs.Arg(0))
		return 2
	}
	if *file == "" {
		*file = getenv(ConfigEnv)
	}
	if err := serve(ctx, getenv, *file, stdout, nil); err != nil {
		fmt.Fprintln(stderr, "authz serve:", err)
		return 1
	}
	return 0
}

// Check validates the environment "authz serve" would start with, without
// opening the store or listening: every rule run applies before it starts
// serving, including the API key length and a data directory that exists
// but is not a directory.
func Check(getenv func(string) string) []error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return []error{err}
	}
	var errs []error
	for i, k := range cfg.apiKeys {
		if len(k) < api.MinKeyLength {
			errs = append(errs, fmt.Errorf("GRANTD_API_KEYS: key %d is %d characters; each key must be at least %d", i+1, len(k), api.MinKeyLength))
		}
	}
	if _, _, err := net.SplitHostPort(cfg.addr); err != nil {
		errs = append(errs, fmt.Errorf("GRANTD_ADDR: %v", err))
	}
	if _, err := part.AuditSigningFromEnv(getenv); err != nil {
		errs = append(errs, err)
	}
	if cfg.dataDir != "" {
		if fi, err := os.Stat(cfg.dataDir); err == nil && !fi.IsDir() {
			errs = append(errs, fmt.Errorf("GRANTD_DATA_DIR: %s exists and is not a directory", cfg.dataDir))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("GRANTD_DATA_DIR: %v", err))
		} else if err := checkLayout(cfg.dataDir, cfg.storage, cfg.follow != ""); err != nil {
			errs = append(errs, fmt.Errorf("GRANTD_DATA_DIR: %v", err))
		}
	}
	if cfg.http.TLS != nil {
		if err := cfg.http.TLS.Check(); err != nil {
			errs = append(errs, fmt.Errorf("GRANTD_TLS_CERT, GRANTD_TLS_KEY: %v", err))
		}
	}
	return errs
}

type config struct {
	addr         string
	dataDir      string
	storage      string // GRANTD_STORAGE: StorageLog or StorageDisk
	apiKeys      []string
	tokenKey     []byte      // signs consistency tokens
	oldTokens    [][]byte    // the rest of GRANTD_TOKEN_KEY: verify only
	keysFile     string      // GRANTD_KEYS_FILE: tokens on its consistency ring instead
	tokenPolicy  keys.Policy // GRANTD_TOKEN_ROTATE_EVERY and _OVERLAP
	cacheSize    int
	retention    store.Revision
	logLevel     slog.Level
	auditLog     string
	auditChk     bool           // GRANTD_AUDIT_CHECKS
	auditRot     audit.Rotation // GRANTD_AUDIT_ROTATE_BYTES and _AGE
	auditShip    part.AuditShip // GRANTD_AUDIT_SHIP_*
	events       eventsConfig   // $.serve.events; none from the environment
	keyLimit     ratelimit.Limit
	maxPending   int                // GRANTD_MAX_PENDING_WRITES; -1 is no limit
	http         httpserver.Options // GRANTD_TLS_* and GRANTD_DRAIN_*
	follow       string             // GRANTD_FOLLOW: the leader's base URL; set on a follower
	followWait   time.Duration      // GRANTD_FOLLOW_WAIT; 0 redirects a read for a newer revision at once
	followMaxLag time.Duration      // GRANTD_FOLLOW_MAX_LAG; 0 never fails readiness for lag
	replKeys     []string           // GRANTD_REPLICATION_KEYS
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{addr: ":8080", storage: StorageLog, cacheSize: 100_000, retention: store.DefaultRetention, tokenPolicy: DefaultTokenPolicy,
		maxPending: api.DefaultMaxPendingWrites, followWait: api.DefaultFollowerWait}
	// Each secret may be read from the file its _FILE variable names.
	getenv, err := pcfg.SecretFileEnv(getenv, "GRANTD_API_KEYS", "GRANTD_TOKEN_KEY", "GRANTD_REPLICATION_KEYS")
	if err != nil {
		return c, err
	}
	if v := getenv("GRANTD_ADDR"); v != "" {
		c.addr = v
	}
	c.dataDir = getenv("GRANTD_DATA_DIR")
	if v := getenv("GRANTD_STORAGE"); v != "" {
		if v != StorageLog && v != StorageDisk {
			return c, fmt.Errorf("GRANTD_STORAGE must be %q or %q, not %q", StorageLog, StorageDisk, v)
		}
		c.storage = v
	}
	if c.storage == StorageDisk && c.dataDir == "" {
		return c, errors.New("GRANTD_STORAGE=disk needs GRANTD_DATA_DIR")
	}
	c.auditLog = getenv("GRANTD_AUDIT_LOG")
	if v := getenv("GRANTD_AUDIT_CHECKS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, errors.New("GRANTD_AUDIT_CHECKS must be true or false")
		}
		if b && c.auditLog == "" {
			return c, errors.New("GRANTD_AUDIT_CHECKS needs GRANTD_AUDIT_LOG")
		}
		c.auditChk = b
	}
	if c.auditRot, err = audit.RotationFromEnv(getenv, "GRANTD_AUDIT_ROTATE_BYTES", "GRANTD_AUDIT_ROTATE_AGE"); err != nil {
		return c, err
	}
	if c.auditRot.Enabled() && c.auditLog == "" {
		return c, errors.New("GRANTD_AUDIT_ROTATE_BYTES and GRANTD_AUDIT_ROTATE_AGE need GRANTD_AUDIT_LOG")
	}
	if c.auditShip, err = part.ShipFromEnv(getenv, "GRANTD_", c.auditLog); err != nil {
		return c, err
	}
	for _, k := range strings.Split(getenv("GRANTD_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			c.apiKeys = append(c.apiKeys, k)
		}
	}
	if len(c.apiKeys) == 0 {
		return c, errors.New("GRANTD_API_KEYS is required (comma-separated, each at least 16 characters)")
	}
	c.keysFile = getenv("GRANTD_KEYS_FILE")
	for name, d := range map[string]*time.Duration{"GRANTD_TOKEN_ROTATE_EVERY": &c.tokenPolicy.RotateEvery, "GRANTD_TOKEN_OVERLAP": &c.tokenPolicy.Overlap} {
		if v := getenv(name); v != "" {
			if *d, err = time.ParseDuration(v); err != nil || *d < 0 {
				return c, fmt.Errorf(`%s must be a duration such as "24h"`, name)
			}
		}
	}
	if err := c.tokenPolicy.Check(); err != nil {
		return c, fmt.Errorf("GRANTD_TOKEN_ROTATE_EVERY, GRANTD_TOKEN_OVERLAP: %s", strings.TrimPrefix(err.Error(), "keys: "))
	}
	switch v := getenv("GRANTD_TOKEN_KEY"); {
	case v != "" && c.keysFile != "":
		return c, errors.New("set GRANTD_TOKEN_KEY or GRANTD_KEYS_FILE, not both")
	case v != "":
		ks, err := parseTokenKeys(v)
		if err != nil {
			return c, err
		}
		c.tokenKey, c.oldTokens = ks[0], ks[1:]
	case c.dataDir != "" && c.keysFile == "":
		return c, errors.New("GRANTD_TOKEN_KEY is required with GRANTD_DATA_DIR, so tokens stay valid across restarts (or GRANTD_KEYS_FILE, which keeps them on a key ring)")
	}
	if v := getenv("GRANTD_CACHE_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return c, errors.New("GRANTD_CACHE_SIZE must be a non-negative integer")
		}
		c.cacheSize = n
	}
	if v := getenv("GRANTD_RETENTION"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n < 1 {
			return c, errors.New("GRANTD_RETENTION must be a positive integer")
		}
		c.retention = store.Revision(n)
	}
	if v := getenv("GRANTD_LOG_LEVEL"); v != "" {
		if err := c.logLevel.UnmarshalText([]byte(v)); err != nil {
			return c, fmt.Errorf("GRANTD_LOG_LEVEL: %v", err)
		}
	}
	if v := getenv("GRANTD_KEY_RATE"); v != "" {
		r, err := strconv.ParseFloat(v, 64)
		if err != nil || r < 0 || math.IsInf(r, 0) || math.IsNaN(r) {
			return c, errors.New("GRANTD_KEY_RATE must be a non-negative number of requests per second")
		}
		c.keyLimit = ratelimit.Limit{Rate: r, Burst: int(min(math.Ceil(r), math.MaxInt32))}
	}
	if v := getenv("GRANTD_KEY_BURST"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, errors.New("GRANTD_KEY_BURST must be a positive integer")
		}
		if c.keyLimit.Unlimited() {
			return c, errors.New("GRANTD_KEY_BURST needs GRANTD_KEY_RATE")
		}
		c.keyLimit.Burst = n
	}
	if v := getenv("GRANTD_MAX_PENDING_WRITES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || (n < 1 && n != -1) {
			return c, errors.New("GRANTD_MAX_PENDING_WRITES must be a positive integer, or -1 for no limit")
		}
		c.maxPending = n
	}
	if c.http, err = httpserver.FromEnv(getenv, "GRANTD_"); err != nil {
		return c, err
	}
	c.follow = strings.TrimSpace(getenv("GRANTD_FOLLOW"))
	if v := getenv("GRANTD_FOLLOW_WAIT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 || d > MaxFollowWait {
			return c, fmt.Errorf("GRANTD_FOLLOW_WAIT must be a duration from 0s to %v", MaxFollowWait)
		}
		c.followWait = d
	}
	if v := getenv("GRANTD_FOLLOW_MAX_LAG"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return c, fmt.Errorf("GRANTD_FOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least %v", MinFollowMaxLag)
		}
		c.followMaxLag = d
	}
	c.replKeys = splitList(getenv("GRANTD_REPLICATION_KEYS"))
	for _, p := range replicationProblems(c.follow, c.replKeys, c.storage, c.dataDir, c.tokenKey != nil, c.keysFile, false, c.followMaxLag) {
		return c, fmt.Errorf("%s: %s", envNames[p.field], p.msg)
	}
	return c, nil
}

// parseTokenKeys reads GRANTD_TOKEN_KEY: one key, or a comma-separated
// list newest first, each 64 hex characters. To rotate, an operator puts a
// new key first and restarts; tokens signed with the old keys keep
// verifying until those keys are removed from the list.
func parseTokenKeys(v string) ([][]byte, error) {
	var out [][]byte
	seen := map[string]bool{}
	for i, part := range strings.Split(v, ",") {
		k, err := hex.DecodeString(strings.TrimSpace(part))
		if err != nil || len(k) != token.KeySize {
			if i == 0 && !strings.Contains(v, ",") {
				return nil, errors.New("GRANTD_TOKEN_KEY must be 64 hex characters")
			}
			return nil, fmt.Errorf("GRANTD_TOKEN_KEY must be 64 hex characters, or a comma-separated list of them; entry %d is not", i+1)
		}
		if seen[string(k)] {
			return nil, fmt.Errorf("GRANTD_TOKEN_KEY: entry %d repeats an earlier key", i+1)
		}
		seen[string(k)] = true
		out = append(out, k)
	}
	return out, nil
}

// DefaultTokenPolicy is how the consistency ring of a keys_file rotates
// unless token_rotate_every and token_overlap say otherwise: a new key
// every day, and a retired key verifying for a week, far longer than a
// client holds a token to read its own writes.
var DefaultTokenPolicy = keys.Policy{RotateEvery: 24 * time.Hour, Overlap: 7 * 24 * time.Hour}

func tokenSpec(p keys.Policy) keys.Spec {
	return keys.Spec{Name: keys.RingConsistency, Alg: keys.HS256, Policy: p}
}

// ringTokens puts consistency tokens on the consistency ring of the
// process's ring file, which rotates until ctx ends, and logs its
// rotations. The channel is closed once those rotations have stopped.
func ringTokens(ctx context.Context, h part.Host, cfg config, log *slog.Logger) (*token.Issuer, <-chan struct{}, error) {
	kf, err := h.KeyFile(cfg.keysFile)
	if err != nil {
		return nil, nil, fmt.Errorf("keys file: %w", err)
	}
	rings, err := kf.Ensure(tokenSpec(cfg.tokenPolicy))
	if err != nil {
		return nil, nil, fmt.Errorf("keys file: %w", err)
	}
	tokens, err := token.FromRing(rings[0], nil)
	if err != nil {
		return nil, nil, err
	}
	remove := kf.OnChange(func(changed []string, err error) {
		if err != nil {
			log.Error("key ring check failed; the rings keep their keys", "keys_file", cfg.keysFile, "error", err.Error())
		}
		if slices.Contains(changed, keys.RingConsistency) {
			log.Info("key ring rotated", "keys_file", cfg.keysFile, "ring", keys.RingConsistency)
		}
	})
	context.AfterFunc(ctx, remove)
	stopped := kf.Start(ctx)
	log.Info("consistency tokens on a key ring", "keys_file", cfg.keysFile,
		"rotate_every", cfg.tokenPolicy.RotateEvery.String(), "overlap", cfg.tokenPolicy.Overlap.String())
	return tokens, stopped, nil
}

// The values of GRANTD_STORAGE and $.serve.storage.
const (
	// StorageLog keeps the data in a write-ahead log in the data
	// directory, replayed into the in-memory index at start: every
	// relationship is held in memory.
	StorageLog = "log"
	// StorageDisk keeps the data in a disk store (internal/platform/diskstore)
	// in the data directory: sorted segments with block indexes and bloom
	// filters, read in place, so the relationships may exceed memory.
	StorageDisk = "disk"
)

// checkLayout refuses a data directory that holds the other storage's
// files: opened as the wrong kind it would look empty, and writes to it
// would start a second, separate copy of the data.
func checkLayout(dir, storage string, follower bool) error {
	hasLog, err := store.HasLog(dir)
	if err != nil {
		return err
	}
	hasDisk, err := diskstore.Holds(dir)
	if err != nil {
		return err
	}
	hasReplica, err := diskstore.HoldsReplica(dir)
	if err != nil {
		return err
	}
	promoted := false
	if hasReplica {
		if promoted, err = promotion.Is(dir); err != nil {
			return err
		}
	}
	switch {
	case follower && (hasLog || hasDisk):
		return fmt.Errorf("%s holds a store of its own, not a follower's copy of its leader's store; a follower needs a directory of its own", dir)
	case follower && promoted:
		return fmt.Errorf("%s holds a follower's copy that was promoted (epoch %s); it leads now: start it without follow, or follow with a new directory", dir, promotion.Epoch(dir))
	case follower:
		return nil
	case promoted && storage != StorageDisk:
		return fmt.Errorf("%s holds a promoted copy of a disk store; it needs storage %q", dir, StorageDisk)
	case promoted:
		return nil
	case hasReplica:
		return fmt.Errorf("%s holds a follower's copy of its leader's store; it is read with follow, promoted with \"authz serve promote\", or use a new directory", dir)
	case storage == StorageDisk && hasLog:
		return fmt.Errorf("%s holds a write-ahead log, not a disk store; it needs storage %q, or a new directory for %q", dir, StorageLog, StorageDisk)
	case storage != StorageDisk && hasDisk:
		return fmt.Errorf("%s holds a disk store, not a write-ahead log; it needs storage %q", dir, StorageDisk)
	}
	return nil
}

// openStore opens the store cfg describes, and with StorageDisk returns
// the disk store under it, which a leader replicates, and the fence its
// writes go through: once a newer epoch promoted elsewhere fences it, the
// store refuses writes (store.ErrFenced). With StorageDisk the disk store
// fsyncs every commit before it returns, as the write-ahead log does; it
// is a follower's promoted copy when data_dir holds one (PromotedFile).
// The function returned closes both.
func openStore(cfg config, log *slog.Logger) (*store.Store, storage.MVCC, *replication.Fence, func(), error) {
	if cfg.dataDir != "" {
		if err := checkLayout(cfg.dataDir, cfg.storage, false); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	if cfg.storage != StorageDisk {
		st, err := store.Open(store.Options{Dir: cfg.dataDir, Retention: cfg.retention})
		if err != nil {
			return nil, nil, nil, nil, err
		}
		return st, nil, nil, func() { st.Close() }, nil
	}
	start := time.Now()
	promoted, err := promotion.Is(cfg.dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var (
		ds        storage.MVCC
		closeDisk func() error
	)
	if promoted {
		ds, closeDisk, err = promotion.OpenCopy(cfg.dataDir)
	} else {
		var d *diskstore.Store
		if d, err = diskstore.Open(cfg.dataDir, diskstore.Options{}); err == nil {
			ds, closeDisk = d, d.Close
		}
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	fence, err := replication.NewFence(ds)
	if err != nil {
		closeDisk()
		return nil, nil, nil, nil, err
	}
	// The relationships are the default tenant's; a disk store written
	// before tenancy has them moved there the first time it opens.
	ts, err := store.NewTenants(fence.Store())
	if err != nil {
		closeDisk()
		return nil, nil, nil, nil, err
	}
	st, err := store.Open(store.Options{Storage: ts, Retention: cfg.retention})
	if err != nil {
		closeDisk()
		return nil, nil, nil, nil, err
	}
	attrs := []any{"data_dir", cfg.dataDir, "revision", uint64(st.Head()), "epoch", fence.Epoch().Epoch}
	if promoted {
		attrs = append(attrs, "promoted_copy", true)
	}
	if s, ok := ds.(interface{ Stats() diskstore.Stats }); ok {
		stats := s.Stats()
		attrs = append(attrs, "segments", stats.Segments, "segment_bytes", stats.SegmentBytes, "log_files", stats.LogFiles)
	}
	attrs = append(attrs, "open_seconds", time.Since(start).Seconds())
	log.Info("store on disk", attrs...)
	if by, ok := fence.Fenced(); ok {
		log.Warn("this leader was fenced by a newer epoch promoted elsewhere; it refuses writes", "epoch", fence.Epoch().Epoch, "fenced_by", by)
	}
	return st, ds, fence, func() {
		st.Close()
		if err := closeDisk(); err != nil {
			log.Error("closing the disk store failed", "data_dir", cfg.dataDir, "error", err.Error())
		}
	}, nil
}

// ConfigEnv names the platform configuration file when -config is not
// given.
const ConfigEnv = "AUTHZ_CONFIG"

// run serves from the GRANTD_ variables until ctx ends. ready, when set,
// receives the bound address.
func run(ctx context.Context, getenv func(string) string, logOut io.Writer, ready func(addr string)) error {
	return serve(ctx, getenv, "", logOut, ready)
}

// serve serves until ctx ends, configured by the serve section of the file
// at path, or by the GRANTD_ variables when path is empty.
func serve(ctx context.Context, getenv func(string) string, path string, logOut io.Writer, ready func(addr string)) error {
	return serveIn(ctx, part.Host{}, getenv, path, logOut, ready)
}

// Part runs authz serve as one part of a process that runs several
// subcommands ("authz run"): its listener joins the host's group, its
// metrics go to the host's registry and its log lines say "serve". It is
// configured as Run is, by the serve section of the file at path, or by
// the GRANTD_ variables when path is empty.
func Part(ctx context.Context, h part.Host, getenv func(string) string, path string, logOut io.Writer) error {
	return serveIn(ctx, h, getenv, path, logOut, nil)
}

// serveIn is serve with the process's listeners and registry.
func serveIn(ctx context.Context, h part.Host, getenv func(string) string, path string, logOut io.Writer, ready func(addr string)) error {
	var (
		cfg     config
		err     error
		watcher *pcfg.Watcher
		rl      *reloader
	)
	level := new(slog.LevelVar)
	if path == "" {
		cfg, err = loadConfig(getenv)
	} else {
		rl = &reloader{level: level}
		watcher, cfg, err = watchFile(path, getenv, rl)
	}
	if err != nil {
		return err
	}
	loaded := cfg // before a random token key is filled in
	level.Set(cfg.logLevel)
	// The platform handler: request lines carry the correlation ID their
	// audit records do, and its tap feeds the secret scan. No subcommand
	// attribute, so every other line stays byte for byte as recorded.
	log := logging.NewLogger(logOut, logging.Options{Level: level, Subcommand: h.Name})
	if watcher != nil {
		if ignored := grantdVars(getenv); len(ignored) > 0 {
			log.Warn("GRANTD_ variables are ignored with a configuration file; use its AUTHZ_SERVE_ overrides",
				"config", path, "ignored", ignored)
		}
	}
	var tokens *token.Issuer
	if cfg.keysFile != "" {
		// The rotations stop, and the file is last written, before serve
		// returns.
		kctx, stopKeys := context.WithCancel(ctx)
		var stopped <-chan struct{}
		if tokens, stopped, err = ringTokens(kctx, h, cfg, log); err != nil {
			stopKeys()
			return err
		}
		defer func() { stopKeys(); <-stopped }()
	} else {
		if cfg.tokenKey == nil {
			log.Warn("GRANTD_TOKEN_KEY not set; using a random key, so consistency tokens end with this process")
			if cfg.tokenKey, err = token.RandomKey(); err != nil {
				return err
			}
		}
		if tokens, err = token.NewIssuerKeys(cfg.tokenKey, cfg.oldTokens...); err != nil {
			return err
		}
	}
	var (
		st       *store.Store
		disk     storage.MVCC
		fence    *replication.Fence
		stopped  <-chan struct{} // a follower's stream stopping
		followed *follower
	)
	if cfg.follow != "" {
		if followed, err = startFollower(ctx, cfg, log); err != nil {
			return err
		}
		defer followed.close()
		st, stopped = followed.st, followed.done
	} else {
		var closeStore func()
		if st, disk, fence, closeStore, err = openStore(cfg, log); err != nil {
			return fmt.Errorf("opening store: %w", err)
		}
		defer closeStore()
	}
	// A malformed signing key stops the subcommand even without a log of
	// its own to sign: the key is the platform's.
	signing, err := part.AuditSigningFromEnv(getenv)
	if err != nil {
		return err
	}
	var auditLog *audit.Log
	if cfg.auditLog != "" {
		if auditLog, err = audit.OpenWith(cfg.auditLog, signing.Options(audit.Options{Schemas: audit.Default(),
			Rotation: cfg.auditRot, SameRotation: true}, log)); err != nil {
			return fmt.Errorf("GRANTD_AUDIT_LOG: %w", err)
		}
		defer auditLog.Close()
	}

	reg := h.Registry()
	// Stopped before the log closes and after the API has drained, so
	// what the last requests wrote is shipped before serve returns.
	stopShip, err := h.ShipAudit(cfg.auditLog, cfg.auditShip, log, reg)
	if err != nil {
		return err
	}
	defer stopShip()
	tracer, stopTelemetry, err := h.Telemetry(getenv, reg, log)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	cfg.http.Tracer = tracer
	// The engine's stages are timed when other parts share the process
	// (h.Metrics is the process's registry): alone, authz serve exposes
	// exactly grantd's metrics.
	srv, err := api.New(api.Config{Store: st, Tokens: tokens, APIKeys: cfg.apiKeys, Logger: log,
		Metrics: reg, StageTiming: h.Metrics != nil, CacheSize: cfg.cacheSize, Audit: auditLog, AuditChecks: cfg.auditChk, KeyLimit: cfg.keyLimit,
		MaxPendingWrites: cfg.maxPending, Leader: leaderURL(cfg.follow), FollowerWait: followerWait(cfg.followWait), Lag: followed.lag(), MaxLag: cfg.followMaxLag, Fence: fence})
	if err != nil {
		return err
	}
	var handler http.Handler = srv
	var repl *replication.Server
	if disk != nil && len(cfg.replKeys) > 0 {
		if repl, err = newReplicationServer(disk, fence, cfg.replKeys, log); err != nil {
			return err
		}
		// Closed when serve stops, so open streams do not hold the
		// drain, and again on return.
		defer repl.Close()
		handler = withReplication(srv, repl)
	}
	// Under "authz run" the gateway and mcp parts ask this engine in
	// process, with the tokens the API returns.
	h.ProvideEngine(srv.Engine())
	// Stopped after the API has drained and before the store closes.
	stopEvents, err := startEvents(cfg.events, cfg.dataDir, st, tokens, reg, log)
	if err != nil {
		return err
	}
	defer stopEvents()
	g, err := h.Binder()(cfg.http, httpserver.Spec{
		Name:    "api",
		Addr:    cfg.addr,
		Handler: handler,
		// Long enough for the longest watch poll. Replication streams
		// set their own deadline for every write.
		Limits: httpserver.Limits{WriteTimeout: api.MaxWatchWait + 15*time.Second},
		// The API answers /readyz itself (with the log's health) until
		// SIGTERM; from then on the group answers 503.
		ReadyPath: "/readyz",
		Ready:     srv,
	})
	if err != nil {
		return err
	}
	if watcher != nil {
		rl.start(log, srv, loaded)
		wctx, stop := context.WithCancel(ctx)
		defer stop()
		go func() { _ = watcher.Run(wctx) }()
		log.Info("configuration loaded", "config", path, "sources", len(watcher.Current().Sources()))
	}
	addr := g.Addrs()[0]
	attrs := []any{"addr", addr, "persistent", cfg.dataDir != "", "revision", uint64(st.Head())}
	switch {
	case followed != nil:
		attrs = append(attrs, "role", "follower", "leader", leaderURL(cfg.follow))
	case repl != nil:
		attrs = append(attrs, "role", "leader", "replication", ReplicationPath, "epoch", fence.Epoch().Epoch)
	}
	log.Info("listening", attrs...)
	if ready != nil {
		ready(addr)
	}
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- g.Serve(sctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	case <-stopped:
		if ctx.Err() != nil {
			// The stream runs on ctx, so it stops when ctx ends: that is
			// the shutdown, not a stream that failed (#307).
			break
		}
		// The follower can no longer follow (the leader refused its key,
		// or it holds revisions the leader does not): it stops rather
		// than serve a copy that no longer moves.
		log.Error("replication stream stopped; shutting down", "leader", leaderURL(cfg.follow), "error", fmt.Sprint(followed.err()))
		stop()
		<-done
		return fmt.Errorf("following %s: %w", leaderURL(cfg.follow), followed.err())
	}
	log.Info("shutting down")
	if repl != nil {
		repl.Close()
	}
	stop()
	return <-done
}
