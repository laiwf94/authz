// Package gateway implements "authz gateway", the single sign-on gateway
// that was the wicket command. Its subcommands, environment variables,
// config file, endpoints, cookies and exit codes are wicket's, unchanged:
//
//	authz gateway [-config file]           run the gateway (configured from a platform file or the environment)
//	authz gateway check [-online] [file]   validate a configuration without starting the gateway
//	authz gateway genkey                   print a new cookie key
//	authz gateway gensigningkey            print a new P-256 signing key in PEM
//	authz gateway tune-passwords           time argon2id here and print the parameters for a 250 ms hash
//	authz gateway promote [-config file] [-leader url]  promote a stopped follower's copy on disk
//
// Identity providers and apps are described in a JSON file (see
// docs/DESIGN.md and examples/wicket.json). Everything else comes from the
// environment:
//
//	WICKET_CONFIG           path of the JSON configuration file (required)
//	WICKET_COOKIE_KEYS      comma-separated 64-hex-character keys; the first seals cookies,
//	                        all open them, so a new key goes first during rotation (required)
//	WICKET_ADDR             public listen address for forward-auth, login and logout (default ":4180")
//	WICKET_ADMIN_ADDR       admin API and metrics listen address (default "127.0.0.1:4181");
//	                        must be a loopback address unless WICKET_ADMIN_TOKEN is set
//	WICKET_ADMIN_TOKEN      bearer token for the admin API, at least 16 characters
//	WICKET_SESSION_FILE     append-only session log; empty keeps sessions in memory only
//	WICKET_DATA_DIR         directory of the disk store holding the tenant registry and every
//	                        tenant's sessions, instead of WICKET_SESSION_FILE (needed to keep
//	                        sessions with a tenancy section; empty keeps them in memory)
//	WICKET_SIGNING_KEYS     comma-separated PEM files with P-256 keys for upstream tokens; the
//	                        first signs, all are published; empty generates a key per process
//	WICKET_KEYS_FILE        the process's key ring file, instead of the two key lists: cookies
//	                        are sealed from its "session" ring and upstream tokens signed from
//	                        its "upstream" ring, which rotate on their own; a ring the file
//	                        lacks starts from WICKET_COOKIE_KEYS or WICKET_SIGNING_KEYS when set
//	WICKET_COOKIE_ROTATE_EVERY  rotation period of the session ring (default 24h; 0s never)
//	WICKET_COOKIE_OVERLAP   how long its retired keys open cookies (default 48h)
//	WICKET_SIGNING_ROTATE_EVERY rotation period of the upstream ring (default 24h; 0s never)
//	WICKET_SIGNING_OVERLAP  how long its retired keys stay published (default 24h)
//	WICKET_CLIENT_ROTATE_EVERY rotation period of the client rings that sign private_key_jwt
//	                        assertions to providers (default 168h; 0s never)
//	WICKET_CLIENT_OVERLAP   how long their retired keys stay published (default 1h)
//	WICKET_TRUSTED_PROXIES  CIDRs whose X-Forwarded-For is believed (default loopback)
//	WICKET_LOGIN_RATE       login requests per minute per client address (default 30)
//	WICKET_LOG_LEVEL        debug, info, warn or error (default info)
//	WICKET_MAIL_DIR         a directory that each email to a directory user (verification
//	                        and change-of-email links) is written to as an .eml file, for
//	                        a mail transfer agent to pick up; with WICKET_MAIL_FROM, the
//	                        From address, it turns those links on
//	WICKET_SMTP_ADDR        host:port of a submission server that delivers those emails
//	                        instead, from a queue in the store (docs/DIRECTORY.md, "Email
//	                        delivery"); WICKET_SMTP_SECURITY starttls (default), tls or
//	                        none (loopback only), WICKET_SMTP_USERNAME and
//	                        WICKET_SMTP_PASSWORD sign in; WICKET_DKIM_DOMAIN,
//	                        WICKET_DKIM_SELECTOR and WICKET_DKIM_KEY_FILE sign each message
//	WICKET_MAIL_TEMPLATES   a directory of overrides of those emails' templates, and
//	WICKET_MAIL_LANGUAGE    their language when the reader asks for none of the 20 built
//	                        in (docs/DIRECTORY.md, "Email templates and languages")
//	WICKET_AUDIT_LOG        the platform's hash-chained audit log; empty writes audit
//	                        events to the JSON log only
//	WICKET_AUDIT_ROTATE_BYTES  start a new segment of WICKET_AUDIT_LOG once it holds this
//	                        many bytes (at least 4096; default 0, no limit)
//	WICKET_AUDIT_ROTATE_AGE    start a new segment once its first record is this old
//	                        (at least 1m; default 0, no limit). Every process writing
//	                        one audit file must set the same limits
//	WICKET_AUDIT_SHIP_URL   ship WICKET_AUDIT_LOG, in order and in batches, to the append-only
//	                        sink at this http or https URL, through the egress guard; with
//	                        WICKET_AUDIT_SHIP_LOG, WICKET_AUDIT_SHIP_SECRET (or _SECRET_FILE),
//	                        _PREVIOUS_SECRET, _CA_FILE, _PRIVATE_NETWORKS, _SINK and _INTERVAL
//	                        as for authz serve's GRANTD_AUDIT_SHIP_ variables
//	WICKET_TLS_CERT         PEM certificate chain; with WICKET_TLS_KEY both listeners serve
//	WICKET_TLS_KEY          TLS 1.2+ and pick up renewed files without a restart
//	WICKET_TLS_CLIENT_CA    PEM CAs; when set, clients must present a certificate one signed
//	WICKET_DRAIN_DELAY      after SIGTERM, how long the admin /readyz answers 503 while
//	                        requests are still accepted (default 0s)
//	WICKET_DRAIN_TIMEOUT    how long in-flight requests may then finish (default 20s)
//	WICKET_REPLICATION_KEYS comma-separated keys of at least 16 characters: with WICKET_DATA_DIR
//	                        the gateway is a leader and serves its sessions to followers presenting
//	                        one at /v1/replication; a follower presents the first
//	WICKET_FOLLOW           the public base URL of a leader: the gateway is its follower, answers
//	                        forward-auth from a copy of the leader's sessions, sends its lookups'
//	                        touches to the leader and redirects sign-in, logout and the other
//	                        writes there; it needs WICKET_REPLICATION_KEYS, the leader's
//	                        WICKET_COOKIE_KEYS and WICKET_SIGNING_KEYS, and no session file
//	                        or keys file; with WICKET_DATA_DIR it keeps its copy on disk,
//	                        which "authz gateway promote" can promote; with the leader's
//	                        tenancy section it serves every tenant and organization
//	WICKET_FOLLOW_MAX_LAG   on a follower, how far behind its leader it may be before the admin
//	                        /readyz answers 503 (default 0s: no limit; otherwise at least 2s)
//
// WICKET_ADMIN_TOKEN, WICKET_COOKIE_KEYS, WICKET_REPLICATION_KEYS and
// WICKET_SMTP_PASSWORD can instead be read from the file named by
// WICKET_ADMIN_TOKEN_FILE, WICKET_COOKIE_KEYS_FILE,
// WICKET_REPLICATION_KEYS_FILE or WICKET_SMTP_PASSWORD_FILE, which must pass
// pcfg.CheckSecretMode; setting a secret and its _FILE variable both is an
// error.
//
// The configuration is reloaded on SIGHUP or POST /admin/reload.
//
// With -config file (or AUTHZ_CONFIG), the gateway starts from the gateway
// section of the platform configuration file instead, with the serve and
// mcp sections skipped, and the WICKET_ variables are ignored. The file and
// the secret files it names are watched: cookie_keys and log_level apply
// at once, providers, apps and the other wicket members are rebuilt within
// seconds, and an invalid change is refused with the running configuration
// kept.
package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/server"
	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Summary is the one-line description shown in "authz help".
const Summary = "run the single sign-on gateway (formerly wicket), check its configuration and make keys"

// LegacyName is the command name wicket deployments call the gateway by.
// A binary invoked under that name runs Wicket.
const LegacyName = "wicket"

const usageText = `usage: %[1]s
       %[1]s -config file
       %[1]s check [-online] [-timeout 10s] [config.json]
       %[1]s genkey | gensigningkey
       %[1]s tune-passwords [-target 250ms] [-memory 64] [-threads 1]
       %[1]s promote [-config file] [-leader url]

Runs the single sign-on gateway (formerly wicket) with no arguments. "check"
validates a configuration without starting it, "genkey" prints a new cookie
key and "gensigningkey" a new P-256 signing key in PEM. "tune-passwords"
times argon2id on this machine and prints the passwords.argon2id member
whose hash takes closest to the target. "promote" makes a stopped
follower's copy on disk the leader and fences the old leader; "%[1]s
promote -h" says how. Apps and identity
providers are described in the JSON file named by WICKET_CONFIG; everything
else comes from the environment:

  -config file            start from the gateway section of the platform
                          configuration file instead (default: $AUTHZ_CONFIG);
                          every member can be overridden by its AUTHZ_GATEWAY_
                          variable and the WICKET_ variables are ignored. The
                          file and the secret files it names are watched:
                          cookie_keys and log_level apply at once, providers,
                          apps and the other members of a wicket file within
                          seconds, an invalid change is refused and the running
                          configuration kept, and the listeners, keys files and
                          the rest apply on restart.

  WICKET_CONFIG           JSON configuration file (required)
  WICKET_COOKIE_KEYS      comma-separated 64-hex-character keys; the first seals cookies (required)
  WICKET_ADDR             public listener for forward-auth, login and logout (default ":4180")
  WICKET_ADMIN_ADDR       admin API and metrics listener (default "127.0.0.1:4181");
                          must be loopback unless WICKET_ADMIN_TOKEN is set
  WICKET_ADMIN_TOKEN      admin API bearer token, at least 16 characters
  WICKET_SESSION_FILE     append-only session log; empty keeps sessions in memory only
  WICKET_DATA_DIR         directory of the disk store holding the tenant registry and every
                          tenant's sessions, instead of WICKET_SESSION_FILE (needed to keep
                          sessions with a tenancy section; empty keeps them in memory)
  WICKET_SIGNING_KEYS     comma-separated PEM files with P-256 keys for upstream tokens
  WICKET_KEYS_FILE        the process's key ring file, instead of the two key lists: cookies
                          are sealed from its "session" ring and upstream tokens signed from
                          its "upstream" ring, created when missing (from WICKET_COOKIE_KEYS
                          and WICKET_SIGNING_KEYS when set), rotated on their own and saved
                          after every rotation; the published JWKS follows the upstream ring
  WICKET_COOKIE_ROTATE_EVERY  how long a cookie key on that ring stays current (default 24h;
                          0s never rotates it)
  WICKET_COOKIE_OVERLAP   how long a retired cookie key keeps opening cookies (default 48h)
  WICKET_SIGNING_ROTATE_EVERY  how long a signing key stays current (default 24h; 0s never)
  WICKET_SIGNING_OVERLAP  how long a retired signing key stays published (default 24h)
  WICKET_CLIENT_ROTATE_EVERY  how long a key of the keys file's client rings, which sign the
                          private_key_jwt assertions of providers and are published at
                          /jwks/client, stays current (default 168h; 0s never)
  WICKET_CLIENT_OVERLAP   how long a retired client key stays published (default 1h)
  WICKET_TRUSTED_PROXIES  CIDRs whose X-Forwarded-For is believed (default loopback)
  WICKET_LOGIN_RATE       login requests per minute per client address (default 30)
  WICKET_LOG_LEVEL        debug, info, warn or error (default info)
  WICKET_MAIL_DIR         directory each email to a directory user (verification and
                          change-of-email links) is written to as an .eml file, for a mail
                          transfer agent to pick up; needs WICKET_MAIL_FROM
  WICKET_MAIL_FROM        the From address of those emails, such as
                          "Example <no-reply@example.com>"
  WICKET_SMTP_ADDR        host:port of a submission server that delivers those emails
                          instead of WICKET_MAIL_DIR, from a queue kept in the store;
                          needs WICKET_MAIL_FROM and a store (data_dir or tenancy)
  WICKET_SMTP_SECURITY    starttls (default: upgrade before anything is sent), tls (from
                          the start, port 465) or none (a relay on loopback only)
  WICKET_SMTP_USERNAME    with WICKET_SMTP_PASSWORD, signs in with AUTH PLAIN over TLS
  WICKET_DKIM_DOMAIN      with WICKET_DKIM_SELECTOR and WICKET_DKIM_KEY_FILE (a PEM RSA
                          or Ed25519 key), signs each queued email with DKIM
  WICKET_MAIL_TEMPLATES   directory of overrides of those emails' templates: <lang>.tmpl
                          for every tenant, <tenant>/<lang>.tmpl for one
  WICKET_MAIL_LANGUAGE    their language when neither the account's locale nor the
                          request's Accept-Language is one of the 20 built in (default en)
  WICKET_AUDIT_LOG        hash-chained audit log file; empty writes audit events to the log only
  WICKET_AUDIT_ROTATE_BYTES  start a new segment of WICKET_AUDIT_LOG once it holds this
                          many bytes (at least 4096; default 0, no limit)
  WICKET_AUDIT_ROTATE_AGE    start a new segment once its first record is this old, such
                          as 24h (at least 1m; default 0, no limit). Every process writing
                          one audit file must set the same limits
  WICKET_AUDIT_SHIP_URL   ship WICKET_AUDIT_LOG in order, in batches, to the append-only sink
                          at this http or https URL (authz-sink, a SIEM collector), through
                          the egress guard; the acknowledged position is kept in
                          WICKET_AUDIT_LOG.shipped.<sink>, so a restart ships on
  WICKET_AUDIT_SHIP_LOG   the name the sink keeps the log under (required with the URL)
  WICKET_AUDIT_SHIP_SECRET  the secret requests to the sink are signed with, at least 32
                          bytes (required with the URL; or _SECRET_FILE)
  WICKET_AUDIT_SHIP_PREVIOUS_SECRET  signs as well while the sink's secret is rotated
  WICKET_AUDIT_SHIP_CA_FILE  PEM CAs the sink's certificate must chain to
  WICKET_AUDIT_SHIP_PRIVATE_NETWORKS  comma-separated private ranges the egress guard lets
                          the shipper reach (it refuses private addresses otherwise)
  WICKET_AUDIT_SHIP_SINK  the sink's name in the position file (default "sink")
  WICKET_AUDIT_SHIP_INTERVAL  how often new records are looked for (default 1s)
  WICKET_TLS_CERT         PEM certificate chain; with WICKET_TLS_KEY both listeners serve
  WICKET_TLS_KEY          TLS 1.2+ and pick up renewed files without a restart
  WICKET_TLS_CLIENT_CA    PEM CAs; when set, clients must present a certificate one signed
  WICKET_DRAIN_DELAY      after SIGTERM, how long the admin /readyz answers 503 while
                          requests are still accepted (default 0s)
  WICKET_DRAIN_TIMEOUT    how long in-flight requests may then finish (default 20s)
  WICKET_REPLICATION_KEYS comma-separated keys of at least 16 characters; with WICKET_DATA_DIR
                          this gateway is a leader that serves its sessions at /v1/replication
                          to followers presenting one; a follower presents the first
  WICKET_FOLLOW           the public base URL of a leader: this gateway is its follower and
                          answers forward-auth from a copy of the leader's sessions, sends the
                          touches of its lookups to the leader and redirects sign-in, logout and
                          every other write there (307; admin writes are refused with 409). It
                          needs WICKET_REPLICATION_KEYS and the leader's WICKET_COOKIE_KEYS and
                          WICKET_SIGNING_KEYS, and takes no WICKET_SESSION_FILE or
                          WICKET_KEYS_FILE. With WICKET_DATA_DIR it keeps its copy on disk, so a
                          restart streams on from it and "%[1]s promote" can make it the
                          leader. With the leader's tenancy section it serves every tenant and
                          organization from the copy
  WICKET_FOLLOW_MAX_LAG   on a follower, how far behind its leader it may be before the admin
                          /readyz answers 503 (default 0s: no limit; otherwise at least 2s)

WICKET_ADMIN_TOKEN, WICKET_COOKIE_KEYS, WICKET_REPLICATION_KEYS and
WICKET_SMTP_PASSWORD can be read from the file named by WICKET_ADMIN_TOKEN_FILE,
WICKET_COOKIE_KEYS_FILE, WICKET_REPLICATION_KEYS_FILE or WICKET_SMTP_PASSWORD_FILE
instead; setting both is an error. Each must be a
regular file other users can neither change nor read (mode 0600, or 0640 for
the service's group); a looser mode stops the start.

Logs are JSON lines on standard output. SIGHUP or POST /admin/reload reloads
the configuration; SIGINT or SIGTERM drains requests and stops. Exit codes:
0 success, 1 a gateway that cannot start or fails, or problems found by
check, 2 a usage error.
`

// Run is the "authz gateway" subcommand. It takes wicket's arguments after
// "gateway" and returns wicket's exit codes, plus 0 for -h.
func Run(ctx context.Context, args []string, getenv func(string) string, _ io.Reader, stdout, stderr io.Writer) int {
	return cli(ctx, "authz gateway", args, getenv, stdout, stderr, nil)
}

// Wicket is the gateway under its old name, for a binary invoked as
// "wicket": the same as Run, with "wicket" in help and error messages.
func Wicket(ctx context.Context, args []string, getenv func(string) string, _ io.Reader, stdout, stderr io.Writer) int {
	return cli(ctx, LegacyName, args, getenv, stdout, stderr, nil)
}

// cli dispatches wicket's subcommands under the program name prog and
// returns the process exit code. hup, when set, replaces the SIGHUP
// subscription (for tests).
func cli(ctx context.Context, prog string, args []string, getenv func(string) string, stdout, stderr io.Writer, hup <-chan os.Signal) int {
	if len(args) == 0 || isConfigFlag(args[0]) {
		path := getenv(ConfigEnv)
		if len(args) > 0 {
			fs := flag.NewFlagSet(prog, flag.ContinueOnError)
			fs.SetOutput(stderr)
			fs.Usage = func() { fmt.Fprintf(stderr, usageText, prog) }
			file := fs.String("config", "", "platform configuration file (default $"+ConfigEnv+")")
			if err := fs.Parse(args); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0
				}
				return 2
			}
			if fs.NArg() > 0 {
				fmt.Fprintf(stderr, "%s: unexpected argument %q; run \"%s -h\" for help\n", prog, fs.Arg(0), prog)
				return 2
			}
			if *file == "" {
				fmt.Fprintf(stderr, "%s: -config needs a file name\n", prog)
				return 2
			}
			path = *file
		}
		if hup == nil {
			c := make(chan os.Signal, 1)
			signal.Notify(c, syscall.SIGHUP)
			defer signal.Stop(c)
			hup = c
		}
		if err := serveFrom(ctx, getenv, path, stdout, hup, nil, nil); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", prog, err)
			return 1
		}
		return 0
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprintf(stderr, usageText, prog)
		return 0
	case "check":
		return checkCmd(ctx, prog, args[1:], getenv, stdout, stderr)
	case "promote":
		return promoteCmd(ctx, prog, args[1:], getenv, stdout, stderr)
	case "tune-passwords":
		return tuneCmd(ctx, prog, args[1:], stdout, stderr)
	}
	if err := subcommand(args[0], stdout); err != nil {
		fmt.Fprintf(stderr, "%s: %v; run \"%s -h\" for help\n", prog, err, prog)
		return 2
	}
	return 0
}

// isConfigFlag reports whether arg is the -config flag, in any of the
// spellings the flag package reads.
func isConfigFlag(arg string) bool {
	name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
	return strings.HasPrefix(arg, "-") && name == "config"
}

func subcommand(name string, out io.Writer) error {
	switch name {
	case "genkey":
		_, err := fmt.Fprintln(out, hex.EncodeToString(seal.RandomKey()))
		return err
	case "gensigningkey":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		return pem.Encode(out, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return fmt.Errorf("unknown command %q (commands: check, genkey, gensigningkey, promote, tune-passwords)", name)
}

type settings struct {
	configPath    string
	addr          string
	adminAddr     string
	adminToken    string
	cookieKeys    [][]byte
	sessionFile   string
	dataDir       string // WICKET_DATA_DIR: the tenant registry and sessions in a disk store
	auditLog      string
	auditRot      audit.Rotation // WICKET_AUDIT_ROTATE_BYTES and _AGE
	auditShip     part.AuditShip // WICKET_AUDIT_SHIP_*
	signingKeys   []string
	keysFile      string      // WICKET_KEYS_FILE: cookies and upstream tokens on its rings
	cookiePol     keys.Policy // WICKET_COOKIE_ROTATE_EVERY and _OVERLAP
	signingPol    keys.Policy // WICKET_SIGNING_ROTATE_EVERY and _OVERLAP
	clientPol     keys.Policy // WICKET_CLIENT_ROTATE_EVERY and _OVERLAP
	trusted       []netip.Prefix
	loginRate     int
	logLevel      slog.Level
	http          httpserver.Options // WICKET_TLS_* and WICKET_DRAIN_*
	follow        string             // WICKET_FOLLOW: the leader's public base URL; set on a follower
	replKeys      []string           // WICKET_REPLICATION_KEYS: the keys followers present; a follower presents the first
	maxLag        time.Duration      // WICKET_FOLLOW_MAX_LAG: how far behind a follower may be before /readyz fails; 0 is no limit
	mailDir       string             // WICKET_MAIL_DIR: the pickup directory of emails to directory users
	mailFrom      string             // WICKET_MAIL_FROM: their From address
	smtp          smtpSettings       // WICKET_SMTP_* and WICKET_DKIM_*: the submission server that delivers them instead
	mailTemplates string             // WICKET_MAIL_TEMPLATES: a directory of overrides of the emails' templates
	mailLanguage  string             // WICKET_MAIL_LANGUAGE: the emails' language when the reader asks for none they have
}

// replicationError is the first replication problem, named by its
// WICKET_ variable.
func replicationError(problems [][2]string) error {
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("WICKET_%s: %s", strings.ToUpper(problems[0][0]), problems[0][1])
}

func loadSettings(getenv func(string) string) (settings, error) {
	s := settings{addr: ":4180", adminAddr: "127.0.0.1:4181", cookiePol: DefaultCookiePolicy, signingPol: DefaultSigningPolicy,
		clientPol: DefaultClientPolicy}
	// Each secret may be read from the file its _FILE variable names.
	getenv, err := pcfg.SecretFileEnv(getenv, "WICKET_ADMIN_TOKEN", "WICKET_COOKIE_KEYS", "WICKET_REPLICATION_KEYS", "WICKET_SMTP_PASSWORD")
	if err != nil {
		return s, err
	}
	if s.configPath = getenv("WICKET_CONFIG"); s.configPath == "" {
		return s, errors.New("WICKET_CONFIG is required")
	}
	if v := getenv("WICKET_ADDR"); v != "" {
		s.addr = v
	}
	if v := getenv("WICKET_ADMIN_ADDR"); v != "" {
		s.adminAddr = v
	}
	s.adminToken = getenv("WICKET_ADMIN_TOKEN")
	if s.adminToken != "" && len(s.adminToken) < 16 {
		return s, errors.New("WICKET_ADMIN_TOKEN must be at least 16 characters")
	}
	if s.adminToken == "" && !isLoopback(s.adminAddr) {
		return s, fmt.Errorf("WICKET_ADMIN_ADDR %q is not a loopback address; set WICKET_ADMIN_TOKEN to expose the admin API", s.adminAddr)
	}
	for _, k := range strings.Split(getenv("WICKET_COOKIE_KEYS"), ",") {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != seal.KeySize {
			return s, errors.New("WICKET_COOKIE_KEYS entries must be 64 hex characters (run: authz gateway genkey)")
		}
		s.cookieKeys = append(s.cookieKeys, b)
	}
	s.keysFile = getenv("WICKET_KEYS_FILE")
	if len(s.cookieKeys) == 0 && s.keysFile == "" {
		return s, errors.New("WICKET_COOKIE_KEYS is required (run: authz gateway genkey)")
	}
	for _, p := range []struct {
		every, overlap string
		pol            *keys.Policy
	}{
		{"WICKET_COOKIE_ROTATE_EVERY", "WICKET_COOKIE_OVERLAP", &s.cookiePol},
		{"WICKET_SIGNING_ROTATE_EVERY", "WICKET_SIGNING_OVERLAP", &s.signingPol},
		{"WICKET_CLIENT_ROTATE_EVERY", "WICKET_CLIENT_OVERLAP", &s.clientPol},
	} {
		for name, d := range map[string]*time.Duration{p.every: &p.pol.RotateEvery, p.overlap: &p.pol.Overlap} {
			if v := getenv(name); v != "" {
				var err error
				if *d, err = time.ParseDuration(v); err != nil || *d < 0 {
					return s, fmt.Errorf(`%s must be a duration such as "24h"`, name)
				}
			}
		}
		if err := p.pol.Check(); err != nil {
			return s, fmt.Errorf("%s, %s: %s", p.every, p.overlap, policyError(err))
		}
	}
	s.sessionFile = getenv("WICKET_SESSION_FILE")
	s.dataDir = getenv("WICKET_DATA_DIR")
	if s.sessionFile != "" && s.dataDir != "" {
		return s, errors.New("set WICKET_DATA_DIR or WICKET_SESSION_FILE, not both: the data directory holds the sessions")
	}
	s.auditLog = getenv("WICKET_AUDIT_LOG")
	if s.auditRot, err = audit.RotationFromEnv(getenv, "WICKET_AUDIT_ROTATE_BYTES", "WICKET_AUDIT_ROTATE_AGE"); err != nil {
		return s, err
	}
	if s.auditRot.Enabled() && s.auditLog == "" {
		return s, errors.New("WICKET_AUDIT_ROTATE_BYTES and WICKET_AUDIT_ROTATE_AGE need WICKET_AUDIT_LOG")
	}
	if s.auditShip, err = part.ShipFromEnv(getenv, "WICKET_", s.auditLog); err != nil {
		return s, err
	}
	for _, f := range strings.Split(getenv("WICKET_SIGNING_KEYS"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			s.signingKeys = append(s.signingKeys, f)
		}
	}
	proxies := getenv("WICKET_TRUSTED_PROXIES")
	if proxies == "" {
		proxies = "127.0.0.0/8,::1/128"
	}
	for _, p := range strings.Split(proxies, ",") {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(p))
		if err != nil {
			return s, fmt.Errorf("WICKET_TRUSTED_PROXIES: %q is not a CIDR", p)
		}
		s.trusted = append(s.trusted, pfx)
	}
	if v := getenv("WICKET_LOGIN_RATE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100_000 {
			return s, errors.New("WICKET_LOGIN_RATE must be 1-100000")
		}
		s.loginRate = n
	}
	if v := getenv("WICKET_LOG_LEVEL"); v != "" {
		if err := s.logLevel.UnmarshalText([]byte(v)); err != nil {
			return s, fmt.Errorf("WICKET_LOG_LEVEL: %v", err)
		}
	}
	if s.http, err = httpserver.FromEnv(getenv, "WICKET_"); err != nil {
		return s, err
	}
	if s.mailDir, s.mailFrom, s.smtp, err = mailFromEnv(getenv); err != nil {
		return s, err
	}
	if s.mailTemplates, s.mailLanguage, err = templatesFromEnv(getenv, s.mailDir != "" || s.smtp.addr != ""); err != nil {
		return s, err
	}
	s.follow = strings.TrimSpace(getenv("WICKET_FOLLOW"))
	s.replKeys = splitList(getenv("WICKET_REPLICATION_KEYS"))
	if v := getenv("WICKET_FOLLOW_MAX_LAG"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return s, fmt.Errorf("WICKET_FOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least %v", replication.MinMaxLag)
		}
		s.maxLag = d
	}
	if err := replicationError(replicationProblems(s.follow, s.replKeys, s.dataDir, s.sessionFile, s.keysFile, len(s.signingKeys), s.maxLag)); err != nil {
		return s, err
	}
	return s, nil
}

// splitList splits a comma-separated list, dropping empty entries.
func splitList(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func loadSigners(files []string) ([]*jose.Signer, error) {
	ks, err := loadECKeys(files)
	if err != nil {
		return nil, err
	}
	out := make([]*jose.Signer, 0, len(ks))
	for i, key := range ks {
		sg, err := jose.NewSigner(key)
		if err != nil {
			return nil, fmt.Errorf("signing key %s: %w", files[i], err)
		}
		out = append(out, sg)
	}
	return out, nil
}

// loadECKeys reads PEM files holding P-256 private keys, as PKCS #8 or
// SEC 1.
func loadECKeys(files []string) ([]*ecdsa.PrivateKey, error) {
	var out []*ecdsa.PrivateKey
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("signing key: %w", err)
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("signing key %s: no PEM block", f)
		}
		var key *ecdsa.PrivateKey
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			key, _ = k.(*ecdsa.PrivateKey)
		} else if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			key = k
		}
		if key == nil {
			return nil, fmt.Errorf("signing key %s: not an ECDSA private key", f)
		}
		if key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("signing key %s: jose: signer needs a P-256 private key", f)
		}
		out = append(out, key)
	}
	return out, nil
}

// run serves until ctx ends. ready, when set, receives the public and admin
// addresses once both listeners are bound.
func run(ctx context.Context, getenv func(string) string, logOut io.Writer, hup <-chan os.Signal, ready func(public, admin string)) error {
	return serveFrom(ctx, getenv, "", logOut, hup, ready, nil)
}

// serve is run with the clock the sessions and handlers read; nil is the
// wall clock. Only the golden replay sets it, so the times in its tokens and
// cookies are fixed offsets and the transcripts compare byte for byte.
func serve(ctx context.Context, getenv func(string) string, logOut io.Writer, hup <-chan os.Signal, ready func(public, admin string), now func() time.Time) error {
	return serveFrom(ctx, getenv, "", logOut, hup, ready, now)
}

// serveFrom serves until ctx ends, configured by the gateway section of
// the platform configuration file at path, or by the WICKET_ variables and
// the wicket file they name when path is empty.
func serveFrom(ctx context.Context, getenv func(string) string, path string, logOut io.Writer, hup <-chan os.Signal,
	ready func(public, admin string), now func() time.Time) error {
	return serveIn(ctx, part.Host{}, getenv, path, logOut, hup, ready, now)
}

// Part runs authz gateway as one part of a process that runs several
// subcommands ("authz run"): its listeners join the host's group, its
// metrics go to the host's registry and its log lines say "gateway". It is
// configured as Run is, by the gateway section of the file at path, or by
// the WICKET_ variables when path is empty; hup reloads it as SIGHUP does.
func Part(ctx context.Context, h part.Host, getenv func(string) string, path string, logOut io.Writer, hup <-chan os.Signal) error {
	return serveIn(ctx, h, getenv, path, logOut, hup, nil, nil)
}

// serveIn is serveFrom with the process's listeners and registry.
func serveIn(ctx context.Context, h part.Host, getenv func(string) string, path string, logOut io.Writer, hup <-chan os.Signal,
	ready func(public, admin string), now func() time.Time) error {
	var (
		st      settings
		err     error
		watcher *pcfg.Watcher
		rl      *reloader
	)
	level := new(slog.LevelVar)
	if path == "" {
		st, err = loadSettings(getenv)
	} else {
		rl = newReloader(level)
		watcher, st, err = watchFile(path, getenv, rl)
	}
	if err != nil {
		return err
	}
	level.Set(st.logLevel)
	// The platform handler: request lines carry the correlation ID their
	// audit records do, and its tap feeds the secret scan. No subcommand
	// attribute, so every other line stays byte for byte as recorded.
	log := logging.NewLogger(logOut, logging.Options{Level: level, Subcommand: h.Name})
	if watcher != nil {
		if ignored := wicketVars(getenv); len(ignored) > 0 {
			log.Warn("WICKET_ variables are ignored with a configuration file; use its AUTHZ_GATEWAY_ overrides",
				"config", path, "ignored", ignored)
		}
	}
	clk := now
	if clk == nil {
		clk = time.Now
	}
	var (
		cookies  *seal.Keyring
		upstream *keys.Ring
		fk       *fileKeys
	)
	// Client rings sign the private_key_jwt assertions of providers; they
	// live in the keys file, so without one such providers are refused.
	var clientKeys func(keys.Alg) (*keys.Ring, error)
	if st.keysFile != "" {
		if fk, err = openFileKeys(h, st, clk, log); err != nil {
			return err
		}
		cookies, upstream, clientKeys = fk.cookies, fk.upstream, fk.clientRing
	} else {
		if upstream, err = configuredUpstream(st, clk(), log, watcher != nil); err != nil {
			return err
		}
		if cookies, err = seal.New(st.cookieKeys); err != nil {
			return err
		}
	}
	// load reads the wicket configuration again: the file WICKET_CONFIG
	// names, or, with a platform file, the section the watcher holds after
	// looking at the files once more, so SIGHUP and POST /admin/reload pick
	// up a change at once.
	load := func() (*config.Config, error) { return config.Load(st.configPath, getenv) }
	if watcher != nil {
		load = func() (*config.Config, error) {
			if err := rl.poll(watcher); err != nil {
				return nil, err
			}
			return rl.config(watcher, getenv)
		}
	}
	var cfg *config.Config
	if watcher != nil {
		cfg, err = rl.config(watcher, getenv)
	} else {
		cfg, err = config.Load(st.configPath, getenv)
	}
	if err != nil {
		return err
	}
	if st.keysFile != "" {
		for _, w := range keyPolicyWarnings(st.cookiePol, st.signingPol, time.Duration(cfg.Session.AbsoluteTimeout), time.Duration(cfg.UpstreamTokenTTL)) {
			log.Warn("key rotation: "+w, "keys_file", st.keysFile)
		}
	}
	// Sessions are kept in the log of session_file (or memory), or, with
	// data_dir or a tenancy section, per tenant in a storage.MVCC. A
	// follower reads them from a copy of its leader's store.
	var (
		stored   *sessionStorage
		follower *followed
	)
	if st.follow != "" {
		follower, err = startFollower(ctx, st, cfg, getenv, now, log)
		if err == nil {
			stored = follower.stored
		}
	} else {
		stored, err = openSessionStorage(st, cfg, getenv, now, log)
	}
	if err != nil {
		return err
	}
	defer stored.close()
	var repl *replication.Server
	if len(st.replKeys) > 0 && st.follow == "" {
		if repl, err = newReplicationServer(stored.mvcc, stored.fence, st.replKeys, log); err != nil {
			return err
		}
		defer repl.Close()
	}
	if err := stored.openOrgs(cookies, clk); err != nil {
		return err
	}
	if err := stored.openDirectory(follower != nil, clk, cfg.Passwords); err != nil {
		return err
	}
	if err := stored.openEmails(cookies, clk, st.mailDir, st.mailFrom, st.smtp, log); err != nil {
		return err
	}
	if err := stored.useTemplates(st.mailTemplates, st.mailLanguage); err != nil {
		return err
	}
	sessions := stored.sessions
	// A malformed signing key stops the subcommand even without a log of
	// its own to sign: the key is the platform's.
	signing, err := part.AuditSigningFromEnv(getenv)
	if err != nil {
		return err
	}
	var auditLog *audit.Log
	if st.auditLog != "" {
		if auditLog, err = audit.OpenWith(st.auditLog, signing.Options(audit.Options{Now: now, Schemas: audit.Default(),
			Rotation: st.auditRot, SameRotation: true}, log)); err != nil {
			return fmt.Errorf("WICKET_AUDIT_LOG: %w", err)
		}
		defer auditLog.Close()
	}

	reg := h.Registry()
	// Stopped before the log closes and after the listeners have drained.
	stopShip, err := h.ShipAudit(st.auditLog, st.auditShip, log, reg)
	if err != nil {
		return err
	}
	defer stopShip()
	tracer, stopTelemetry, err := h.Telemetry(getenv, reg, log)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	st.http.Tracer = tracer
	first := true
	srv, err := server.New(server.Options{
		Load: func() (*config.Config, error) {
			if first {
				first = false
				return cfg, nil
			}
			next, err := load()
			if err == nil {
				if restart := tenancyChanges(cfg, next); len(restart) > 0 {
					log.Warn("configuration changes apply when authz gateway restarts", "members", restart)
				}
			}
			return next, err
		},
		Tenancy:  stored.tenancy,
		Sessions: sessions, Keys: cookies, Upstream: upstream, ClientKeys: clientKeys, Logger: log, Metrics: reg,
		AdminToken: st.adminToken, TrustedProxies: st.trusted, LoginRate: st.loginRate, Now: now,
		Audit: auditLog, Engine: h.Engine, Directory: stored.directory,
	})
	if err != nil {
		return err
	}
	// The stores of the tenants served are closed before the gateway's
	// own and the MVCC under them.
	defer srv.Close()
	// The mail queue stops before the server closes, and the store after.
	defer stored.runMail(ctx, reg)()
	if stored.tenancy != nil {
		stored.objects.OnChange(srv.TenantChanged)
		if follower != nil && follower.tenants != nil {
			// A follower's tenants change through replicated batches,
			// not through its own writes.
			follower.tenants.notify(srv.TenantChanged)
		}
		rd, _ := stored.tenancy.Resolver.Default()
		log.Info("serving per tenant", "default_tenant", rd.String(), "host_suffix", cfg.Tenancy.HostSuffix,
			"hosts", len(cfg.Tenancy.Hosts), "path_prefix", cfg.Tenancy.PathPrefix, "login_hint_domains", len(cfg.Tenancy.LoginHintDomains))
	}
	if h.Engines == nil {
		for _, a := range cfg.Apps {
			if p, err := a.Policy(); err == nil && p.HasChecks() {
				log.Warn("path rules with a check need the authorization engine in this process; "+
					"run authz run with its serve part, or those requests are refused with 503", "app", a.ID)
			}
		}
	}

	if fk != nil {
		kctx, stopKeys := context.WithCancel(ctx)
		stopped := fk.start(kctx, srv, st.keysFile, log)
		defer func() { stopKeys(); <-stopped }()
		log.Info("cookies and upstream tokens on key rings", "keys_file", st.keysFile,
			"cookie_rotate_every", st.cookiePol.RotateEvery.String(), "cookie_overlap", st.cookiePol.Overlap.String(),
			"signing_rotate_every", st.signingPol.RotateEvery.String(), "signing_overlap", st.signingPol.Overlap.String(),
			"client_rotate_every", st.clientPol.RotateEvery.String(), "client_overlap", st.clientPol.Overlap.String())
	}
	// Sessions at providers with revalidate set are confirmed with their
	// refresh tokens on a schedule, beside the serving loop: on the
	// leader, which writes the sessions. A follower sends its lookups'
	// touches to the leader instead.
	rctx, stopReval := context.WithCancel(ctx)
	revalDone := make(chan struct{})
	if follower == nil {
		go func() { srv.RunRevalidation(rctx, server.RevalidateEvery); close(revalDone) }()
	} else {
		ts := newTouchSender(follower.leader, st.replKeys[0], stored, reg, log)
		go func() { ts.run(rctx, touchEvery); close(revalDone) }()
	}
	defer func() { stopReval(); <-revalDone }()
	// SAML providers with idp_metadata_refresh fetch their signed
	// metadata again on their own schedules.
	mctx, stopMeta := context.WithCancel(ctx)
	metaDone := make(chan struct{})
	go func() { srv.RunMetadataRefresh(mctx, server.MetadataRefreshTick); close(metaDone) }()
	defer func() { stopMeta(); <-metaDone }()
	public, admin := srv.Handler(), srv.AdminHandler()
	publicLimits := httpserver.Limits{WriteTimeout: 45 * time.Second, MaxHeaderBytes: 32 << 10}
	var readyz http.Handler
	var stopped <-chan struct{} // a follower's stream stopping
	switch {
	case follower != nil:
		var rv *tenant.Resolver
		if stored.tenancy != nil {
			rv = stored.tenancy.Resolver
		}
		public, admin = followerPublic(public, follower.leader, rv, reg), followerAdmin(admin, follower.leader)
		follower.run.Follower().Lag().Register(reg, "wicket")
		readyz, stopped = follower.ready(st.maxLag), follower.done()
	case stored.fence != nil:
		// A leader on disk: once a newer epoch fences it, it refuses
		// writes and fails readiness.
		var rv *tenant.Resolver
		if stored.tenancy != nil {
			rv = stored.tenancy.Resolver
		}
		if repl != nil {
			// Replication streams set their own deadline for every
			// write, so the listener's write timeout does not cut them.
			public = leaderHandler(public, repl, stored, reg, log)
		}
		public, admin = fencedPublic(public, stored.fence, rv), fencedAdmin(admin, stored.fence)
		readyz = leaderReady(stored)
	}
	g, err := h.Binder()(st.http,
		httpserver.Spec{Name: "public", Addr: st.addr, Handler: public, Limits: publicLimits},
		httpserver.Spec{Name: "admin", Addr: st.adminAddr, Handler: admin, ReadyPath: "/readyz", Ready: readyz})
	if err != nil {
		return err
	}
	var changed <-chan struct{}
	if watcher != nil {
		rl.start(log, cookies, st)
		wctx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		go func() { _ = watcher.Run(wctx) }()
		changed = rl.changed
		log.Info("configuration loaded", "config", path, "sources", len(watcher.Current().Sources()))
	}
	addrs := g.Addrs()
	attrs := []any{"addr", addrs[0], "admin_addr", addrs[1],
		"persistent_sessions", st.sessionFile != "" || st.dataDir != "", "sessions", sessions.Len()}
	switch {
	case follower != nil:
		attrs = append(attrs, "role", "follower", "leader", follower.leader, "follow_max_lag", st.maxLag.String())
	case repl != nil:
		attrs = append(attrs, "role", "leader", "replication", ReplicationPath, "epoch", stored.fence.Epoch().Epoch)
	}
	log.Info("listening", attrs...)
	if ready != nil {
		ready(addrs[0], addrs[1])
	}
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- g.Serve(sctx) }()
	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-hup:
			if err := srv.Reload(ctx); err != nil {
				log.Error("reload failed; keeping the running configuration", "error", err.Error())
			}
		case <-changed:
			if rl.stale(watcher) {
				if err := srv.Reload(ctx); err != nil {
					log.Error("reload failed; keeping the running configuration", "error", err.Error())
				}
			}
		case <-sweep.C:
			srv.Sweep()
		case <-stopped:
			if ctx.Err() != nil {
				stopped = nil // shutting down: ctx.Done is next
				continue
			}
			// The follower can no longer follow (the leader refused its
			// key, or it is ahead of its leader): it stops rather than
			// answer from a copy that no longer moves.
			log.Error("replication stream stopped; shutting down", "leader", follower.leader, "error", fmt.Sprint(follower.err()))
			stop()
			<-done
			return fmt.Errorf("following %s: %w", follower.leader, follower.err())
		case <-ctx.Done():
			log.Info("shutting down")
			if repl != nil {
				// Open streams would hold the drain.
				repl.Close()
			}
			stop()
			return <-done
		}
	}
}
