// Package mcp implements "authz mcp", the MCP gateway that was the toolgate
// command. Its subcommands, flags, exit codes, config and policy files and
// audit format are toolgate's, unchanged:
//
//	authz mcp [serve]                          run the gateway (configured from the environment)
//	authz mcp serve -config FILE               run the gateway from the mcp section of the platform file
//	authz mcp audit verify [-head HASH] FILE   check an audit log's hash chain
//	authz mcp audit args [-count] [-read-only] ARGUMENTS FILE
//	                                           list the records whose argument digest is of ARGUMENTS
//	                                           under the audit key or a key it replaced
//	authz mcp policy test [-v] POLICY CASES    check a policy against a file of expected decisions
//	authz mcp policy explain [-json] POLICY CALL  explain how a policy decides the call a file describes
//	authz mcp token new                        print a new static agent key and its SHA-256 for the config
//	authz mcp token hash < key                 print the SHA-256 of a static key read from stdin
//	authz mcp token mint -sub ID [-owner NAME] [-scope "a b"] [-ttl 15m]
//	                                           print a signed token (needs the config and signing keys)
//	authz mcp promote [-config FILE] [-leader URL]  promote a stopped follower's copy on disk (promote.go)
//
// "authz mcp serve -config file" (or AUTHZ_CONFIG=file) starts the gateway
// from the mcp section of the platform configuration file instead, and
// reloads the agents, signing keys, policy and log level when the file or
// the files it names change (see section.go and reload.go). Without a
// file, the gateway reads its configuration from the environment. Every
// variable has the toolgate name and an AUTHZ_MCP_ name; either may be
// used, and setting both to different values is an error (see env.go):
//
//	TOOLGATE_ADDR             AUTHZ_MCP_ADDR             agent listener (default "127.0.0.1:8080")
//	TOOLGATE_ADMIN_ADDR       AUTHZ_MCP_ADMIN_ADDR       admin listener (default "127.0.0.1:8081")
//	TOOLGATE_ADMIN_TOKEN      AUTHZ_MCP_ADMIN_TOKEN      bearer token for the admin API, at least 32 characters (required)
//	TOOLGATE_ADMIN_PREVIOUS_TOKEN AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN  the admin token before a rotation, still accepted
//	                                                     until TOOLGATE_ADMIN_PREVIOUS_UNTIL
//	TOOLGATE_ADMIN_PREVIOUS_UNTIL AUTHZ_MCP_ADMIN_PREVIOUS_UNTIL  RFC 3339 time the previous admin token stops working
//	TOOLGATE_CONFIG           AUTHZ_MCP_CONFIG           path of the JSON config: agents, upstreams, limits (required)
//	TOOLGATE_POLICY           AUTHZ_MCP_POLICY           path of the JSON policy, reloaded when it changes (required)
//	TOOLGATE_AUDIT_LOG        AUTHZ_MCP_AUDIT_LOG        path of the append-only audit log (required); may be
//	                                                     the file authz serve and authz gateway write
//	                          AUTHZ_MCP_AUDIT_ROTATE_BYTES  start a new segment of the audit log once it holds
//	                                                     this many bytes (at least 4096; default 0, no limit)
//	                          AUTHZ_MCP_AUDIT_ROTATE_AGE    start a new segment once its first record is this old
//	                                                     (at least 1m; default 0, no limit). Every process
//	                                                     writing one audit file must set the same limits
//	                          AUTHZ_MCP_AUDIT_RESULT_SYNC  before_answer (default) fsyncs the record that ends a
//	                                                     tool call before the agent is answered; after_answer
//	                                                     fsyncs it just after
//	                          AUTHZ_MCP_AUDIT_PREALLOCATE  on, off (default) or a step in bytes (65536 to 67108864;
//	                                                     on is 1048576): grow the audit log's active segment ahead
//	                                                     of its records, so a record's fsync commits its data alone
//	                          AUTHZ_MCP_AUDIT_SHIP_URL   ship the audit log, in order and in batches, to the
//	                                                     append-only sink at this http or https URL, through the
//	                                                     egress guard; with AUTHZ_MCP_AUDIT_SHIP_LOG,
//	                                                     AUTHZ_MCP_AUDIT_SHIP_SECRET (or _SECRET_FILE),
//	                                                     _PREVIOUS_SECRET, _CA_FILE, _PRIVATE_NETWORKS, _SINK
//	                                                     and _INTERVAL as for authz serve's GRANTD_AUDIT_SHIP_
//	TOOLGATE_AUDIT_KEY        AUTHZ_MCP_AUDIT_KEY        64 hex characters; keys the argument digests in the audit log (required)
//	TOOLGATE_AUDIT_KEY_ID     AUTHZ_MCP_AUDIT_KEY_ID     the audit key's name, written as args_key beside each args_hmac
//	                                                     (letters, digits, '.', '_', '-'; default none, no args_key)
//	TOOLGATE_AUDIT_PREVIOUS_KEYS AUTHZ_MCP_AUDIT_PREVIOUS_KEYS  id:<64 hex>[,...], the audit keys the audit key
//	                                                     replaced, kept for "audit args"; checked at start
//	TOOLGATE_STATE_DIR        AUTHZ_MCP_STATE_DIR        directory for trusted tool definitions and approvals; empty keeps them in memory only
//	                          AUTHZ_MCP_DATA_DIR         directory of a disk store holding the pins and approvals instead; the
//	                                                     first start moves pins.json and approvals.wal from the state directory
//	                                                     into it (see datadir.go)
//	                          AUTHZ_MCP_REPLICATION_KEYS comma-separated keys of at least 16 characters (or _FILE): with
//	                                                     AUTHZ_MCP_DATA_DIR, serve the disk store to followers presenting one
//	                                                     at /v1/replication on the agent listener
//	                          AUTHZ_MCP_FOLLOW           the agent base URL of such a leader: the gateway is its follower,
//	                                                     serves agents from a copy of its pins and approvals and sends their
//	                                                     writes to it, presenting the first replication key, and counts
//	                                                     rate limits and quotas on it (see follower.go and limits.go);
//	                                                     with AUTHZ_MCP_DATA_DIR it keeps its copy on disk, which
//	                                                     "authz mcp promote" can promote (see promote.go)
//	                          AUTHZ_MCP_FOLLOW_MAX_LAG   on a follower, how far behind its leader it may be before the admin
//	                                                     /readyz answers 503 (default 0s: no limit; otherwise at least 2s)
//	TOOLGATE_SIGNING_KEYS     AUTHZ_MCP_SIGNING_KEYS     kid=<64 hex>[,kid=<64 hex>...] for signed agent tokens; the first signs new tokens
//	TOOLGATE_KEYS_FILE        AUTHZ_MCP_KEYS_FILE        the process's key ring file, instead of the key list: agent tokens are
//	                                                     signed and verified on its HS256 "agent" ring, which rotates on its own;
//	                                                     a ring the file lacks starts from TOOLGATE_SIGNING_KEYS when set
//	TOOLGATE_SIGNING_ROTATE_EVERY AUTHZ_MCP_SIGNING_ROTATE_EVERY  rotation period of the agent ring (default 24h; 0s never)
//	TOOLGATE_SIGNING_OVERLAP  AUTHZ_MCP_SIGNING_OVERLAP  how long its retired keys verify tokens (default 24h)
//	TOOLGATE_ALLOWED_ORIGINS  AUTHZ_MCP_ALLOWED_ORIGINS  comma-separated browser origins allowed to call /mcp (default none)
//	TOOLGATE_POLICY_POLL      AUTHZ_MCP_POLICY_POLL      how often to check the policy file (default "2s"; "0" disables; SIGHUP always reloads)
//	TOOLGATE_LOG_LEVEL        AUTHZ_MCP_LOG_LEVEL        debug, info, warn or error (default info)
//	TOOLGATE_TLS_CERT         AUTHZ_MCP_TLS_CERT         PEM certificate chain; with the key, both listeners serve TLS 1.2+ and pick up renewed files
//	TOOLGATE_TLS_KEY          AUTHZ_MCP_TLS_KEY          PEM private key for TOOLGATE_TLS_CERT
//	TOOLGATE_TLS_CLIENT_CA    AUTHZ_MCP_TLS_CLIENT_CA    PEM CAs; when set, clients must present a certificate one signed
//	TOOLGATE_DRAIN_DELAY      AUTHZ_MCP_DRAIN_DELAY      after SIGTERM, how long the admin /readyz answers 503 while requests are still accepted (default 0s)
//	TOOLGATE_DRAIN_TIMEOUT    AUTHZ_MCP_DRAIN_TIMEOUT    how long in-flight calls may then finish (default 20s)
//
// The secrets, TOOLGATE_ADMIN_TOKEN, TOOLGATE_ADMIN_PREVIOUS_TOKEN,
// TOOLGATE_AUDIT_KEY, TOOLGATE_AUDIT_PREVIOUS_KEYS and
// TOOLGATE_SIGNING_KEYS, can instead be read from a file named by the same
// variable with _FILE added (TOOLGATE_ADMIN_TOKEN_FILE or
// AUTHZ_MCP_ADMIN_TOKEN_FILE, TOOLGATE_ADMIN_PREVIOUS_TOKEN_FILE or
// AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN_FILE, TOOLGATE_AUDIT_KEY_FILE or
// AUTHZ_MCP_AUDIT_KEY_FILE, TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE or
// AUTHZ_MCP_AUDIT_PREVIOUS_KEYS_FILE, TOOLGATE_SIGNING_KEYS_FILE or
// AUTHZ_MCP_SIGNING_KEYS_FILE, and AUTHZ_MCP_REPLICATION_KEYS_FILE), as a
// mounted secret is. The file must be a
// regular file that only its owner can change and that other users cannot
// read (0600 or 0640, see pcfg.CheckSecretMode); setting a secret and its
// _FILE variable both is an error.
//
// Upstream credentials are read from the environment variables the config
// names in credential_env, exactly as named.
//
// Toolgate is the same command under its old name, for a binary invoked as
// "toolgate" (the image links /toolgate to /authz): its usage and error
// messages say "toolgate" where they otherwise say "authz mcp".
package mcp

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/auditcmd"
	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/argmac"
	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/replication"
)

// Summary is the one-line description shown in "authz help".
const Summary = "run the MCP gateway for AI agents, verify its audit log, test policies and issue agent tokens"

const usage = `usage: authz mcp [serve]
       authz mcp serve -config file
       authz mcp audit verify [-head HASH] FILE
       authz mcp audit args [-count] [-read-only] ARGUMENTS FILE
       authz mcp policy test [-v] POLICY CASES
       authz mcp policy explain [-json] POLICY CALL
       authz mcp token new | hash | mint -sub ID [-owner NAME] [-scope "a b"] [-ttl 15m]
       authz mcp promote [-config file] [-leader url]

Runs the MCP gateway (formerly toolgate) with no arguments or "serve".
"promote" makes a stopped follower's copy on disk the leader and fences
the old leader; "authz mcp promote -h" says how.

  -config file  read the mcp section of the platform configuration file
                (default: $AUTHZ_CONFIG); the serve and gateway sections are
                skipped. Every member can be overridden by its AUTHZ_MCP_
                variable, and the TOOLGATE_ variables are ignored. The file,
                the secret files it names, the agents config and the policy
                are watched: changes to the agents, token settings and limits
                in the agents config, signing_keys, the policy and log_level
                apply within seconds, an invalid change is refused and the
                running configuration kept, and the other members apply on
                restart. SIGHUP reads them at once.

Without a file, configuration comes from the environment. Each variable may
be given by its toolgate name or its AUTHZ_MCP_ name; setting both to
different values is an error:

  TOOLGATE_ADDR             AUTHZ_MCP_ADDR             agent listener (default "127.0.0.1:8080")
  TOOLGATE_ADMIN_ADDR       AUTHZ_MCP_ADMIN_ADDR       admin listener (default "127.0.0.1:8081")
  TOOLGATE_ADMIN_TOKEN      AUTHZ_MCP_ADMIN_TOKEN      admin API bearer token, at least 32 characters (required)
  TOOLGATE_ADMIN_PREVIOUS_TOKEN  AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN  during a rotation, the admin token being
                                                       replaced, still accepted until the next variable
  TOOLGATE_ADMIN_PREVIOUS_UNTIL  AUTHZ_MCP_ADMIN_PREVIOUS_UNTIL  RFC 3339 time the previous admin token
                                                       stops working (required with it)
  TOOLGATE_CONFIG           AUTHZ_MCP_CONFIG           JSON config: agents, upstreams, limits (required)
  TOOLGATE_POLICY           AUTHZ_MCP_POLICY           JSON policy, reloaded when it changes (required)
  TOOLGATE_AUDIT_LOG        AUTHZ_MCP_AUDIT_LOG        append-only audit log (required); may be the
                                                       file authz serve and authz gateway write
                            AUTHZ_MCP_AUDIT_ROTATE_BYTES  start a new segment of the audit log once it
                                                       holds this many bytes (at least 4096; default 0)
                            AUTHZ_MCP_AUDIT_ROTATE_AGE    start a new segment once its first record is
                                                       this old, such as 24h (at least 1m; default 0).
                                                       Every process writing one audit file must set
                                                       the same limits
                            AUTHZ_MCP_AUDIT_RESULT_SYNC  before_answer (default) fsyncs the record that
                                                       ends a tool call before the agent is answered;
                                                       after_answer fsyncs it just after
                            AUTHZ_MCP_AUDIT_PREALLOCATE  on, off (default) or a step in bytes (65536 to
                                                       67108864; on is 1048576): grow the audit log's
                                                       active segment ahead of its records, so each
                                                       record's fsync commits its data alone
                            AUTHZ_MCP_AUDIT_SHIP_URL   ship the audit log in order, in batches, to the
                                                       append-only sink at this http or https URL
                                                       (authz-sink, a SIEM collector), through the
                                                       egress guard; the acknowledged position is
                                                       kept in <audit log>.shipped.<sink>
                            AUTHZ_MCP_AUDIT_SHIP_LOG   the name the sink keeps the log under (required
                                                       with the URL)
                            AUTHZ_MCP_AUDIT_SHIP_SECRET  signs requests to the sink, at least 32 bytes
                                                       (required with the URL; or _SECRET_FILE)
                            AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET  signs as well during a rotation
                            AUTHZ_MCP_AUDIT_SHIP_CA_FILE  PEM CAs the sink's certificate must chain to
                            AUTHZ_MCP_AUDIT_SHIP_PRIVATE_NETWORKS  comma-separated private ranges the
                                                       egress guard lets the shipper reach
                            AUTHZ_MCP_AUDIT_SHIP_SINK  the sink's name in the position file (default "sink")
                            AUTHZ_MCP_AUDIT_SHIP_INTERVAL  how often new records are looked for (default 1s)
  TOOLGATE_AUDIT_KEY        AUTHZ_MCP_AUDIT_KEY        64 hex characters keying argument digests (required)
  TOOLGATE_AUDIT_KEY_ID     AUTHZ_MCP_AUDIT_KEY_ID     the audit key's name, written as args_key beside
                                                       every args_hmac (default none: no args_key)
  TOOLGATE_AUDIT_PREVIOUS_KEYS  AUTHZ_MCP_AUDIT_PREVIOUS_KEYS  id:<64 hex>[,...], the audit keys the
                                                       audit key replaced, kept for "audit args"
  TOOLGATE_STATE_DIR        AUTHZ_MCP_STATE_DIR        tool pins and approvals; empty keeps them in memory
                            AUTHZ_MCP_DATA_DIR         disk store holding the pins and approvals instead;
                                                       the first start moves pins.json and approvals.wal
                                                       from the state directory into it and renames them
                                                       with .imported added
                            AUTHZ_MCP_REPLICATION_KEYS comma-separated keys of at least 16 characters:
                                                       with AUTHZ_MCP_DATA_DIR, serve the disk store to
                                                       followers presenting one at /v1/replication on
                                                       the agent listener
                            AUTHZ_MCP_FOLLOW           the agent base URL of such a leader: follow it,
                                                       serving agents from a copy of its pins and
                                                       approvals, sending new pins, approval requests
                                                       and grants used to it, and presenting the first
                                                       replication key; decisions and tool approvals
                                                       are refused on this admin API (409). With
                                                       AUTHZ_MCP_DATA_DIR it keeps its copy on disk, so
                                                       a restart streams on from it and "authz mcp
                                                       promote" can make it the leader
                            AUTHZ_MCP_FOLLOW_MAX_LAG   on a follower, how far behind its leader it may
                                                       be before the admin /readyz answers 503
                                                       (default 0s: no limit; otherwise at least 2s)
  TOOLGATE_SIGNING_KEYS     AUTHZ_MCP_SIGNING_KEYS     kid=<64 hex>[,...] for signed agent tokens
  TOOLGATE_KEYS_FILE        AUTHZ_MCP_KEYS_FILE        the process's key ring file, instead of the key list:
                                                       agent tokens are signed and verified on its "agent"
                                                       ring, created when missing (from the signing keys
                                                       when set), rotated on its own and saved after every
                                                       rotation; "token mint" signs with its current key
  TOOLGATE_SIGNING_ROTATE_EVERY  AUTHZ_MCP_SIGNING_ROTATE_EVERY  how long a signing key on that ring
                                                       stays current (default 24h; 0s never rotates it)
  TOOLGATE_SIGNING_OVERLAP  AUTHZ_MCP_SIGNING_OVERLAP  how long a retired signing key verifies (default 24h)
  TOOLGATE_ALLOWED_ORIGINS  AUTHZ_MCP_ALLOWED_ORIGINS  browser origins allowed to call /mcp (default none)
  TOOLGATE_POLICY_POLL      AUTHZ_MCP_POLICY_POLL      policy file check interval (default "2s"; "0" disables)
  TOOLGATE_LOG_LEVEL        AUTHZ_MCP_LOG_LEVEL        debug, info, warn or error (default info)
  TOOLGATE_TLS_CERT         AUTHZ_MCP_TLS_CERT         PEM certificate chain; with the key, both listeners
                                                       serve TLS 1.2+ and pick up renewed files
  TOOLGATE_TLS_KEY          AUTHZ_MCP_TLS_KEY          PEM private key for the certificate
  TOOLGATE_TLS_CLIENT_CA    AUTHZ_MCP_TLS_CLIENT_CA    PEM CAs; clients must present a certificate one signed
  TOOLGATE_DRAIN_DELAY      AUTHZ_MCP_DRAIN_DELAY      after SIGTERM, how long the admin /readyz answers 503
                                                       while requests are still accepted (default 0s)
  TOOLGATE_DRAIN_TIMEOUT    AUTHZ_MCP_DRAIN_TIMEOUT    how long in-flight calls may then finish (default 20s)

The admin tokens, audit key, signing keys and replication keys can be read
from files instead, named by their variable with _FILE added; setting both
is an error:

  TOOLGATE_ADMIN_TOKEN_FILE  AUTHZ_MCP_ADMIN_TOKEN_FILE
  TOOLGATE_ADMIN_PREVIOUS_TOKEN_FILE  AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN_FILE
  TOOLGATE_AUDIT_KEY_FILE    AUTHZ_MCP_AUDIT_KEY_FILE
  TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE  AUTHZ_MCP_AUDIT_PREVIOUS_KEYS_FILE
  TOOLGATE_SIGNING_KEYS_FILE AUTHZ_MCP_SIGNING_KEYS_FILE
                             AUTHZ_MCP_REPLICATION_KEYS_FILE

Each must be a regular file other users can neither change nor read (mode
0600, or 0640 for the service's group); a looser mode stops the start.

Logs are JSON lines on standard output. SIGHUP reloads the policy; SIGINT or
SIGTERM drains requests and stops. Exit codes: 0 success, 1 failure (a failed
verification or policy case, or a gateway that cannot start), 2 usage or
unreadable input for "audit verify", "policy test" and "policy explain".
"audit verify" checks a rotated log across its segments (FILE.<first record
number> beside FILE). "audit args" prints, as JSON lines, the records whose
args_hmac is of ARGUMENTS (a tool call's arguments as JSON, @PATH, or - for
standard input) under TOOLGATE_AUDIT_KEY or one of
TOOLGATE_AUDIT_PREVIOUS_KEYS, checking the chain as it reads; a record whose
args_key names a key not given is counted, not checked. It exits 0 when a
record matches and 1 when none does. "policy explain" decides the call in CALL, a JSON file
of a subject, a call and optionally its time and check answers, and prints
every rule it reached and what each found (-json: the same object as the
admin API's POST /admin/explain gives for the policy); it exits 0 whatever
the decision.
`

// Run is the "authz mcp" subcommand. It takes toolgate's arguments after
// "mcp" and returns toolgate's exit codes, plus 0 for -h, and 2 for a flag
// before the subcommand or conflicting environment variables.
func Run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runAs(ctx, progName, args, getenv, stdin, stdout, stderr)
}

// LegacyName is the command name toolgate deployments call the gateway by.
// A binary invoked under that name (a symlink to authz, as in the image)
// runs Toolgate.
const LegacyName = "toolgate"

// Toolgate is the gateway under its old name: "toolgate audit verify" is
// "authz mcp audit verify", with "toolgate" in usage and error messages as
// the toolgate binary printed them.
func Toolgate(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runAs(ctx, LegacyName, args, getenv, stdin, stdout, stderr)
}

// progName is the name usage and error messages give the command.
const progName = "authz mcp"

func runAs(ctx context.Context, prog string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(stderr, usageFor(prog))
		return 0
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		fmt.Fprintf(stderr, "%[1]s: flag %[2]s is not defined; flags follow the subcommand (\"%[1]s token mint -sub ID\")\n%[3]s", prog, args[0], usageFor(prog))
		return 2
	}
	if len(args) > 0 && args[0] == "promote" {
		// Before the names are merged: a file replaces the TOOLGATE_
		// variables, as for serve.
		return promoteCmd(ctx, prog, args[1:], getenv, stdout, stderr)
	}
	if len(args) == 0 || args[0] == "serve" {
		path, code, ok := serveArgs(prog, args, getenv, stderr)
		if !ok {
			return code
		}
		if path != "" {
			// The file replaces the TOOLGATE_ variables, so they are not
			// merged with their AUTHZ_MCP_ names: those override the
			// file's members, and a TOOLGATE_ name means nothing here.
			if err := serveFile(ctx, path, getenv, stdout, nil); err != nil {
				fmt.Fprintln(stderr, prog+":", err)
				return 1
			}
			return 0
		}
	}
	env, err := compatEnv(getenv, gatewayEnv)
	if err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	return cliAs(ctx, prog, args, env, stdin, stdout, stderr, nil)
}

// usageFor is the help text with the command called prog.
func usageFor(prog string) string {
	if prog == progName {
		return usage
	}
	return strings.ReplaceAll(usage, progName, prog)
}

func isHelp(a string) bool { return a == "-h" || a == "-help" || a == "--help" || a == "help" }

// cli dispatches subcommands as "authz mcp" and returns the process exit code.
func cli(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer, ready func(gw, admin string)) int {
	return cliAs(ctx, progName, args, getenv, stdin, stdout, stderr, ready)
}

// cliAs is cli with prog as the command's name in messages.
func cliAs(ctx context.Context, prog string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer, ready func(gw, admin string)) int {
	var err error
	switch {
	case len(args) == 0 || args[0] == "serve":
		err = run(ctx, getenv, stdout, ready)
	case args[0] == "audit" && len(args) > 1 && args[1] == "verify":
		return auditVerify(prog, args[2:], stdout, stderr)
	case args[0] == "audit" && len(args) > 1 && args[1] == "args":
		return auditArgs(prog, args[2:], getenv, stdin, stdout, stderr)
	case args[0] == "policy" && len(args) > 1 && args[1] == "test":
		return policyTest(prog, args[2:], stdout, stderr)
	case args[0] == "policy" && len(args) > 1 && args[1] == "explain":
		return policyExplain(prog, args[2:], stdout, stderr)
	case args[0] == "token" && len(args) > 1:
		err = token(prog, args[1], args[2:], getenv, stdin, stdout)
	default:
		err = errors.New("usage: " + prog + " [serve] | audit verify [-head HASH] FILE | policy test [-v] POLICY CASES | token new|hash|mint")
	}
	if err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 1
	}
	return 0
}

type config struct {
	addr, adminAddr string
	adminToken      string
	adminPrevious   string    // TOOLGATE_ADMIN_PREVIOUS_TOKEN
	adminPrevUntil  time.Time // TOOLGATE_ADMIN_PREVIOUS_UNTIL
	configPath      string
	policyPath      string
	auditPath       string
	auditRot        audit.Rotation // AUTHZ_MCP_AUDIT_ROTATE_BYTES and _AGE
	auditShip       part.AuditShip // AUTHZ_MCP_AUDIT_SHIP_*
	deferResult     bool           // AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer
	preallocate     int64          // AUTHZ_MCP_AUDIT_PREALLOCATE: audit.Options.Preallocate
	auditKey        []byte
	auditKeyID      string       // TOOLGATE_AUDIT_KEY_ID
	auditPrevious   []argmac.Key // TOOLGATE_AUDIT_PREVIOUS_KEYS
	stateDir        string
	dataDir         string        // AUTHZ_MCP_DATA_DIR
	replKeys        []string      // AUTHZ_MCP_REPLICATION_KEYS
	follow          string        // AUTHZ_MCP_FOLLOW: the leader's agent base URL; set on a follower
	maxLag          time.Duration // AUTHZ_MCP_FOLLOW_MAX_LAG: how far behind a follower may be before /readyz fails; 0 is no limit
	keys            map[string][]byte
	activeKey       string
	keysFile        string      // TOOLGATE_KEYS_FILE: agent tokens on its agent ring
	signingPol      keys.Policy // TOOLGATE_SIGNING_ROTATE_EVERY and _OVERLAP
	origins         []string
	poll            time.Duration
	logLevel        slog.Level
	http            httpserver.Options // TOOLGATE_TLS_* and TOOLGATE_DRAIN_*
}

// previousAdminToken checks the break-glass token a rotation replaces and
// the time it stops working: both or neither, the token at least 32
// characters and not the current one, the time in RFC 3339. Its errors
// start with the suffix of the member or variable they are about: TOKEN
// or UNTIL.
func previousAdminToken(current, previous, until string) (string, time.Time, error) {
	switch {
	case previous == "" && until == "":
		return "", time.Time{}, nil
	case until == "":
		return "", time.Time{}, errors.New("UNTIL is required with the previous admin token: the time it stops working, in RFC 3339")
	case previous == "":
		return "", time.Time{}, errors.New("UNTIL needs the previous admin token")
	case len(previous) < 32:
		return "", time.Time{}, errors.New("TOKEN must be at least 32 characters")
	case previous == current:
		return "", time.Time{}, errors.New("TOKEN is the admin token; a rotation needs a new one")
	}
	t, err := time.Parse(time.RFC3339, until)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("UNTIL %q is not an RFC 3339 time such as 2027-01-08T00:00:00Z", until)
	}
	return previous, t, nil
}

// auditKeys checks the audit key's id and the previous audit keys, given
// as argmac.ParseKeys reads them, against the audit key. Each error starts
// with the suffix of the variable it is about, KEY_ID or PREVIOUS_KEYS.
func auditKeys(key []byte, id, previous string) ([]argmac.Key, error) {
	if id != "" {
		if err := argmac.CheckID(id); err != nil {
			return nil, fmt.Errorf("KEY_ID: %v", err)
		}
	}
	prev, err := argmac.ParseKeys(previous)
	if err != nil {
		return nil, fmt.Errorf("PREVIOUS_KEYS: %v", err)
	}
	if _, err := argmac.NewRing(argmac.Key{ID: id, Secret: key}, prev); err != nil {
		return nil, fmt.Errorf("PREVIOUS_KEYS: %v", err)
	}
	return prev, nil
}

// auditKeyMember splits an error of auditKeys into the section member it
// is about, audit_key_id or audit_previous_keys, and the rest of its
// message.
func auditKeyMember(err error) (string, string) {
	suffix, msg, _ := strings.Cut(err.Error(), ": ")
	return "audit_" + strings.ToLower(suffix), msg
}

// previousMember splits an error of previousAdminToken into the section
// member it is about, admin_previous_token or admin_previous_until, and
// the rest of its message.
func previousMember(err error) (string, string) {
	suffix, msg, _ := strings.Cut(err.Error(), " ")
	return "admin_previous_" + strings.ToLower(suffix), msg
}

// adminTokens are the break-glass credentials cfg gives the admin API.
func (c config) adminTokens() gateway.AdminTokens {
	return gateway.AdminTokens{Token: c.adminToken, Previous: c.adminPrevious, PreviousUntil: c.adminPrevUntil}
}

func required(getenv func(string) string, name string) (string, error) {
	v := getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s is required%s", name, aliasHint(name))
	}
	return v, nil
}

// kidRe is toolgate's rule for signing key ids.
var kidRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

func parseKeys(v string) (map[string][]byte, string, error) {
	keys := map[string][]byte{}
	active := ""
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kid, hexKey, ok := strings.Cut(part, "=")
		k, err := hex.DecodeString(hexKey)
		if !ok || err != nil || len(k) != 32 {
			return nil, "", errors.New("TOOLGATE_SIGNING_KEYS must be kid=<64 hex characters>, comma-separated")
		}
		if !kidRe.MatchString(kid) {
			return nil, "", fmt.Errorf("TOOLGATE_SIGNING_KEYS key id %q must be 1 to 32 letters, digits, '_' or '-'", kid)
		}
		if _, dup := keys[kid]; dup {
			return nil, "", fmt.Errorf("TOOLGATE_SIGNING_KEYS repeats key id %q", kid)
		}
		keys[kid] = k
		if active == "" {
			active = kid
		}
	}
	return keys, active, nil
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{addr: "127.0.0.1:8080", adminAddr: "127.0.0.1:8081", poll: defaultPolicyPoll, signingPol: DefaultSigningPolicy}
	getenv, err := withSecretFiles(getenv)
	if err != nil {
		return c, err
	}
	if v := getenv("TOOLGATE_ADDR"); v != "" {
		c.addr = v
	}
	if v := getenv("TOOLGATE_ADMIN_ADDR"); v != "" {
		c.adminAddr = v
	}
	if c.adminToken, err = required(getenv, "TOOLGATE_ADMIN_TOKEN"); err != nil {
		return c, err
	}
	if len(c.adminToken) < 32 {
		return c, errors.New("TOOLGATE_ADMIN_TOKEN must be at least 32 characters")
	}
	if c.adminPrevious, c.adminPrevUntil, err = previousAdminToken(c.adminToken, getenv("TOOLGATE_ADMIN_PREVIOUS_TOKEN"),
		getenv("TOOLGATE_ADMIN_PREVIOUS_UNTIL")); err != nil {
		return c, fmt.Errorf("TOOLGATE_ADMIN_PREVIOUS_%s", err)
	}
	if c.configPath, err = required(getenv, "TOOLGATE_CONFIG"); err != nil {
		return c, err
	}
	if c.policyPath, err = required(getenv, "TOOLGATE_POLICY"); err != nil {
		return c, err
	}
	if c.auditPath, err = required(getenv, "TOOLGATE_AUDIT_LOG"); err != nil {
		return c, err
	}
	// New with the platform, so only under the AUTHZ_MCP_ names.
	if c.auditRot, err = audit.RotationFromEnv(getenv, newPrefix+"AUDIT_ROTATE_BYTES", newPrefix+"AUDIT_ROTATE_AGE"); err != nil {
		return c, err
	}
	if c.auditShip, err = part.ShipFromEnv(getenv, newPrefix, c.auditPath); err != nil {
		return c, err
	}
	if c.deferResult, err = parseResultSync(getenv(newPrefix + "AUDIT_RESULT_SYNC")); err != nil {
		return c, fmt.Errorf("%sAUDIT_RESULT_SYNC %v", newPrefix, err)
	}
	if c.preallocate, err = parsePreallocate(getenv(newPrefix + "AUDIT_PREALLOCATE")); err != nil {
		return c, fmt.Errorf("%sAUDIT_PREALLOCATE %v", newPrefix, err)
	}
	ak, err := required(getenv, "TOOLGATE_AUDIT_KEY")
	if err != nil {
		return c, err
	}
	if c.auditKey, err = hex.DecodeString(ak); err != nil || len(c.auditKey) != 32 {
		return c, errors.New("TOOLGATE_AUDIT_KEY must be 64 hex characters")
	}
	c.auditKeyID = getenv("TOOLGATE_AUDIT_KEY_ID")
	if c.auditPrevious, err = auditKeys(c.auditKey, c.auditKeyID, getenv("TOOLGATE_AUDIT_PREVIOUS_KEYS")); err != nil {
		return c, fmt.Errorf("TOOLGATE_AUDIT_%s", err)
	}
	c.stateDir = getenv("TOOLGATE_STATE_DIR")
	// New with the platform, so only under the AUTHZ_MCP_ names.
	c.dataDir, c.replKeys = getenv(newPrefix+"DATA_DIR"), splitList(getenv(newPrefix+"REPLICATION_KEYS"))
	c.follow = strings.TrimSpace(getenv(newPrefix + "FOLLOW"))
	if v := getenv(newPrefix + "FOLLOW_MAX_LAG"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return c, fmt.Errorf("%sFOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least %v", newPrefix, replication.MinMaxLag)
		}
		c.maxLag = d
	}
	if c.dataDir != "" && c.stateDir != "" && filepath.Clean(c.dataDir) == filepath.Clean(c.stateDir) {
		return c, errors.New(newPrefix + "DATA_DIR must not be TOOLGATE_STATE_DIR: the disk store needs a directory of its own")
	}
	if p := replicationProblems(c.follow, c.replKeys, c.dataDir, c.maxLag); len(p) > 0 {
		return c, fmt.Errorf("%s%s: %s", newPrefix, strings.ToUpper(p[0][0]), envNames(p[0][1]))
	}
	if c.keys, c.activeKey, err = parseKeys(getenv("TOOLGATE_SIGNING_KEYS")); err != nil {
		return c, err
	}
	c.keysFile = getenv("TOOLGATE_KEYS_FILE")
	if c.signingPol, err = parsePolicy(getenv("TOOLGATE_SIGNING_ROTATE_EVERY"), getenv("TOOLGATE_SIGNING_OVERLAP"), DefaultSigningPolicy); err != nil {
		return c, fmt.Errorf("TOOLGATE_SIGNING_ROTATE_EVERY, TOOLGATE_SIGNING_OVERLAP: %s", policyError(err))
	}
	for _, o := range strings.Split(getenv("TOOLGATE_ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.origins = append(c.origins, o)
		}
	}
	if v := getenv("TOOLGATE_POLICY_POLL"); v != "" {
		d, err := time.ParseDuration(v)
		if v == "0" {
			d, err = 0, nil
		}
		if err != nil || d < 0 {
			return c, errors.New("TOOLGATE_POLICY_POLL must be a duration such as 2s, or 0")
		}
		c.poll = d
	}
	if v := getenv("TOOLGATE_LOG_LEVEL"); v != "" {
		if err := c.logLevel.UnmarshalText([]byte(v)); err != nil {
			return c, fmt.Errorf("TOOLGATE_LOG_LEVEL: %v", err)
		}
	}
	if c.http, err = httpserver.FromEnv(getenv, legacyPrefix); err != nil {
		return c, err
	}
	return c, nil
}

// memberRe matches the section member names the replication problems
// mention.
var memberRe = regexp.MustCompile(`\b(data_dir|follow_max_lag|follow|replication_keys)\b`)

// envNames spells the members a replication problem mentions as their
// AUTHZ_MCP_ variables.
func envNames(msg string) string {
	return memberRe.ReplaceAllStringFunc(msg, func(m string) string { return newPrefix + strings.ToUpper(m) })
}

func readGatewayConfig(path string, getenv func(string) string) (*gateway.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	src, err := io.ReadAll(io.LimitReader(f, gateway.MaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return gateway.ParseConfig(src, getenv)
}

// run serves from the TOOLGATE_ variables until ctx ends. ready, when set,
// receives the bound addresses.
func run(ctx context.Context, getenv func(string) string, logOut io.Writer, ready func(gw, admin string)) error {
	return runIn(ctx, part.Host{}, getenv, logOut, ready)
}

// Part runs "authz mcp serve" as one part of a process that runs several
// subcommands ("authz run"): its listeners join the host's group, its
// metrics go to the host's registry and its log lines say "mcp". It is
// configured as Run is, by the TOOLGATE_ variables or their AUTHZ_MCP_
// names.
func Part(ctx context.Context, h part.Host, getenv func(string) string, logOut io.Writer) error {
	env, err := compatEnv(getenv, gatewayEnv)
	if err != nil {
		return err
	}
	return runIn(ctx, h, env, logOut, nil)
}

// runIn is run with the process's listeners and registry.
func runIn(ctx context.Context, h part.Host, getenv func(string) string, logOut io.Writer, ready func(gw, admin string)) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	gc, err := readGatewayConfig(cfg.configPath, getenv)
	if err != nil {
		return err
	}
	// The agents and keys must make an authenticator before anything
	// opens, as toolgate checked them.
	if _, err := gc.NewAuthenticator(cfg.keys, cfg.activeKey); err != nil {
		return err
	}
	level := new(slog.LevelVar)
	level.Set(cfg.logLevel)
	return serveGateway(ctx, h, getenv, cfg, gc, level, logOut, ready, nil)
}

// fileMode is a gateway started from the platform configuration file.
type fileMode struct {
	path    string
	watcher *pcfg.Watcher
	rl      *reloader
	getenv  func(string) string
}

// serveFile serves until ctx ends, configured by the mcp section of the
// platform configuration file at path, which is watched for changes.
func serveFile(ctx context.Context, path string, getenv func(string) string, logOut io.Writer, ready func(gw, admin string)) error {
	level := new(slog.LevelVar)
	rl := &reloader{level: level}
	w, s, cfg, err := watchFile(path, getenv, rl)
	if err != nil {
		return err
	}
	level.Set(cfg.logLevel)
	return serveGateway(ctx, part.Host{}, getenv, cfg, s.agents, level, logOut, ready, &fileMode{path: path, watcher: w, rl: rl, getenv: getenv})
}

// serveGateway runs the gateway until ctx ends. fm is nil when it was
// configured from the environment. h is the process the gateway is a part
// of; its zero value is a process of its own.
func serveGateway(ctx context.Context, h part.Host, getenv func(string) string, cfg config, gc *gateway.Config, level *slog.LevelVar,
	logOut io.Writer, ready func(gw, admin string), fm *fileMode) error {
	// The platform handler: request lines carry the correlation ID their
	// audit records do, and its tap feeds the secret scan. No subcommand
	// attribute, so every other line stays byte for byte as recorded.
	log := logging.NewLogger(logOut, logging.Options{Level: level, Subcommand: h.Name})
	if fm != nil {
		if ignored := toolgateVars(fm.getenv); len(ignored) > 0 {
			log.Warn("TOOLGATE_ variables are ignored with a configuration file; use its AUTHZ_MCP_ overrides",
				"config", fm.path, "ignored", ignored)
		}
	}
	if cfg.adminPrevious != "" {
		until := cfg.adminPrevUntil.UTC().Format(time.RFC3339)
		if time.Now().Before(cfg.adminPrevUntil) {
			log.Info("previous admin token accepted until the overlap ends; switch every client to the new token before then",
				"previous_until", until)
		} else {
			log.Warn("the previous admin token's overlap has ended, so it is refused; remove it from the configuration",
				"previous_until", until)
		}
	}
	// Agent tokens are signed and verified on a key ring: the keys file's
	// agent ring, or the signing keys as a configured one.
	ring, fk, err := agentRing(h, cfg, gc, time.Now(), log, fm != nil)
	if err != nil {
		return err
	}
	// Each issuer's JWKS client refreshes its keys until shutdown, and a
	// reload keeps it while its jwks_uri is unchanged.
	jwks := newJWKSPool(ctx, log)
	defer jwks.close()
	var cas map[string][]byte
	var section []gateway.IssuerConfig
	if fm != nil {
		st := pcfg.Get[Settings](fm.watcher.Current(), SectionName)
		cas, section = st.cas, st.Issuers
	}
	pd, err := jwks.authenticator(gc, ring, cas)
	if err != nil {
		return err
	}
	auth := pd.auth
	pol, err := policy.OpenStore(cfg.policyPath, nil)
	if err != nil {
		return err
	}
	// Every record must match its agents schema before it is written, and
	// the file may be the one authz serve and authz gateway write too.
	signing, err := part.AuditSigningFromEnv(getenv)
	if err != nil {
		return err
	}
	// A failed fsync of a deferred result record (audit_result_sync
	// after_answer) breaks the log like any failed fsync; later calls are
	// refused with 503, and this says why.
	auditLog, err := audit.OpenWith(cfg.auditPath, signing.Options(audit.Options{Schemas: audit.Default(),
		Rotation: cfg.auditRot, SameRotation: true, Preallocate: cfg.preallocate, OnSyncError: func(err error) {
			log.Error("audit log fsync failed after calls were answered; calls are refused until a restart", "error", err.Error())
		}}, log))
	if err != nil {
		return err
	}
	defer auditLog.Close()
	pinPath, approvalPath, staticPath := "", "", ""
	if cfg.stateDir != "" {
		// A directory that is not there yet is made, so a mounted volume
		// or a fresh path starts clean; pins.Open would otherwise report
		// the missing directory as a damaged pin log.
		if _, err := os.Stat(cfg.stateDir); errors.Is(err, os.ErrNotExist) {
			if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
				return fmt.Errorf("state directory: %w", err)
			}
		}
		pinPath = filepath.Join(cfg.stateDir, "pins.json")
		approvalPath = filepath.Join(cfg.stateDir, "approvals.wal")
		staticPath = filepath.Join(cfg.stateDir, "static-keys.json")
	} else if cfg.dataDir != "" || cfg.follow != "" {
		// Nothing to warn about: the data directory, or the leader,
		// keeps the pins and approvals, and static keys issued on the
		// admin API are the only state kept in memory.
	} else if fm != nil {
		log.Warn("$.mcp.state_dir not set; trusted tool definitions and approvals are kept in memory and reset on restart")
	} else {
		log.Warn("TOOLGATE_STATE_DIR not set; trusted tool definitions and approvals are kept in memory and reset on restart")
	}
	// With a data directory, the pins and approvals are kept in its disk
	// store, and a leader serves that store to followers.
	var (
		pinStore  *pins.Store
		approvals *approval.Store
		ds        *dataStore
		repl      *replication.Server
		follower  *followed
	)
	switch {
	case cfg.follow != "":
		// A follower's pins and approvals are its leader's, read from a
		// copy of the leader's store; state_dir keeps only the static
		// keys.
		follower, err = startFollower(ctx, cfg.follow, cfg.replKeys[0], cfg.dataDir, gc.ApprovalStoreConfig(time.Now), log)
		if err != nil {
			return err
		}
		defer follower.close()
		pinStore, approvals, approvalPath = follower.pins, follower.approvals, ""
	case cfg.dataDir != "":
		if ds, err = openDataStore(cfg.dataDir, cfg.stateDir, gc.ApprovalStoreConfig(time.Now), log); err != nil {
			return err
		}
		defer ds.close()
		pinStore, approvals, approvalPath = ds.pins, ds.approvals, ""
		if len(cfg.replKeys) > 0 {
			if repl, err = newReplicationServer(ds.m, ds.fence, cfg.replKeys, log); err != nil {
				return err
			}
			defer repl.Close()
		}
	default:
		if pinStore, err = pins.Open(pinPath, nil); err != nil {
			return err
		}
		defer pinStore.Close()
	}
	// Static keys issued, rotated and revoked on the admin API.
	staticKeys, err := keys.OpenStatic(staticPath)
	if err != nil {
		return err
	}
	reg := h.Registry()
	// Stopped after the gateway closes and before the log does.
	stopShip, err := h.ShipAudit(cfg.auditPath, cfg.auditShip, log, reg)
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
	var counters func(gateway.Counters) gateway.Counters // a follower counts limits through its leader
	if follower != nil {
		counters = follower.counters(reg, log)
	}
	gw, err := gateway.New(gateway.Options{Config: gc, Auth: auth, Policy: pol, Audit: auditLog, Pins: pinStore,
		ApprovalLog: approvalPath, Approvals: approvals, StaticKeys: staticKeys, AuditKey: cfg.auditKey, AuditKeyID: cfg.auditKeyID, AllowedOrigins: cfg.origins, Log: log, Metrics: reg,
		Engine: h.Engine, Counters: counters, DeferResultSync: cfg.deferResult})
	if err != nil {
		return err
	}
	defer gw.Close()
	if h.Engines == nil && pol.Current().HasChecks() {
		log.Warn("tool rules with a check need the authorization engine in this process; " +
			"run authz run with its serve part, or calls that depend on them are refused with 503")
	}
	jwks.commit(pd)
	if fk != nil {
		kctx, stopKeys := context.WithCancel(ctx)
		stopped := fk.start(kctx, cfg.keysFile, log)
		defer func() { stopKeys(); <-stopped }()
		log.Info("agent tokens on a key ring", "keys_file", cfg.keysFile, "ring", keys.RingAgent,
			"signing_rotate_every", cfg.signingPol.RotateEvery.String(), "signing_overlap", cfg.signingPol.Overlap.String())
	}

	// Longer than the worst case for one call: a tool-list refresh (120 s)
	// plus an approval wait (60 s), a slot wait (1 s) and the call itself
	// (120 s), at the configuration maximums.
	lim := httpserver.Limits{WriteTimeout: 6 * time.Minute, MaxHeaderBytes: 32 << 10}
	agent, admin := gw.Handler(), gw.AdminHandlerTokens(cfg.adminTokens())
	var stopped <-chan struct{} // a follower's stream stopping
	readyz := gw.ReadyHandler()
	switch {
	case ds != nil:
		// A leader on disk: once a newer epoch fences it, it refuses
		// agents and writes and fails readiness.
		agent = fencedAgent(agent, ds.fence)
		if repl != nil {
			agent = leaderHandler(agent, repl, ds, gw.LocalCounters(), log)
		}
		admin, readyz = fencedAdmin(admin, ds.fence), leaderReady(readyz, ds)
	case follower != nil:
		admin, stopped = followerAdmin(admin, follower.leader), follower.done()
		follower.run.Follower().Lag().Register(reg, "toolgate")
		readyz = follower.ready(readyz, cfg.maxLag)
	}
	g, err := h.Binder()(cfg.http,
		httpserver.Spec{Name: "agent", Addr: cfg.addr, Handler: agent, Limits: lim},
		httpserver.Spec{Name: "admin", Addr: cfg.adminAddr, Handler: admin, Limits: lim,
			ReadyPath: "/readyz", Ready: readyz})
	if err != nil {
		return err
	}
	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	if fm != nil {
		fm.rl.start(log, gw, pol, cfg, gc, ring, jwks, section)
		go func() { _ = fm.watcher.Run(bg) }()
		log.Info("configuration loaded", "config", fm.path, "sources", len(fm.watcher.Current().Sources()))
	}
	addrs := g.Addrs()
	n, head := auditLog.Head()
	attrs := []any{"addr", addrs[0], "admin_addr", addrs[1],
		"policy", pol.Current().Hash, "audit_records", n, "audit_head", head, "upstreams", len(gc.Upstreams), "issuers", len(gc.Issuers)}
	switch {
	case repl != nil:
		attrs = append(attrs, "role", "leader", "replication", ReplicationPath, "epoch", ds.fence.Epoch().Epoch)
	case follower != nil:
		attrs = append(attrs, "role", "follower", "leader", follower.leader, "revision", uint64(follower.revision()),
			"follow_max_lag", cfg.maxLag.String())
	}
	log.Info("listening", attrs...)
	if ready != nil {
		ready(addrs[0], addrs[1])
	}

	if cfg.poll > 0 {
		go pol.Watch(bg, cfg.poll)
	}
	if ds != nil {
		// Calls waiting for an approval on a fenced leader would never
		// be decided here: they answer "pending" at once, and the agent
		// resumes on the new leader.
		go watchFence(bg, ds.fence, func(by uint64) {
			log.Warn("this leader was fenced by a newer epoch promoted elsewhere; refusing agents and writes",
				"epoch", ds.fence.Epoch().Epoch, "fenced_by", by)
			gw.EndWaits()
		})
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-bg.Done():
				return
			case <-hup:
				if fm != nil {
					// The file first: a change to the agents, the keys
					// or the level applies with the policy.
					_ = fm.watcher.Poll()
				}
				pol.Reload()
			}
		}
	}()
	go func() {
		// Notice tool definition changes even when no agent is asking.
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		gw.Refresh(bg)
		for {
			select {
			case <-bg.Done():
				return
			case <-t.C:
				gw.Refresh(bg)
			}
		}
	}()

	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- g.Serve(sctx) }()
	select {
	case err = <-done:
		log.Info("shutting down")
		return err
	case <-stopped:
		if ctx.Err() != nil {
			// The stream runs on ctx, so it stops when ctx ends: that is
			// the shutdown, not a stream that failed (#307).
			break
		}
		// The follower can no longer follow (the leader refused its
		// key, or its copy is ahead of the leader's): it stops rather
		// than serve a copy that no longer moves.
		log.Error("replication stream stopped; shutting down", "leader", follower.leader, "error", fmt.Sprint(follower.err()))
		gw.EndWaits()
		stop()
		<-done
		return fmt.Errorf("following %s: %w", follower.leader, follower.err())
	case <-ctx.Done():
	}
	log.Info("shutting down")
	// Calls waiting for an approval answer "pending" now, so the drain
	// is not held up by a wait the agent can resume on the next gateway.
	gw.EndWaits()
	if repl != nil {
		// Open streams would otherwise hold up the drain until it
		// times out.
		repl.Close()
	}
	stop()
	return <-done
}

func auditVerify(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	head := fs.String("head", "", "expected hash of the last record (from GET /admin/audit/head)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: "+prog+" audit verify [-head HASH] FILE")
		return 2
	}
	return auditcmd.Verify(prog, fs.Arg(0), *head, nil, stdout, stderr)
}

// policyTest runs a case file against a policy. It exits 0 when every case
// passes, 1 when any fails and 2 when either file cannot be read or parsed.
func policyTest(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verbose := fs.Bool("v", false, "also list the cases that pass")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: "+prog+" policy test [-v] POLICY CASES")
		return 2
	}
	src, err := readLimited(fs.Arg(0), policy.MaxBytes)
	if err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	p, err := policy.Parse(src)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", prog, fs.Arg(0), err)
		return 2
	}
	if src, err = readLimited(fs.Arg(1), policy.MaxCaseBytes); err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	cs, err := policy.ParseCases(src)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", prog, fs.Arg(1), err)
		return 2
	}
	rep := policy.RunCases(p, cs)
	rep.WriteText(stdout, *verbose)
	if rep.Failed > 0 {
		return 1
	}
	return 0
}

// policyExplain explains how a policy decides the call a file describes.
// It exits 0 when the call is explained, whatever the decision, and 2 when
// either file cannot be read or parsed.
func policyExplain(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the explanation as JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: "+prog+" policy explain [-json] POLICY CALL")
		return 2
	}
	src, err := readLimited(fs.Arg(0), policy.MaxBytes)
	if err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	p, err := policy.Parse(src)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", prog, fs.Arg(0), err)
		return 2
	}
	if src, err = readLimited(fs.Arg(1), policy.MaxCallBytes); err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	c, err := policy.ParseCall(src)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", prog, fs.Arg(1), err)
		return 2
	}
	_, ex := p.ExplainCall(c)
	if !*asJSON {
		ex.WriteText(stdout)
		return 0
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ex); err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 1
	}
	return 0
}

// readLimited reads a file, refusing one larger than limit bytes.
func readLimited(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	src, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(src) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return src, nil
}

func token(prog, sub string, args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	switch sub {
	case "new":
		t := identity.NewStaticToken()
		h := identity.HashToken(t)
		fmt.Fprintf(stdout, "key:          %s\ntoken_sha256: %s\n", t, hex.EncodeToString(h[:]))
		return nil
	case "hash":
		line, err := bufio.NewReader(io.LimitReader(stdin, identity.MaxTokenBytes+2)).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		t := strings.TrimSpace(line)
		if len(t) < identity.MinStaticBytes {
			return fmt.Errorf("a static key must be at least %d characters", identity.MinStaticBytes)
		}
		h := identity.HashToken(t)
		fmt.Fprintln(stdout, hex.EncodeToString(h[:]))
		return nil
	case "mint":
		fs := flag.NewFlagSet("token mint", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		subject := fs.String("sub", "", "agent id")
		owner := fs.String("owner", "", "owner of the agent")
		scope := fs.String("scope", "", "space-separated scopes")
		ttl := fs.Duration("ttl", 15*time.Minute, "lifetime")
		if err := fs.Parse(args); err != nil {
			return err
		}
		path, err := required(getenv, "TOOLGATE_CONFIG")
		if err != nil {
			return err
		}
		ring, err := mintRing(getenv)
		if err != nil {
			return err
		}
		gc, err := readGatewayConfig(path, nil) // upstream credentials are not needed to mint
		if err != nil {
			return err
		}
		auth, err := gc.NewRingAuthenticator(ring)
		if err != nil {
			return err
		}
		tok, err := auth.Mint(*subject, *owner, strings.Fields(*scope), *ttl)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, tok)
		return nil
	default:
		return errors.New("usage: " + prog + " token new | hash | mint -sub ID [-owner NAME] [-scope \"a b\"] [-ttl 15m]")
	}
}

// mintRing is the ring "token mint" signs with: the agent ring of
// TOOLGATE_KEYS_FILE, read and not written, so the token is signed by the
// key the running gateway signs with; or else the signing keys.
func mintRing(getenv func(string) string) (*keys.Ring, error) {
	if path := getenv("TOOLGATE_KEYS_FILE"); path != "" {
		f, err := keys.OpenFile(path, nil)
		if err != nil {
			return nil, err
		}
		r := f.Set().Ring(keys.RingAgent)
		switch {
		case r == nil:
			return nil, fmt.Errorf("%s has no %s ring yet; authz mcp serve adds it when it starts with this keys file", path, keys.RingAgent)
		case r.Alg() != keys.HS256:
			return nil, fmt.Errorf("%s: ring %s holds %s keys, want %s", path, keys.RingAgent, r.Alg(), keys.HS256)
		}
		return r, nil
	}
	getenv, err := withSecretFiles(getenv)
	if err != nil {
		return nil, err
	}
	ks, active, err := parseKeys(getenv("TOOLGATE_SIGNING_KEYS"))
	if err != nil {
		return nil, err
	}
	if len(ks) == 0 {
		return nil, errors.New("TOOLGATE_SIGNING_KEYS or TOOLGATE_KEYS_FILE is required to mint tokens")
	}
	return configuredRing(config{keys: ks, activeKey: active}, time.Now())
}

// Values of AUTHZ_MCP_AUDIT_RESULT_SYNC ($.mcp.audit_result_sync): when
// the record that ends a tool call is fsynced, relative to the answer.
const (
	ResultSyncBeforeAnswer = "before_answer" // the default
	ResultSyncAfterAnswer  = "after_answer"
)

// parseResultSync reads audit_result_sync: empty or before_answer keeps
// every record durable before the agent is answered; after_answer leaves
// the result record's fsync to the audit log's flusher
// (gateway.Options.DeferResultSync).
func parseResultSync(v string) (deferred bool, err error) {
	switch strings.TrimSpace(v) {
	case "", ResultSyncBeforeAnswer:
		return false, nil
	case ResultSyncAfterAnswer:
		return true, nil
	}
	return false, fmt.Errorf("must be %s or %s, not %q", ResultSyncBeforeAnswer, ResultSyncAfterAnswer, v)
}

// Values of AUTHZ_MCP_AUDIT_PREALLOCATE ($.mcp.audit_preallocate), besides
// a step in bytes: whether the audit log grows its active segment ahead of
// its records (audit.Options.Preallocate), so an append's fsync commits the
// record alone and not the file's new size as well.
const (
	PreallocateOff = "off" // the default
	PreallocateOn  = "on"  // audit.DefaultPreallocate
)

// parsePreallocate reads audit_preallocate: empty, off or 0 leaves the
// file to grow with each record; on preallocates in steps of
// audit.DefaultPreallocate; a number of bytes from audit.MinPreallocate to
// audit.MaxPreallocate chooses the step.
func parsePreallocate(v string) (int64, error) {
	switch v = strings.TrimSpace(v); v {
	case "", PreallocateOff, "0":
		return 0, nil
	case PreallocateOn:
		return audit.DefaultPreallocate, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < audit.MinPreallocate || n > audit.MaxPreallocate {
		return 0, fmt.Errorf("must be %s, %s or a step of %d to %d bytes, not %q",
			PreallocateOff, PreallocateOn, audit.MinPreallocate, audit.MaxPreallocate, v)
	}
	return n, nil
}
