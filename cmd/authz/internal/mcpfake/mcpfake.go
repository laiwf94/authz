// Package mcpfake implements "authz mcpfake", the small MCP server that was
// the mcpfake command: an upstream for trying authz mcp. See
// internal/agents/fakeserver for its tools.
//
// Configuration comes from the environment, under the mcpfake names or the
// AUTHZ_MCPFAKE_ ones:
//
//	MCPFAKE_ADDR         listen address (default "127.0.0.1:9000")
//	MCPFAKE_SANDBOX      directory read_file may read (required)
//	MCPFAKE_HTTP_ALLOW   comma-separated hosts http_get may fetch (default none)
//	MCPFAKE_TOKEN        bearer token required on /mcp (default none)
//	MCPFAKE_ADMIN_TOKEN  bearer token for POST /admin/rugpull and /admin/restore (default: routes off)
//	MCPFAKE_OPS          "1" also offers the deploy and search tools (default off)
//	MCPFAKE_LIST_CHANGED "1" offers legacy sessions a notification stream and announces tool changes on it (default off)
//	MCPFAKE_LEGACY       "1" serves only the handshake-based protocol versions (default off)
//	MCPFAKE_RESOURCES    "1" serves the sandbox's files as resources (default off)
//	MCPFAKE_PROMPTS      "1" serves the review_code and summarize prompts (default off)
//	MCPFAKE_STDIO        "1" serves one client on standard input and output instead of HTTP (default off)
//	MCPFAKE_MISBEHAVE    crash, hang or flood: how every operation after the first MCPFAKE_MISBEHAVE_AFTER breaks (default none)
//	MCPFAKE_MISBEHAVE_AFTER operations served normally first (default 0)
package mcpfake

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
)

// Summary is the one-line description shown in "authz help mcpfake".
const Summary = "run a small MCP server to put behind authz mcp (a test upstream)"

const usage = `usage: authz mcpfake

Runs a small MCP server over Streamable HTTP, as an upstream for trying
authz mcp. It takes no flags; configuration comes from the environment, under
the mcpfake names or the AUTHZ_MCPFAKE_ ones (both set to different values is
an error):

  MCPFAKE_ADDR         AUTHZ_MCPFAKE_ADDR         listen address (default "127.0.0.1:9000")
  MCPFAKE_SANDBOX      AUTHZ_MCPFAKE_SANDBOX      directory read_file may read (required)
  MCPFAKE_HTTP_ALLOW   AUTHZ_MCPFAKE_HTTP_ALLOW   comma-separated hosts http_get may fetch (default none)
  MCPFAKE_TOKEN        AUTHZ_MCPFAKE_TOKEN        bearer token required on /mcp (default none)
  MCPFAKE_ADMIN_TOKEN  AUTHZ_MCPFAKE_ADMIN_TOKEN  bearer token for POST /admin/rugpull and /admin/restore (default: routes off)
  MCPFAKE_OPS          AUTHZ_MCPFAKE_OPS          "1" also offers the deploy and search tools (default off)
  MCPFAKE_LIST_CHANGED AUTHZ_MCPFAKE_LIST_CHANGED "1" lets legacy sessions open a notification
                                                  stream (GET /mcp) and sends it
                                                  notifications/tools/list_changed on each
                                                  rugpull and restore (default off)
  MCPFAKE_LEGACY       AUTHZ_MCPFAKE_LEGACY       "1" serves only the handshake-based protocol
                                                  versions, as 2025 SDK servers do (default off)
  MCPFAKE_RESOURCES    AUTHZ_MCPFAKE_RESOURCES    "1" serves every file in the sandbox as a
                                                  file:///<path> resource (default off)
  MCPFAKE_PROMPTS      AUTHZ_MCPFAKE_PROMPTS      "1" serves the review_code and summarize prompts;
                                                  the rug pull also changes summarize (default off)
  MCPFAKE_STDIO        AUTHZ_MCPFAKE_STDIO        "1" serves one client over standard input and
                                                  output (newline-delimited JSON-RPC) instead of
                                                  HTTP, and logs to standard error; the address
                                                  and tokens are then refused (default off)
  MCPFAKE_MISBEHAVE    AUTHZ_MCPFAKE_MISBEHAVE    breaks every tools/call, resources/read and
                                                  prompts/get after the first
                                                  MCPFAKE_MISBEHAVE_AFTER: "crash" exits with
                                                  status 3 without answering, "hang" never
                                                  answers, "flood" writes 5,000 lines to
                                                  standard error and answers 16 MiB (default none)
  MCPFAKE_MISBEHAVE_AFTER AUTHZ_MCPFAKE_MISBEHAVE_AFTER
                                                  operations served normally before misbehaving,
                                                  counted per process (default 0)

SIGINT or SIGTERM stops it, and so does the end of standard input with
MCPFAKE_STDIO. Exit codes: 0 after a clean stop, 1 when it cannot start or
fails, 2 for a usage error, 3 for a crash.
`

var envSuffixes = []string{"ADDR", "SANDBOX", "HTTP_ALLOW", "TOKEN", "ADMIN_TOKEN", "OPS", "LIST_CHANGED", "LEGACY",
	"RESOURCES", "PROMPTS", "STDIO", "MISBEHAVE", "MISBEHAVE_AFTER"}

// CrashCode is the exit status of a crash (MCPFAKE_MISBEHAVE=crash).
const CrashCode = 3

// procIO is the process the server runs in.
type procIO struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	exit           func(code int)
}

// Run is the "authz mcpfake" subcommand.
func Run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runAs(ctx, "authz mcpfake", args, getenv, procIO{stdin, stdout, stderr, os.Exit})
}

// LegacyName is the name of the old mcpfake binary. A binary invoked under
// that name (a symlink to authz, as in the image) runs Mcpfake.
const LegacyName = "mcpfake"

// Mcpfake is the fake server under its old name, with "mcpfake" in usage and
// error messages as the mcpfake binary printed them.
func Mcpfake(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runAs(ctx, LegacyName, args, getenv, procIO{stdin, stdout, stderr, os.Exit})
}

func runAs(ctx context.Context, prog string, args []string, getenv func(string) string, p procIO) int {
	stderr := p.stderr
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), strings.Replace(usage, "usage: authz mcpfake", "usage: "+prog, 1)) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q; configuration comes from the environment\n", prog, fs.Arg(0))
		return 2
	}
	env, err := compatEnv(getenv)
	if err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 2
	}
	if err := serve(ctx, env, p, nil); err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return 1
	}
	return 0
}

// compatEnv answers MCPFAKE_<suffix> with AUTHZ_MCPFAKE_<suffix> when that
// is set, and refuses the two set to different values.
func compatEnv(getenv func(string) string) (func(string) string, error) {
	known := make(map[string]string, len(envSuffixes))
	for _, s := range envSuffixes {
		old, cur := getenv("MCPFAKE_"+s), getenv("AUTHZ_MCPFAKE_"+s)
		if old != "" && cur != "" && old != cur {
			return nil, fmt.Errorf("AUTHZ_MCPFAKE_%s and MCPFAKE_%s set to different values; unset one", s, s)
		}
		if cur != "" {
			old = cur
		}
		known["MCPFAKE_"+s] = old
	}
	return func(k string) string {
		if v, ok := known[k]; ok {
			return v
		}
		return getenv(k)
	}, nil
}

// run serves over HTTP, logging to logOut.
func run(ctx context.Context, getenv func(string) string, logOut io.Writer, ready func(addr string)) error {
	return serve(ctx, getenv, procIO{stdout: logOut, stderr: logOut, exit: os.Exit}, ready)
}

func serve(ctx context.Context, getenv func(string) string, p procIO, ready func(addr string)) error {
	addr := getenv("MCPFAKE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9000"
	}
	sandbox := getenv("MCPFAKE_SANDBOX")
	if sandbox == "" {
		return errors.New("MCPFAKE_SANDBOX is required")
	}
	var allow []string
	for _, h := range strings.Split(getenv("MCPFAKE_HTTP_ALLOW"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allow = append(allow, h)
		}
	}
	ops, err := flagEnv(getenv, "MCPFAKE_OPS")
	if err != nil {
		return err
	}
	listChanged, err := flagEnv(getenv, "MCPFAKE_LIST_CHANGED")
	if err != nil {
		return err
	}
	legacy, err := flagEnv(getenv, "MCPFAKE_LEGACY")
	if err != nil {
		return err
	}
	resources, err := flagEnv(getenv, "MCPFAKE_RESOURCES")
	if err != nil {
		return err
	}
	prompts, err := flagEnv(getenv, "MCPFAKE_PROMPTS")
	if err != nil {
		return err
	}
	stdio, err := flagEnv(getenv, "MCPFAKE_STDIO")
	if err != nil {
		return err
	}
	mis, err := fakeserver.ParseMisbehaviour(getenv("MCPFAKE_MISBEHAVE"))
	if err != nil {
		return fmt.Errorf("MCPFAKE_MISBEHAVE: %w", err)
	}
	after := 0
	if v := getenv("MCPFAKE_MISBEHAVE_AFTER"); v != "" {
		if after, err = strconv.Atoi(v); err != nil || after < 0 || after > 1_000_000 {
			return fmt.Errorf("MCPFAKE_MISBEHAVE_AFTER must be a number from 0 to 1000000, not %q", v)
		}
		if mis == "" {
			return errors.New("MCPFAKE_MISBEHAVE_AFTER needs MCPFAKE_MISBEHAVE")
		}
	}
	logOut := p.stdout
	if stdio {
		for _, k := range []string{"MCPFAKE_ADDR", "MCPFAKE_TOKEN", "MCPFAKE_ADMIN_TOKEN", "MCPFAKE_LEGACY"} {
			if getenv(k) != "" {
				return fmt.Errorf("%s does not apply with MCPFAKE_STDIO=1", k)
			}
		}
		logOut = p.stderr // standard output carries the protocol
	}
	log := slog.New(slog.NewJSONHandler(logOut, nil))
	srv, err := fakeserver.New(fakeserver.Config{Sandbox: sandbox, HTTPAllow: allow,
		Token: getenv("MCPFAKE_TOKEN"), AdminToken: getenv("MCPFAKE_ADMIN_TOKEN"), Ops: ops, ListChanged: listChanged, LegacyOnly: legacy,
		Resources: resources, Prompts: prompts, Misbehave: mis, MisbehaveAfter: after,
		Crash: func() { p.exit(CrashCode) }, Noise: p.stderr, Log: log})
	if err != nil {
		return err
	}
	defer srv.Close()
	if stdio {
		if p.stdin == nil {
			return errors.New("MCPFAKE_STDIO=1 needs standard input")
		}
		log.Info("serving on standard input and output", "sandbox", sandbox)
		if err := srv.ServeStdio(ctx, p.stdin, p.stdout); err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	// Shutdown waits for open requests, and a notification stream stays
	// open until it is ended.
	hs.RegisterOnShutdown(srv.CloseStreams)
	log.Info("listening", "addr", ln.Addr().String(), "sandbox", sandbox)
	if ready != nil {
		ready(ln.Addr().String())
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(shutdownCtx)
}

// flagEnv reads a variable that is "1" for on and "0" or unset for off.
func flagEnv(getenv func(string) string, name string) (bool, error) {
	switch v := getenv(name); v {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be 0 or 1, not %q", name, v)
	}
}
