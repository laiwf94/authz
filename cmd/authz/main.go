// Command authz is the one binary of the platform. Each part of it is a
// subcommand with its own flags, help text and exit codes:
//
//	authz serve      the authorization API (formerly grantd)
//	authz gateway    the single sign-on gateway (formerly wicket)
//	authz check      validate configuration and schema files without starting anything
//	authz ctl        talk to a running authz serve: schema, relationships and checks
//	authz login      sign in to an OpenID provider and get an access token for CLI use
//	authz mcp        the MCP gateway for AI agents (formerly toolgate)
//	authz audit      verify the platform's audit log across its segments
//	authz verify-release  check a downloaded release's signature and files
//	authz version    print the build's version
//
// authz fakeidp, a test identity provider, and authz mcpfake, a small MCP
// server to try the MCP gateway against, run but are left out of the
// listing. "authz help <command>" prints a subcommand's help.
//
// A binary invoked as "wicket" (a symlink to authz, as in the image) is the
// sign-on gateway under its old name: "wicket check" is "authz gateway
// check", and so on. In the same way "toolgate" is "authz mcp" and
// "mcpfake" is "authz mcpfake".
//
// The dispatcher only picks the subcommand. Everything after its name is
// passed through untouched, so subcommands can nest their own commands
// ("authz ctl schema write file"). The context given to a subcommand is
// cancelled on SIGINT and SIGTERM; SIGHUP is left alone so subcommands that
// reload on it can subscribe to it themselves.
//
// AUTHZ_CPU_PROFILE, when set, names a file the dispatcher writes a CPU
// profile of the whole run to, whatever the subcommand, in pprof's format.
// The profile is complete once the subcommand returns, after a clean stop
// on SIGTERM or SIGINT; a killed process leaves it truncated. It is how
// cmd/authz/default.pgo, the profile every "go build ./cmd/authz" uses for
// profile-guided optimisation, is recorded: bench/cmd/authzpgo runs the
// gateway under load with it set.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"sort"
	"strings"
	"syscall"

	"github.com/laiwf94/authz/cmd/authz/internal/auditcmd"
	"github.com/laiwf94/authz/cmd/authz/internal/checkcmd"
	"github.com/laiwf94/authz/cmd/authz/internal/ctl"
	"github.com/laiwf94/authz/cmd/authz/internal/fakeidp"
	"github.com/laiwf94/authz/cmd/authz/internal/gateway"
	"github.com/laiwf94/authz/cmd/authz/internal/login"
	"github.com/laiwf94/authz/cmd/authz/internal/mcp"
	"github.com/laiwf94/authz/cmd/authz/internal/mcpfake"
	"github.com/laiwf94/authz/cmd/authz/internal/runcmd"
	"github.com/laiwf94/authz/cmd/authz/internal/serve"
	"github.com/laiwf94/authz/cmd/authz/internal/verifyrelease"
)

// runFunc runs one subcommand with the arguments after its name and returns
// the process exit code. Subcommands read nothing from globals, so tests can
// drive them in process.
type runFunc func(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int

type command struct {
	name    string
	summary string
	// hidden commands (test and operator helpers) run but are left out of
	// the help listing.
	hidden bool
	run    runFunc
}

// commands is the registry. A track adds its subcommand with one line here.
var commands = []command{
	{name: "serve", summary: serve.Summary, run: serve.Run},
	{name: "gateway", summary: gateway.Summary, run: gateway.Run},
	{name: "fakeidp", summary: fakeidp.Summary, hidden: true, run: fakeidp.Run},
	{name: "check", summary: checkcmd.Summary, run: checkcmd.Run},
	{name: "run", summary: runcmd.Summary, run: runcmd.Run},
	{name: "ctl", summary: ctl.Summary, run: ctl.Run},
	{name: "login", summary: login.Summary, run: login.Run},
	{name: "mcp", summary: mcp.Summary, run: mcp.Run},
	{name: "audit", summary: auditcmd.Summary, run: auditcmd.Run},
	{name: "mcpfake", summary: mcpfake.Summary, hidden: true, run: mcpfake.Run},
	{name: "verify-release", summary: verifyrelease.Summary, run: verifyrelease.Run},
	{name: "version", summary: "print the version, revision and Go toolchain of this build", run: runVersion},
}

// legacyNames maps the old command names that still work, through a
// symlink to this binary, to the subcommand they now are.
var legacyNames = map[string]runFunc{
	gateway.LegacyName: gateway.Wicket,
	mcp.LegacyName:     mcp.Toolgate,
	mcpfake.LegacyName: mcpfake.Mcpfake,
}

// Exit codes of the dispatcher itself. Subcommands document their own.
const (
	exitOK      = 0
	exitProfile = 1 // AUTHZ_CPU_PROFILE could not be written
	exitUsage   = 2
)

// cpuProfileEnv names the file a CPU profile of the run is written to.
const cpuProfileEnv = "AUTHZ_CPU_PROFILE"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := withCPUProfile(os.Getenv(cpuProfileEnv), os.Stderr, func() int {
		if legacy, ok := legacyNames[filepath.Base(os.Args[0])]; ok {
			return legacy(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
		}
		return dispatch(ctx, commands, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	})
	stop()
	os.Exit(code)
}

// withCPUProfile runs run with the CPU profiler writing to path, or just
// runs it when path is empty. A profile that cannot be started stops the
// run before it begins, so a measurement never silently goes without one;
// one that cannot be finished turns a clean exit into exitProfile.
func withCPUProfile(path string, stderr io.Writer, run func() int) int {
	if path == "" {
		return run()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "authz: %s: %v\n", cpuProfileEnv, err)
		return exitProfile
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		f.Close()
		fmt.Fprintf(stderr, "authz: %s: %v\n", cpuProfileEnv, err)
		return exitProfile
	}
	code := run()
	pprof.StopCPUProfile()
	if err := f.Close(); err != nil {
		fmt.Fprintf(stderr, "authz: %s: %v\n", cpuProfileEnv, err)
		if code == exitOK {
			code = exitProfile
		}
	}
	return code
}

func lookup(cmds []command, name string) (command, bool) {
	for _, c := range cmds {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// dispatch picks the subcommand named by args[0] and runs it with the rest.
func dispatch(ctx context.Context, cmds []command, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr, cmds)
		return exitUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		if len(rest) == 0 {
			usage(stdout, cmds)
			return exitOK
		}
		c, ok := lookup(cmds, rest[0])
		if !ok {
			return unknown(stderr, rest[0])
		}
		// Every subcommand owns a FlagSet, which prints its help for -h.
		return c.run(ctx, []string{"-h"}, getenv, stdin, stdout, stderr)
	case "-version", "--version":
		name = "version"
	}
	c, ok := lookup(cmds, name)
	if !ok {
		return unknown(stderr, name)
	}
	return c.run(ctx, rest, getenv, stdin, stdout, stderr)
}

func unknown(stderr io.Writer, name string) int {
	if strings.HasPrefix(name, "-") {
		fmt.Fprintf(stderr, "authz: flag %s must follow a command; run \"authz help\" for the list\n", name)
	} else {
		fmt.Fprintf(stderr, "authz: unknown command %q; run \"authz help\" for the list\n", name)
	}
	return exitUsage
}

func usage(w io.Writer, cmds []command) {
	shown := make([]command, 0, len(cmds))
	width := 0
	for _, c := range cmds {
		if !c.hidden {
			shown = append(shown, c)
			width = max(width, len(c.name))
		}
	}
	sort.Slice(shown, func(i, j int) bool { return shown[i].name < shown[j].name })
	fmt.Fprint(w, "usage: authz <command> [arguments]\n\nCommands:\n")
	for _, c := range shown {
		fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.summary)
	}
	fmt.Fprint(w, "\nRun \"authz help <command>\" or \"authz <command> -h\" for a command's flags.\n")
}
