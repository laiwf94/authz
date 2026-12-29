package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/password"
)

// Exit codes of tune-passwords.
const (
	tuneOK    = 0
	tuneFail  = 1
	tuneUsage = 2
)

// tuneCmd is "authz gateway tune-passwords": it times argon2id on this
// machine and prints the passwords.argon2id member whose hash takes
// closest to the target (docs/DIRECTORY.md, "Cost of a sign-in").
func tuneCmd(ctx context.Context, prog string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tune-passwords", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.Duration("target", password.DefaultTarget, "time one password hash should take")
	memMiB := fs.Uint("memory", uint(password.DefaultParams.MemoryKiB/1024), "memory budget of one hash, in MiB; less is used only when one pass over it is slower than -target")
	threads := fs.Uint("threads", uint(password.DefaultParams.Threads), "argon2id lanes; one keeps each sign-in on one core, which serves the most sign-ins a second")
	samples := fs.Int("samples", 5, "hashes timed for each candidate, whose median counts")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: %s tune-passwords [-target 250ms] [-memory 64] [-threads 1] [-samples 5]\n", prog)
		fmt.Fprintln(stderr, "Times argon2id on this machine and prints the passwords.argon2id member whose hash takes closest to -target.")
		fmt.Fprintln(stderr, "Run it where the gateway runs, with nothing else busy; it takes a few seconds.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return tuneOK
		}
		return tuneUsage
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return tuneUsage
	}
	if *memMiB > password.MaxMemoryKiB/1024 || *threads > password.MaxThreads {
		fmt.Fprintf(stderr, "%s tune-passwords: -memory must be at most %d and -threads at most %d\n", prog, password.MaxMemoryKiB/1024, password.MaxThreads)
		return tuneUsage
	}
	if *memMiB == 0 || *threads == 0 || *samples == 0 {
		fmt.Fprintf(stderr, "%s tune-passwords: -memory, -threads and -samples must be positive\n", prog)
		return tuneUsage
	}
	o := password.TuneOptions{Target: *target, MemoryKiB: uint32(*memMiB) * 1024, Threads: uint8(*threads), Samples: *samples}
	tu, err := password.Tune(ctx, o)
	if errors.Is(err, password.ErrInvalid) {
		fmt.Fprintf(stderr, "%s tune-passwords: %v\n", prog, err)
		return tuneUsage
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s tune-passwords: %v\n", prog, err)
		return tuneFail
	}
	for _, tr := range tu.Trials {
		fmt.Fprintf(stderr, "%-22s %s\n", tr.Params, tr.Took.Round(100*time.Microsecond))
	}
	fmt.Fprintf(stderr, "argon2id %s takes %s (median of %d) against a target of %s, on %d CPUs (%s/%s)\n",
		tu.Params, tu.Took.Round(100*time.Microsecond), o.Samples, tu.Target, runtime.NumCPU(), runtime.GOOS, runtime.GOARCH)
	if tu.Short() {
		fmt.Fprintf(stderr, "%d passes is the most; raise -memory to get closer to %s\n", password.MaxTime, tu.Target)
	}
	out := struct {
		Passwords struct {
			Argon2id config.Argon2id `json:"argon2id"`
		} `json:"passwords"`
	}{}
	out.Passwords.Argon2id = config.Argon2id{Time: int(tu.Params.Time), MemoryKiB: int(tu.Params.MemoryKiB), Threads: int(tu.Params.Threads)}
	b, _ := json.Marshal(out)
	fmt.Fprintf(stdout, "%s\n", b)
	return tuneOK
}
