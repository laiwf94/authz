package publish

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// OS runs commands as processes from Dir, their output going to Stdout
// and Stderr. A cancelled command gets SIGTERM, then SIGKILL after ten
// seconds, so a product a command started can stop cleanly.
type OS struct {
	Dir            string
	Stdout, Stderr io.Writer
}

func (o OS) command(ctx context.Context, c Cmd) *exec.Cmd {
	cmd := exec.CommandContext(ctx, c.Args[0], c.Args[1:]...)
	cmd.Dir = o.Dir
	cmd.Env = append(os.Environ(), c.Env...)
	cmd.Stdout, cmd.Stderr = o.Stdout, o.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// Run runs c to the end.
func (o OS) Run(ctx context.Context, c Cmd) (int, error) {
	cmd := o.command(ctx, c)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return status(cmd.Wait())
}

// Start starts c in the background.
func (o OS) Start(ctx context.Context, c Cmd) (Proc, error) {
	cmd := o.command(ctx, c)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return proc{cmd}, nil
}

// Output runs c and returns its standard output; a status other than 0
// is an error.
func (o OS) Output(ctx context.Context, c Cmd) ([]byte, error) {
	cmd := o.command(ctx, c)
	cmd.Stdout = nil
	return cmd.Output()
}

type proc struct{ cmd *exec.Cmd }

func (p proc) Wait() (int, error) { return status(p.cmd.Wait()) }

// status turns Wait's error into an exit status; only a failure to wait
// is an error.
func status(err error) (int, error) {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitCode(); code >= 0 {
			return code, nil
		}
		return 0, err // killed by a signal
	}
	return 0, err
}
