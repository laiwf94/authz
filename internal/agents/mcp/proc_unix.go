//go:build unix

package mcp

import (
	"os/exec"
	"syscall"
)

// startGroup puts the command in a process group of its own, so that
// stopping it also stops whatever it started: a server launched through a
// shell or a package runner is usually a child of the command.
func startGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// signalGroup sends the process group sig; term asks it to stop
// (SIGTERM), otherwise it is killed (SIGKILL).
func signalGroup(cmd *exec.Cmd, term bool) {
	if cmd.Process == nil {
		return
	}
	sig := syscall.SIGKILL
	if term {
		sig = syscall.SIGTERM
	}
	if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
		// The group is gone, or the process left it: signal the process.
		_ = cmd.Process.Signal(sig)
	}
}
