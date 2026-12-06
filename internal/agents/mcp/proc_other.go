//go:build !unix

package mcp

import "os/exec"

func startGroup(*exec.Cmd) {}

// signalGroup kills the process: without process groups there is no
// gentler stop to ask for, and its children are not reached.
func signalGroup(cmd *exec.Cmd, _ bool) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
