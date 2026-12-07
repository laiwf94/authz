package fakeserver

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// Misbehaviour, for testing what a gateway does with an upstream that
// breaks: with Config.Misbehave set, the server serves Config.MisbehaveAfter
// operations (tools/call, resources/read and prompts/get, counted
// together) normally and then misbehaves on every later one. Listing and
// the handshake keep working, so a client gets as far as a call.
type Misbehaviour string

// The misbehaviours.
const (
	// Crash calls Config.Crash (which ends the process in authz mcpfake)
	// and never answers.
	Crash Misbehaviour = "crash"
	// Hang never answers: the call waits until the client gives up and
	// its context ends.
	Hang Misbehaviour = "hang"
	// Flood writes FloodLines lines to Config.Noise (standard error in
	// authz mcpfake) and answers with a text result of FloodBytes bytes,
	// larger than any limit a gateway should accept.
	Flood Misbehaviour = "flood"
)

// Sizes of a flood.
const (
	FloodBytes = 16 << 20
	FloodLines = 5000
)

// ParseMisbehaviour reads a misbehaviour's name; "" is none.
func ParseMisbehaviour(s string) (Misbehaviour, error) {
	switch m := Misbehaviour(s); m {
	case "", Crash, Hang, Flood:
		return m, nil
	}
	return "", fmt.Errorf("unknown misbehaviour %q: use crash, hang or flood", s)
}

// floodError is returned by misbehave for a flood: the operation answers
// with the flood instead of its result.
type floodError struct{}

func (floodError) Error() string { return "flood" }

// misbehave is called at the start of each operation. It returns nil when
// the operation should be served, floodError{} when it should be answered
// with the flood, and otherwise does not return until ctx ends (Crash and
// Hang), with ctx's error.
func (s *Server) misbehave(ctx context.Context) error {
	if s.cfg.Misbehave == "" || s.ops.Add(1) <= int64(s.cfg.MisbehaveAfter) {
		return nil
	}
	s.cfg.Log.Warn("misbehaving", "mode", string(s.cfg.Misbehave))
	switch s.cfg.Misbehave {
	case Crash:
		if s.cfg.Crash != nil {
			s.cfg.Crash()
		}
	case Flood:
		if s.cfg.Noise != nil {
			line := strings.Repeat("flood ", 15) + "\n"
			for range FloodLines {
				if _, err := io.WriteString(s.cfg.Noise, line); err != nil {
					break
				}
			}
		}
		return floodError{}
	}
	<-ctx.Done()
	return ctx.Err()
}

// floodText is what a flooding operation answers with.
func floodText() string { return strings.Repeat("x", FloodBytes) }
