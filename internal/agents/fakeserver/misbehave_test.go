package fakeserver

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
)

type lineCounter struct {
	mu    sync.Mutex
	lines int
}

func (c *lineCounter) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.lines += strings.Count(string(p), "\n")
	c.mu.Unlock()
	return len(p), nil
}

func TestParseMisbehaviour(t *testing.T) {
	for _, s := range []string{"", "crash", "hang", "flood"} {
		if m, err := ParseMisbehaviour(s); err != nil || string(m) != s {
			t.Errorf("ParseMisbehaviour(%q) = %q, %v", s, m, err)
		}
	}
	if _, err := ParseMisbehaviour("Crash"); err == nil {
		t.Error("ParseMisbehaviour accepted Crash")
	}
}

// Each misbehaviour starts after MisbehaveAfter operations, counting
// tool calls, resource reads and prompt gets together, and leaves the
// lists alone.
func TestMisbehaviours(t *testing.T) {
	ctx := context.Background()
	ops := []struct {
		name string
		do   func(ctx context.Context, c *mcp.Client) (any, error)
	}{
		{"tools/call", func(ctx context.Context, c *mcp.Client) (any, error) {
			return c.CallTool(ctx, "echo", map[string]any{"text": "hi"}, nil)
		}},
		{"resources/read", func(ctx context.Context, c *mcp.Client) (any, error) {
			return c.ReadResource(ctx, ResourceURI("sub/a.txt"))
		}},
		{"prompts/get", func(ctx context.Context, c *mcp.Client) (any, error) {
			return c.GetPrompt(ctx, "summarize", map[string]string{"text": "t"})
		}},
	}
	served := func(t *testing.T, c *mcp.Client) {
		t.Helper()
		for _, op := range ops {
			if _, err := op.do(ctx, c); err != nil {
				t.Fatalf("%s before misbehaving: %v", op.name, err)
			}
		}
		if _, err := c.ListTools(ctx); err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		if _, err := c.ListResources(ctx); err != nil {
			t.Fatalf("ListResources: %v", err)
		}
	}

	t.Run("crash", func(t *testing.T) {
		var crashes atomic.Int64
		_, c, _ := newServer(t, Config{Resources: true, Prompts: true, Misbehave: Crash, MisbehaveAfter: 3,
			Crash: func() { crashes.Add(1) }})
		served(t, c)
		for i, op := range ops {
			short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			_, err := op.do(short, c)
			cancel()
			if err == nil || crashes.Load() != int64(i+1) {
				t.Fatalf("%s after 3: err %v, crashes %d", op.name, err, crashes.Load())
			}
		}
	})
	t.Run("hang", func(t *testing.T) {
		_, c, _ := newServer(t, Config{Resources: true, Prompts: true, Misbehave: Hang, MisbehaveAfter: 3})
		served(t, c)
		for _, op := range ops {
			short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			// The call must not end before the caller's deadline; timing it
			// from a clock read after the deadline is armed can come up
			// short on a loaded runner (#293).
			deadline, _ := short.Deadline()
			_, err := op.do(short, c)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) || time.Now().Before(deadline) {
				t.Fatalf("%s: %v %v before the deadline, want the deadline", op.name, err, time.Until(deadline))
			}
		}
	})
	t.Run("flood", func(t *testing.T) {
		noise := &lineCounter{}
		_, c, _ := newServer(t, Config{Resources: true, Prompts: true, Misbehave: Flood, MisbehaveAfter: 3, Noise: noise})
		served(t, c)
		for i, op := range ops {
			if _, err := op.do(ctx, c); !errors.Is(err, mcp.ErrResponseTooLarge) {
				t.Fatalf("%s: %v, want a response over the client's limit", op.name, err)
			}
			if noise.lines != (i+1)*FloodLines {
				t.Fatalf("noise after %s = %d lines, want %d", op.name, noise.lines, (i+1)*FloodLines)
			}
		}
		// Unbounded, the flood is a well-formed answer of FloodBytes.
		_, _, url := newServer(t, Config{Misbehave: Flood})
		big := mcp.NewClient(mcp.ClientConfig{URL: url + "/mcp", MaxResponseBytes: 2 * FloodBytes})
		res, err := big.CallTool(ctx, "echo", map[string]any{"text": "hi"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if text, _ := textOf(t, res); len(text) != FloodBytes {
			t.Fatalf("flood = %d bytes, want %d", len(text), FloodBytes)
		}
	})
}
