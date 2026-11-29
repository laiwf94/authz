package fakeserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpsToolsOff(t *testing.T) {
	_, c, _ := newServer(t, Config{})
	ctx := context.Background()
	for _, name := range []string{"deploy", "search"} {
		if _, err := c.CallTool(ctx, name, map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "Unknown tool: "+name) {
			t.Errorf("%s without Ops: %v", name, err)
		}
	}
}

func TestOpsTools(t *testing.T) {
	s, c, _ := newServer(t, Config{Ops: true})
	box := s.cfg.Sandbox
	write := func(p, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(box, p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(box, p), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("notes/b.md", "first line\nRotate the KEYS\nlast\n")
	write("notes/a.md", "rotate weekly\n")
	write(".hidden/c.md", "rotate me\n")
	write("secrets/.env", "ROTATE=1\n")
	ctx := context.Background()
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 6 || tools[4].Name != "deploy" || tools[5].Name != "search" {
		t.Fatalf("%v %+v", err, tools)
	}
	for _, tl := range tools[4:] {
		var schema map[string]any
		if err := json.Unmarshal(tl.InputSchema, &schema); err != nil || schema["additionalProperties"] != false {
			t.Errorf("%s schema %s: %v", tl.Name, tl.InputSchema, err)
		}
	}

	res, err := c.CallTool(ctx, "deploy", map[string]any{"service": "web", "env": "staging"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if txt, isErr := textOf(t, res); isErr || txt != "deployed web to staging" {
		t.Errorf("deploy: %q %v", txt, isErr)
	}
	if sc, _ := res["structuredContent"].(map[string]any); sc["status"] != "deployed" || sc["env"] != "staging" || sc["service"] != "web" {
		t.Errorf("deploy structured: %v", res["structuredContent"])
	}
	for _, args := range []map[string]any{
		{"service": "web", "env": "dev"}, {"service": "Web", "env": "prod"}, {"env": "prod"}, {"service": 3, "env": "prod"},
	} {
		res, err := c.CallTool(ctx, "deploy", args, nil)
		if err != nil {
			t.Fatal(err)
		}
		if txt, isErr := textOf(t, res); !isErr || !strings.Contains(txt, "service must be") {
			t.Errorf("deploy %v: %q %v", args, txt, isErr)
		}
	}

	res, err = c.CallTool(ctx, "search", map[string]any{"query": "ROTATE"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Lexical order, case-insensitive, dot names skipped, big.txt (over
	// the file limit) and link.txt (a symlink out of the sandbox) skipped.
	if txt, isErr := textOf(t, res); isErr || txt != "notes/a.md:1: rotate weekly\nnotes/b.md:2: Rotate the KEYS\n" {
		t.Errorf("search: %q %v", txt, isErr)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	ms, _ := sc["matches"].([]any)
	if len(ms) != 2 || sc["truncated"] != false {
		t.Fatalf("search structured: %v", sc)
	}
	if m := ms[1].(map[string]any); m["path"] != "notes/b.md" || fmt.Sprint(m["line"]) != "2" || m["text"] != "Rotate the KEYS" {
		t.Errorf("match: %v", m)
	}

	res, err = c.CallTool(ctx, "search", map[string]any{"query": "nothing like this"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if txt, _ := textOf(t, res); txt != "no matches\n" {
		t.Errorf("no matches: %q", txt)
	}
	if ms := res["structuredContent"].(map[string]any)["matches"].([]any); len(ms) != 0 {
		t.Errorf("no matches structured: %v", ms)
	}
	for _, q := range []any{"", strings.Repeat("a", MaxQueryChars+1), "two\nlines", 7} {
		res, err := c.CallTool(ctx, "search", map[string]any{"query": q}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if txt, isErr := textOf(t, res); !isErr || !strings.Contains(txt, "query must be") {
			t.Errorf("search %q: %q %v", q, txt, isErr)
		}
	}
}

func TestSearchCaps(t *testing.T) {
	s, c, _ := newServer(t, Config{Ops: true})
	var b strings.Builder
	for i := 0; i < MaxSearchMatches+5; i++ {
		fmt.Fprintf(&b, "hit %d\n", i)
	}
	if err := os.WriteFile(filepath.Join(s.cfg.Sandbox, "many.txt"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res, err := c.CallTool(ctx, "search", map[string]any{"query": "hit"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sc := res["structuredContent"].(map[string]any)
	if ms := sc["matches"].([]any); len(ms) != MaxSearchMatches || sc["truncated"] != true {
		t.Errorf("matches cap: %d %v", len(ms), sc["truncated"])
	}

	dir := filepath.Join(s.cfg.Sandbox, "files")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= MaxSearchFiles; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err = c.CallTool(ctx, "search", map[string]any{"query": "absent"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sc := res["structuredContent"].(map[string]any); sc["truncated"] != true {
		t.Errorf("files cap: %v", sc)
	}
}
