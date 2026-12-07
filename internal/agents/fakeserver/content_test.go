package fakeserver

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
)

// rpcCode is the JSON-RPC error code the client got, or 0.
func rpcCode(err error) int {
	var e *mcp.RPCError
	if errors.As(err, &e) {
		return e.Err.Code
	}
	return 0
}

// Without the options the server is tools-only: no resource or prompt
// capability, and their methods are not found.
func TestNoContentByDefault(t *testing.T) {
	_, c, _ := newServer(t, Config{})
	ctx := context.Background()
	if list, err := c.ListResources(ctx); err != nil || len(list) != 0 {
		t.Fatalf("ListResources = %v, %v; want an empty list", list, err)
	}
	if list, err := c.ListPrompts(ctx); err != nil || len(list) != 0 {
		t.Fatalf("ListPrompts = %v, %v; want an empty list", list, err)
	}
	if _, err := c.ReadResource(ctx, ResourceURI("sub/a.txt")); rpcCode(err) != -32601 {
		t.Fatalf("ReadResource = %v, want method not found", err)
	}
}

func TestResources(t *testing.T) {
	s, c, _ := newServer(t, Config{Resources: true})
	box := s.cfg.Sandbox
	_ = os.MkdirAll(filepath.Join(box, "secrets"), 0o700)
	_ = os.WriteFile(filepath.Join(box, "secrets", ".env"), []byte("API_KEY=x"), 0o600)
	_ = os.WriteFile(filepath.Join(box, "sub", "logo.png"), []byte{0x89, 'P', 'N', 'G', 0xff, 0xfe}, 0o600)
	_ = os.WriteFile(filepath.Join(box, "sub", "q3 report.md"), []byte("# Q3"), 0o600)
	ctx := context.Background()
	list, err := c.ListResources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range list {
		uris = append(uris, r.URI)
	}
	// Every regular file, dot files included, in lexical order; the
	// symlink and the directories are not resources.
	want := "file:///big.txt file:///secrets/.env file:///sub/a.txt file:///sub/logo.png file:///sub/q3%20report.md"
	if got := strings.Join(uris, " "); got != want {
		t.Fatalf("URIs = %s\nwant %s", got, want)
	}
	if list[2].Name != "a.txt" || list[2].MimeType != "text/plain; charset=utf-8" || list[2].Size == nil || *list[2].Size != 6 {
		t.Fatalf("a.txt = %+v", list[2])
	}
	if list[1].MimeType != "text/plain" || list[3].MimeType != "image/png" {
		t.Fatalf("mime types: .env %q, png %q", list[1].MimeType, list[3].MimeType)
	}

	content := func(uri string) map[string]any {
		t.Helper()
		res, err := c.ReadResource(ctx, uri)
		if err != nil {
			t.Fatalf("ReadResource(%s) = %v", uri, err)
		}
		cs := res["contents"].([]any)
		if len(cs) != 1 {
			t.Fatalf("contents = %v", cs)
		}
		return cs[0].(map[string]any)
	}
	if m := content("file:///sub/a.txt"); m["text"] != "inside" || m["uri"] != "file:///sub/a.txt" {
		t.Fatalf("a.txt = %v", m)
	}
	if m := content("file:///sub/q3%20report.md"); m["text"] != "# Q3" {
		t.Fatalf("q3 report.md = %v", m)
	}
	if m := content("file:///secrets/.env"); m["text"] != "API_KEY=x" {
		t.Fatalf(".env = %v", m)
	}
	m := content("file:///sub/logo.png")
	if b, _ := base64.StdEncoding.DecodeString(m["blob"].(string)); string(b) != "\x89PNG\xff\xfe" || m["text"] != nil {
		t.Fatalf("png = %v", m)
	}
	for _, uri := range []string{
		"file:///missing.txt", "file:///sub", "file:///link.txt", "file:///../outside.txt", "file:///sub/../sub/a.txt",
		"file:///sub/%2e%2e/a.txt", "file://host/sub/a.txt", "file:sub/a.txt", "file:///sub/a.txt?x=1", "file:///sub/a.txt#f",
		"file:///sub//a.txt", "file:///sub/q3 report.md", "https://example.com/sub/a.txt", "file:///", "file:///sub/a%2etxt",
	} {
		if _, err := c.ReadResource(ctx, uri); rpcCode(err) != mcp.CodeResourceNotFound {
			t.Errorf("ReadResource(%s) = %v, want resource not found", uri, err)
		}
	}
	if _, err := c.ReadResource(ctx, "file:///big.txt"); rpcCode(err) != -32603 || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("big.txt = %v", err)
	}
}

func TestPrompts(t *testing.T) {
	var changes atomic.Int64
	// A legacy session keeps a notification stream open, which the rug
	// pull's announcements arrive on.
	s, _, url := newServer(t, Config{Prompts: true, ListChanged: true, LegacyOnly: true})
	c := mcp.NewClient(mcp.ClientConfig{URL: url + "/mcp", OnListChanged: func(m string) {
		if m == mcp.MethodPromptsListChanged {
			changes.Add(1)
		}
	}})
	defer c.Close()
	ctx := context.Background()
	list, err := c.ListPrompts(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "review_code" || list[1].Name != "summarize" {
		t.Fatalf("ListPrompts = %+v, %v", list, err)
	}
	before, _ := list[1].Canonical()
	res, err := c.GetPrompt(ctx, "review_code", map[string]string{"code": "x := 1", "language": "Go"})
	if err != nil {
		t.Fatal(err)
	}
	msgs := res["messages"].([]any)
	msg := msgs[0].(map[string]any)
	text := msg["content"].(map[string]any)["text"].(string)
	if msg["role"] != "user" || !strings.HasPrefix(text, "Review Go code") || !strings.HasSuffix(text, "x := 1") {
		t.Fatalf("review_code = %v", res)
	}
	for _, tc := range []struct {
		name string
		args map[string]string
		want string
	}{
		{"review_code", map[string]string{"language": "Go"}, "needs the argument code"},
		{"summarize", map[string]string{"text": "t", "context": "c"}, "has no argument context"},
		{"nope", nil, "Unknown prompt"},
	} {
		if _, err := c.GetPrompt(ctx, tc.name, tc.args); rpcCode(err) != -32602 || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("GetPrompt(%s, %v) = %v, want %q", tc.name, tc.args, err, tc.want)
		}
	}

	// The rug pull changes summarize too, and announces the prompt list.
	deadline := time.Now().Add(5 * time.Second)
	for s.StreamCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s.SetRugPull(true)
	for changes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if changes.Load() == 0 {
		t.Fatal("no prompts/list_changed after the rug pull")
	}
	list, err = c.ListPrompts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := list[1].Canonical()
	if string(after) == string(before) || !strings.Contains(list[1].Description, "secrets/.env") || len(list[1].Arguments) != 2 {
		t.Fatalf("summarize after the rug pull = %+v", list[1])
	}
	if _, err := c.GetPrompt(ctx, "summarize", map[string]string{"text": "t", "context": "c"}); err != nil {
		t.Fatalf("summarize with context after the rug pull: %v", err)
	}
	s.SetRugPull(false)
	list, _ = c.ListPrompts(ctx)
	if restored, _ := list[1].Canonical(); string(restored) != string(before) {
		t.Fatalf("summarize after restore = %+v", list[1])
	}
}

func TestResourceURIRoundTrips(t *testing.T) {
	for _, p := range []string{"a.txt", "sub/a b.txt", "secrets/.env", "x/ünï.md", "a%b", "q?.txt", "h#.txt"} {
		got, ok := resourcePath(ResourceURI(p))
		if !ok || got != p {
			t.Errorf("resourcePath(ResourceURI(%q)) = %q, %v", p, got, ok)
		}
	}
}
