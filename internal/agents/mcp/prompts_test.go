package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// promptHandler is testHandler with prompts.
type promptHandler struct {
	testHandler
	getErr  error
	lastArg map[string]string
}

func (h *promptHandler) ListPrompts(_ context.Context, c *Caller) ([]Prompt, error) {
	if c.Principal == "bob-principal" {
		return nil, nil
	}
	return []Prompt{{Name: "review", Arguments: []PromptArgument{{Name: "repo", Required: true}}}}, nil
}

func (h *promptHandler) GetPrompt(_ context.Context, _ *Caller, name string, args map[string]string) (map[string]any, error) {
	h.mu.Lock()
	h.lastArg = args
	err := h.getErr
	h.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if name != "review" {
		return nil, NewError(http.StatusOK, jsonrpc.CodeInvalidParams, "no prompt %s", name)
	}
	return map[string]any{"messages": []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": "review " + args["repo"]}}}}, nil
}

func newPromptHarness(t *testing.T) (*harness, *promptHandler) {
	h := &promptHandler{}
	srv := NewServer(ServerConfig{Info: Implementation{Name: "gw", Version: "1"}, Handler: h})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return &harness{t: t, srv: srv, h: &h.testHandler, ts: ts}, h
}

func getHeaders(name string) map[string]string {
	h := modernHeaders(MethodPromptsGet)
	h[HeaderName] = EncodeHeaderValue(name)
	return h
}

func TestServerPromptsModern(t *testing.T) {
	hs, h := newPromptHarness(t)
	d := hs.do("POST", modernHeaders(MethodDiscover), `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta+`}}`)
	if caps, _ := result(d)["capabilities"].(map[string]any); caps["prompts"] == nil || caps["resources"] != nil {
		t.Fatalf("discover: %s", d.raw)
	}
	r := hs.do("POST", modernHeaders(MethodPromptsList), `{"jsonrpc":"2.0","id":2,"method":"prompts/list","params":{`+meta+`}}`)
	list, _ := result(r)["prompts"].([]any)
	if len(list) != 1 || result(r)["cacheScope"] != "private" || result(r)["resultType"] != "complete" {
		t.Fatalf("list: %s", r.raw)
	}
	r = hs.do("POST", map[string]string{HeaderProtocolVersion: VersionModern, HeaderMethod: MethodPromptsList, "Authorization": "Bearer bob"},
		`{"jsonrpc":"2.0","id":3,"method":"prompts/list","params":{`+meta+`}}`)
	if list, ok := result(r)["prompts"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty list: %s", r.raw)
	}
	r = hs.do("POST", getHeaders("review"), `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"review","arguments":{"repo":"x"},`+meta+`}}`)
	if msgs, _ := result(r)["messages"].([]any); len(msgs) != 1 || fmt.Sprint(h.lastArg) != "map[repo:x]" {
		t.Fatalf("get: %s", r.raw)
	}
	// Without arguments the handler gets none.
	r = hs.do("POST", getHeaders("review"), `{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"review","arguments":null,`+meta+`}}`)
	if r.status != 200 || h.lastArg != nil {
		t.Fatalf("no arguments: %s %v", r.raw, h.lastArg)
	}
	many := map[string]string{}
	for i := range MaxPromptArguments + 1 {
		many[fmt.Sprint("a", i)] = "v"
	}
	manyJSON, _ := json.Marshal(many)
	for _, c := range []struct {
		headers map[string]string
		params  string
		status  int
		code    int
	}{
		{modernHeaders(MethodPromptsList), `"cursor":"x"`, 400, jsonrpc.CodeInvalidParams},
		{modernHeaders(MethodPromptsGet), `"name":"review"`, 400, CodeHeaderMismatch},
		{getHeaders("other"), `"name":"review"`, 400, CodeHeaderMismatch},
		{getHeaders("bad name"), `"name":"bad name"`, 400, jsonrpc.CodeInvalidParams},
		{getHeaders("review"), `"name":"review","arguments":[]`, 400, jsonrpc.CodeInvalidParams},
		{getHeaders("review"), `"name":"review","arguments":{"repo":1}`, 400, jsonrpc.CodeInvalidParams},
		{getHeaders("review"), `"name":"review","arguments":{"repo":"` + strings.Repeat("a", MaxPromptArgumentBytes+1) + `"}`, 400, jsonrpc.CodeInvalidParams},
		{getHeaders("review"), `"name":"review","arguments":` + string(manyJSON), 400, jsonrpc.CodeInvalidParams},
		{getHeaders("nosuch"), `"name":"nosuch"`, 200, jsonrpc.CodeInvalidParams},
	} {
		method := MethodPromptsGet
		if strings.HasPrefix(c.params, `"cursor"`) {
			method = MethodPromptsList
		}
		r := hs.do("POST", c.headers, `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":{`+c.params+`,`+meta+`}}`)
		if r.status != c.status || errCode(r) != c.code {
			t.Errorf("%s: %d %s", c.params[:min(len(c.params), 40)], r.status, r.raw)
		}
	}
	h.getErr = NewError(http.StatusTooManyRequests, CodeRateLimited, "slow down")
	if r := hs.do("POST", getHeaders("review"), `{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"review",`+meta+`}}`); r.status != 429 || errCode(r) != CodeRateLimited {
		t.Fatalf("handler error: %s", r.raw)
	}
}

func TestServerPromptsLegacy(t *testing.T) {
	hs, h := newPromptHarness(t)
	init := hs.do("POST", nil, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`)
	caps, _ := result(init)["capabilities"].(map[string]any)
	if p, _ := caps["prompts"].(map[string]any); p == nil || p["listChanged"] != false {
		t.Fatalf("initialize: %s", init.raw)
	}
	hdr := map[string]string{HeaderSessionID: init.header.Get(HeaderSessionID), HeaderProtocolVersion: Version250618}
	r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`)
	if list, _ := result(r)["prompts"].([]any); len(list) != 1 || result(r)["ttlMs"] != nil {
		t.Fatalf("list: %s", r.raw)
	}
	r = hs.do("POST", hdr, `{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"review","arguments":{"repo":"y"}}}`)
	if msgs, _ := result(r)["messages"].([]any); len(msgs) != 1 || result(r)["resultType"] != nil {
		t.Fatalf("get: %s", r.raw)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/list","params":{"cursor":"x"}}`,
	} {
		if r := hs.do("POST", hdr, body); r.status != 200 || errCode(r) != jsonrpc.CodeInvalidParams {
			t.Fatalf("%s: %d %s", body, r.status, r.raw)
		}
	}
	h.getErr = NewError(http.StatusTooManyRequests, CodeRateLimited, "slow down")
	if r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"review"}}`); r.status != 200 || errCode(r) != CodeRateLimited {
		t.Fatalf("handler error: %s", r.raw)
	}
}

func TestServerWithoutPrompts(t *testing.T) {
	hs := newHarness(t)
	d := hs.do("POST", modernHeaders(MethodDiscover), `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta+`}}`)
	if caps, _ := result(d)["capabilities"].(map[string]any); caps["prompts"] != nil {
		t.Fatalf("discover: %s", d.raw)
	}
	for _, m := range []string{MethodPromptsList, MethodPromptsGet} {
		h := modernHeaders(m)
		h[HeaderName] = "x" // not checked for a method the server lacks
		r := hs.do("POST", h, `{"jsonrpc":"2.0","id":2,"method":"`+m+`","params":{"name":"y",`+meta+`}}`)
		if r.status != 404 || errCode(r) != jsonrpc.CodeMethodNotFound {
			t.Fatalf("%s: %s", m, r.raw)
		}
	}
	sid := legacyInit(t, hs, "alice", Version251125)
	hdr := map[string]string{HeaderSessionID: sid, HeaderProtocolVersion: Version251125}
	if r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"x"}}`); r.status != 200 || errCode(r) != jsonrpc.CodeMethodNotFound {
		t.Fatalf("legacy get: %s", r.raw)
	}
}

func TestClientPrompts(t *testing.T) {
	hs, _ := newPromptHarness(t)
	c := clientFor(hs.ts.URL)
	list, err := c.ListPrompts(context.Background())
	if err != nil || len(list) != 1 || list[0].Name != "review" || !list[0].Arguments[0].Required {
		t.Fatalf("%v %+v", err, list)
	}
	res, err := c.GetPrompt(context.Background(), "review", map[string]string{"repo": "z"})
	if err != nil || fmt.Sprint(res["messages"]) != "[map[content:map[text:review z type:text] role:user]]" {
		t.Fatalf("%v %v", err, res)
	}
	if _, err := c.GetPrompt(context.Background(), "nosuch", nil); err == nil || IsMethodNotFound(err) {
		t.Fatalf("unknown: %v", err)
	}
	plain := newHarness(t)
	if list, err := clientFor(plain.ts.URL).ListPrompts(context.Background()); err != nil || list != nil {
		t.Fatalf("no prompts: %v %v", err, list)
	}
	if _, err := clientFor(plain.ts.URL).GetPrompt(context.Background(), "x", nil); !IsMethodNotFound(err) {
		t.Fatalf("get without prompts: %v", err)
	}
}

// legacyPrompts is a 2025-era server with paginated prompts and the
// prompts/get result a test sets.
type legacyPrompts struct {
	pages  int
	result string
}

func (p *legacyPrompts) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	msg, _, derr := jsonrpc.Decode(body)
	if derr != nil || r.Header.Get(HeaderProtocolVersion) == VersionModern {
		http.Error(w, "no session", 400)
		return
	}
	reply := func(res string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(msg.ID)+`,"result":`+res+`}`)
	}
	switch msg.Method {
	case MethodInitialize:
		w.Header().Set(HeaderSessionID, "s1")
		reply(`{"protocolVersion":"2025-06-18","capabilities":{"prompts":{}},"serverInfo":{"name":"old","version":"0"}}`)
	case MethodInitialized:
		w.WriteHeader(202)
	case MethodPromptsList:
		var params struct {
			Cursor string `json:"cursor"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		n := 0
		_, _ = fmt.Sscanf(params.Cursor, "p%d", &n)
		next := ""
		if n+1 < p.pages {
			next = fmt.Sprintf(`,"nextCursor":"p%d"`, n+1)
		}
		reply(fmt.Sprintf(`{"prompts":[{"name":"p%d"}]%s}`, n, next))
	case MethodPromptsGet:
		reply(p.result)
	}
}

func TestClientPromptsLegacy(t *testing.T) {
	p := &legacyPrompts{pages: 3, result: `{"description":"d","messages":[{"role":"assistant","content":{"type":"image","data":"AA==","mimeType":"image/png"}}]}`}
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	c := clientFor(ts.URL)
	list, err := c.ListPrompts(context.Background())
	if err != nil || len(list) != 3 || list[2].Name != "p2" {
		t.Fatalf("%v %+v", err, list)
	}
	if res, err := c.GetPrompt(context.Background(), "p0", nil); err != nil || res["description"] != "d" {
		t.Fatalf("%v %v", err, res)
	}
	p.pages = 100
	if _, err := clientFor(ts.URL, func(cfg *ClientConfig) { cfg.MaxPages = 2 }).ListPrompts(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("pages: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`[]`,
		`{"messages":{}}`,
		`{"messages":[1]}`,
		`{"messages":[{"role":"system","content":{"type":"text","text":"x"}}]}`,
		`{"messages":[{"role":"user"}]}`,
		`{"messages":[{"role":"user","content":{}}]}`,
		`{"messages":[{"role":"user","content":{"type":""}}]}`,
		`{"messages":[{"role":"user","content":{"type":"text"}}]}`,
		`{"messages":[{"role":"user","content":{"type":"text","text":5}}]}`,
		`{"description":5,"messages":[]}`,
	} {
		p.result = bad
		if _, err := c.GetPrompt(context.Background(), "p0", nil); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// A list that does not decode.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"prompts":"x"}}`)
	}))
	defer bad.Close()
	if _, err := clientFor(bad.URL).ListPrompts(context.Background()); err == nil || !strings.Contains(err.Error(), "prompts/list result") {
		t.Fatalf("bad list: %v", err)
	}
}

func TestPromptCanonical(t *testing.T) {
	a := Prompt{Name: "review", Title: "T", Description: "D", Arguments: []PromptArgument{{Name: "repo", Title: "Repo", Description: "which", Required: true}, {Name: "focus"}}}
	got, err := a.Canonical()
	if err != nil || string(got) != `{"arguments":[{"description":"which","name":"repo","required":true,"title":"Repo"},{"name":"focus"}],"description":"D","name":"review","title":"T"}` {
		t.Fatalf("%v %s", err, got)
	}
	// Argument order is part of the definition.
	b := a
	b.Arguments = []PromptArgument{a.Arguments[1], a.Arguments[0]}
	if gb, _ := b.Canonical(); string(gb) == string(got) {
		t.Fatal("reordered arguments hash the same")
	}
	if g, _ := (Prompt{Name: "p", Arguments: []PromptArgument{}}).Canonical(); string(g) != `{"arguments":[],"name":"p"}` {
		t.Fatalf("empty arguments: %s", g)
	}
	tooMany := Prompt{Name: "p"}
	for i := range MaxPromptArguments + 1 {
		tooMany.Arguments = append(tooMany.Arguments, PromptArgument{Name: fmt.Sprint(i)})
	}
	for _, p := range []Prompt{
		{Name: ""}, {Name: "a b"},
		{Name: "p", Arguments: []PromptArgument{{Name: ""}}},
		{Name: "p", Arguments: []PromptArgument{{Name: strings.Repeat("a", 129)}}},
		{Name: "p", Arguments: []PromptArgument{{Name: "\xff"}}},
		{Name: "p", Arguments: []PromptArgument{{Name: "a"}, {Name: "a"}}},
		tooMany,
	} {
		if _, err := p.Canonical(); err == nil {
			t.Errorf("%+v: no error", p.Name)
		}
	}
}
