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
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// resHandler is testHandler with resources.
type resHandler struct {
	testHandler
	readErr error
	lastURI string
}

func (h *resHandler) ListResources(_ context.Context, c *Caller) ([]ResourceInfo, error) {
	if c.Principal == "bob-principal" {
		return nil, nil
	}
	size := int64(5)
	return []ResourceInfo{{URI: "file:///a.txt", Name: "a", MimeType: "text/plain", Size: &size}}, nil
}

func (h *resHandler) ReadResource(_ context.Context, _ *Caller, uri string) (map[string]any, error) {
	h.mu.Lock()
	h.lastURI = uri
	err := h.readErr
	h.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if uri != "file:///a.txt" {
		return nil, ResourceNotFound(uri)
	}
	return map[string]any{"contents": []any{map[string]any{"uri": uri, "text": "hello"}}}, nil
}

func newResHarness(t *testing.T) (*harness, *resHandler) {
	h := &resHandler{}
	srv := NewServer(ServerConfig{Info: Implementation{Name: "gw", Version: "1"}, Handler: h})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return &harness{t: t, srv: srv, h: &h.testHandler, ts: ts}, h
}

func readHeaders(uri string) map[string]string {
	h := modernHeaders(MethodResourcesRead)
	h[HeaderName] = EncodeHeaderValue(uri)
	return h
}

func TestServerResourcesModern(t *testing.T) {
	hs, h := newResHarness(t)
	d := hs.do("POST", modernHeaders(MethodDiscover), `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta+`}}`)
	if caps, _ := result(d)["capabilities"].(map[string]any); caps["resources"] == nil || caps["tools"] == nil {
		t.Fatalf("discover: %s", d.raw)
	}
	r := hs.do("POST", modernHeaders(MethodResourcesList), `{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{`+meta+`}}`)
	list, _ := result(r)["resources"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["size"] != float64(5) || result(r)["cacheScope"] != "private" || result(r)["resultType"] != "complete" {
		t.Fatalf("list: %s", r.raw)
	}
	r = hs.do("POST", map[string]string{HeaderProtocolVersion: VersionModern, HeaderMethod: MethodResourcesList, "Authorization": "Bearer bob"},
		`{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{`+meta+`}}`)
	if list, ok := result(r)["resources"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty list: %s", r.raw)
	}
	r = hs.do("POST", modernHeaders(MethodResourcesList), `{"jsonrpc":"2.0","id":4,"method":"resources/list","params":{"cursor":"x",`+meta+`}}`)
	if r.status != 400 || errCode(r) != jsonrpc.CodeInvalidParams {
		t.Fatalf("cursor: %s", r.raw)
	}
	r = hs.do("POST", readHeaders("file:///a.txt"), `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///a.txt",`+meta+`}}`)
	if c, _ := result(r)["contents"].([]any); len(c) != 1 || c[0].(map[string]any)["text"] != "hello" {
		t.Fatalf("read: %s", r.raw)
	}
	// Mcp-Name mirrors params.uri, encoded when it is not plain ASCII.
	uri := "file:///ü.txt"
	r = hs.do("POST", readHeaders(uri), `{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"`+uri+`",`+meta+`}}`)
	if errCode(r) != CodeResourceNotFound || r.status != 200 || h.lastURI != uri {
		t.Fatalf("not found: %s", r.raw)
	}
	for _, c := range []struct {
		headers map[string]string
		params  string
		status  int
		code    int
	}{
		{modernHeaders(MethodResourcesRead), `"uri":"file:///a.txt"`, 400, CodeHeaderMismatch},
		{readHeaders("file:///b.txt"), `"uri":"file:///a.txt"`, 400, CodeHeaderMismatch},
		{readHeaders(""), `"uri":""`, 400, CodeHeaderMismatch}, // an empty Mcp-Name is no header
		{readHeaders(""), `"uri":5`, 400, CodeHeaderMismatch},
		{readHeaders(strings.Repeat("a", MaxResourceURIBytes+1)), `"uri":"` + strings.Repeat("a", MaxResourceURIBytes+1) + `"`, 400, jsonrpc.CodeInvalidParams},
	} {
		r := hs.do("POST", c.headers, `{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{`+c.params+`,`+meta+`}}`)
		if r.status != c.status || errCode(r) != c.code {
			t.Errorf("%s: %d %s", c.params[:min(len(c.params), 40)], r.status, r.raw)
		}
	}
	// Handler errors pass as they do for tools.
	h.readErr = NewError(http.StatusTooManyRequests, CodeRateLimited, "slow down")
	if r := hs.do("POST", readHeaders("file:///a.txt"), `{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"file:///a.txt",`+meta+`}}`); r.status != 429 || errCode(r) != CodeRateLimited {
		t.Fatalf("handler error: %s", r.raw)
	}
}

func TestServerResourcesLegacy(t *testing.T) {
	hs, h := newResHarness(t)
	init := hs.do("POST", nil, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`)
	caps, _ := result(init)["capabilities"].(map[string]any)
	if res, _ := caps["resources"].(map[string]any); res == nil || res["subscribe"] != false || res["listChanged"] != false {
		t.Fatalf("initialize: %s", init.raw)
	}
	sid := init.header.Get(HeaderSessionID)
	hdr := map[string]string{HeaderSessionID: sid, HeaderProtocolVersion: Version250618}
	r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
	if list, _ := result(r)["resources"].([]any); len(list) != 1 || result(r)["ttlMs"] != nil || result(r)["resultType"] != nil {
		t.Fatalf("list: %s", r.raw)
	}
	r = hs.do("POST", hdr, `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///a.txt"}}`)
	if c, _ := result(r)["contents"].([]any); len(c) != 1 {
		t.Fatalf("read: %s", r.raw)
	}
	// Legacy errors are sent with 200; no Mcp-Name is needed.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list","params":{"cursor":"x"}}`,
	} {
		if r := hs.do("POST", hdr, body); r.status != 200 || errCode(r) != jsonrpc.CodeInvalidParams {
			t.Fatalf("%s: %d %s", body, r.status, r.raw)
		}
	}
	h.readErr = NewError(http.StatusTooManyRequests, CodeRateLimited, "slow down")
	if r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///a.txt"}}`); r.status != 200 || errCode(r) != CodeRateLimited {
		t.Fatalf("handler error: %s", r.raw)
	}
}

func TestServerWithoutResources(t *testing.T) {
	hs := newHarness(t)
	d := hs.do("POST", modernHeaders(MethodDiscover), `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+meta+`}}`)
	if caps, _ := result(d)["capabilities"].(map[string]any); caps["resources"] != nil {
		t.Fatalf("discover: %s", d.raw)
	}
	for _, m := range []string{MethodResourcesList, MethodResourcesRead} {
		h := modernHeaders(m)
		h[HeaderName] = "x:y" // not checked for a method the server lacks
		r := hs.do("POST", h, `{"jsonrpc":"2.0","id":2,"method":"`+m+`","params":{"uri":"x:z",`+meta+`}}`)
		if r.status != 404 || errCode(r) != jsonrpc.CodeMethodNotFound {
			t.Fatalf("%s: %s", m, r.raw)
		}
	}
	sid := legacyInit(t, hs, "alice", Version251125)
	hdr := map[string]string{HeaderSessionID: sid, HeaderProtocolVersion: Version251125}
	init := hs.do("POST", nil, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`)
	if caps, _ := result(init)["capabilities"].(map[string]any); caps["resources"] != nil {
		t.Fatalf("initialize: %s", init.raw)
	}
	if r := hs.do("POST", hdr, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`); r.status != 200 || errCode(r) != jsonrpc.CodeMethodNotFound {
		t.Fatalf("legacy list: %s", r.raw)
	}
}

func TestClientResources(t *testing.T) {
	// The modern server, through the real Server.
	hs, _ := newResHarness(t)
	c := clientFor(hs.ts.URL)
	list, err := c.ListResources(context.Background())
	if err != nil || len(list) != 1 || list[0].URI != "file:///a.txt" || *list[0].Size != 5 {
		t.Fatalf("%v %+v", err, list)
	}
	res, err := c.ReadResource(context.Background(), "file:///a.txt")
	if err != nil || fmt.Sprint(res["contents"]) != "[map[text:hello uri:file:///a.txt]]" {
		t.Fatalf("%v %v", err, res)
	}
	_, err = c.ReadResource(context.Background(), "file:///b.txt")
	var re *RPCError
	if !errors.As(err, &re) || re.Err.Code != CodeResourceNotFound || IsMethodNotFound(err) {
		t.Fatalf("not found: %v", err)
	}
	// A server without resources has none, in either era.
	plain := newHarness(t)
	if list, err := clientFor(plain.ts.URL).ListResources(context.Background()); err != nil || list != nil {
		t.Fatalf("no resources: %v %v", err, list)
	}
	if _, err := clientFor(plain.ts.URL).ReadResource(context.Background(), "x:y"); !IsMethodNotFound(err) {
		t.Fatalf("read without resources: %v", err)
	}
}

// pagedResources is a 2025-era server with paginated resources and the
// contents a test sets.
type pagedResources struct {
	pages    int
	contents string
	result   string
	modern   atomic.Int64
}

func (p *pagedResources) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	msg, _, derr := jsonrpc.Decode(body)
	if derr != nil {
		http.Error(w, "bad", 400)
		return
	}
	if r.Header.Get(HeaderProtocolVersion) == VersionModern {
		p.modern.Add(1)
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
		reply(`{"protocolVersion":"2025-06-18","capabilities":{"resources":{}},"serverInfo":{"name":"old","version":"0"}}`)
	case MethodInitialized:
		w.WriteHeader(202)
	case MethodResourcesList:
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
		reply(fmt.Sprintf(`{"resources":[{"uri":"file:///r%d","name":"r%d"}]%s}`, n, n, next))
	case MethodResourcesRead:
		if p.result != "" {
			reply(p.result)
			return
		}
		reply(`{"contents":` + p.contents + `}`)
	}
}

func TestClientResourcesLegacy(t *testing.T) {
	p := &pagedResources{pages: 3, contents: `[{"uri":"file:///r0","blob":"AA==","mimeType":"application/octet-stream"}]`}
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	c := clientFor(ts.URL)
	list, err := c.ListResources(context.Background())
	if err != nil || len(list) != 3 || list[2].URI != "file:///r2" || p.modern.Load() == 0 {
		t.Fatalf("%v %+v", err, list)
	}
	if res, err := c.ReadResource(context.Background(), "file:///r0"); err != nil || res["contents"] == nil {
		t.Fatalf("%v %v", err, res)
	}
	// Too many pages.
	p.pages = 100
	if _, err := clientFor(ts.URL, func(cfg *ClientConfig) { cfg.MaxPages = 2 }).ListResources(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("pages: %v", err)
	}
	// Contents that break the protocol.
	for _, bad := range []string{
		`{}`,
		`{"contents":{}}`,
		`{"contents":[1]}`,
		`{"contents":[{"text":"no uri"}]}`,
		`{"contents":[{"uri":"","text":"x"}]}`,
		`{"contents":[{"uri":"a:b"}]}`,
		`{"contents":[{"uri":"a:b","text":"x","blob":"AA=="}]}`,
		`{"contents":[{"uri":"a:b","text":5}]}`,
		`{"contents":[{"uri":"a:b","text":"x","blob":null}]}`,
		`{"contents":[{"uri":"a:b","text":"x","mimeType":7}]}`,
		`[]`,
	} {
		p.result = bad
		if _, err := c.ReadResource(context.Background(), "file:///r0"); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestClientResourcesListErrors(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"jsonrpc":"2.0","id":1,"result":{"resources":"x"}}`, "resources/list result"},
		{`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"boom"}}`, "boom"},
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, c.body)
		}))
		_, err := clientFor(ts.URL).ListResources(context.Background())
		ts.Close()
		if err == nil || !strings.Contains(err.Error(), c.want) || IsMethodNotFound(err) {
			t.Errorf("%s: %v", c.body, err)
		}
	}
}
