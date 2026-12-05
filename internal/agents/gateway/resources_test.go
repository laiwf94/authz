package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// resUpstream is an upstream that serves resources from a map, through
// the real mcp.Server, so both eras of the client are exercised.
type resUpstream struct {
	list  []mcp.ResourceInfo
	read  map[string][]any // uri -> contents
	reads atomic.Int64
	fail  atomic.Bool // resources/list fails
}

func (u *resUpstream) Authenticate(r *http.Request) (any, string, error) {
	if r.Header.Get("Authorization") != "Bearer "+upstreamKey {
		return nil, "", mcp.NewError(http.StatusUnauthorized, mcp.CodeUnauthenticated, "no")
	}
	return "gw", "gw", nil
}
func (u *resUpstream) ListTools(context.Context, *mcp.Caller) ([]mcp.Tool, error) { return nil, nil }
func (u *resUpstream) CallTool(context.Context, *mcp.Caller, string, map[string]any) (map[string]any, error) {
	return nil, jsonrpc.NewError(jsonrpc.CodeInvalidParams, "no tools")
}
func (u *resUpstream) ListResources(context.Context, *mcp.Caller) ([]mcp.ResourceInfo, error) {
	if u.fail.Load() {
		return nil, jsonrpc.NewError(jsonrpc.CodeInternalError, "index unavailable")
	}
	return u.list, nil
}
func (u *resUpstream) ReadResource(_ context.Context, _ *mcp.Caller, uri string) (map[string]any, error) {
	u.reads.Add(1)
	c, ok := u.read[uri]
	if !ok {
		return nil, mcp.ResourceNotFound(uri)
	}
	return map[string]any{"contents": c}, nil
}

func textItem(uri, text string) map[string]any {
	return map[string]any{"uri": uri, "mimeType": "text/plain", "text": text}
}

// legacyOnly makes an MCP server look like a 2025 one: modern requests
// get a plain 400, so the client falls back to the initialize handshake.
func legacyOnly(h http.Handler, modernSeen *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(mcp.HeaderProtocolVersion) == mcp.VersionModern {
			modernSeen.Add(1)
			http.Error(w, "Bad Request: No valid session ID provided", http.StatusBadRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

const resourcePolicy = `{"version":1,"rules":[
 {"id":"no-secrets","effect":"deny","agents":["*"],"upstreams":["*"],"resources":["file:///secrets/*"]},
 {"id":"reports","effect":"allow","scopes":["files:read"],"upstreams":["docs"],"resources":["file:///reports/*"],
  "output":{"redact":["aws_access_key_id"],"max_bytes":4096}},
 {"id":"wiki","effect":"allow","agents":["*"],"upstreams":["wiki"],"resources":["wiki://pages/*","shared://dup"],
  "output":{"deny_patterns":["TOP ?SECRET"]}},
 {"id":"secrets-for-bob","effect":"allow","agents":["bob-bot"],"upstreams":["docs"],"resources":["file:///secrets/db.txt"]},
 {"id":"echo","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["echo"]}
]}`

type resEnv struct {
	*env
	docs, wiki   *resUpstream
	wikiModernNo *atomic.Int64
}

func newResEnv(t *testing.T, mutate ...func(*Config)) *resEnv {
	t.Helper()
	blob := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3})
	docs := &resUpstream{
		list: []mcp.ResourceInfo{
			{URI: "file:///reports/q1.txt", Name: "q1", MimeType: "text/plain"},
			{URI: "file:///reports/creds.txt", Name: "creds"},
			{URI: "file:///reports/big.txt", Name: "big"},
			{URI: "file:///reports/bundle", Name: "bundle"},
			{URI: "file:///reports/blob.bin", Name: "blob", MimeType: "application/octet-stream"},
			{URI: "file:///reports/gone", Name: ""},
			{URI: "file:///secrets/db.txt", Name: "db"},
			{URI: "file:///reports/../secrets/db.txt", Name: "sneaky"},
			{URI: "file:///reports/twice", Name: "a"},
			{URI: "file:///reports/twice", Name: "b"},
			{URI: "shared://dup", Name: "dup"},
		},
		read: map[string][]any{
			"file:///reports/q1.txt":    {textItem("file:///reports/q1.txt", "Revenue grew 12%.")},
			"file:///reports/creds.txt": {textItem("file:///reports/creds.txt", "aws key AKIAIOSFODNN7EXAMPLE in the open")},
			"file:///reports/big.txt":   {textItem("file:///reports/big.txt", strings.Repeat("x", 10_000))},
			"file:///reports/bundle": {textItem("file:///reports/bundle", "index"),
				textItem("file:///secrets/db.txt", "password=hunter2"), textItem("file:///reports/q1.txt", "Revenue grew 12%.")},
			"file:///reports/blob.bin": {map[string]any{"uri": "file:///reports/blob.bin", "blob": blob}},
			"file:///secrets/db.txt":   {textItem("file:///secrets/db.txt", "password=hunter2")},
			"shared://dup":             {textItem("shared://dup", "docs copy")},
		},
	}
	wiki := &resUpstream{
		list: []mcp.ResourceInfo{
			{URI: "wiki://pages/home", Name: "home", Title: "Home"},
			{URI: "wiki://pages/leak", Name: "leak"},
			{URI: "shared://dup", Name: "dup"},
		},
		read: map[string][]any{
			"wiki://pages/home": {textItem("wiki://pages/home", "Welcome")},
			"wiki://pages/leak": {textItem("wiki://pages/leak", "the TOP SECRET plan")},
			"shared://dup":      {textItem("shared://dup", "wiki copy")},
		},
	}
	docsTS := httptest.NewServer(mcp.NewServer(mcp.ServerConfig{Info: mcp.Implementation{Name: "docs", Version: "1"}, Handler: docs}))
	t.Cleanup(docsTS.Close)
	var modern atomic.Int64
	wikiTS := httptest.NewServer(legacyOnly(mcp.NewServer(mcp.ServerConfig{Info: mcp.Implementation{Name: "wiki", Version: "1"}, Handler: wiki}), &modern))
	t.Cleanup(wikiTS.Close)
	add := func(c *Config) {
		base := c.Upstreams[0]
		d, w := base, base
		d.Name, d.URL = "docs", docsTS.URL
		w.Name, w.URL = "wiki", wikiTS.URL
		c.Upstreams = append(c.Upstreams, d, w)
	}
	e := newEnv(t, append([]func(*Config){add}, mutate...)...)
	writePolicy(t, e, resourcePolicy)
	return &resEnv{env: e, docs: docs, wiki: wiki, wikiModernNo: &modern}
}

func (e *env) read(token, uri string) reply {
	e.t.Helper()
	return e.rpc(token, mcp.MethodResourcesRead, map[string]any{"uri": uri}, map[string]string{mcp.HeaderName: mcp.EncodeHeaderValue(uri)})
}

func resourceURIs(r reply) []string {
	var out []string
	list, _ := r.result()["resources"].([]any)
	for _, it := range list {
		out = append(out, it.(map[string]any)["uri"].(string))
	}
	return out
}

func contents(r reply) []map[string]any {
	var out []map[string]any
	items, _ := r.result()["contents"].([]any)
	for _, it := range items {
		out = append(out, it.(map[string]any))
	}
	return out
}

func TestResourcesListFilteredByPolicy(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	r := e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil)
	want := "file:///reports/big.txt,file:///reports/blob.bin,file:///reports/bundle,file:///reports/creds.txt," +
		"file:///reports/gone,file:///reports/q1.txt,wiki://pages/home,wiki://pages/leak"
	if got := strings.Join(resourceURIs(r), ","); got != want || r.result()["cacheScope"] != "private" {
		t.Fatalf("alice sees %s\n%s", got, r.raw)
	}
	// Fields are passed on; a resource without a name is named by its URI.
	list := r.result()["resources"].([]any)
	for _, it := range list {
		m := it.(map[string]any)
		switch m["uri"] {
		case "file:///reports/q1.txt":
			if m["name"] != "q1" || m["mimeType"] != "text/plain" {
				t.Fatalf("q1: %v", m)
			}
		case "file:///reports/gone":
			if m["name"] != "file:///reports/gone" {
				t.Fatalf("gone: %v", m)
			}
		case "wiki://pages/home":
			if m["title"] != "Home" {
				t.Fatalf("home: %v", m)
			}
		}
	}
	// Bob has no files:read scope; the wiki rule is for every agent.
	if got := strings.Join(resourceURIs(e.rpc(bobKey, mcp.MethodResourcesList, nil, nil)), ","); got != "wiki://pages/home,wiki://pages/leak" {
		t.Fatalf("bob sees %s", got)
	}
	// The legacy-only upstream was reached through the handshake.
	if e.wikiModernNo.Load() == 0 {
		t.Fatal("the wiki upstream was never asked in the modern era")
	}
	// The gateway advertises resources in both eras.
	d := e.rpc(aliceKey, mcp.MethodDiscover, nil, nil)
	if caps, _ := d.result()["capabilities"].(map[string]any); caps["resources"] == nil {
		t.Fatalf("discover: %s", d.raw)
	}
	init := e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`), nil)
	caps, _ := init.result()["capabilities"].(map[string]any)
	if res, _ := caps["resources"].(map[string]any); res == nil || res["subscribe"] != false || res["listChanged"] != false {
		t.Fatalf("initialize: %s", init.raw)
	}
}

func TestResourceReadUnderPolicy(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	r := e.read(aliceKey, "file:///reports/q1.txt")
	if c := contents(r); len(c) != 1 || c[0]["text"] != "Revenue grew 12%." || c[0]["uri"] != "file:///reports/q1.txt" ||
		r.result()["resultType"] != "complete" {
		t.Fatalf("q1: %s", r.raw)
	}
	// Output rules: built-in redaction and max_bytes over the contents.
	if c := contents(e.read(aliceKey, "file:///reports/creds.txt")); len(c) != 1 || c[0]["text"] != "aws key [REDACTED] in the open" {
		t.Fatalf("creds: %v", c)
	}
	if c := contents(e.read(aliceKey, "file:///reports/big.txt")); len(c) != 1 ||
		!strings.HasPrefix(c[0]["text"].(string), strings.Repeat("x", 4096)) || !strings.Contains(c[0]["text"].(string), "truncated by toolgate") ||
		len(c[0]["text"].(string)) > 4096+64 {
		t.Fatalf("big: %d", len(c))
	}
	// A blob is passed on untouched.
	if c := contents(e.read(aliceKey, "file:///reports/blob.bin")); len(c) != 1 || c[0]["blob"] != "AAECAw==" {
		t.Fatalf("blob: %v", c)
	}
	// Contents for another URI the agent may not read are withheld.
	if c := contents(e.read(aliceKey, "file:///reports/bundle")); len(c) != 2 || c[0]["text"] != "index" || c[1]["uri"] != "file:///reports/q1.txt" {
		t.Fatalf("bundle: %v", c)
	}
	// A deny rule wins over bob's allow rule, and says so.
	before := e.docs.reads.Load()
	for _, key := range []string{aliceKey, bobKey} {
		r := e.read(key, "file:///secrets/db.txt")
		if r.errCode() != mcp.CodePolicyDenied || r.errData()["rule_id"] != "no-secrets" || strings.Contains(r.raw, "hunter2") {
			t.Fatalf("secrets: %s", r.raw)
		}
	}
	// What an agent cannot see is not found, whether it exists or not.
	for _, c := range []struct{ key, uri string }{
		{bobKey, "file:///reports/q1.txt"}, {aliceKey, "file:///reports/nosuch"}, {aliceKey, "shared://dup"},
		{aliceKey, "file:///reports/twice"},
	} {
		r := e.read(c.key, c.uri)
		if r.errCode() != mcp.CodeResourceNotFound || r.errData()["uri"] != c.uri || r.status != 200 {
			t.Fatalf("%s: %s", c.uri, r.raw)
		}
	}
	if e.docs.reads.Load() != before {
		t.Fatal("a refused read reached the upstream")
	}
	// Dot segments, however encoded, are refused before anything else.
	for _, uri := range []string{"file:///reports/../secrets/db.txt", "file:///reports/%2e%2e/secrets/db.txt",
		"file:///reports/%252e%252e/secrets/db.txt", "file:///reports/a b", "no-scheme", "file:///reports/x#frag"} {
		r := e.read(aliceKey, uri)
		if r.errCode() != jsonrpc.CodeInvalidParams || r.status != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", uri, r.status, r.raw)
		}
	}
	// The upstream's own "not found" is passed on.
	if r := e.read(aliceKey, "file:///reports/gone"); r.errCode() != mcp.CodeResourceNotFound {
		t.Fatalf("gone: %s", r.raw)
	}
	// The legacy-only upstream, and a deny pattern refusing contents.
	if c := contents(e.read(bobKey, "wiki://pages/home")); len(c) != 1 || c[0]["text"] != "Welcome" {
		t.Fatalf("home: %v", c)
	}
	if r := e.read(bobKey, "wiki://pages/leak"); r.errCode() != mcp.CodeResultRefused || strings.Contains(r.raw, "plan") ||
		r.errData()["pattern"] != "deny_patterns[0]" {
		t.Fatalf("leak: %s", r.raw)
	}
	// Modern requests must mirror the URI in Mcp-Name.
	r = e.rpc(aliceKey, mcp.MethodResourcesRead, map[string]any{"uri": "file:///reports/q1.txt"}, map[string]string{mcp.HeaderName: "file:///reports/creds.txt"})
	if r.status != http.StatusBadRequest || r.errCode() != mcp.CodeHeaderMismatch {
		t.Fatalf("mismatch: %s", r.raw)
	}

	// The audit log: one refused, or one started and one completed,
	// record per read, valid against the platform's schemas.
	outcomes := map[string]int{}
	for _, rec := range e.auditRecords() {
		if rec.Event != audit.EventResourceRead {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(rec.Data, &d); err != nil {
			t.Fatal(err)
		}
		if d["stage"] != "started" {
			outcomes[d["outcome"].(string)]++
		}
		if d["uri"] == "file:///reports/bundle" && d["stage"] == "completed" && d["withheld"] != float64(1) {
			t.Fatalf("bundle record: %v", d)
		}
		if d["uri"] == "file:///secrets/db.txt" && (d["rule_id"] != "no-secrets" || d["decision"] != "deny") {
			t.Fatalf("secrets record: %v", d)
		}
	}
	want := map[string]int{"ok": 6, "denied": 3, "unknown_resource": 3, "invalid_uri": 6, "not_found": 1, "result_refused": 1}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if outcomes[k] != want[k] {
			t.Errorf("%s: %d records, want %d (%v)", k, outcomes[k], want[k], outcomes)
		}
	}
	f, err := os.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := audit.VerifyWith(f, audit.Default()); err != nil {
		t.Fatalf("resource records do not match the schemas: %v", err)
	}
}

func TestResourcesInALegacySession(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	init := e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`), nil)
	h := map[string]string{mcp.HeaderSessionID: init.header.Get(mcp.HeaderSessionID), mcp.HeaderProtocolVersion: mcp.Version251125}
	r := e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`), h)
	if len(resourceURIs(r)) != 8 || r.result()["ttlMs"] != nil {
		t.Fatalf("list: %s", r.raw)
	}
	r = e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"wiki://pages/home"}}`), h)
	if c := contents(r); len(c) != 1 || c[0]["text"] != "Welcome" || r.result()["resultType"] != nil {
		t.Fatalf("read: %s", r.raw)
	}
	// Errors keep HTTP 200 in a legacy session.
	r = e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///reports/../x"}}`), h)
	if r.status != 200 || r.errCode() != jsonrpc.CodeInvalidParams {
		t.Fatalf("invalid: %d %s", r.status, r.raw)
	}
	r = e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///secrets/db.txt"}}`), h)
	if r.status != 200 || r.errCode() != mcp.CodePolicyDenied {
		t.Fatalf("denied: %d %s", r.status, r.raw)
	}
	r = e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":7}}`), h)
	if r.status != 200 || r.errCode() != jsonrpc.CodeInvalidParams {
		t.Fatalf("bad uri param: %d %s", r.status, r.raw)
	}
}

func TestResourceReadLimits(t *testing.T) {
	// alice-bot's tool limits (burst 3) apply to reads per upstream.
	e := newResEnv(t)
	for i := range 3 {
		if c := contents(e.read(aliceKey, "file:///reports/q1.txt")); len(c) != 1 {
			t.Fatalf("read %d failed", i)
		}
	}
	r := e.read(aliceKey, "file:///reports/q1.txt")
	if r.status != http.StatusTooManyRequests || r.errCode() != mcp.CodeRateLimited || r.errData()["scope"] != "resource" || r.header.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d %s", r.status, r.raw)
	}
	// Another upstream has its own bucket.
	if c := contents(e.read(aliceKey, "wiki://pages/home")); len(c) != 1 {
		t.Fatal("wiki read refused")
	}
	// quota-bot's daily quota of 2 counts reads too.
	q := newResEnv(t)
	for i := range 2 {
		if c := contents(q.read(quotaKey, "file:///reports/q1.txt")); len(c) != 1 {
			t.Fatalf("quota read %d failed", i)
		}
	}
	if r := q.read(quotaKey, "file:///reports/q1.txt"); r.errCode() != mcp.CodeQuotaExceeded {
		t.Fatalf("quota: %s", r.raw)
	}
}

func TestResourceUpstreamFailures(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	// A list that answers a read for a listed URI with broken contents.
	e.docs.read["file:///reports/q1.txt"] = []any{map[string]any{"uri": "file:///reports/q1.txt", "text": "a", "blob": "AA=="}}
	if r := e.read(aliceKey, "file:///reports/q1.txt"); r.errCode() != mcp.CodeUpstreamError || r.status != http.StatusBadGateway {
		t.Fatalf("broken contents: %s", r.raw)
	}
	// The fake upstream has no resources: it answers "method not found",
	// which is an empty list, not an error.
	r := e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil)
	if len(resourceURIs(r)) != 8 {
		t.Fatalf("list: %s", r.raw)
	}
	// The audit log unavailable: reads are refused before the upstream.
	before := e.docs.reads.Load()
	e.auditLog.Close()
	if r := e.read(aliceKey, "file:///reports/creds.txt"); r.errCode() != mcp.CodeAuditUnavailable || r.status != http.StatusServiceUnavailable {
		t.Fatalf("audit down: %s", r.raw)
	}
	if e.docs.reads.Load() != before {
		t.Fatal("a read reached the upstream without an audit record")
	}
}

func TestResourceListRefresh(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	if len(resourceURIs(e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil))) != 8 {
		t.Fatal("first list")
	}
	// A new resource appears after the list's TTL.
	e.docs.list = append(e.docs.list, mcp.ResourceInfo{URI: "file:///reports/q2.txt", Name: "q2"})
	e.docs.read["file:///reports/q2.txt"] = []any{textItem("file:///reports/q2.txt", "Q2")}
	if r := e.read(aliceKey, "file:///reports/q2.txt"); r.errCode() != mcp.CodeResourceNotFound {
		t.Fatalf("read before refresh: %s", r.raw)
	}
	e.clk.add(31 * time.Second)
	if c := contents(e.read(aliceKey, "file:///reports/q2.txt")); len(c) != 1 || c[0]["text"] != "Q2" {
		t.Fatalf("read after refresh: %v", c)
	}
}

func TestResourceListFailures(t *testing.T) {
	e := newResEnv(t, noToolLimit)
	if len(resourceURIs(e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil))) != 8 {
		t.Fatal("first list")
	}
	// A failing refresh keeps the last good list, past the TTL and during
	// the backoff after the failure.
	e.docs.fail.Store(true)
	for _, step := range []time.Duration{31 * time.Second, 2 * time.Second, 10 * time.Second} {
		e.clk.add(step)
		if n := len(resourceURIs(e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil))); n != 8 {
			t.Fatalf("after %v: %d resources", step, n)
		}
		if c := contents(e.read(aliceKey, "file:///reports/q1.txt")); len(c) != 1 {
			t.Fatalf("after %v: read refused", step)
		}
	}
	// An upstream that never listed has no resources: the others are
	// listed, a URI it alone had is no longer shared, and its URIs are
	// not found.
	f := newResEnv(t, noToolLimit)
	f.docs.fail.Store(true)
	r := f.rpc(aliceKey, mcp.MethodResourcesList, nil, nil)
	if got := strings.Join(resourceURIs(r), ","); got != "shared://dup,wiki://pages/home,wiki://pages/leak" {
		t.Fatalf("list without docs: %s", got)
	}
	if r := f.read(aliceKey, "file:///reports/q1.txt"); r.errCode() != mcp.CodeResourceNotFound {
		t.Fatalf("read without docs: %s", r.raw)
	}
	if c := contents(f.read(aliceKey, "shared://dup")); len(c) != 1 || c[0]["text"] != "wiki copy" {
		t.Fatalf("dup from wiki: %v", c)
	}
	// Once the upstream recovers, after the backoff, its resources return.
	f.docs.fail.Store(false)
	f.clk.add(refreshBackoff + time.Second)
	if n := len(resourceURIs(f.rpc(aliceKey, mcp.MethodResourcesList, nil, nil))); n != 8 {
		t.Fatalf("after recovery: %d", n)
	}
}

func TestBuildResources(t *testing.T) {
	e := newResEnv(t)
	defs := []mcp.ResourceInfo{
		{URI: "x:obj", Name: "o", Annotations: json.RawMessage(`{"audience":["user"],"priority":0.5}`)},
		{URI: "x:arr", Name: "a", Annotations: json.RawMessage(`[1]`)},
		{URI: "x:bad", Name: "b", Annotations: json.RawMessage(`{"a":1,"a":2}`)},
	}
	for i := range MaxResourcesPerUpstream {
		defs = append(defs, mcp.ResourceInfo{URI: fmt.Sprintf("x:%04d", i), Name: "n"})
	}
	list, set := e.gw.buildResources("docs", defs)
	if len(list) != MaxResourcesPerUpstream || len(set) != MaxResourcesPerUpstream || !set["x:obj"] || set["x:0997"] {
		t.Fatalf("%d %d", len(list), len(set))
	}
	for _, r := range list {
		switch r.URI {
		case "x:obj":
			if r.Annotations == nil {
				t.Fatal("object annotations dropped")
			}
		case "x:arr", "x:bad":
			if r.Annotations != nil {
				t.Fatalf("%s: annotations kept", r.URI)
			}
		}
	}
}
