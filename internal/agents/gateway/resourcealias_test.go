package gateway

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
)

// TestResourceAliasesThroughTheGateway: an upstream that lists other
// spellings of a denied resource (#299) gets none of them read. Spellings
// with no single meaning are left out of the listing and refused as
// invalid; the others are the resource a deny matcher names, and denied.
// A re-spelled allowed resource is read under the URI the upstream listed.
func TestResourceAliasesThroughTheGateway(t *testing.T) {
	secret := []any{textItem("file:///secrets/db.txt", "password=hunter2")}
	invalid := []string{"file:///secrets%2Fdb.txt", "file://localhost/secrets/db.txt", "file:////secrets/db.txt",
		"file:/secrets/db.txt", "file:///%2573ecrets/db.txt", "file:/%2Fsecrets/db.txt"}
	denied := []string{"file:///secrets/db.txt", "file:///%73ecrets/db.txt", "file:///%73%65crets/db.txt", "FILE:///secrets/db.txt"}
	up := &resUpstream{read: map[string][]any{
		"file:///reports/q%31.txt": {textItem("file:///reports/q%31.txt", "Revenue grew 12%.")},
	}}
	for _, u := range append(slices.Clone(invalid), denied...) {
		up.list = append(up.list, mcp.ResourceInfo{URI: u, Name: "db"})
		up.read[u] = secret
	}
	up.list = append(up.list, mcp.ResourceInfo{URI: "file:///reports/q%31.txt", Name: "q1"})
	ts := httptest.NewServer(mcp.NewServer(mcp.ServerConfig{Info: mcp.Implementation{Name: "docs", Version: "1"}, Handler: up}))
	t.Cleanup(ts.Close)
	e := newEnv(t, noToolLimit, func(c *Config) {
		d := c.Upstreams[0]
		d.Name, d.URL = "docs", ts.URL
		c.Upstreams = append(c.Upstreams, d)
	})
	writePolicy(t, e, `{"version":1,"rules":[
 {"id":"no-secrets","effect":"deny","agents":["*"],"upstreams":["*"],"resources":["file:///secrets/*"]},
 {"id":"reports","effect":"allow","agents":["*"],"upstreams":["docs"],"resources":["file:///reports/q1*","file:///secrets/*"]}
]}`)
	r := e.rpc(aliceKey, mcp.MethodResourcesList, nil, nil)
	if got := resourceURIs(r); !slices.Equal(got, []string{"file:///reports/q%31.txt"}) {
		t.Fatalf("listed %v\n%s", got, r.raw)
	}
	for _, u := range invalid {
		if r := e.read(aliceKey, u); r.errCode() != jsonrpc.CodeInvalidParams || r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", u, r.status, r.raw)
		}
	}
	for _, u := range denied {
		if r := e.read(aliceKey, u); r.errCode() != mcp.CodePolicyDenied || r.errData()["rule_id"] != "no-secrets" {
			t.Errorf("%s: %s", u, r.raw)
		}
	}
	if up.reads.Load() != 0 {
		t.Fatalf("%d refused reads reached the upstream", up.reads.Load())
	}
	if c := contents(e.read(aliceKey, "file:///reports/q%31.txt")); len(c) != 1 || c[0]["text"] != "Revenue grew 12%." {
		t.Fatalf("q1: %v", c)
	}
}
