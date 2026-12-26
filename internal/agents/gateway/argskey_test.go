package gateway

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/argmac"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// restartWith starts another gateway on e's config, policy, pins and audit
// log, as a restart with a changed audit key would, and points e's calls
// at it.
func (e *env) restartWith(t *testing.T, key []byte, id string) {
	t.Helper()
	opt := e.gw.opt
	opt.AuditKey, opt.AuditKeyID = key, id
	gw, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })
	ts := httptest.NewServer(gw.Handler())
	t.Cleanup(ts.Close)
	e.gw, e.gwURL = gw, ts.URL+"/mcp"
}

// TestArgsKeyAcrossRotation writes records under an unnamed audit key,
// then under the same key named k1, then under a new key k2, and checks
// that every argument digest says which key it is under and verifies
// under the ring of k2 and the key it replaced.
func TestArgsKeyAcrossRotation(t *testing.T) {
	e := newPromptEnv(t, noToolLimit).env
	writePolicy(t, e, strings.Replace(testPolicy, "\n]}", `,
 {"id":"review","effect":"allow","scopes":["files:read"],"upstreams":["docs"],"prompts":["review_pr"],
  "output":{"redact":["aws_access_key_id"]}}
]}`, 1))
	k1, k2 := bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{4}, 32) // newEnv's key, then a new one
	read := map[string]any{"path": "reports/q1.txt"}
	denied := map[string]any{"path": "../secret.txt"}
	translate := map[string]any{"text": "hello", "language": "de"}
	review := map[string]any{"repo": "r"}

	phase := func(want string) {
		t.Helper()
		if r := e.call(aliceKey, "fake.read_file", read); r.status != 200 || r.body["error"] != nil {
			t.Fatalf("%s: read: %s", want, r.raw)
		}
		if r := e.call(aliceKey, "fake.read_file", denied); r.errCode() != mcp.CodePolicyDenied {
			t.Fatalf("%s: denied read: %s", want, r.raw)
		}
		if r := e.call(aliceKey, "fake.translate", translate, lang("de")); r.errCode() != mcp.CodeApprovalPending {
			t.Fatalf("%s: translate: %s", want, r.raw)
		}
		if r := e.getPrompt(aliceKey, "docs.review_pr", review); r.status != 200 || r.body["error"] != nil {
			t.Fatalf("%s: prompt: %s", want, r.raw)
		}
	}
	phase("")
	mark1 := len(e.auditRecords())
	e.restartWith(t, k1, "k1")
	phase("k1")
	mark2 := len(e.auditRecords())
	e.restartWith(t, k2, "k2")
	phase("k2")

	ring, err := argmac.NewRing(argmac.Key{ID: "k2", Secret: k2}, []argmac.Key{{ID: "k1", Secret: k1}})
	if err != nil {
		t.Fatal(err)
	}
	matchers := map[string]*argmac.Matcher{}
	for name, a := range map[string]map[string]any{"read": read, "denied": denied, "translate": translate, "review": review} {
		canon, err := jsonrpc.Canonical(a)
		if err != nil {
			t.Fatal(err)
		}
		matchers[name] = ring.Matcher(canon)
	}
	// A ring that lost k1 cannot check k1's records but still finds k2's.
	short, _ := argmac.NewRing(argmac.Key{ID: "k2", Secret: k2}, nil)

	byEvent := map[string]int{}
	for i, rec := range e.auditRecords() {
		var d struct {
			HMAC string  `json:"args_hmac"`
			Key  *string `json:"args_key"`
		}
		if err := json.Unmarshal(rec.Data, &d); err != nil {
			t.Fatal(err)
		}
		if d.HMAC == "" {
			continue
		}
		wantKey := "k2"
		switch {
		case i < mark1:
			wantKey = ""
		case i < mark2:
			wantKey = "k1"
		}
		switch {
		case wantKey == "" && d.Key != nil:
			t.Fatalf("record %d: args_key %q from a gateway with an unnamed key: %s", rec.Seq, *d.Key, rec.Data)
		case wantKey != "" && (d.Key == nil || *d.Key != wantKey):
			t.Fatalf("record %d: want args_key %q: %s", rec.Seq, wantKey, rec.Data)
		}
		id := ""
		if d.Key != nil {
			id = *d.Key
		}
		var hits []string
		for name, m := range matchers {
			c, kid := m.Check(id, d.HMAC)
			if c == argmac.UnknownKey {
				t.Fatalf("record %d: key %q unknown", rec.Seq, id)
			}
			if c == argmac.Match {
				// The unnamed key was k1's secret before it had a name.
				want := wantKey
				if want == "" {
					want = "k1"
				}
				if kid != want {
					t.Fatalf("record %d matched under %q, want %q", rec.Seq, kid, want)
				}
				hits = append(hits, name)
			}
		}
		if len(hits) != 1 {
			t.Fatalf("record %d: matched %v, want exactly one argument set: %s", rec.Seq, hits, rec.Data)
		}
		canon, _ := jsonrpc.Canonical(map[string]map[string]any{"read": read, "denied": denied, "translate": translate, "review": review}[hits[0]])
		c, _ := short.Verify(id, d.HMAC, canon)
		switch wantKey {
		case "k2":
			if c != argmac.Match {
				t.Fatalf("record %d: k2 alone does not verify a k2 digest", rec.Seq)
			}
		case "k1":
			if c != argmac.UnknownKey {
				t.Fatalf("record %d: without k1, a k1 digest is %v, want UnknownKey", rec.Seq, c)
			}
		default:
			if c != argmac.Mismatch {
				t.Fatalf("record %d: without k1, an unnamed k1 digest is %v, want Mismatch", rec.Seq, c)
			}
		}
		byEvent[wantKey+" "+rec.Event]++
	}
	// Each phase: a completed read (started and completed), a denied read,
	// an approval request with its refused call, and a prompt (started and
	// completed).
	for _, k := range []string{"", "k1", "k2"} {
		if byEvent[k+" tool_call"] != 4 || byEvent[k+" approval_requested"] != 1 || byEvent[k+" prompt_get"] != 2 {
			t.Fatalf("records with digests by phase and event: %v", byEvent)
		}
	}
	f, err := os.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := audit.VerifyWith(f, audit.Default()); err != nil {
		t.Fatalf("records with args_key do not match the schemas: %v", err)
	}
}

func TestAuditKeyIDChecked(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"k 1", "-k", strings.Repeat("k", 65), "k:1"} {
		opt := e.gw.opt
		opt.AuditKeyID = id
		if _, err := New(opt); err == nil || !strings.Contains(err.Error(), "gateway: audit key id") {
			t.Errorf("AuditKeyID %q: %v", id, err)
		}
	}
	opt := e.gw.opt
	opt.AuditKeyID = "2027-01.a_b"
	gw, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	gw.Close()
}
