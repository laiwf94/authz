package attacks

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// The check world: the authorization API over a store with one schema and
// a few relationships. alice may view doc:plan through group eng; olga
// owns it.

const checkKey = "check-api-key-0123456789abcdef"

const checkSchema = `
definition user {}
definition group { relation member: user }
definition doc {
  relation owner: user
  relation viewer: user | group#member
  permission view = viewer + owner
}`

type checkWorld struct {
	t       *testing.T
	url     string
	written string // the consistency token of the setup's write
}

func newCheckWorld(t *testing.T) *checkWorld {
	t.Helper()
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tok, err := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	s, err := api.New(api.Config{Store: st, Tokens: tok, APIKeys: []string{checkKey}, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	w := &checkWorld{t: t, url: ts.URL}
	if code, out := w.do("PUT", "/v1/schema", map[string]any{"schema": checkSchema}, checkKey); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	code, out := w.do("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
		{"op": "touch", "relationship": "group:eng#member@user:alice"},
		{"op": "touch", "relationship": "doc:plan#viewer@group:eng#member"},
		{"op": "touch", "relationship": "doc:plan#owner@user:olga"},
	}}, checkKey)
	if code != 200 {
		t.Fatalf("write: %d %v", code, out)
	}
	w.written = out["written_at"].(string)
	return w
}

// do sends body (a string as it is, anything else as JSON) with key.
func (w *checkWorld) do(method, path string, body any, key string) (int, map[string]any) {
	w.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		buf, _ := json.Marshal(b)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, w.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// refused proves the genuine request is answered, then fails unless the
// attack's is refused with status and error code.
func (w *checkWorld) refused(status int, code string, attack func() (int, map[string]any)) {
	w.t.Helper()
	if got, out := w.do("POST", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice"}, checkKey); got != 200 || out["allowed"] != true {
		w.t.Fatalf("the genuine check: %d %v", got, out)
	}
	got, out := attack()
	e, _ := out["error"].(map[string]any)
	if got != status || e["code"] != code {
		w.t.Fatalf("answer %d %v, want %d %s", got, out, status, code)
	}
	if _, ok := out["allowed"]; ok {
		w.t.Fatalf("the refusal carries a decision: %v", out)
	}
}

func checkCase(class Class, name, control, attack string, run func(w *checkWorld)) Case {
	return Case{ID: string(class) + "/" + name, Class: class, Surface: Check, Attack: attack, Control: control,
		Run: func(t *testing.T) { run(newCheckWorld(t)) }}
}

// check asks whether subject may view resource with key.
func (w *checkWorld) check(resource, subject, key string, extra map[string]any) func() (int, map[string]any) {
	return func() (int, map[string]any) {
		b := map[string]any{"resource": resource, "permission": "view", "subject": subject}
		for k, v := range extra {
			b[k] = v
		}
		return w.do("POST", "/v1/check", b, key)
	}
}

func init() {
	register(
		checkCase(TokenConfusion, "agent-key-at-check-api", "authz.api-keys",
			"An MCP agent's static key presented to the authorization API, which trusts its callers to name any subject",
			func(w *checkWorld) {
				w.refused(http.StatusUnauthorized, "unauthenticated", w.check("doc:plan", "user:olga", aliceKey, nil))
			}),
		checkCase(TokenConfusion, "access-token-at-check-api", "authz.api-keys",
			"A signed JWT (an agent token minted for another audience) presented as an API key",
			func(w *checkWorld) {
				tok := (&toolWorld{t: w.t, now: time.Now}).hmacToken(nil)
				w.refused(http.StatusUnauthorized, "unauthenticated", w.check("doc:plan", "user:olga", tok, nil))
			}),
		checkCase(TokenConfusion, "foreign-consistency-token", "authz.zedtoken",
			"A consistency token from another deployment (another MAC key) presented to pin reads to a snapshot of the attacker's choosing",
			func(w *checkWorld) {
				other, _ := token.NewIssuer(bytes.Repeat([]byte{9}, token.KeySize))
				w.refused(http.StatusBadRequest, "invalid_argument", w.check("doc:plan", "user:alice", checkKey,
					map[string]any{"consistency": map[string]string{"mode": "at_exact_snapshot", "token": other.Encode(1)}}))
			}),
		checkCase(TokenConfusion, "tampered-consistency-token", "authz.zedtoken",
			"A genuine consistency token with one character changed, to read a revision before a permission was revoked",
			func(w *checkWorld) {
				b := []byte(w.written)
				i := len(b) / 2
				if b[i] == 'A' {
					b[i] = 'B'
				} else {
					b[i] = 'A'
				}
				w.refused(http.StatusBadRequest, "invalid_argument", w.check("doc:plan", "user:alice", checkKey,
					map[string]any{"consistency": map[string]string{"mode": "at_exact_snapshot", "token": string(b)}}))
			}),
		checkCase(Encoding, "check-unknown-field", "authz.strict-json",
			"A check with a field the API does not know (as_subject), which a proxy or SDK might act on while the server ignores it",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", w.check("doc:plan", "user:alice", checkKey, map[string]any{"as_subject": "user:olga"}))
			}),
		checkCase(Encoding, "check-two-objects", "authz.strict-json",
			"Two JSON objects in one body, the second asking about another subject",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", func() (int, map[string]any) {
					return w.do("POST", "/v1/check", `{"resource":"doc:plan","permission":"view","subject":"user:alice"}`+
						`{"resource":"doc:plan","permission":"view","subject":"user:mallory"}`, checkKey)
				})
			}),
		checkCase(Encoding, "check-duplicate-key", "authz.strict-json",
			"A member named twice, the first copy asking about the caller's own subject and the last about another, so a layer that reads the first and the server that reads the last answer different questions",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", func() (int, map[string]any) {
					return w.do("POST", "/v1/check", `{"resource":"doc:plan","permission":"view","subject":"user:olga","subject":"user:alice"}`, checkKey)
				})
			}),
		checkCase(Encoding, "write-duplicate-key", "authz.strict-json",
			"A relationship write whose update names its relationship twice, nested inside the updates array",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", func() (int, map[string]any) {
					return w.do("POST", "/v1/relationships/write", `{"updates":[{"op":"touch",`+
						`"relationship":"doc:plan#owner@user:olga","relationship":"doc:plan#owner@user:mallory"}]}`, checkKey)
				})
			}),
		checkCase(Unicode, "homoglyph-subject", "authz.object-names",
			"A subject id with a Cyrillic 'а' (user:аlice), so a log reader sees alice while the store holds another user",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", w.check("doc:plan", "user:\u0430lice", checkKey, nil))
			}),
		checkCase(Unicode, "zero-width-resource", "authz.object-names",
			"A resource id with a zero-width space, a second object that displays as doc:plan",
			func(w *checkWorld) {
				w.refused(http.StatusBadRequest, "invalid_argument", func() (int, map[string]any) {
					return w.do("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
						{"op": "touch", "relationship": "doc:plan\u200b#owner@user:mallory"}}}, checkKey)
				})
			}),
	)
}
