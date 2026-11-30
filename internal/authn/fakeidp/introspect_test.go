package fakeidp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIntrospect(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	tok := f.idp.IssueOpaque(map[string]any{"sub": "alice", "client_id": "cli", "exp": now.Add(time.Minute).Unix()})
	forever := f.idp.IssueOpaque(map[string]any{"sub": "bob"})
	expired := f.idp.IssueOpaque(map[string]any{"sub": "carol", "exp": float64(now.Add(-time.Second).Unix())})
	soon := f.idp.IssueOpaque(map[string]any{"sub": "dan", "exp": int(now.Add(time.Hour).Unix())})
	ask := func(token string, basic bool) (int, map[string]any) {
		t.Helper()
		form := url.Values{"token": {token}}
		user, pass := "", ""
		if basic {
			user, pass = "app", "pw"
		} else {
			form.Set("client_id", "app")
			form.Set("client_secret", "pw")
		}
		resp, body := f.post(t, "/introspect", form, user, pass)
		var m map[string]any
		json.Unmarshal([]byte(body), &m)
		return resp.StatusCode, m
	}
	if st, m := ask(tok, true); st != 200 || m["active"] != true || m["sub"] != "alice" || m["token_type"] != "Bearer" {
		t.Fatalf("active: %d %v", st, m)
	}
	for name, token := range map[string]string{"forever": forever, "soon": soon} {
		if st, m := ask(token, false); st != 200 || m["active"] != true {
			t.Fatalf("%s: %d %v", name, st, m)
		}
	}
	for name, token := range map[string]string{"expired": expired, "unknown": "nope"} {
		if st, m := ask(token, true); st != 200 || len(m) != 1 || m["active"] != false {
			t.Fatalf("%s: %d %v", name, st, m)
		}
	}
	f.idp.RevokeOpaque(tok)
	if _, m := ask(tok, true); m["active"] != false {
		t.Fatalf("revoked: %v", m)
	}
	if n := f.idp.Introspections(); n != 6 {
		t.Fatalf("%d introspections", n)
	}
	f.idp.SetIntrospectionDown(true)
	if st, _ := ask(forever, true); st != http.StatusServiceUnavailable {
		t.Fatalf("down: %d", st)
	}
	f.idp.SetIntrospectionDown(false)
	// The client must authenticate (RFC 7662 section 2.1).
	if resp, _ := f.post(t, "/introspect", url.Values{"token": {forever}}, "app", "wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad secret: %d", resp.StatusCode)
	}
	if resp, _ := f.post(t, "/introspect", url.Values{"token": {forever}}, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no client: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.srv.URL+"/introspect", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad form: %d", resp.StatusCode)
	}
	// Claims that cannot be encoded are a server error, not an answer.
	bad := f.idp.IssueOpaque(map[string]any{"sub": "eve", "x": func() {}})
	if st, _ := ask(bad, true); st != http.StatusInternalServerError {
		t.Fatalf("unencodable: %d", st)
	}
}
