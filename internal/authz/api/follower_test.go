package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// replicaPair is a leader's API and a follower's, whose store is a copy
// of the leader's that moves on only when pump is called, as a
// replication stream would move it.
type replicaPair struct {
	t        *testing.T
	leader   *harness
	follower *harness
	lmvcc    *memstore.Store
	fmvcc    *memstore.Store
	mu       sync.Mutex // one pump at a time
}

func newReplicaPair(t *testing.T, wait time.Duration) *replicaPair {
	t.Helper()
	open := func(follower bool) (*memstore.Store, *store.Store) {
		m := memstore.New()
		ts, err := store.NewTenants(m)
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(store.Options{Storage: ts, Follower: follower})
		if err != nil {
			t.Fatal(err)
		}
		return m, st
	}
	tok, _ := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	serve := func(st *store.Store, leader string) *harness {
		s, err := New(Config{Store: st, Tokens: tok, APIKeys: []string{apiKey}, Metrics: metrics.New(),
			CacheSize: 1000, Quantum: time.Hour, Timeout: 2 * time.Second, Leader: leader, FollowerWait: wait})
		if err != nil {
			t.Fatal(err)
		}
		h := &harness{t: t, srv: httptest.NewServer(s), st: st, api: s}
		t.Cleanup(h.srv.Close)
		return h
	}
	p := &replicaPair{t: t}
	var lst, fst *store.Store
	p.lmvcc, lst = open(false)
	p.fmvcc, fst = open(true)
	p.leader = serve(lst, "")
	p.follower = serve(fst, p.leader.srv.URL)
	return p
}

// pump applies the leader's commits to the follower and syncs its store.
// It may run on another goroutine, so it reports failures with Error.
func (p *replicaPair) pump() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		cs, err := p.lmvcc.Changes(p.fmvcc.Head(), 64)
		if err != nil {
			p.t.Error(err)
			return
		}
		if len(cs) == 0 {
			break
		}
		for _, c := range cs {
			if err := replication.Apply(p.fmvcc, c); err != nil {
				p.t.Error(err)
				return
			}
		}
	}
	if _, err := p.follower.st.Sync(); err != nil {
		p.t.Error(err)
	}
}

// pumpAfter pumps once d has passed, on another goroutine, and returns a
// channel closed when it has.
func (p *replicaPair) pumpAfter(d time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(d)
		p.pump()
	}()
	return done
}

// send posts body to the follower without following redirects.
func (p *replicaPair) send(ctx context.Context, path string, body any) (int, map[string]any, http.Header, error) {
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", p.follower.srv.URL+path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out := map[string]any{}
	raw, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, nil, nil, fmt.Errorf("bad JSON from %s: %s", path, raw)
	}
	return resp.StatusCode, out, resp.Header, nil
}

func (p *replicaPair) post(path string, body any) (int, map[string]any, http.Header) {
	p.t.Helper()
	code, out, hdr, err := p.send(context.Background(), path, body)
	if err != nil {
		p.t.Fatal(err)
	}
	return code, out, hdr
}

func followerMetric(h *harness, series string) string {
	var b strings.Builder
	_ = h.api.m.Write(&b)
	for _, line := range strings.Split(b.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, series+" "); ok {
			return rest
		}
	}
	return "0"
}

// tokenReads are the follower's token-aware reads: each reads at the
// consistency (or, for a watch, after) token tok and returns the member
// of its answer that names the revision it was answered at, and a check
// on the answer that it saw the ban on doc:plan.
func tokenReads(tok string) []struct {
	name, path string
	body       map[string]any
	at         string
	sawBan     func(map[string]any) bool
} {
	fresh := map[string]string{"mode": "at_least_as_fresh", "token": tok}
	exact := map[string]string{"mode": "at_exact_snapshot", "token": tok}
	return []struct {
		name, path string
		body       map[string]any
		at         string
		sawBan     func(map[string]any) bool
	}{
		{"check", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice", "consistency": fresh},
			"checked_at", func(o map[string]any) bool { return o["allowed"] == false }},
		{"exact check", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice", "consistency": exact},
			"checked_at", func(o map[string]any) bool { return o["allowed"] == false }},
		{"bulk", "/v1/check/bulk", map[string]any{"items": []map[string]string{{"resource": "doc:plan", "permission": "view", "subject": "user:alice"}}, "consistency": fresh},
			"checked_at", func(o map[string]any) bool { return strings.Contains(fmt.Sprint(o["results"]), "allowed:false") }},
		{"read", "/v1/relationships/read", map[string]any{"filter": map[string]string{"resource_type": "doc", "relation": "banned"}, "consistency": fresh},
			"read_at", func(o map[string]any) bool {
				return strings.Contains(fmt.Sprint(o["relationships"]), "doc:plan#banned@user:alice")
			}},
		{"lookup", "/v1/lookup/resources", map[string]any{"resource_type": "doc", "permission": "view", "subject": "user:alice", "consistency": fresh},
			"looked_up_at", func(o map[string]any) bool { return fmt.Sprint(o["resource_ids"]) == "[memo]" }},
		{"lookup subjects", "/v1/lookup/subjects", map[string]any{"resource": "doc:plan", "permission": "view", "subject_type": "user", "consistency": fresh},
			"looked_up_at", func(o map[string]any) bool { return !strings.Contains(fmt.Sprint(o["subjects"]), "alice") }},
		{"expand", "/v1/expand", map[string]any{"resource": "doc:plan", "permission": "view", "recursive": true, "consistency": fresh},
			"expanded_at", func(o map[string]any) bool {
				return strings.Contains(fmt.Sprint(o["tree"]), "banned") && strings.Contains(fmt.Sprint(o["tree"]), "user:alice")
			}},
		// A watch from the ban's token lists nothing after it, but it
		// needed the follower to have the ban to start there.
		{"watch", "/v1/watch", map[string]any{"after": tok},
			"next", func(o map[string]any) bool { return fmt.Sprint(o["changes"]) == "[]" }},
	}
}

// banned writes the schema and relationships to the leader, streams them
// to the follower, and then bans alice from doc:plan on the leader only,
// returning the ban's token.
func (p *replicaPair) banned() string {
	p.t.Helper()
	p.leader.setup()
	p.pump()
	ban := p.leader.ok("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{{"op": "touch", "relationship": "doc:plan#banned@user:alice"}}})
	return ban["written_at"].(string)
}

// TestFollowerTokenReadWaitsForStream holds each kind of read with a
// token the follower has not applied until the stream brings it, then
// answers it from the follower at that revision or later.
func TestFollowerTokenReadWaitsForStream(t *testing.T) {
	p := newReplicaPair(t, 5*time.Second)
	for i, c := range tokenReads(p.banned()) {
		t.Run(c.name, func(t *testing.T) {
			if i > 0 {
				// Each read starts with the follower a write behind again.
				p.leader.ok("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{{"op": "touch", "relationship": fmt.Sprintf("doc:x%d#owner@user:olga", i)}}})
			}
			want := p.leader.st.Head()
			if p.follower.st.Head() >= want {
				t.Fatalf("follower at %d is not behind the leader's %d", p.follower.st.Head(), want)
			}
			if i > 0 {
				// The read's token is the newest write's, applied with the ban.
				tok := p.leader.api.tokens.Encode(want)
				c = tokenReads(tok)[i]
			}
			pumped := p.pumpAfter(100 * time.Millisecond)
			start := time.Now()
			code, out, _ := p.post(c.path, c.body)
			<-pumped
			if code != http.StatusOK {
				t.Fatalf("%d %v", code, out)
			}
			if d := time.Since(start); d < 100*time.Millisecond {
				t.Errorf("answered in %v, before the stream brought the token's revision", d)
			}
			at, err := p.follower.api.tokens.Decode(fmt.Sprint(out[c.at]))
			if err != nil || at < want {
				t.Fatalf("answered at %v (%v), want at least %d", at, err, want)
			}
			if !c.sawBan(out) {
				t.Errorf("the answer does not see the ban: %v", out)
			}
		})
	}
	if got := followerMetric(p.follower, `grantd_follower_token_reads_total{outcome="caught_up"}`); got != "8" {
		t.Errorf("caught_up reads: %s, want 8", got)
	}
	if got := followerMetric(p.follower, `grantd_follower_token_reads_total{outcome="redirected"}`); got != "0" {
		t.Errorf("redirected reads: %s, want 0", got)
	}
}

// TestFollowerTokenReadRedirects sends a read the stream does not catch
// up with in the wait to the same path on the leader, which answers the
// same body at the token's revision.
func TestFollowerTokenReadRedirects(t *testing.T) {
	const wait = 80 * time.Millisecond
	p := newReplicaPair(t, wait)
	tok := p.banned()
	for _, c := range tokenReads(tok) {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			code, out, hdr := p.post(c.path+"?trace=1", c.body)
			if d := time.Since(start); d < wait {
				t.Errorf("redirected after %v, before the %v wait ran out", d, wait)
			}
			if code != http.StatusTemporaryRedirect || errCode(out) != "follower_behind" ||
				hdr.Get("Location") != p.leader.srv.URL+c.path+"?trace=1" {
				t.Fatalf("%d %q %v", code, hdr.Get("Location"), out)
			}
			if msg := fmt.Sprint(out["error"]); !strings.Contains(msg, "applied revision") || !strings.Contains(msg, p.leader.srv.URL) {
				t.Errorf("message: %s", msg)
			}
			// The leader answers the same body where the redirect points.
			out = p.leader.ok("POST", c.path, c.body)
			if !c.sawBan(out) {
				t.Errorf("the leader's answer does not see the ban: %v", out)
			}
		})
	}
	if got := followerMetric(p.follower, `grantd_follower_token_reads_total{outcome="redirected"}`); got != "8" {
		t.Errorf("redirected reads: %s, want 8", got)
	}
	if got := followerMetric(p.follower, `grantd_follower_read_wait_seconds_count{outcome="redirected"}`); got != "8" {
		t.Errorf("redirected waits observed: %s, want 8", got)
	}

	// A client that follows redirects gets the leader's answer, body and
	// key carried over by the 307.
	buf, _ := json.Marshal(tokenReads(tok)[0].body)
	req, _ := http.NewRequest("POST", p.follower.srv.URL+"/v1/check", bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"allowed":false`) {
		t.Fatalf("followed redirect: %d %s", resp.StatusCode, raw)
	}

	// Once the stream brings the ban, the follower answers it itself.
	p.pump()
	for _, c := range tokenReads(tok) {
		start := time.Now()
		code, out, _ := p.post(c.path, c.body)
		if code != 200 || !c.sawBan(out) {
			t.Fatalf("%s after the stream caught up: %d %v", c.name, code, out)
		}
		if d := time.Since(start); d >= wait {
			t.Errorf("%s took %v with the token applied", c.name, d)
		}
	}
}

// TestFollowerReadsWithoutWait checks the reads a follower answers or
// refuses at once: fully_consistent goes to the leader without waiting,
// and requests that are wrong are refused as a leader refuses them.
func TestFollowerReadsWithoutWait(t *testing.T) {
	p := newReplicaPair(t, 5*time.Second)
	tok := p.banned()
	applied := p.follower.api.tokens.Encode(p.follower.st.Head())
	check := func(cons any) map[string]any {
		b := map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice"}
		if cons != nil {
			b["consistency"] = cons
		}
		return b
	}
	other, _ := token.NewIssuer(bytes.Repeat([]byte{9}, token.KeySize))
	for _, c := range []struct {
		name, path string
		body       any
		code       int
		errCode    string
	}{
		{"fully consistent", "/v1/check", check(map[string]string{"mode": "fully_consistent"}), 307, "follower_behind"},
		{"fully consistent bulk", "/v1/check/bulk", map[string]any{"items": []map[string]string{{"resource": "doc:plan", "permission": "view", "subject": "user:alice"}},
			"consistency": map[string]string{"mode": "fully_consistent"}}, 307, "follower_behind"},
		{"minimize latency", "/v1/check", check(nil), 200, ""},
		{"applied token", "/v1/check", check(map[string]string{"mode": "at_least_as_fresh", "token": applied}), 200, ""},
		{"applied exact token", "/v1/check", check(map[string]string{"mode": "at_exact_snapshot", "token": applied}), 200, ""},
		{"applied watch", "/v1/watch", map[string]any{"after": applied}, 200, ""},
		{"new watch", "/v1/watch", map[string]any{}, 200, ""},
		{"forged token", "/v1/check", check(map[string]string{"mode": "at_least_as_fresh", "token": other.Encode(store.Revision(1 << 40))}), 400, "invalid_argument"},
		{"forged watch", "/v1/watch", map[string]any{"after": other.Encode(store.Revision(1 << 40))}, 400, "invalid_argument"},
		{"token on full", "/v1/check", check(map[string]string{"mode": "fully_consistent", "token": tok}), 400, "invalid_argument"},
		{"token on minimize", "/v1/check", check(map[string]string{"mode": "minimize_latency", "token": tok}), 400, "invalid_argument"},
		{"no token", "/v1/check", check(map[string]string{"mode": "at_least_as_fresh"}), 400, "invalid_argument"},
		{"unknown mode", "/v1/check", check(map[string]string{"mode": "eventually", "token": tok}), 400, "invalid_argument"},
		// The leader judges the rest of a body it is sent, as it does a
		// redirected write's.
		{"unknown member", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice", "consistency": map[string]string{"mode": "fully_consistent"}, "extra": 1}, 307, "follower_behind"},
		{"unknown member, minimize latency", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice", "extra": 1}, 400, "invalid_argument"},
		{"consistency not an object", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice", "consistency": "fully_consistent"}, 400, "invalid_argument"},
		{"not JSON", "/v1/check", "{", 400, "invalid_argument"},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			var code int
			var out map[string]any
			var hdr http.Header
			if s, ok := c.body.(string); ok {
				req, _ := http.NewRequest("POST", p.follower.srv.URL+c.path, strings.NewReader(s))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+apiKey)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				out = map[string]any{}
				_ = json.Unmarshal(raw, &out)
				code, hdr = resp.StatusCode, resp.Header
			} else {
				code, out, hdr = p.post(c.path, c.body)
			}
			if code != c.code || errCode(out) != c.errCode {
				t.Fatalf("%d %v, want %d %q", code, out, c.code, c.errCode)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("took %v", d)
			}
			if want := ""; code == 307 {
				want = p.leader.srv.URL + c.path
				if hdr.Get("Location") != want {
					t.Errorf("Location %q, want %q", hdr.Get("Location"), want)
				}
			} else if hdr.Get("Location") != want {
				t.Errorf("Location %q on a %d", hdr.Get("Location"), code)
			}
		})
	}
	// Without a key, a read with a new token is refused before it waits,
	// and says nothing of the leader.
	req, _ := http.NewRequest("POST", p.follower.srv.URL+"/v1/check",
		strings.NewReader(fmt.Sprintf(`{"resource":"doc:plan","permission":"view","subject":"user:alice","consistency":{"mode":"at_least_as_fresh","token":%q}}`, tok)))
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("Location") != "" || time.Since(start) > time.Second {
		t.Errorf("unauthenticated: %d %q after %v", resp.StatusCode, resp.Header.Get("Location"), time.Since(start))
	}
	// A body over the limit is refused as on a leader.
	code, out, _ := p.post("/v1/check", map[string]any{"resource": strings.Repeat("a", MaxBodyBytes)})
	if code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d %v", code, out)
	}
	if got := followerMetric(p.follower, `grantd_follower_token_reads_total{outcome="redirected"}`); got != "3" {
		t.Errorf("redirected reads: %s, want 3", got)
	}
}

// TestFollowerZeroWaitRedirectsAtOnce: a negative FollowerWait sends a
// read for a revision the follower lacks straight to the leader.
func TestFollowerZeroWaitRedirectsAtOnce(t *testing.T) {
	p := newReplicaPair(t, -1)
	tok := p.banned()
	start := time.Now()
	code, out, hdr := p.post("/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice",
		"consistency": map[string]string{"mode": "at_least_as_fresh", "token": tok}})
	if code != 307 || errCode(out) != "follower_behind" || hdr.Get("Location") != p.leader.srv.URL+"/v1/check" {
		t.Fatalf("%d %q %v", code, hdr.Get("Location"), out)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
	if p.follower.api.followWait != 0 {
		t.Errorf("follower wait %v", p.follower.api.followWait)
	}
	if q := newReplicaPair(t, 0); q.follower.api.followWait != DefaultFollowerWait {
		t.Errorf("default follower wait %v", q.follower.api.followWait)
	}
}

// TestFollowerWaitEndsWithClient: a client that gives up during the wait
// is neither redirected nor answered, and the wait stops with it.
func TestFollowerWaitEndsWithClient(t *testing.T) {
	p := newReplicaPair(t, time.Minute)
	tok := p.banned()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _, _, err := p.send(ctx, "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice",
		"consistency": map[string]string{"mode": "at_least_as_fresh", "token": tok}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	// The handler sees the client go and stops waiting.
	deadline := time.Now().Add(5 * time.Second)
	for followerMetric(p.follower, `grantd_http_requests_total{route="/v1/check",code="499"}`) != "1" {
		if time.Now().After(deadline) {
			t.Fatal("the follower kept waiting after the client left")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := followerMetric(p.follower, `grantd_follower_token_reads_total{outcome="redirected"}`); got != "0" {
		t.Errorf("redirected reads: %s, want 0", got)
	}
}

// TestLeaderRefusesNewerToken: without Leader, a token newer than the
// store is refused as before, with no wait and no redirect.
func TestLeaderRefusesNewerToken(t *testing.T) {
	p := newReplicaPair(t, 5*time.Second)
	p.leader.setup()
	future := p.leader.api.tokens.Encode(p.leader.st.Head() + 5)
	start := time.Now()
	code, out := p.leader.call("POST", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice",
		"consistency": map[string]string{"mode": "at_least_as_fresh", "token": future}})
	if code != 400 || errCode(out) != "invalid_argument" || time.Since(start) > time.Second {
		t.Fatalf("%d %v after %v", code, out, time.Since(start))
	}
	code, out = p.leader.call("POST", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice",
		"consistency": map[string]string{"mode": "fully_consistent"}})
	if code != 200 {
		t.Fatalf("fully_consistent on the leader: %d %v", code, out)
	}
}
