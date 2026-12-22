package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// gateLog opens log files whose fsyncs wait, while hold is set, for the
// test to send the error they return (nil to succeed).
type gateLog struct {
	hold atomic.Bool
	held chan chan error
}

type gateFile struct {
	*os.File
	g *gateLog
}

func (g *gateLog) open(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	return &gateFile{File: f, g: g}, nil
}

func (f *gateFile) Sync() error {
	if f.g.hold.Load() {
		ch := make(chan error)
		f.g.held <- ch
		if err := <-ch; err != nil {
			return err
		}
	}
	return f.File.Sync()
}

// next waits for a held fsync.
func (g *gateLog) next(t *testing.T) chan error {
	t.Helper()
	select {
	case ch := <-g.held:
		return ch
	case <-time.After(10 * time.Second):
		t.Fatal("no fsync was held")
		return nil
	}
}

func (g *gateLog) release() {
	g.hold.Store(false)
	for {
		select {
		case ch := <-g.held:
			ch <- nil
		case <-time.After(100 * time.Millisecond):
			return
		}
	}
}

// newGateHarness serves a store whose log fsyncs the returned gate holds:
// the write-ahead log store (GRANTD_STORAGE=log) or a store on a disk
// store (GRANTD_STORAGE=disk).
func newGateHarness(t *testing.T, kind string) (*harness, *gateLog) {
	t.Helper()
	g := &gateLog{held: make(chan chan error)}
	var st *store.Store
	var closeAll func()
	switch kind {
	case "log":
		var err error
		st, err = store.Open(store.Options{Dir: t.TempDir(), LogFile: g.open})
		if err != nil {
			t.Fatal(err)
		}
		closeAll = func() { st.Close() }
	case "disk":
		d, err := diskstore.Open(t.TempDir(), diskstore.Options{LogFile: g.open})
		if err != nil {
			t.Fatal(err)
		}
		ts, err := store.NewTenants(d)
		if err == nil {
			st, err = store.Open(store.Options{Storage: ts})
		}
		if err != nil {
			d.Close()
			t.Fatal(err)
		}
		closeAll = func() {
			st.Close()
			d.Close()
		}
	}
	tok, _ := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	s, err := New(Config{Store: st, Tokens: tok, APIKeys: []string{apiKey}, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: httptest.NewServer(s), st: st, api: s}
	t.Cleanup(closeAll)
	t.Cleanup(h.srv.Close)
	t.Cleanup(g.release)
	return h, g
}

type keyedAnswer struct {
	code     int
	body     map[string]any
	replayed bool
	err      error
}

// keyed sends a request with an Idempotency-Key under ctx.
func keyed(ctx context.Context, srv *httptest.Server, path, key string, body any) keyedAnswer {
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Idempotency-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return keyedAnswer{err: err}
	}
	defer resp.Body.Close()
	out := map[string]any{}
	err = json.NewDecoder(resp.Body).Decode(&out)
	return keyedAnswer{code: resp.StatusCode, body: out, replayed: resp.Header.Get("Idempotent-Replayed") == "true", err: err}
}

func goKeyed(ctx context.Context, h *harness, path, key string, body any) chan keyedAnswer {
	ch := make(chan keyedAnswer, 1)
	go func() { ch <- keyed(ctx, h.srv, path, key, body) }()
	return ch
}

// timedOut sends a keyed request whose client gives up while the store
// holds its fsync: the injected timeout. It returns the held fsync.
func timedOut(t *testing.T, h *harness, g *gateLog, path, key string, body any) chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := goKeyed(ctx, h, path, key, body)
	gate := g.next(t) // the first attempt is in the store, waiting for the disk
	cancel()
	if a := <-first; !errors.Is(a.err, context.Canceled) {
		t.Fatalf("the first attempt answered before its client timed out: %+v", a)
	}
	return gate
}

// retries starts n retries and checks none answers while the first
// attempt is in flight.
func retries(t *testing.T, h *harness, n int, path, key string, body any) []chan keyedAnswer {
	t.Helper()
	out := make([]chan keyedAnswer, n)
	for i := range out {
		out[i] = goKeyed(context.Background(), h, path, key, body)
	}
	for _, ch := range out {
		select {
		case a := <-ch:
			t.Fatalf("a retry answered while the first attempt was in flight: %+v", a)
		case <-time.After(10 * time.Millisecond):
		}
	}
	return out
}

// TestIdempotentRetriesUnderTimeouts: a client times out on a keyed
// relationship write and a keyed filter delete while the store waits for
// the disk, and retries. On the write-ahead log store and on a disk store
// every retry waits for the first attempt and is answered with its
// result, marked Idempotent-Replayed, and the write commits exactly once;
// when the first attempt's fsync fails, the retries commit it once. The
// same key with another body is refused with 422 idempotency_key_reused.
func TestIdempotentRetriesUnderTimeouts(t *testing.T) {
	for _, kind := range []string{"log", "disk"} {
		t.Run(kind, func(t *testing.T) {
			h, g := newGateHarness(t, kind)
			h.ok("PUT", "/v1/schema", map[string]any{"schema": schemaSrc})
			const writePath, deletePath = "/v1/relationships/write", "/v1/relationships/delete"

			// A create, timed out and retried by four clients at once.
			create := map[string]any{"updates": []map[string]string{
				{"op": "create", "relationship": "doc:plan#viewer@user:ann"},
				{"op": "create", "relationship": "doc:plan#viewer@user:bob"},
				{"op": "create", "relationship": "doc:plan#viewer@user:cid"},
			}}
			head := h.st.Head()
			g.hold.Store(true)
			gate := timedOut(t, h, g, writePath, "create-1", create)
			waiting := retries(t, h, 4, writePath, "create-1", create)
			g.hold.Store(false)
			gate <- nil
			var token string
			for _, ch := range waiting {
				a := <-ch
				if a.err != nil || a.code != 200 || !a.replayed {
					t.Fatalf("retry: %+v", a)
				}
				if token == "" {
					token = a.body["written_at"].(string)
				}
				if a.body["written_at"] != token {
					t.Fatalf("retries got %v and %s", a.body["written_at"], token)
				}
			}
			if h.st.Head() != head+1 {
				t.Fatalf("head %d, want one revision after %d", h.st.Head(), head)
			}
			// Later retries, too; without the key the create conflicts.
			if a := keyed(context.Background(), h.srv, writePath, "create-1", create); a.code != 200 || !a.replayed || a.body["written_at"] != token {
				t.Fatalf("a later retry: %+v", a)
			}
			if code, out := h.call("POST", writePath, create); code != 409 {
				t.Fatalf("the create without a key: %d %v", code, out)
			}
			other := map[string]any{"updates": []map[string]string{{"op": "create", "relationship": "doc:plan#viewer@user:dee"}}}
			if a := keyed(context.Background(), h.srv, writePath, "create-1", other); a.code != 422 || errCode(a.body) != "idempotency_key_reused" {
				t.Fatalf("the key with another body: %+v", a)
			}
			if a := keyed(context.Background(), h.srv, writePath, "bad key", other); a.code != 400 || errCode(a.body) != "invalid_argument" {
				t.Fatalf("a key with a space: %+v", a)
			}

			// A page of a filter delete, timed out and retried: the retry
			// must not delete the next page.
			del := map[string]any{"filter": map[string]string{"resource_type": "doc", "resource_id": "plan"}, "limit": 2, "allow_partial": true}
			head = h.st.Head()
			g.hold.Store(true)
			gate = timedOut(t, h, g, deletePath, "page-1", del)
			waiting = retries(t, h, 2, deletePath, "page-1", del)
			g.hold.Store(false)
			gate <- nil
			for _, ch := range waiting {
				a := <-ch
				if a.err != nil || a.code != 200 || !a.replayed || a.body["deleted"] != float64(2) || a.body["partial"] != true {
					t.Fatalf("delete retry: %+v", a)
				}
			}
			out := h.ok("POST", "/v1/relationships/read", map[string]any{"filter": map[string]string{"resource_type": "doc"},
				"consistency": map[string]string{"mode": "fully_consistent"}})
			if rels := out["relationships"].([]any); len(rels) != 1 || h.st.Head() != head+1 {
				t.Fatalf("after the delete retries: %v at head %d", rels, h.st.Head())
			}

			// The first attempt's fsync fails: the retries commit it once.
			grant := map[string]any{"updates": []map[string]string{{"op": "create", "relationship": "doc:memo#owner@user:ann"}}}
			head = h.st.Head()
			g.hold.Store(true)
			gate = timedOut(t, h, g, writePath, "grant-1", grant)
			waiting = retries(t, h, 3, writePath, "grant-1", grant)
			g.hold.Store(false)
			gate <- syscall.EIO
			committed := 0
			for _, ch := range waiting {
				a := <-ch
				if a.err != nil || a.code != 200 {
					t.Fatalf("retry after a failed attempt: %+v", a)
				}
				if !a.replayed {
					committed++
				}
			}
			if committed != 1 || h.st.Head() != head+1 {
				t.Fatalf("%d retries committed, head %d after %d; want one commit", committed, h.st.Head(), head)
			}
		})
	}
}

// TestIdempotentReplayIsNotAudited: a replayed write answers from its
// first attempt, which was audited when it committed, so the audit log
// holds one record for it.
func TestIdempotentReplayIsNotAudited(t *testing.T) {
	h := newAuditHarness(t)
	h.do("PUT", "/v1/schema", apiKey, "", map[string]any{"schema": schemaSrc})
	body := map[string]any{"updates": []map[string]string{{"op": "create", "relationship": "doc:plan#viewer@user:ann"}}}
	var wg sync.WaitGroup
	tokens := make([]string, 3)
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := keyed(context.Background(), h.srv, "/v1/relationships/write", "once", body)
			if a.code == 200 {
				tokens[i], _ = a.body["written_at"].(string)
			}
		}()
	}
	wg.Wait()
	for _, tk := range tokens {
		if tk == "" || tk != tokens[0] {
			t.Fatalf("answers %v", tokens)
		}
	}
	writes := 0
	for _, r := range h.records() {
		if r.Action == "relationships.write" {
			writes++
		}
	}
	if writes != 1 {
		t.Fatalf("%d relationships.write records, want 1", writes)
	}
}
