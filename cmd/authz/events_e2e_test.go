package main

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/events"
)

const (
	indexSecret = "search-index-hook-secret-0123456789ab"
	indexAPIKey = "events-e2e-api-key-0123456789"
	indexToken  = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

// searchIndex is the consumer of the e2e test: a TLS receiver on
// 127.0.0.1 that verifies every delivery's signature over the raw body and
// keeps, as a search index would, the set of relationships the
// relationship events describe. Deliveries are at least once: one whose
// sequence it has applied is acknowledged and ignored, and one that skips
// a sequence is a failure.
type searchIndex struct {
	*httptest.Server
	caFile string
	down   atomic.Bool
	// api is the node's address; read reads the store at a token.
	api  atomic.Pointer[string]
	read func(api, token string) (map[string]bool, error)

	mu      sync.Mutex
	rels    map[string]bool
	seq     uint64
	token   string
	repeats int
	resyncs []string // reasons
	bad     []string
}

func newSearchIndex(t *testing.T) *searchIndex {
	t.Helper()
	ix := &searchIndex{rels: map[string]bool{}}
	ix.Server = httptest.NewTLSServer(http.HandlerFunc(ix.serveHTTP))
	ix.caFile = filepath.Join(t.TempDir(), "index-ca.pem")
	if err := os.WriteFile(ix.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ix.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ix.Close)
	return ix
}

func (ix *searchIndex) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || ix.down.Load() {
		http.Error(w, "index unavailable", http.StatusServiceUnavailable)
		return
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if err := events.VerifyWebhook([][]byte{[]byte(indexSecret)}, r.Header, body, time.Now(), events.DefaultTolerance); err != nil {
		ix.bad = append(ix.bad, "signature: "+err.Error())
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var d events.WebhookBody
	if err := json.Unmarshal(body, &d); err != nil || d.Subscription != "search" {
		ix.bad = append(ix.bad, fmt.Sprintf("delivery %q: %v", d.Subscription, err))
		http.Error(w, "bad delivery", http.StatusBadRequest)
		return
	}
	switch {
	case d.Sequence <= ix.seq:
		ix.repeats++
		return
	case d.Sequence != ix.seq+1:
		ix.bad = append(ix.bad, fmt.Sprintf("sequence %d after %d", d.Sequence, ix.seq))
	}
	ix.seq = d.Sequence
	var data struct {
		Token        string `json:"token"`
		Relationship string `json:"relationship"`
		Reason       string `json:"reason"`
	}
	if err := json.Unmarshal(d.Event.Data, &data); err != nil {
		ix.bad = append(ix.bad, "data: "+err.Error())
	}
	if d.Event.Type == "relationship.resync" {
		// Changes were lost to the feed: read the relationships at the
		// token, then apply the events that follow. A failed read is
		// answered 503, so the event comes again.
		api := ix.api.Load()
		rels, err := ix.read(*api, data.Token)
		if err != nil {
			ix.seq--
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		ix.rels, ix.token = rels, data.Token
		ix.resyncs = append(ix.resyncs, data.Reason)
		return
	}
	switch d.Event.Type {
	case "relationship.written":
		ix.rels[data.Relationship] = true
	case "relationship.deleted":
		delete(ix.rels, data.Relationship)
	default:
		ix.bad = append(ix.bad, "unexpected "+d.Event.Type+" "+data.Reason)
	}
	ix.token = data.Token
}

func (ix *searchIndex) snapshot() (map[string]bool, string, []string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	return maps.Clone(ix.rels), ix.token, slices.Clone(ix.bad)
}

func (ix *searchIndex) resynced() []string {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	return slices.Clone(ix.resyncs)
}

// serveNode is one "authz serve -config" process.
type serveNode struct {
	cmd   *exec.Cmd
	addr  string
	mu    sync.Mutex
	lines []string
}

func startServeNode(t *testing.T, config string, ix *searchIndex) *serveNode {
	t.Helper()
	cmd, sc := startMain(t, "serve -config "+config)
	n := &serveNode{cmd: cmd}
	addr := make(chan string, 1)
	go func() {
		for sc.Scan() {
			line := sc.Text()
			n.mu.Lock()
			n.lines = append(n.lines, line)
			n.mu.Unlock()
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "listening" {
				addr <- m["addr"].(string)
			}
		}
		close(addr)
	}()
	select {
	case a, ok := <-addr:
		if !ok {
			t.Fatalf("serve exited before listening:\n%s", n.log())
		}
		n.addr = a
		ix.api.Store(&a)
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not start")
	}
	return n
}

func (n *serveNode) log() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return strings.Join(n.lines, "\n")
}

// TestServeFeedsSearchIndexThroughRestart is the search index fed by
// relationship webhooks: "authz serve -config" on a data directory, with a
// subscription to the authz track's relationship events delivered over TLS
// through the egress guard to an index that verifies every signature. The
// node is stopped with SIGTERM while the index is down, restarted, killed
// with SIGKILL while clients write, and restarted again. At the end the
// index holds exactly the store's relationships, every write the API
// acknowledged among them, the deliveries reached it in queue order with
// no gap, and the token of the last change it applied reads the store at
// exactly what it holds. Run on both kinds of storage.
func TestServeFeedsSearchIndexThroughRestart(t *testing.T) {
	for _, storage := range []string{"log", "disk"} {
		t.Run(storage, func(t *testing.T) { testSearchIndex(t, storage) })
	}
}

func testSearchIndex(t *testing.T, storage string) {
	ix := newSearchIndex(t)
	dir := t.TempDir()
	secretFile := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	config := filepath.Join(dir, "authz.json")
	writeJSONFile(t, config, map[string]any{"version": 1, "serve": map[string]any{
		"addr": "127.0.0.1:0", "data_dir": filepath.Join(dir, "data"), "storage": storage,
		"api_keys":  map[string]string{"file": secretFile("api-keys", indexAPIKey)},
		"token_key": map[string]string{"file": secretFile("token-key", indexToken)},
		"events": map[string]any{
			"ca_file": ix.caFile, "private_networks": []string{"127.0.0.1/32"},
			"min_backoff": "20ms", "max_backoff": "200ms", "max_attempts": 100,
			"subscriptions": []map[string]any{{
				"id": "search", "tracks": []string{"authz"}, "types": []string{"relationship.*"},
				"endpoint": ix.URL + "/hooks/authz",
				"secret":   map[string]string{"file": secretFile("search-hook", indexSecret)},
			}},
		},
	}})
	client := &http.Client{Timeout: 5 * time.Second}
	call := func(n *serveNode, method, path, body string) (int, []byte, error) {
		req, _ := http.NewRequest(method, "http://"+n.addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+indexAPIKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, b, err
	}
	must := func(n *serveNode, method, path, body string) []byte {
		t.Helper()
		code, b, err := call(n, method, path, body)
		if err != nil || code != 200 {
			t.Fatalf("%s %s: %d %s %v", method, path, code, b, err)
		}
		return b
	}
	// read reads every relationship the store holds, fully consistent,
	// or at token's revision exactly.
	read := func(addr, token string) (map[string]bool, error) {
		n := &serveNode{addr: addr}
		cons := `{"mode": "fully_consistent"}`
		if token != "" {
			cons = `{"mode": "at_exact_snapshot", "token": "` + token + `"}`
		}
		out := map[string]bool{}
		cursor := ""
		for {
			var page struct {
				Relationships []string `json:"relationships"`
				Cursor        string   `json:"cursor"`
			}
			code, b, err := call(n, "POST", "/v1/relationships/read", `{"filter": {"resource_type": "doc"}, "limit": 1000, "cursor": "`+cursor+`", "consistency": `+cons+`}`)
			if err == nil && code != 200 {
				err = fmt.Errorf("read: %d %s", code, b)
			}
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(b, &page); err != nil {
				return nil, err
			}
			for _, r := range page.Relationships {
				out[r] = true
			}
			if cursor = page.Cursor; cursor == "" {
				return out, nil
			}
		}
	}
	ix.read = read
	stored := func(n *serveNode, token string) map[string]bool {
		t.Helper()
		out, err := read(n.addr, token)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	waitMirror := func(what string, want map[string]bool) string {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			got, tok, bad := ix.snapshot()
			if len(bad) > 0 {
				t.Fatalf("%s: %v", what, bad)
			}
			if maps.Equal(got, want) {
				return tok
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the index holds %d relationships, the store %d", what, len(got), len(want))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	sigterm := func(n *serveNode) {
		t.Helper()
		if err := n.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, n.cmd); err != nil {
			t.Fatalf("exit after SIGTERM: %v\n%s", err, n.log())
		}
	}
	next := 0
	write := func(n *serveNode, k int) {
		t.Helper()
		for range k {
			// Two changes in one revision: index 0 and 1 of count 2.
			must(n, "POST", "/v1/relationships/write", fmt.Sprintf(
				`{"updates":[{"op":"touch","relationship":"doc:d%d#viewer@user:u%d"},{"op":"touch","relationship":"doc:d%d#editor@user:u%d"}]}`,
				next, next, next, next))
			next++
		}
	}
	remove := func(n *serveNode, i int) {
		t.Helper()
		must(n, "POST", "/v1/relationships/write", fmt.Sprintf(`{"updates":[{"op":"delete","relationship":"doc:d%d#editor@user:u%d"}]}`, i, i))
	}
	schema, _ := json.Marshal(map[string]string{"schema": "definition user {}\n\ndefinition doc {\n  relation viewer: user\n  relation editor: user\n}\n"})

	// 1. The index follows the writes.
	n := startServeNode(t, config, ix)
	must(n, "PUT", "/v1/schema", string(schema))
	write(n, 30)
	for i := range 5 {
		remove(n, i*3)
	}
	waitMirror("running", stored(n, ""))

	// 2. The index goes down; writes before SIGTERM and after the restart
	// queue up on disk and arrive once it is back.
	ix.down.Store(true)
	write(n, 10)
	remove(n, 20)
	sigterm(n)
	n = startServeNode(t, config, ix)
	write(n, 10)
	time.Sleep(200 * time.Millisecond)
	ix.down.Store(false)
	waitMirror("after the restart", stored(n, ""))
	if got := ix.resynced(); len(got) != 0 {
		t.Fatalf("a restart after SIGTERM made the bridge resync: %q", got)
	}

	// 3. SIGKILL while clients write: every write the API acknowledged is
	// published after the next start, with no gap in the queue.
	var (
		wg    sync.WaitGroup
		stop  = make(chan struct{})
		ackMu sync.Mutex
		acked []string
	)
	for w := range 3 {
		wg.Go(func() {
			for k := 0; ; k++ {
				select {
				case <-stop:
					return
				default:
				}
				rel := fmt.Sprintf("doc:k%d-%d#viewer@user:k%d", w, k, k)
				code, _, err := call(n, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"`+rel+`"}]}`)
				if err == nil && code == 200 {
					ackMu.Lock()
					acked = append(acked, rel)
					ackMu.Unlock()
				}
			}
		})
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		ackMu.Lock()
		k := len(acked)
		ackMu.Unlock()
		if k >= 60 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := n.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	n.cmd.Wait()
	close(stop)
	wg.Wait()
	if len(acked) == 0 {
		t.Fatal("no write was acknowledged before the kill")
	}

	n = startServeNode(t, config, ix)
	write(n, 5)
	want := stored(n, "")
	for _, rel := range acked {
		if !want[rel] {
			t.Fatalf("acknowledged write %s is not in the store after the kill", rel)
		}
	}
	tok := waitMirror("after the kill", want)
	// The disk store keeps the changes the bridge had not queued when the
	// node was killed, and they are published. The log store keeps no
	// history across a restart, so its bridge sends relationship.resync
	// and the index reads the relationships at its token instead.
	switch got := ix.resynced(); {
	case storage == "disk" && len(got) != 0:
		t.Fatalf("resyncs on a disk store: %q", got)
	case storage == "log" && len(got) > 1, len(got) == 1 && got[0] != "expired":
		t.Fatalf("resyncs after one kill: %q", got)
	}

	// 4. The token of the last change the index applied reads the store
	// at exactly what the index holds: a consumer resumes from it.
	if got := stored(n, tok); !maps.Equal(got, want) {
		t.Fatalf("read at the index's token: %d relationships, the index holds %d", len(got), len(want))
	}
	sigterm(n)
	if strings.Contains(n.log(), indexSecret) {
		t.Fatal("the hook secret reached the log")
	}
	for _, l := range []string{`"msg":"event stream"`, `"subscriptions":1`} {
		if !strings.Contains(n.log(), l) {
			t.Fatalf("no %s in the log:\n%s", l, n.log())
		}
	}
	ix.mu.Lock()
	t.Logf("%s: %d relationships, %d deliveries, %d repeats", storage, len(ix.rels), ix.seq, ix.repeats)
	ix.mu.Unlock()
}
