package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
)

// siem is the remote sink the e2e test ships to: audit.SinkHandler, the
// store cmd/authz-sink serves, over TLS on 127.0.0.1, with a switch that
// makes it answer 503 for a while, as a collector that is down.
type siem struct {
	*httptest.Server
	store  *audit.SinkStore
	caFile string
	down   atomic.Bool
	mu     sync.Mutex
	stored []audit.BatchHeader
}

const siemSecret = "siem-shipping-secret-0123456789abcdef"

func newSIEM(t *testing.T) *siem {
	t.Helper()
	st, err := audit.OpenSinkStore(t.TempDir(), audit.SinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s := &siem{store: st}
	h := &audit.SinkHandler{Store: st, Secrets: [][]byte{[]byte(siemSecret)}, OnBatch: func(b audit.BatchHeader) {
		s.mu.Lock()
		s.stored = append(s.stored, b)
		s.mu.Unlock()
	}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.down.Load() {
			http.Error(w, "collector unavailable", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	s.caFile = filepath.Join(t.TempDir(), "siem-ca.pem")
	if err := os.WriteFile(s.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); st.Close() })
	return s
}

func (s *siem) head(log string) uint64 {
	p, _ := s.store.Head(log)
	return p.Size
}

func (s *siem) batches(log string) []audit.BatchHeader {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.BatchHeader
	for _, b := range s.stored {
		if b.Log == log {
			out = append(out, b)
		}
	}
	return out
}

// records counts the complete records of an audit file.
func records(t *testing.T, path string) uint64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(bytes.Count(b, []byte("\n")))
}

// TestRunShipsAuditThroughRestart is the SIEM fed by audit batches: one
// "authz run" with serve and the gateway writing one audit file and mcp a
// file of its own, each shipped to a remote sink over TLS through the
// egress guard. The run is stopped with SIGTERM, restarted, outlives the
// sink being down, is killed with SIGKILL while every part writes, and is
// restarted again. At the end the sink holds both logs byte for byte,
// stored once each in order (it refuses a gap or a repeat), and each copy
// verifies as a chain on its own.
func TestRunShipsAuditThroughRestart(t *testing.T) {
	p := newPlatform(t)
	sink := newSIEM(t)
	chain := filepath.Join(p.dir, "audit.jsonl")
	mcpLog := filepath.Join(p.dir, "mcp-audit.jsonl")
	shipEnv := func(prefix, log string) []string {
		return []string{prefix + "AUDIT_SHIP_URL=" + sink.URL, prefix + "AUDIT_SHIP_LOG=" + log,
			prefix + "AUDIT_SHIP_SECRET=" + siemSecret, prefix + "AUDIT_SHIP_CA_FILE=" + sink.caFile,
			prefix + "AUDIT_SHIP_PRIVATE_NETWORKS=127.0.0.1/32", prefix + "AUDIT_SHIP_INTERVAL=100ms"}
	}
	// exec keeps the last of a repeated variable: these replace the
	// platform's empty audit logs.
	p.env = append(p.env, "GRANTD_AUDIT_LOG="+chain, "WICKET_AUDIT_LOG="+chain)
	p.env = append(p.env, shipEnv("GRANTD_", "node-1")...)
	p.env = append(p.env, shipEnv("WICKET_", "node-1")...)
	p.env = append(p.env, shipEnv("AUTHZ_MCP_", "node-1-mcp")...)
	// None of the secrets may reach the shipped copies or the logs.
	secrets := []string{siemSecret, runAPIKey, runAdminToken, runMCPAdmin, runUpToken}

	waitShipped := func(what string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			a, b := records(t, chain), records(t, mcpLog)
			if sink.head("node-1") == a && sink.head("node-1-mcp") == b {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the sink holds %d of %d and %d of %d records", what, sink.head("node-1"), a, sink.head("node-1-mcp"), b)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	rel := 0
	write := func(r *running, n int) {
		t.Helper()
		for range n {
			body := fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:d%d#viewer@user:u%d"}]}`, rel, rel)
			if code, b := p.mustDo("POST", "http://"+r.api+"/v1/relationships/write", runAPIKey, "application/json", body); code != 200 {
				t.Fatalf("write: %d %s", code, b)
			}
			rel++
		}
	}
	work := func(r *running, round int) {
		t.Helper()
		write(r, 5)
		if cookie, ok := p.login(r.public); !ok || p.forwardAuth(r.public, cookie) != 200 {
			t.Fatalf("round %d: sign-in through the gateway", round)
		}
		if id, _ := p.callEcho(r.agent, round%runAgents, fmt.Sprintf("round %d", round)); id == "" {
			t.Fatalf("round %d: no approval asked for", round)
		}
	}
	stopped := func(r *running) {
		t.Helper()
		if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, r.cmd); err != nil {
			t.Fatalf("exit after SIGTERM: %v", err)
		}
	}

	// 1. Shipping keeps up while the parts write.
	r := p.start()
	p.writeSchema(r.api)
	work(r, 0)
	waitShipped("running")
	_, metricsBody := p.mustDo("GET", "http://"+r.api+"/metrics", runAPIKey, "", "")
	m := regexp.MustCompile(`(?m)^authz_audit_shipped_position\{log="node-1"\} (\d+)$`).FindSubmatch(metricsBody)
	if m == nil {
		t.Fatalf("no authz_audit_shipped_position for node-1:\n%s", metricsBody)
	}
	if n, _ := strconv.ParseUint(string(m[1]), 10, 64); n == 0 || n > records(t, chain) {
		t.Fatalf("authz_audit_shipped_position %d of %d records", n, records(t, chain))
	}
	// One shipper for the file serve and the gateway share.
	r.lines.mu.Lock()
	shippers := map[string]int{}
	for _, l := range r.lines.lines {
		if l["msg"] == "shipping the audit log" {
			shippers[l["log"].(string)]++
		}
	}
	r.lines.mu.Unlock()
	if shippers["node-1"] != 1 || shippers["node-1-mcp"] != 1 {
		t.Fatalf("shippers started: %v, want one per file", shippers)
	}

	// 2. Written just before SIGTERM: shipped before the process exits,
	// without waiting for the next start.
	write(r, 3)
	stopped(r)
	if a, b := records(t, chain), records(t, mcpLog); sink.head("node-1") != a || sink.head("node-1-mcp") != b {
		t.Fatalf("after SIGTERM the sink holds %d of %d and %d of %d records", sink.head("node-1"), a, sink.head("node-1-mcp"), b)
	}
	for _, f := range []string{chain, mcpLog} {
		pos, err := audit.ReadShipped(f, "sink")
		if err != nil || pos.Size != records(t, f) {
			t.Fatalf("%s.shipped.sink: %+v %v", f, pos, err)
		}
	}

	// 3. Restarted while the sink is down: the parts serve and write as
	// usual, and once the sink is back the backlog goes out, starting
	// right after what it acknowledged before the restart.
	before := len(sink.batches("node-1"))
	acked := sink.head("node-1")
	sink.down.Store(true)
	r = p.start()
	work(r, 1)
	time.Sleep(300 * time.Millisecond)
	if sink.head("node-1") != acked {
		t.Fatal("a sink that is down stored records")
	}
	// The restart's records may reach the log a moment after the
	// requests that made them return; until they do, the sink already
	// holds everything the log does and waitShipped would return at once.
	for deadline := time.Now().Add(15 * time.Second); records(t, chain) <= acked; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the log holds %d records after the restart, the sink acknowledged %d before it", records(t, chain), acked)
		}
	}
	sink.down.Store(false)
	waitShipped("after the sink came back")
	if b := sink.batches("node-1")[before]; b.First != acked+1 {
		t.Fatalf("the first batch after the restart starts at record %d, want %d", b.First, acked+1)
	}

	// 4. SIGKILL while every part writes. Whatever the kill tore off is
	// cut at the next start; everything acknowledged by the sink is
	// still in the logs, and shipping resumes with no gap or repeat.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 3 {
		wg.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				switch i {
				case 0:
					body := fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:k%d#viewer@user:k%d"}]}`, n, n)
					p.do("POST", "http://"+r.api+"/v1/relationships/write", runAPIKey, "application/json", body, nil)
				case 1:
					p.login(r.public)
				case 2:
					// The last agent only, whose open requests soon reach
					// the limit; refused calls are audited too. Rounds
					// 0 to 2 ask as the other agents.
					body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"up.echo","arguments":{"text":"k%d"},`+
						`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, n)
					p.do("POST", "http://"+r.agent+"/mcp", agentKey(runAgents-1), "application/json", body, map[string]string{
						"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "up.echo"})
				}
			}
		})
	}
	deadline := time.Now().Add(10 * time.Second)
	for sink.head("node-1") < records(t, chain)-1 || sink.head("node-1") == acked || sink.head("node-1-mcp") == 0 {
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	r.kill(t)
	close(stop)
	wg.Wait()

	r = p.start()
	work(r, 2)
	waitShipped("after the kill")
	stopped(r)

	// The sink's copies are the logs, byte for byte, and verify.
	for _, c := range []struct{ log, path string }{{"node-1", chain}, {"node-1-mcp", mcpLog}} {
		want, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatal(err)
		}
		copyPath, err := sink.store.Path(c.log)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(copyPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: the sink's copy (%d bytes) differs from %s (%d bytes)", c.log, len(got), c.path, len(want))
		}
		for _, s := range secrets {
			if bytes.Contains(got, []byte(s)) {
				t.Fatalf("%s: a secret reached the sink", c.log)
			}
		}
		if code, out := runMain(t, "audit verify "+copyPath); code != 0 {
			t.Fatalf("authz audit verify %s: %d\n%s", copyPath, code, out)
		}
		// Every batch was stored once, in order: each starts right after
		// the one before it.
		batches := sink.batches(c.log)
		sort.SliceStable(batches, func(i, j int) bool { return batches[i].First < batches[j].First })
		next := uint64(1)
		for _, b := range batches {
			if b.First != next {
				t.Fatalf("%s: a batch starts at %d, want %d", c.log, b.First, next)
			}
			next = b.Last + 1
		}
		if next-1 != records(t, c.path) {
			t.Fatalf("%s: batches end at %d of %d records", c.log, next-1, records(t, c.path))
		}
	}
	// The kinds of records each part wrote all reached the sink.
	copyPath, _ := sink.store.Path("node-1")
	b, _ := os.ReadFile(copyPath)
	for _, ev := range []string{`"event":"authz.relationships_written"`, `"event":"authn.login_succeeded"`} {
		if !bytes.Contains(b, []byte(ev)) {
			t.Errorf("node-1 holds no %s record", ev)
		}
	}
	copyPath, _ = sink.store.Path("node-1-mcp")
	b, _ = os.ReadFile(copyPath)
	if !bytes.Contains(b, []byte(`"event":"approval_requested"`)) {
		t.Error("node-1-mcp holds no approval_requested record")
	}
}
