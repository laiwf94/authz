package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/egress"
)

var (
	secretA = "whsec-approvalhook-test-0123456789abcdefgh"
	secretB = "whsec-approvalhook-old-0123456789abcdefghij"
)

// syncBuffer is an io.Writer the test can read while the server writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Split(strings.TrimSuffix(s.b.String(), "\n"), "\n")
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func event(t *testing.T, typ approval.EventType, actor string) (approval.Event, []byte) {
	t.Helper()
	q := approval.Request{ID: "apr_TEST", Status: approval.Pending, AgentID: "release-bot", Tool: "ops.deploy",
		ArgsHash: strings.Repeat("ab", 32), RuleID: "prod-deploy", ApprovalsRequired: 2,
		Approvals: []approval.Vote{{By: "carol", At: time.Unix(1700000000, 0).UTC()}}}
	e := approval.NewEvent(typ, q, actor, time.Now())
	body, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return e, body
}

// post sends one delivery signed by the gateway's own signing code.
func post(t *testing.T, h http.Handler, id string, ts time.Time, sig string, body []byte) int {
	t.Helper()
	req := httptest.NewRequest("POST", "/approvals", bytes.NewReader(body))
	if id != "" {
		req.Header.Set(approval.HeaderID, id)
	}
	if !ts.IsZero() {
		req.Header.Set(approval.HeaderTimestamp, strconv.FormatInt(ts.Unix(), 10))
	}
	if sig != "" {
		req.Header.Set(approval.HeaderSignature, sig)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

func secrets(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, v := range s {
		out[i] = []byte(v)
	}
	return out
}

// The receiver accepts what the gateway signs, once per webhook-id, and
// writes the event as one JSON line.
func TestReceiverAcceptsGatewaySignatures(t *testing.T) {
	var out syncBuffer
	r, err := newReceiver(secretA, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	e, body := event(t, approval.EventPartiallyApproved, "carol")
	now := time.Now()
	sig := approval.Sign(secrets(secretA), e.ID, now, body)
	if code := post(t, r, e.ID, now, sig, body); code != http.StatusNoContent {
		t.Fatalf("a signed delivery: %d", code)
	}
	// A retry of the same delivery is acknowledged and not handled again.
	if code := post(t, r, e.ID, now.Add(2*time.Second), approval.Sign(secrets(secretA), e.ID, now.Add(2*time.Second), body), body); code != http.StatusNoContent {
		t.Fatalf("a retried delivery: %d", code)
	}
	lines := out.lines()
	if len(lines) != 1 {
		t.Fatalf("recorded %d lines, want 1: %q", len(lines), out.String())
	}
	var got approval.Event
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil || got.ID != e.ID || got.Type != e.Type || got.Actor != "carol" ||
		got.Request.ID != "apr_TEST" || len(got.Request.Approvals) != 1 {
		t.Fatalf("recorded %q (%v)", lines[0], err)
	}

	// While the secret is rotated the gateway signs with both, and a
	// receiver holding either accepts.
	both := approval.Sign(secrets(secretA, secretB), "evt_rot", now, body)
	for _, rs := range [][2]string{{secretA, ""}, {secretB, ""}, {secretA, secretB}, {"whsec-unrelated-0123456789abcdefghijklmn", secretB}} {
		rr, err := newReceiver(rs[0], rs[1], &syncBuffer{})
		if err != nil {
			t.Fatal(err)
		}
		if code := post(t, rr, "evt_rot", now, both, body); code != http.StatusNoContent {
			t.Fatalf("receiver with %q/%q, delivery signed by both: %d", rs[0], rs[1], code)
		}
	}
	// A receiver that kept only the old secret accepts the new one's
	// deliveries once it lists both.
	rr, _ := newReceiver(secretB, secretA, &syncBuffer{})
	if code := post(t, rr, "evt_new", now, approval.Sign(secrets(secretA), "evt_new", now, body), body); code != http.StatusNoContent {
		t.Fatalf("delivery signed by the previous secret: %d", code)
	}
}

// Every way a delivery can be wrong is refused before its body is parsed,
// and nothing is recorded.
func TestReceiverRefusals(t *testing.T) {
	var out syncBuffer
	r, err := newReceiver(secretA, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	r.now = func() time.Time { return now }
	e, body := event(t, approval.EventApproved, "dave")
	sign := func(id string, ts time.Time, b []byte) string { return approval.Sign(secrets(secretA), id, ts, b) }
	good := sign(e.ID, now, body)
	altered := bytes.Replace(body, []byte(`"dave"`), []byte(`"mallory"`), 1)
	cases := []struct {
		name string
		id   string
		ts   time.Time
		sig  string
		body []byte
		want int
	}{
		{"no id", "", now, good, body, 401},
		{"no timestamp", e.ID, time.Time{}, good, body, 401},
		{"no signature", e.ID, now, "", body, 401},
		{"altered body", e.ID, now, good, altered, 401},
		{"other id", "evt_other", now, good, body, 401},
		{"other timestamp", e.ID, now.Add(time.Second), good, body, 401},
		{"stale", e.ID, now.Add(-tolerance - time.Second), sign(e.ID, now.Add(-tolerance-time.Second), body), body, 401},
		{"from the future", e.ID, now.Add(tolerance + time.Second), sign(e.ID, now.Add(tolerance+time.Second), body), body, 401},
		{"wrong secret", e.ID, now, approval.Sign(secrets(secretB), e.ID, now, body), body, 401},
		{"other version", e.ID, now, "v2," + strings.TrimPrefix(good, "v1,"), body, 401},
		{"no version", e.ID, now, strings.TrimPrefix(good, "v1,"), body, 401},
		{"not base64", e.ID, now, "v1,!!!", body, 401},
		{"signed garbage", e.ID, now, sign(e.ID, now, []byte("{}")), []byte("{}"), 400},
		{"signed non-JSON", e.ID, now, sign(e.ID, now, []byte("x")), []byte("x"), 400},
	}
	for _, c := range cases {
		if code := post(t, r, c.id, c.ts, c.sig, c.body); code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	// Timestamps the gateway never sends.
	for _, ts := range []string{"1e9", "+1800000000", "01800000000", "now", ""} {
		req := httptest.NewRequest("POST", "/", bytes.NewReader(body))
		req.Header.Set(approval.HeaderID, e.ID)
		req.Header.Set(approval.HeaderSignature, good)
		req.Header.Set(approval.HeaderTimestamp, ts)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 401 {
			t.Errorf("timestamp %q: %d", ts, w.Code)
		}
	}
	if out.String() != "" {
		t.Fatalf("refused deliveries were recorded: %q", out.String())
	}
	// Within the tolerance, either side, it is accepted.
	for _, d := range []time.Duration{-tolerance, tolerance} {
		id := "evt_edge" + d.String()
		if code := post(t, r, id, now.Add(d), sign(id, now.Add(d), body), body); code != 204 {
			t.Errorf("timestamp %s away: %d", d, code)
		}
	}

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", w.Code, w.Header())
	}
	big := bytes.Repeat([]byte("x"), maxBodyBytes+1)
	if code := post(t, r, "evt_big", now, sign("evt_big", now, big), big); code != http.StatusRequestEntityTooLarge {
		t.Errorf("an oversized body: %d", code)
	}
}

// Accepted ids are forgotten once their deliveries would be stale anyway.
func TestReceiverForgetsOldIDs(t *testing.T) {
	r, _ := newReceiver(secretA, "", &syncBuffer{})
	now := time.Unix(1800000000, 0)
	r.now = func() time.Time { return now }
	for i := range 50 {
		r.handled("evt_"+strconv.Itoa(i), now)
	}
	if !r.handled("evt_7", now) {
		t.Fatal("an id accepted a moment ago was not remembered")
	}
	now = now.Add(2*tolerance + time.Minute)
	r.handled("evt_new", now)
	if len(r.seen) != 1 {
		t.Fatalf("%d ids remembered after they went stale, want 1", len(r.seen))
	}
}

func TestReceiverConfig(t *testing.T) {
	for _, c := range [][2]string{{"", ""}, {"short", ""}, {secretA, "short"}} {
		if _, err := newReceiver(c[0], c[1], &syncBuffer{}); err == nil {
			t.Errorf("secrets %q/%q accepted", c[0], c[1])
		}
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	ctx := context.Background()
	for name, m := range map[string]map[string]string{
		"no secret":     {},
		"cert, no key":  {"APPROVALHOOK_SECRET": secretA, "APPROVALHOOK_TLS_CERT": "c.pem", "APPROVALHOOK_ADDR": "127.0.0.1:0"},
		"bad address":   {"APPROVALHOOK_SECRET": secretA, "APPROVALHOOK_ADDR": "127.0.0.1:99999"},
		"missing certs": {"APPROVALHOOK_SECRET": secretA, "APPROVALHOOK_ADDR": "127.0.0.1:0", "APPROVALHOOK_TLS_CERT": "/nonexistent/c.pem", "APPROVALHOOK_TLS_KEY": "/nonexistent/k.pem"},
	} {
		if err := run(ctx, env(m), &syncBuffer{}, nil); err == nil {
			t.Errorf("%s: run returned nil", name)
		}
	}
}

// The gateway's notifier delivers to the receiver over TLS, through the
// egress guard, and the receiver records every event once; the receiver
// stops cleanly when its context ends.
func TestNotifierToReceiver(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := selfSigned(t, dir)
	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	env := map[string]string{"APPROVALHOOK_SECRET": secretA, "APPROVALHOOK_ADDR": "127.0.0.1:0",
		"APPROVALHOOK_TLS_CERT": certFile, "APPROVALHOOK_TLS_KEY": keyFile}
	go func() { done <- run(ctx, func(k string) string { return env[k] }, &out, func(a string) { addrc <- a }) }()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("run: %v", err)
	}

	var mu sync.Mutex
	results := map[string]int{}
	n, err := approval.NewNotifier(approval.NotifierConfig{
		URL: "https://" + addr + "/approvals", Secrets: secrets(secretA),
		Guard:   egress.New(netip.MustParsePrefix("127.0.0.0/8")),
		RootCAs: pool, MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		OnResult: func(result string) { mu.Lock(); results[result]++; mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, typ := range approval.EventTypes {
		e, _ := event(t, typ, "carol")
		ids = append(ids, e.ID)
		if !n.Enqueue(e) {
			t.Fatal("queue full")
		}
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer ccancel()
	if err := n.Close(cctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if results["delivered"] != len(approval.EventTypes) || len(results) != 1 {
		t.Fatalf("delivery results %v", results)
	}
	mu.Unlock()
	lines := out.lines()
	if len(lines) != len(ids) {
		t.Fatalf("recorded %d events, want %d: %q", len(lines), len(ids), out.String())
	}
	for i, l := range lines {
		var e approval.Event
		if err := json.Unmarshal([]byte(l), &e); err != nil || e.ID != ids[i] || e.Type != approval.EventTypes[i] {
			t.Fatalf("line %d: %q (%v)", i, l, err)
		}
	}

	// A notifier with the wrong secret is refused, and does not retry.
	results = map[string]int{}
	bad, err := approval.NewNotifier(approval.NotifierConfig{
		URL: "https://" + addr + "/approvals", Secrets: secrets(secretB),
		Guard: egress.New(netip.MustParsePrefix("127.0.0.0/8")), RootCAs: pool,
		OnResult: func(result string) { mu.Lock(); results[result]++; mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := event(t, approval.EventDenied, "dave")
	bad.Enqueue(e)
	if err := bad.Close(cctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if results["failed"] != 1 || len(results) != 1 {
		t.Fatalf("a delivery under the wrong secret: %v", results)
	}
	mu.Unlock()
	if got := len(out.lines()); got != len(ids) {
		t.Fatalf("a refused delivery was recorded: %d lines", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run after its context ended: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		t.Fatal("still listening after run returned")
	}
}

// selfSigned writes a certificate for 127.0.0.1 and its key, and returns
// a pool trusting it.
func selfSigned(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "approvalhook test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return certFile, keyFile, pool
}
