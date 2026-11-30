package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/enginetest"
)

var webhookSecret = strings.Repeat("w", 40)

// hookReceiver is a webhook endpoint that keeps the deliveries whose
// signature verifies, and counts the others.
type hookReceiver struct {
	srv    *httptest.Server
	caFile string
	now    func() time.Time
	mu     sync.Mutex
	events []approval.Event
	bad    int
	got    chan struct{}
}

func newHookReceiver(t *testing.T, now func() time.Time) *hookReceiver {
	h := &hookReceiver{now: now, got: make(chan struct{}, 64)}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		defer h.mu.Unlock()
		if err := approval.Verify([][]byte{[]byte(webhookSecret)}, r.Header, body, h.now(), 0); err != nil {
			h.bad++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var e approval.Event
		if err := json.Unmarshal(body, &e); err != nil {
			h.bad++
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		h.events = append(h.events, e)
		h.got <- struct{}{}
	}))
	t.Cleanup(h.srv.Close)
	h.caFile = filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.srv.Certificate().Raw})
	if err := os.WriteFile(h.caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *hookReceiver) await(t *testing.T, n int) []approval.Event {
	t.Helper()
	for range n {
		select {
		case <-h.got:
		case <-time.After(10 * time.Second):
			t.Fatalf("waited for %d events; have %d", n, len(h.snapshot()))
		}
	}
	return h.snapshot()
}

func (h *hookReceiver) snapshot() []approval.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]approval.Event(nil), h.events...)
}

// withWebhook points the gateway's approval events at h, as ParseConfig
// would with the secret in the environment.
func withWebhook(h *hookReceiver, mod func(*WebhookConfig)) func(*Config) {
	return func(c *Config) {
		w := WebhookConfig{URL: h.srv.URL + "/toolgate", SecretEnv: "HOOK", CAFile: h.caFile,
			PrivateNetworks: []string{"127.0.0.1"}, secrets: [][]byte{[]byte(webhookSecret)}}
		if mod != nil {
			mod(&w)
		}
		c.Approvals.Webhooks = append(c.Approvals.Webhooks, w)
	}
}

func (e *env) metricsText() string {
	var b bytes.Buffer
	_ = e.gw.m.Write(&b)
	return b.String()
}

// Every step of a two-person approval reaches the webhook, signed, in
// order, naming who acted; the arguments go only where asked for.
func TestApprovalWebhooks(t *testing.T) {
	f, err := enginetest.NewFake(quorumSchema, "group:oncall#member@user:carol", "group:oncall#member@user:dave")
	if err != nil {
		t.Fatal(err)
	}
	var e *env
	now := func() time.Time { return e.clk.now() }
	all := newHookReceiver(t, now)
	some := newHookReceiver(t, now)
	e = newEnv(t, noToolLimit, withAdmins, withWebhook(all, nil), withWebhook(some, func(w *WebhookConfig) {
		w.Events = []string{"approval.approved", "approval.denied"}
		w.IncludeArguments = true
	}))
	e.gw.opt.Engine = func(context.Context) (engine.Engine, error) { return f, nil }
	writePolicy(t, e, quorumPolicy)
	call := func(text string) reply {
		return e.call(aliceKey, "fake.translate", map[string]any{"text": text, "language": "de"}, lang("de"))
	}

	r := call("ship it")
	id, _ := r.errData()["approval_id"].(string)
	if r.errCode() != mcp.CodeApprovalPending || id == "" {
		t.Fatalf("first call: %s", r.raw)
	}
	call("ship it") // polling opens nothing new
	for _, k := range []string{carolAdminKey, daveAdminKey} {
		if r := e.adminAs(k, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":60}`); r.status != http.StatusOK {
			t.Fatalf("approve: %s", r.raw)
		}
	}
	if r := call("ship it"); r.body["error"] != nil {
		t.Fatalf("approved call: %s", r.raw)
	}
	id2 := call("roll back").errData()["approval_id"].(string)
	if r := e.adminAs(daveAdminKey, "POST", "/admin/approvals/"+id2+"/deny", `{"note":"not now"}`); r.status != http.StatusOK {
		t.Fatalf("deny: %s", r.raw)
	}

	got := all.await(t, 5)
	want := []struct {
		typ   approval.EventType
		id    string
		actor string
	}{
		{approval.EventRequested, id, ""}, {approval.EventPartiallyApproved, id, "carol"},
		{approval.EventApproved, id, "dave"}, {approval.EventRequested, id2, ""}, {approval.EventDenied, id2, "dave"},
	}
	for i, w := range want {
		ev := got[i]
		if ev.Type != w.typ || ev.Request.ID != w.id || ev.Actor != w.actor || ev.Request.AgentID != "alice-bot" ||
			ev.Request.Tool != "fake.translate" || len(ev.Request.ArgsHash) != 64 || string(ev.Request.Arguments) != "null" {
			t.Fatalf("event %d: %+v", i, ev)
		}
	}
	if got[2].Request.Status != approval.Approved || len(got[2].Request.Approvals) != 2 || got[4].Request.Note != "not now" {
		t.Fatalf("decisions: %+v", got)
	}
	sel := some.await(t, 2)
	if sel[0].Type != approval.EventApproved || sel[1].Type != approval.EventDenied ||
		string(sel[0].Request.Arguments) != `{"language":"de","text":"ship it"}` {
		t.Fatalf("filtered webhook: %+v", sel)
	}
	time.Sleep(20 * time.Millisecond)
	if all.bad+some.bad != 0 || len(all.snapshot()) != 5 || len(some.snapshot()) != 2 {
		t.Fatalf("bad %d+%d, %d and %d events", all.bad, some.bad, len(all.snapshot()), len(some.snapshot()))
	}
	m := e.metricsText()
	for _, line := range []string{`toolgate_approval_notifications_total{webhook="0",result="delivered"} 5`,
		`toolgate_approval_notifications_total{webhook="1",result="delivered"} 2`, `toolgate_approval_notifications_queued 0`} {
		if !strings.Contains(m, line) {
			t.Errorf("metrics lack %q:\n%s", line, m)
		}
	}
	if err := e.gw.Close(); err != nil {
		t.Fatal(err)
	}
}

// A webhook on the private network is refused unless private_networks
// allows it, and refusing it does not hold up the call.
func TestApprovalWebhookThroughTheEgressGuard(t *testing.T) {
	var e *env
	h := newHookReceiver(t, func() time.Time { return e.clk.now() })
	e = newEnv(t, noToolLimit, withWebhook(h, func(w *WebhookConfig) { w.PrivateNetworks = nil }))
	if r := e.call(aliceKey, "fake.translate", map[string]any{"text": "x", "language": "de"}, lang("de")); r.errCode() != mcp.CodeApprovalPending {
		t.Fatalf("call: %s", r.raw)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(e.metricsText(), `toolgate_approval_notifications_total{webhook="0",result="failed"} 1`) {
		if time.Now().After(deadline) {
			t.Fatalf("no failure counted:\n%s", e.metricsText())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(h.snapshot()) != 0 || strings.Contains(e.metricsText(), `result="retried"`) {
		t.Fatal("the guard let a delivery through, or it was retried")
	}
	if err := e.gw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookConfig(t *testing.T) {
	get := func(k string) string {
		switch k {
		case "HOOK":
			return webhookSecret
		case "OLD":
			return strings.Repeat("o", 32)
		case "SHORT":
			return "short"
		}
		return ""
	}
	cfg := func(hooks string) string {
		return `{"upstreams":[{"name":"u","url":"http://x/mcp"}],"approvals":{"webhooks":[` + hooks + `]}}`
	}
	hook := func(extra string) string {
		return `{"url":"https://hooks.example.com/t","secret_env":"HOOK"` + extra + `}`
	}
	for src, want := range map[string]string{
		cfg(`{"url":"http://hooks.example.com/t","secret_env":"HOOK"}`):                                        "https URL",
		cfg(`{"url":"https://hooks.example.com/t"}`):                                                           "secret_env is required",
		cfg(`{"url":"https://hooks.example.com/t","secret_env":"SHORT"}`):                                      "at least 32 bytes",
		cfg(`{"url":"https://hooks.example.com/t","secret_env":"UNSET"}`):                                      "at least 32 bytes",
		cfg(hook(`,"previous_secret_env":"SHORT"`)):                                                            "SHORT must hold",
		cfg(hook(`,"events":["approval.expired"]`)):                                                            "unknown event",
		cfg(hook(`,"private_networks":["10.0.0.0/33"]`)):                                                       "private_networks",
		cfg(hook(`,"private_networks":[` + strings.Repeat(`"10.0.0.1",`, MaxPrivateNetworks) + `"10.0.0.1"]`)): "more than",
		cfg(hook(``) + "," + hook(``)):                                                                         "configured twice",
		cfg(strings.TrimSuffix(strings.Repeat(hook(``)+",", MaxWebhooks+1), ",")):                              "at most",
		cfg(hook(`,"secret":"inline"`)):                                                                        "unknown field",
	} {
		if _, err := ParseConfig([]byte(src), get); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", src, err, want)
		}
	}
	c, err := ParseConfig([]byte(cfg(hook(`,"previous_secret_env":"OLD","events":["approval.requested"]`))), get)
	if err != nil {
		t.Fatal(err)
	}
	if w := c.Approvals.Webhooks[0]; len(w.secrets) != 2 || string(w.secrets[0]) != webhookSecret || string(w.secrets[1]) != get("OLD") {
		t.Fatalf("secrets: %q", w.secrets)
	}
	// Without getenv (commands that only mint tokens), secrets are not
	// read, and a gateway cannot be started from such a config.
	c, err = ParseConfig([]byte(cfg(hook(``))), nil)
	if err != nil || c.Approvals.Webhooks[0].secrets != nil {
		t.Fatalf("nil getenv: %v", err)
	}
	e := newEnv(t)
	opt := e.gw.opt
	opt.Config = c
	if _, err := New(opt); err == nil || !strings.Contains(err.Error(), "secret was not read") {
		t.Fatalf("New without the secret: %v", err)
	}
	c.Approvals.Webhooks[0].secrets = [][]byte{[]byte(webhookSecret)}
	c.Approvals.Webhooks[0].CAFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := New(opt); err == nil || !strings.Contains(err.Error(), "ca_file") {
		t.Fatalf("New with a missing CA file: %v", err)
	}
}
