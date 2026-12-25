package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/events"
	"github.com/laiwf94/authz/internal/platform/metrics"
	pstorage "github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

const (
	hookSecret     = "events-hook-secret-0123456789abcdef"
	hookPrevious   = "events-hook-previous-0123456789abcd"
	hookOther      = "events-other-secret-0123456789abcdef"
	eventsTestCert = `-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgIQIRi6zePL6mKjOipn+dNuaTAKBggqhkjOPQQDAjASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTE3MTAyMDE5NDMwNloXDTE4MTAyMDE5NDMwNlow
EjEQMA4GA1UEChMHQWNtZSBDbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD0d
7VNhbWvZLWPuj/RtHFjvtJBEwOkhbN/BnnE8rnZR8+sbwnc/KhCk3FhnpHZnQz7B
5aETbbIgmuvewdjvSBSjYzBhMA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggr
BgEFBQcDATAPBgNVHRMBAf8EBTADAQH/MCkGA1UdEQQiMCCCDmxvY2FsaG9zdDo1
NDUzgg4xMjcuMC4wLjE6NTQ1MzAKBggqhkjOPQQDAgNIADBFAiEA2zpJEPQyz6/l
Wf86aX6PepsntZv2GYlA5UpabfT2EZICICpJ5h/iI+i341gBmLiAFQOyTDT+/wQc
6MF9+Yw1Yy0t
-----END CERTIFICATE-----
`
)

func eventsSchema(t *testing.T, doc string, environ ...string) *pcfg.Result {
	t.Helper()
	return pcfg.MustSchema(Section()).Check([]byte(`{"version": 1, "serve": {"events": `+doc+`}}`),
		append([]string{"AUTHZ_SERVE_API_KEYS=" + sectionKey}, environ...))
}

func TestEventsSettings(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, []byte(eventsTestCert), 0o600)
	doc := `{"ca_file": "` + ca + `", "private_networks": ["10.0.0.0/8", "127.0.0.1"], "max_lag": "30s", "max_attempts": 3,
	  "min_backoff": "50ms", "max_backoff": "2s", "subscriptions": [
	  {"id": "search", "tracks": ["authz"], "types": ["relationship.*"], "filter": "data.resource_type == 'doc'",
	   "endpoint": "https://index.example/hook", "secret": {"env": "HS"}, "previous_secret": {"env": "HP"}, "max_pending": 10},
	  {"id": "all", "tenants": [], "endpoint": "http://10.1.2.3/h", "secret": {"env": "HO"}, "disabled": true, "max_lag_seconds": 60}]}`
	r := eventsSchema(t, doc, "HS="+hookSecret, "HP="+hookPrevious, "HO="+hookOther)
	if err := r.Problems.Err(); err != nil {
		t.Fatal(err)
	}
	c, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	e := c.events
	if !e.enabled() || len(e.subs) != 2 || e.subs[0].ID != "search" || e.subs[1].ID != "all" || !e.subs[1].Disabled ||
		e.subs[0].MaxPending != 10 || e.subs[1].MaxLagSeconds != 60 || e.roots == nil || e.maxLag != 30*time.Second ||
		e.maxAttempts != 3 || e.minBackoff != 50*time.Millisecond || e.maxBackoff != 2*time.Second {
		t.Fatalf("%+v", e)
	}
	if got := e.secrets["search"]; len(got) != 2 || string(got[0]) != hookSecret || string(got[1]) != hookPrevious {
		t.Fatalf("search secrets: %q", got)
	}
	if got := e.secrets["all"]; len(got) != 1 || string(got[0]) != hookOther {
		t.Fatalf("all secrets: %q", got)
	}
	if !e.equal(e) {
		t.Fatal("a configuration differs from itself")
	}
	// No subscriptions: no event stream.
	r = eventsSchema(t, `{"subscriptions": []}`)
	if c, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName)); err != nil || c.events.enabled() {
		t.Fatalf("no subscriptions: %+v %v", c.events, err)
	}
}

func TestEventsSettingsProblems(t *testing.T) {
	sub := func(members string) string {
		return `{"subscriptions": [{"id": "s", ` + members + `}]}`
	}
	with := func(members string) string {
		return `{"subscriptions": [{"id": "s", "endpoint": "https://h.example/", "secret": {"env": "HS"}}], ` + members + `}`
	}
	missing := filepath.Join(t.TempDir(), "nope.pem")
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(notPEM, []byte("no"), 0o600)
	for doc, want := range map[string]string{
		sub(`"endpoint": "ftp://h/", "secret": {"env": "HS"}`):                                             `$.serve.events.subscriptions[0]: subscription s: endpoint: "ftp://h/": want an http or https URL`,
		sub(`"endpoint": "https://h.example/", "secret": {"env": "HS"}, "tracks": ["billing"]`):            `$.serve.events.subscriptions[0]: subscription s: unknown track "billing"`,
		sub(`"endpoint": "https://h.example/", "secret": {"env": "HS"}, "filter": "data.x +"`):             `$.serve.events.subscriptions[0]: subscription s: filter:`,
		sub(`"endpoint": "https://h.example/", "secret": {"env": "SHORT"}`):                                `$.serve.events.subscriptions[0].secret: must be at least 32 bytes`,
		sub(`"endpoint": "https://h.example/", "secret": {"env": "HS"}, "previous_secret": {"env": "HS"}`): `$.serve.events.subscriptions[0].previous_secret: is the same as secret`,
		`{"subscriptions": [{"id": "s", "endpoint": "https://h.example/"}]}`:                               `$.serve.events.subscriptions[0].secret: is required: every delivery is signed`,
		`{"subscriptions": [{"id": "s", "endpoint": "https://a.example/", "secret": {"env": "HS"}},
		  {"id": "s", "endpoint": "https://b.example/", "secret": {"env": "HS"}}]}`: `$.serve.events.subscriptions[1].id: repeats the id "s" of subscription 0`,
		`{"private_networks": ["10.0.0.0/8"]}`:           `$.serve.events.subscriptions: lists no subscription: the other members of events need at least one`,
		with(`"ca_file": "` + missing + `"`):             `$.serve.events.ca_file: open ` + missing,
		with(`"ca_file": "` + notPEM + `"`):              `$.serve.events.ca_file: ` + notPEM + ` holds no PEM certificate`,
		with(`"private_networks": ["nope"]`):             `$.serve.events.private_networks:`,
		with(`"max_lag": "200h"`):                        `$.serve.events.max_lag: must be from 0s to 168h0m0s`,
		with(`"max_attempts": 101`):                      `$.serve.events.max_attempts: must be from 1 to 100 (0 for 8)`,
		with(`"min_backoff": "2h"`):                      `$.serve.events.min_backoff: must be from 0s to 1h`,
		with(`"max_backoff": "25h"`):                     `$.serve.events.max_backoff: must be from 0s to 24h`,
		with(`"min_backoff": "2s", "max_backoff": "1s"`): `$.serve.events.max_backoff: must not be less than min_backoff`,
		with(`"private_networks": [` + strings.Repeat(`"10.0.0.1",`, 16) + `"10.0.0.2"]`): `$.serve.events.private_networks: has more than 16 entries`,
	} {
		r := eventsSchema(t, doc, "HS="+hookSecret, "SHORT=too-short")
		if got := fmt.Sprint(r.Problems.Err()); !strings.Contains(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", doc, got, want)
		}
	}
	// settingsConfig refuses what the check refuses, with the first problem.
	var s Settings
	defaultSettings(&s)
	s.APIKeys = secret(t, sectionKey)
	s.Events.Subscriptions = []SubscriptionSettings{{ID: "s", Endpoint: "https://h.example/"}}
	if _, err := settingsConfig(&s); err == nil || err.Error() != "$.serve.events.subscriptions[0].secret: is required: every delivery is signed" {
		t.Fatalf("settingsConfig: %v", err)
	}
	s.Events.Subscriptions = make([]SubscriptionSettings, events.MaxSubscriptions+1)
	for i := range s.Events.Subscriptions {
		s.Events.Subscriptions[i] = SubscriptionSettings{ID: fmt.Sprintf("s%d", i), Endpoint: "https://h.example/", Secret: secret(t, hookSecret)}
	}
	if _, err := settingsConfig(&s); err == nil || !strings.HasPrefix(err.Error(), "$.serve.events.subscriptions: lists") {
		t.Fatalf("too many subscriptions: %v", err)
	}
}

func TestSyncSubscriptions(t *testing.T) {
	ctx := context.Background()
	bus, err := events.Open(memstore.New(), events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := events.Subscription{ID: "a", Types: []string{"relationship.*"}, Endpoint: "https://a.example/"}
	b := events.Subscription{ID: "b", Endpoint: "https://b.example/"}
	c := events.Subscription{ID: "c", Endpoint: "https://c.example/"}
	for _, step := range []struct {
		want                      []events.Subscription
		created, updated, deleted int
	}{
		{[]events.Subscription{a, b}, 2, 0, 0},
		{[]events.Subscription{a, b}, 0, 0, 0},
		// An empty list and none are the same subscription.
		{[]events.Subscription{{ID: "a", Types: []string{"relationship.*"}, Tenants: []string{}, Endpoint: "https://a.example/"}, b}, 0, 0, 0},
		{[]events.Subscription{{ID: "a", Types: []string{"relationship.deleted"}, Endpoint: "https://a.example/"}, c}, 1, 1, 1},
		{nil, 0, 0, 2},
	} {
		cr, up, de, err := syncSubscriptions(ctx, bus, step.want)
		if err != nil || cr != step.created || up != step.updated || de != step.deleted {
			t.Fatalf("%v: created %d updated %d deleted %d, %v", step.want, cr, up, de, err)
		}
		have, err := bus.List()
		if err != nil || len(have) != len(step.want) {
			t.Fatalf("%v: stored %v, %v", step.want, have, err)
		}
		for _, w := range step.want {
			got, err := bus.Get(w.ID)
			if err != nil || !sameSubscription(got, w) {
				t.Fatalf("%s: stored %+v, %v", w.ID, got, err)
			}
		}
	}
	bad := events.Subscription{ID: "Bad", Endpoint: "https://a.example/"}
	if _, _, _, err := syncSubscriptions(ctx, bus, []events.Subscription{bad}); err == nil {
		t.Fatal("an invalid subscription was created")
	}
}

func TestRestartOnlyEvents(t *testing.T) {
	a := config{events: eventsConfig{subs: []events.Subscription{{ID: "a", Endpoint: "https://a.example/"}},
		secrets: map[string][][]byte{"a": {[]byte(hookSecret)}}}}
	if got := restartOnly(a, a); got != nil {
		t.Fatalf("no change: %q", got)
	}
	for _, change := range []func(*config){
		func(c *config) { c.events.subs = []events.Subscription{{ID: "a", Endpoint: "https://b.example/"}} },
		func(c *config) { c.events.secrets = map[string][][]byte{"a": {[]byte(hookOther)}} },
		func(c *config) { c.events.allow = []string{"10.0.0.0/8"} },
		func(c *config) { c.events.minBackoff = time.Second },
		func(c *config) { c.events = eventsConfig{} },
	} {
		b := a
		change(&b)
		if got := restartOnly(a, b); !reflect.DeepEqual(got, []string{"events"}) {
			t.Errorf("%+v: %q", b.events, got)
		}
	}
}

// receiver is a webhook receiver that verifies every delivery and mirrors
// the relationships the events describe, as a search index would.
type receiver struct {
	t       *testing.T
	srv     *httptest.Server
	secrets [][]byte
	down    atomic.Bool

	mu      sync.Mutex
	rels    map[string]bool   // the relationships written and not deleted
	last    map[string]uint64 // per subscription, the last sequence applied
	types   map[string]int    // per subscription and type, events applied
	repeats int
	bad     []string
	token   string // the token of the last change applied
}

func newReceiver(t *testing.T, secrets ...string) *receiver {
	r := &receiver{t: t, rels: map[string]bool{}, last: map[string]uint64{}, types: map[string]int{}}
	for _, s := range secrets {
		r.secrets = append(r.secrets, []byte(s))
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serveHTTP))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) serveHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.down.Load() {
		http.Error(w, "index unavailable", http.StatusServiceUnavailable)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := events.VerifyWebhook(r.secrets, req.Header, body, time.Now(), events.DefaultTolerance); err != nil {
		r.bad = append(r.bad, "signature: "+err.Error())
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var d events.WebhookBody
	if err := json.Unmarshal(body, &d); err != nil {
		r.bad = append(r.bad, "body: "+err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	last := r.last[d.Subscription]
	switch {
	case d.Sequence <= last:
		r.repeats++ // at least once: already applied
		return
	case d.Sequence != last+1:
		r.bad = append(r.bad, fmt.Sprintf("%s: sequence %d after %d", d.Subscription, d.Sequence, last))
	}
	r.last[d.Subscription] = d.Sequence
	r.types[d.Subscription+" "+d.Event.Type]++
	var data struct {
		Token        string `json:"token"`
		Relationship string `json:"relationship"`
	}
	json.Unmarshal(d.Event.Data, &data)
	if d.Subscription == "search" {
		switch d.Event.Type {
		case "relationship.written":
			r.rels[data.Relationship] = true
		case "relationship.deleted":
			delete(r.rels, data.Relationship)
		}
		r.token = data.Token
	}
}

func (r *receiver) state() (map[string]bool, string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.rels), r.token, slices.Clone(r.bad)
}

// waitMirror waits until the receiver holds exactly want.
func (r *receiver) waitMirror(what string, want map[string]bool) string {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		got, tok, bad := r.state()
		if len(bad) > 0 {
			r.t.Fatalf("%s: %v", what, bad)
		}
		if reflect.DeepEqual(got, want) {
			return tok
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%s: the receiver holds %d relationships, want %d", what, len(got), len(want))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServeDeliversRelationshipEvents runs authz serve from a file with
// two subscriptions and a receiver that verifies each delivery: every
// relationship change reaches it in order, the filtered subscription gets
// only deletes, and events queued while the receiver is down, or written
// while the server is stopped, are delivered after a restart on the same
// data directory.
func TestServeDeliversRelationshipEvents(t *testing.T) {
	for _, storage := range []string{StorageLog, StorageDisk} {
		t.Run(storage, func(t *testing.T) { testServeDeliversEvents(t, storage) })
	}
}

func testServeDeliversEvents(t *testing.T, storageKind string) {
	rcv := newReceiver(t, hookSecret)
	dir := t.TempDir()
	keysFile := filepath.Join(dir, "api-keys")
	replace(t, keysFile, fileKeyA)
	tkFile, hsFile := filepath.Join(dir, "token-key"), filepath.Join(dir, "hook-secret")
	replace(t, tkFile, hexKeyA)
	replace(t, hsFile, hookSecret)
	cfgPath := filepath.Join(dir, "authz.json")
	replace(t, cfgPath, `{"version": 1, "serve": {"addr": "127.0.0.1:0", "data_dir": "`+dir+`/data", "storage": "`+storageKind+`",
	  "api_keys": {"file": "`+keysFile+`"}, "token_key": {"file": "`+tkFile+`"},
	  "events": {"private_networks": ["127.0.0.1/32"], "min_backoff": "20ms", "max_backoff": "100ms", "max_attempts": 100, "subscriptions": [
	    {"id": "search", "tracks": ["authz"], "types": ["relationship.*"], "endpoint": "`+rcv.srv.URL+`/search",
	     "secret": {"file": "`+hsFile+`"}},
	    {"id": "deletes", "types": ["relationship.deleted"], "filter": "data.resource_type == 'doc'",
	     "endpoint": "`+rcv.srv.URL+`/deletes", "secret": {"file": "`+hsFile+`"}}]}}}`)
	client := &http.Client{Timeout: 5 * time.Second}
	type running struct {
		addr   string
		log    *syncBuffer
		cancel context.CancelFunc
		done   chan error
	}
	start := func() *running {
		t.Helper()
		r := &running{log: &syncBuffer{}, done: make(chan error, 1)}
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		ready := make(chan string, 1)
		go func() {
			r.done <- serve(ctx, env(nil), cfgPath, r.log, func(a string) { ready <- a })
		}()
		select {
		case r.addr = <-ready:
		case err := <-r.done:
			t.Fatalf("serve: %v\n%s", err, r.log)
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not start")
		}
		return r
	}
	stop := func(r *running) {
		t.Helper()
		r.cancel()
		if err := <-r.done; err != nil {
			t.Fatalf("serve: %v\n%s", err, r.log)
		}
	}
	do := func(r *running, method, path, body string) string {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+r.addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+fileKeyA)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return string(b)
	}
	want := map[string]bool{}
	deletes := 0
	n := 0
	write := func(r *running, k int) {
		t.Helper()
		for range k {
			rel := fmt.Sprintf("doc:d%d#viewer@user:u%d", n, n)
			do(r, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"`+rel+`"}]}`)
			want[rel] = true
			n++
		}
	}
	del := func(r *running, i int) {
		t.Helper()
		rel := fmt.Sprintf("doc:d%d#viewer@user:u%d", i, i)
		do(r, "POST", "/v1/relationships/write", `{"updates":[{"op":"delete","relationship":"`+rel+`"}]}`)
		delete(want, rel)
		deletes++
	}

	r := start()
	if got := r.log.logged("event stream"); len(got) != 1 || got[0]["created"] != 2.0 || got[0]["subscriptions"] != 2.0 {
		t.Fatalf("event stream log: %v", got)
	}
	do(r, "PUT", "/v1/schema", `{"schema": "definition user {}\ndefinition doc {\n  relation viewer: user\n}\n"}`)
	write(r, 20)
	del(r, 3)
	del(r, 7)
	tok := rcv.waitMirror("running", want)
	// The token of the last change reads the store at that change.
	body := do(r, "POST", "/v1/relationships/read", `{"filter": {"resource_type": "doc"}, "consistency": {"mode": "at_exact_snapshot", "token": "`+tok+`"}}`)
	var read struct {
		Relationships []string `json:"relationships"`
	}
	json.Unmarshal([]byte(body), &read)
	mirror, _, _ := rcv.state()
	if len(read.Relationships) != len(mirror) {
		t.Fatalf("read at the last event's token: %d relationships, the receiver holds %d\n%s", len(read.Relationships), len(mirror), body)
	}
	for _, rel := range read.Relationships {
		if !mirror[rel] {
			t.Fatalf("read at the last event's token: %s is not in the receiver", rel)
		}
	}
	// The receiver holds the last event once its answer is sent, a
	// moment before the deliverer counts the delivery.
	delivered := regexp.MustCompile(`(?m)^authz_events_deliveries_total\{result="delivered",subscription="search"\} 2[2-9]$|` +
		`(?m)^authz_events_deliveries_total\{subscription="search",result="delivered"\} 2[2-9]$`)
	var metricsBody string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if metricsBody = do(r, "GET", "/metrics", ""); delivered.MatchString(metricsBody) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no deliveries counted for search:\n%s", metricsBody)
		}
	}

	// Queued while the receiver is down, then the server stops and more
	// is written after it starts again: all of it arrives once the
	// receiver is back, after what was delivered before.
	rcv.down.Store(true)
	write(r, 5)
	del(r, 11)
	time.Sleep(100 * time.Millisecond)
	stop(r)
	r = start()
	if got := r.log.logged("event stream"); len(got) != 1 || got[0]["created"] != 0.0 || got[0]["updated"] != 0.0 {
		t.Fatalf("event stream log after the restart: %v", got)
	}
	write(r, 5)
	rcv.down.Store(false)
	rcv.waitMirror("after the restart", want)
	// Every change once to search; only the deletes to deletes.
	wantTypes := map[string]int{"search relationship.written": n, "search relationship.deleted": deletes,
		"deletes relationship.deleted": deletes}
	deadline := time.Now().Add(10 * time.Second)
	for {
		rcv.mu.Lock()
		got := maps.Clone(rcv.types)
		rcv.mu.Unlock()
		if reflect.DeepEqual(got, wantTypes) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("deliveries %v, want %v", got, wantTypes)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop(r)
}

// TestStartEventsInMemory: without a data directory the bus is in memory,
// and the bridge publishes what the store commits.
func TestStartEventsInMemory(t *testing.T) {
	rcv := newReceiver(t, hookSecret)
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, _ := token.RandomKey()
	tokens, _ := token.NewIssuerKeys(key)
	cfg := eventsConfig{subs: []events.Subscription{{ID: "search", Endpoint: rcv.srv.URL + "/h"}},
		secrets: map[string][][]byte{"search": {[]byte(hookSecret)}}, allow: []string{"127.0.0.1/32"},
		minBackoff: 10 * time.Millisecond}
	log := &syncBuffer{}
	stop, err := startEvents(cfg, "", st, tokens, metrics.New(), slog.New(slog.NewJSONHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if got := log.logged("event stream"); len(got) != 1 || got[0]["bus"] != "memory" {
		t.Fatalf("event stream log: %v", got)
	}
	if _, err := st.WriteSchema("definition user {}\ndefinition doc {\n  relation viewer: user\n}\n"); err != nil {
		t.Fatal(err)
	}
	rel, _ := store.ParseRelationship("doc:a#viewer@user:b")
	if _, err := st.Write([]store.Update{{Op: store.OpTouch, Relationship: rel}}, nil); err != nil {
		t.Fatal(err)
	}
	rcv.waitMirror("in memory", map[string]bool{"doc:a#viewer@user:b": true})

	// No subscriptions: nothing runs and nothing is opened.
	none, err := startEvents(eventsConfig{}, t.TempDir()+"/never", st, tokens, metrics.New(), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	none()
}

func TestStartEventsFailures(t *testing.T) {
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, _ := token.RandomKey()
	tokens, _ := token.NewIssuerKeys(key)
	cfg := eventsConfig{subs: []events.Subscription{{ID: "search", Endpoint: "https://h.example/"}},
		secrets: map[string][][]byte{"search": {[]byte(hookSecret)}}}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))

	// data_dir/events is not a directory.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, EventsDir), nil, 0o600)
	if _, err := startEvents(cfg, dir, st, tokens, metrics.New(), log); err == nil || !strings.HasPrefix(err.Error(), "events: opening the bus:") {
		t.Fatalf("events is a file: %v", err)
	}
	// A bus holding a record that does not decode is refused, and closed.
	dir = t.TempDir()
	m, err := openEventsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b pstorage.Batch
	b.Put(pstorage.SpaceEvents.Key("s", "search"), []byte("not a subscription"))
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, err := startEvents(cfg, dir, st, tokens, metrics.New(), log); err == nil || !strings.HasPrefix(err.Error(), "events: ") {
		t.Fatalf("corrupt bus: %v", err)
	}
	// The bus was closed: it opens again.
	m, err = openEventsStore(dir)
	if err != nil {
		t.Fatalf("the refused bus was left open: %v", err)
	}
	// A subscription the bus refuses to create stops the start.
	var del pstorage.Batch
	del.Delete(pstorage.SpaceEvents.Key("s", "search"))
	m.Commit(&del)
	m.Close()
	bad := cfg
	bad.subs = []events.Subscription{{ID: "Bad", Endpoint: "https://h.example/"}}
	if _, err := startEvents(bad, dir, st, tokens, metrics.New(), log); err == nil || !strings.Contains(err.Error(), "subscription Bad") {
		t.Fatalf("invalid subscription: %v", err)
	}
}

func TestSyncSubscriptionsClosedBus(t *testing.T) {
	m := memstore.New()
	bus, err := events.Open(m, events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, _, _, err := syncSubscriptions(context.Background(), bus, nil); err == nil {
		t.Fatal("a closed bus listed its subscriptions")
	}
}

// TestCompactEvents: the bus's history is discarded up to the head of
// one period before.
func TestCompactEvents(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { compactEvents(ctx, m, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; m.MinRevision() < 10; i++ {
		if time.Now().After(deadline) {
			t.Fatalf("history kept from %d at head %d", m.MinRevision(), m.Head())
		}
		var b pstorage.Batch
		b.Put(pstorage.SpaceEvents.Key("k"), []byte{byte(i)})
		if _, err := m.Commit(&b); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}
