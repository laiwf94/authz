package part

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

var (
	shipSecret  = strings.Repeat("s", 32)
	shipSecret2 = strings.Repeat("t", 40)
)

func envOf(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

// tlsSink serves a sink store over TLS on 127.0.0.1 and writes its
// certificate to a CA file.
type tlsSink struct {
	*httptest.Server
	store  *audit.SinkStore
	caFile string
	mu     sync.Mutex
	stored []audit.BatchHeader
}

func newTLSSink(t *testing.T, dir string, secrets ...string) *tlsSink {
	t.Helper()
	st, err := audit.OpenSinkStore(dir, audit.SinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s := &tlsSink{store: st}
	var keys [][]byte
	for _, k := range secrets {
		keys = append(keys, []byte(k))
	}
	s.Server = httptest.NewTLSServer(&audit.SinkHandler{Store: st, Secrets: keys, OnBatch: func(b audit.BatchHeader) {
		s.mu.Lock()
		s.stored = append(s.stored, b)
		s.mu.Unlock()
	}})
	s.caFile = filepath.Join(t.TempDir(), "sink-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(s.caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); st.Close() })
	return s
}

func (s *tlsSink) batches() []audit.BatchHeader {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.BatchHeader(nil), s.stored...)
}

func (s *tlsSink) copyOf(t *testing.T, log string) []byte {
	t.Helper()
	p, err := s.store.Path(log)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestShipFromEnv(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	os.WriteFile(secretFile, []byte(shipSecret2+"\n"), 0o600)
	caFile := newTLSSink(t, t.TempDir(), shipSecret).caFile
	notPEM := filepath.Join(dir, "not.pem")
	os.WriteFile(notPEM, []byte("hello"), 0o600)
	// A secret file its group may change is refused (pcfg.CheckSecretMode).
	looseFile := filepath.Join(dir, "loose")
	os.WriteFile(looseFile, []byte(shipSecret+"\n"), 0o600)
	os.Chmod(looseFile, 0o660)
	const logPath = "/var/lib/authz/audit.jsonl"

	a, err := ShipFromEnv(envOf(), "GRANTD_", logPath)
	if err != nil || a.Enabled() || a.String() != "off" {
		t.Fatalf("unset: %+v %v", a, err)
	}
	a, err = ShipFromEnv(envOf("GRANTD_AUDIT_SHIP_URL", "https://sink.example:8470/base", "GRANTD_AUDIT_SHIP_LOG", "node-1",
		"GRANTD_AUDIT_SHIP_SECRET", shipSecret), "GRANTD_", logPath)
	if err != nil || !a.Enabled() || a.Log != "node-1" || a.Sink != DefaultShipSink || a.Interval != DefaultShipInterval ||
		len(a.Secrets) != 1 || string(a.Secrets[0]) != shipSecret || a.Roots != nil || len(a.Allow) != 0 {
		t.Fatalf("minimal: %+v %v", a, err)
	}
	if strings.Contains(a.String(), shipSecret) || fmt.Sprintf("%v", a) == "" {
		t.Fatal("String shows the secret")
	}
	full := envOf("WICKET_AUDIT_SHIP_URL", "https://10.0.0.7:8470", "WICKET_AUDIT_SHIP_LOG", "node-1.gateway",
		"WICKET_AUDIT_SHIP_SECRET_FILE", secretFile, "WICKET_AUDIT_SHIP_PREVIOUS_SECRET", shipSecret,
		"WICKET_AUDIT_SHIP_CA_FILE", caFile, "WICKET_AUDIT_SHIP_PRIVATE_NETWORKS", "10.0.0.0/8, 192.168.1.4",
		"WICKET_AUDIT_SHIP_SINK", "siem", "WICKET_AUDIT_SHIP_INTERVAL", "250ms")
	a, err = ShipFromEnv(full, "WICKET_", logPath)
	if err != nil || a.Sink != "siem" || a.Interval != 250*time.Millisecond || len(a.Secrets) != 2 ||
		string(a.Secrets[0]) != shipSecret2 || string(a.Secrets[1]) != shipSecret || a.Roots == nil || len(a.Allow) != 2 {
		t.Fatalf("full: %+v %v", a, err)
	}
	b, _ := ShipFromEnv(full, "WICKET_", logPath)
	if !a.Equal(b) {
		t.Fatal("the same variables give configurations that differ")
	}
	b.Secrets = [][]byte{[]byte(shipSecret2), []byte(strings.Repeat("u", 32))}
	if a.Equal(b) {
		t.Fatal("another previous secret compares equal")
	}

	base := []string{"AUTHZ_MCP_AUDIT_SHIP_URL", "https://sink.example", "AUTHZ_MCP_AUDIT_SHIP_LOG", "node-1",
		"AUTHZ_MCP_AUDIT_SHIP_SECRET", shipSecret}
	with := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(base); i += 2 {
			m[base[i]] = base[i+1]
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for _, c := range []struct {
		env     func(string) string
		logPath string
		want    string
	}{
		{envOf("AUTHZ_MCP_AUDIT_SHIP_LOG", "node-1"), logPath, "AUTHZ_MCP_AUDIT_SHIP_LOG needs url"},
		{envOf("AUTHZ_MCP_AUDIT_SHIP_SECRET", shipSecret), logPath, "AUTHZ_MCP_AUDIT_SHIP_SECRET needs url"},
		{envOf("AUTHZ_MCP_AUDIT_SHIP_INTERVAL", "1s"), logPath, "AUTHZ_MCP_AUDIT_SHIP_INTERVAL needs url"},
		{with(), "", "AUTHZ_MCP_AUDIT_SHIP_URL needs the subcommand's audit log"},
		{with("AUTHZ_MCP_AUDIT_SHIP_URL", "ftp://sink.example"), logPath, "AUTHZ_MCP_AUDIT_SHIP_URL \"ftp://sink.example\" must be an http or https URL"},
		{with("AUTHZ_MCP_AUDIT_SHIP_URL", "https://user:pw@sink.example"), logPath, "must be an http or https URL with a host and no query, fragment or user"},
		{with("AUTHZ_MCP_AUDIT_SHIP_URL", "https://sink.example/?x=1"), logPath, "no query"},
		{with("AUTHZ_MCP_AUDIT_SHIP_LOG", ""), logPath, "AUTHZ_MCP_AUDIT_SHIP_LOG is required with url"},
		{with("AUTHZ_MCP_AUDIT_SHIP_LOG", "Node 1"), logPath, "AUTHZ_MCP_AUDIT_SHIP_LOG \"Node 1\" must be 1 to 64"},
		{with("AUTHZ_MCP_AUDIT_SHIP_LOG", "a..b"), logPath, "AUTHZ_MCP_AUDIT_SHIP_LOG"},
		{with("AUTHZ_MCP_AUDIT_SHIP_SINK", "../x"), logPath, "AUTHZ_MCP_AUDIT_SHIP_SINK"},
		{with("AUTHZ_MCP_AUDIT_SHIP_SECRET", ""), logPath, "AUTHZ_MCP_AUDIT_SHIP_SECRET is required with url"},
		{with("AUTHZ_MCP_AUDIT_SHIP_SECRET", "short"), logPath, "AUTHZ_MCP_AUDIT_SHIP_SECRET must be at least 32 bytes"},
		{with("AUTHZ_MCP_AUDIT_SHIP_SECRET_FILE", secretFile), logPath, "set by both AUTHZ_MCP_AUDIT_SHIP_SECRET and AUTHZ_MCP_AUDIT_SHIP_SECRET_FILE"},
		{with("AUTHZ_MCP_AUDIT_SHIP_SECRET", "", "AUTHZ_MCP_AUDIT_SHIP_SECRET_FILE", filepath.Join(dir, "missing")), logPath, "AUTHZ_MCP_AUDIT_SHIP_SECRET_FILE: open"},
		{with("AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET", "", "AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET_FILE", looseFile), logPath, "AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET_FILE: " + looseFile + ": mode 0660 lets others than its owner change the secret"},
		{with("AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET", "short"), logPath, "AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET must be at least 32 bytes"},
		{with("AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET", shipSecret), logPath, "AUTHZ_MCP_AUDIT_SHIP_PREVIOUS_SECRET is the same as secret"},
		{with("AUTHZ_MCP_AUDIT_SHIP_CA_FILE", notPEM), logPath, "AUTHZ_MCP_AUDIT_SHIP_CA_FILE " + notPEM + " holds no PEM certificate"},
		{with("AUTHZ_MCP_AUDIT_SHIP_CA_FILE", filepath.Join(dir, "missing")), logPath, "AUTHZ_MCP_AUDIT_SHIP_CA_FILE open"},
		{with("AUTHZ_MCP_AUDIT_SHIP_PRIVATE_NETWORKS", "10.0.0.0/33"), logPath, "AUTHZ_MCP_AUDIT_SHIP_PRIVATE_NETWORKS"},
		{with("AUTHZ_MCP_AUDIT_SHIP_PRIVATE_NETWORKS", strings.Repeat("10.0.0.1,", MaxShipNetworks+1)), logPath, "has more than 16 entries"},
		{with("AUTHZ_MCP_AUDIT_SHIP_INTERVAL", "soon"), logPath, `AUTHZ_MCP_AUDIT_SHIP_INTERVAL must be a duration such as "1s"`},
		{with("AUTHZ_MCP_AUDIT_SHIP_INTERVAL", "10ms"), logPath, "AUTHZ_MCP_AUDIT_SHIP_INTERVAL must be between 100ms and 1h0m0s"},
		{with("AUTHZ_MCP_AUDIT_SHIP_INTERVAL", "2h"), logPath, "AUTHZ_MCP_AUDIT_SHIP_INTERVAL must be between"},
	} {
		_, err := ShipFromEnv(c.env, "AUTHZ_MCP_", c.logPath)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want an error containing %q, got %v", c.want, err)
			continue
		}
		for _, s := range []string{shipSecret, shipSecret2} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("the error repeats a secret: %v", err)
			}
		}
	}
	names := ShipEnvNames("GRANTD_")
	if len(names) != 10 || names[0] != "GRANTD_AUDIT_SHIP_URL" || !strings.Contains(strings.Join(names, " "), "GRANTD_AUDIT_SHIP_PREVIOUS_SECRET_FILE") {
		t.Fatalf("ShipEnvNames: %v", names)
	}
}

// shipSection is a section with audit_log and audit_ship as serve,
// gateway and mcp have them.
type shipSection struct {
	AuditLog  string       `json:"audit_log"`
	AuditShip ShipSettings `json:"audit_ship"`
}

func TestCheckAuditShip(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	os.WriteFile(secretFile, []byte(shipSecret+"\n"), 0o600)
	sc := pcfg.MustSchema(pcfg.NewSection("x", func(*shipSection) {}, func(s *shipSection, c *pcfg.Checker) {
		CheckAuditShip(c, s.AuditLog, s.AuditShip)
	}))
	check := func(doc string, environ ...string) *pcfg.Result {
		t.Helper()
		return sc.Check([]byte(`{"version": 1, "x": `+doc+`}`), environ)
	}
	good := check(`{"audit_log": "/var/lib/authz/audit.jsonl", "audit_ship": {"url": "https://sink.example", "log": "node-1",
		"secret": {"file": "` + secretFile + `"}, "private_networks": ["10.0.0.0/8"], "interval": "2s"}}`)
	if err := good.Problems.Err(); err != nil {
		t.Fatal(err)
	}
	s := pcfg.Get[shipSection](good.Config, "x")
	a, err := s.AuditShip.Ship(s.AuditLog)
	if err != nil || a.Log != "node-1" || a.Interval != 2*time.Second || string(a.Secrets[0]) != shipSecret || len(a.Allow) != 1 {
		t.Fatalf("Ship: %+v %v", a, err)
	}
	// The environment overrides each member, the secret by value or file.
	env := check(`{"audit_log": "/var/lib/authz/audit.jsonl"}`, "AUTHZ_X_AUDIT_SHIP_URL=http://127.0.0.1:8470",
		"AUTHZ_X_AUDIT_SHIP_LOG=node-2", "AUTHZ_X_AUDIT_SHIP_SECRET_FILE="+secretFile, "AUTHZ_X_AUDIT_SHIP_PRIVATE_NETWORKS=127.0.0.1")
	if err := env.Problems.Err(); err != nil {
		t.Fatal(err)
	}
	s = pcfg.Get[shipSection](env.Config, "x")
	if a, err := s.AuditShip.Ship(s.AuditLog); err != nil || a.Log != "node-2" || len(a.Allow) != 1 {
		t.Fatalf("overrides: %+v %v", a, err)
	}

	for _, c := range []struct{ doc, want string }{
		{`{"audit_ship": {"url": "https://sink.example", "log": "n", "secret": {"file": "` + secretFile + `"}}}`, "$.x.audit_ship.url: needs audit_log"},
		{`{"audit_log": "a", "audit_ship": {"log": "n"}}`, "$.x.audit_ship.log: needs url"},
		{`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "secret": {"file": "` + secretFile + `"}}}`, "$.x.audit_ship.log: is required with url"},
		{`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "log": "n"}}`, "$.x.audit_ship.secret: is required with url"},
		{`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "log": "n", "secret": {"file": "` + secretFile + `"}, "interval": "1ms"}}`, "$.x.audit_ship.interval: must be between"},
		{`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "log": "n", "secret": {"file": "` + secretFile + `"}, "previous_secret": {"file": "` + secretFile + `"}}}`, "$.x.audit_ship.previous_secret: is the same as secret"},
	} {
		r := check(c.doc)
		if err := r.Problems.Err(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.doc, c.want, err)
		}
	}
	// A secret the check cannot read is reported once, by the loader.
	r := check(`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "log": "n", "secret": {"file": "` + filepath.Join(dir, "missing") + `"}}}`)
	if r.Problems.Count(pcfg.SeverityError) != 1 || !strings.Contains(r.Problems.Err().Error(), "$.x.audit_ship.secret") {
		t.Fatalf("an unreadable secret: %v", r.Problems)
	}
	// A short secret set by an override is too short, not unread.
	r = check(`{"audit_log": "a", "audit_ship": {"url": "https://sink.example", "log": "n"}}`, "AUTHZ_X_AUDIT_SHIP_SECRET=short")
	if err := r.Problems.Err(); err == nil || !strings.Contains(err.Error(), "must be at least 32 bytes") {
		t.Fatalf("a short override: %v", err)
	}
}

func writeRecords(t *testing.T, l *audit.Log, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		if err := l.Append("test.event", map[string]any{"i": i, "pad": strings.Repeat("x", i%40)}); err != nil {
			t.Fatal(err)
		}
	}
}

func shipConfig(t *testing.T, sink *tlsSink, log string, mod func(*[]string)) AuditShip {
	t.Helper()
	kv := []string{"GRANTD_AUDIT_SHIP_URL", sink.URL, "GRANTD_AUDIT_SHIP_LOG", log, "GRANTD_AUDIT_SHIP_SECRET", shipSecret,
		"GRANTD_AUDIT_SHIP_CA_FILE", sink.caFile, "GRANTD_AUDIT_SHIP_PRIVATE_NETWORKS", "127.0.0.1/32",
		"GRANTD_AUDIT_SHIP_INTERVAL", "100ms"}
	if mod != nil {
		mod(&kv)
	}
	a, err := ShipFromEnv(envOf(kv...), "GRANTD_", "audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func metricValue(t *testing.T, reg *metrics.Registry, name string) float64 {
	t.Helper()
	for _, f := range reg.Snapshot() {
		if f.Name != name || len(f.Series) == 0 {
			continue
		}
		if f.Type == metrics.TypeCounter {
			return float64(f.Series[0].Count)
		}
		return f.Series[0].Value
	}
	return -1
}

// A shipper started by ShipAudit ships over TLS through the egress guard,
// keeps up with new records, ships the last ones when it stops, and a new
// one resumes where the sink stopped acknowledging.
func TestShipAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	writeRecords(t, l, 0, 40)
	sink := newTLSSink(t, t.TempDir(), shipSecret)
	reg := metrics.New()
	var logBuf syncBuffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))
	stop, err := Host{}.ShipAudit(path, shipConfig(t, sink, "node-1", nil), log, reg)
	if err != nil {
		t.Fatal(err)
	}
	head := func() uint64 {
		p, _ := sink.store.Head("node-1")
		return p.Size
	}
	waitFor(t, "the first records", func() bool { return head() == 40 })
	writeRecords(t, l, 40, 25)
	waitFor(t, "the new records", func() bool { return head() == 65 })
	// Written just before the stop: the stop ships them, without waiting
	// for the interval.
	writeRecords(t, l, 65, 5)
	stop()
	if head() != 70 {
		t.Fatalf("the sink holds %d records after the stop, want 70", head())
	}
	if got := metricValue(t, reg, "authz_audit_shipped_records_total"); got != 70 {
		t.Fatalf("authz_audit_shipped_records_total %v", got)
	}
	if got := metricValue(t, reg, "authz_audit_shipped_position"); got != 70 {
		t.Fatalf("authz_audit_shipped_position %v", got)
	}
	if p, err := audit.ReadShipped(path, DefaultShipSink); err != nil || p.Size != 70 {
		t.Fatalf("the position file holds %+v %v", p, err)
	}
	// Started again, it resumes after record 70.
	writeRecords(t, l, 70, 10)
	n := len(sink.batches())
	stop, err = Host{}.ShipAudit(path, shipConfig(t, sink, "node-1", nil), log, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the records after the restart", func() bool { return head() == 80 })
	stop()
	if b := sink.batches()[n]; b.First != 71 {
		t.Fatalf("the first batch after the restart starts at %d", b.First)
	}
	want, _ := os.ReadFile(path)
	if got := sink.copyOf(t, "node-1"); !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs from the log")
	}
	if s := logBuf.String(); strings.Contains(s, shipSecret) || !strings.Contains(s, "shipping the audit log") {
		t.Fatalf("log:\n%s", s)
	}
}

// Without private_networks the egress guard refuses the sink on 127.0.0.1:
// nothing is shipped, the failures are counted and logged with the fix,
// and the stop does not hang on the sink.
func TestShipAuditGuarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	writeRecords(t, l, 0, 5)
	sink := newTLSSink(t, t.TempDir(), shipSecret)
	reg := metrics.New()
	var logBuf syncBuffer
	cfg := shipConfig(t, sink, "node-1", func(kv *[]string) {
		for i := 0; i < len(*kv); i += 2 {
			if (*kv)[i] == "GRANTD_AUDIT_SHIP_PRIVATE_NETWORKS" {
				(*kv)[i+1] = ""
			}
		}
	})
	stop, err := Host{}.ShipAudit(path, cfg, slog.New(slog.NewTextHandler(&logBuf, nil)), reg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a refused round", func() bool { return metricValue(t, reg, "authz_audit_ship_failures_total") >= 1 })
	start := time.Now()
	stop()
	if d := time.Since(start); d > ShipFlushTimeout {
		t.Fatalf("the stop took %v", d)
	}
	if p, _ := sink.store.Head("node-1"); p.Size != 0 {
		t.Fatalf("the guard let %d records through", p.Size)
	}
	if s := logBuf.String(); !strings.Contains(s, "audit_ship.private_networks") {
		t.Fatalf("the log does not say how to allow the sink:\n%s", s)
	}

	// A sink that knows another secret refuses every batch.
	sink2 := newTLSSink(t, t.TempDir(), shipSecret2)
	reg = metrics.New()
	stop, err = Host{}.ShipAudit(path, shipConfig(t, sink2, "node-1", nil), slog.New(slog.DiscardHandler), reg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a refused signature", func() bool { return metricValue(t, reg, "authz_audit_ship_failures_total") >= 1 })
	stop()
	if p, _ := sink2.store.Head("node-1"); p.Size != 0 {
		t.Fatalf("a sink with another secret stored %d records", p.Size)
	}
	// With the old secret as the previous one, a rotation in progress,
	// it ships.
	stop, err = Host{}.ShipAudit(path, shipConfig(t, sink2, "node-1", func(kv *[]string) {
		*kv = append(*kv, "GRANTD_AUDIT_SHIP_PREVIOUS_SECRET", shipSecret2)
	}), slog.New(slog.DiscardHandler), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if p, _ := sink2.store.Head("node-1"); p.Size != 5 {
		t.Fatalf("the rotated secret shipped %d records", p.Size)
	}
}

// Under "authz run" parts writing one file share its shipper; a part that
// ships it otherwise, or another file to the same log, is refused.
func TestShippersShared(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	writeRecords(t, l, 0, 10)
	sink := newTLSSink(t, t.TempDir(), shipSecret)
	h := Host{Shippers: new(Shippers)}
	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	cfg := shipConfig(t, sink, "node-1", nil)
	stopServe, err := h.ShipAudit(path, cfg, log, reg)
	if err != nil {
		t.Fatal(err)
	}
	// The same file by another spelling, the same settings: shared.
	stopMCP, err := h.ShipAudit(filepath.Join(dir, ".", "audit.jsonl"), shipConfig(t, sink, "node-1", nil), log, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ShipAudit(path, shipConfig(t, sink, "node-2", nil), log, reg); err == nil ||
		!strings.Contains(err.Error(), "every part writing one file must ship it the same way") {
		t.Fatalf("another log name for one file: %v", err)
	}
	other := filepath.Join(dir, "other.jsonl")
	if _, err := h.ShipAudit(other, cfg, log, reg); err == nil || !strings.Contains(err.Error(), "give "+other+" another log name") {
		t.Fatalf("another file to the same log: %v", err)
	}
	// Another sink name keeps a position of its own: a second shipper.
	stopArchive, err := h.ShipAudit(path, shipConfig(t, sink, "node-1-archive", func(kv *[]string) {
		*kv = append(*kv, "GRANTD_AUDIT_SHIP_SINK", "archive")
	}), log, reg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both logs", func() bool {
		a, _ := sink.store.Head("node-1")
		b, _ := sink.store.Head("node-1-archive")
		return a.Size == 10 && b.Size == 10
	})
	stopArchive()
	stopServe()
	stopServe() // a second call does nothing
	// One holder left: the shipper still runs.
	writeRecords(t, l, 10, 3)
	waitFor(t, "records while one part still holds the shipper", func() bool {
		p, _ := sink.store.Head("node-1")
		return p.Size == 13
	})
	stopMCP()
	if got := metricValue(t, reg, "authz_audit_shipped_position"); got != 13 && got != 10 {
		t.Fatalf("position %v", got)
	}
	// Every holder stopped: the file may be shipped anew, and the other
	// file may now take the log name the first one released.
	stop, err := h.ShipAudit(path, shipConfig(t, sink, "node-1", nil), log, reg)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if p, _ := audit.ReadShipped(path, DefaultShipSink); p.Size != 13 {
		t.Fatalf("position file %+v", p)
	}
	if p, _ := audit.ReadShipped(path, "archive"); p.Size != 10 {
		t.Fatalf("archive position file %+v", p)
	}
	stop, err = h.ShipAudit(path, AuditShip{}, log, reg)
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
