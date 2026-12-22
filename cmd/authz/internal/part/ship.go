package part

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// Audit shipping
//
// The serve, gateway and mcp sections each have audit_ship beside
// audit_log: a remote append-only sink (cmd/authz-sink, a SIEM collector)
// that the subcommand copies its audit log to, in order and in batches,
// with audit.Shipper and audit.HTTPSink:
//
//	"audit_ship": {"url": "https://sink.internal:8470", "log": "node-1-serve",
//	               "secret": {"file": "/run/secrets/audit-sink"},
//	               "ca_file": "/etc/authz/sink-ca.pem", "private_networks": ["10.0.0.0/8"]}
//
// Every connection to the sink goes through the egress guard, which
// refuses private, loopback and link-local addresses unless
// private_networks lists them, and redirects are not followed. The
// acknowledged position is kept beside the log (FILE.shipped.<sink>), so a
// restart ships on from where the sink stopped acknowledging. Without a
// configuration file the same members are the GRANTD_AUDIT_SHIP_,
// WICKET_AUDIT_SHIP_ and AUTHZ_MCP_AUDIT_SHIP_ variables (ShipFromEnv).

// Audit shipping defaults and limits.
const (
	// DefaultShipSink is the sink name when audit_ship.sink is empty: the
	// acknowledged position is then FILE.shipped.sink.
	DefaultShipSink = "sink"
	// DefaultShipInterval is how often a shipper that is up to date looks
	// for new records.
	DefaultShipInterval = time.Second
	// MinShipInterval and MaxShipInterval bound audit_ship.interval.
	MinShipInterval = 100 * time.Millisecond
	MaxShipInterval = time.Hour
	// MaxShipNetworks bounds audit_ship.private_networks.
	MaxShipNetworks = 16
	// ShipFlushTimeout bounds the last round a stopping subcommand ships,
	// so the records written before it stopped reach the sink without
	// waiting for the next start.
	ShipFlushTimeout = 5 * time.Second
	// shipTimeout bounds one request to the sink.
	shipTimeout = 30 * time.Second
)

// ShipSettings is the audit_ship member of the serve, gateway and mcp
// sections. Each member is also an environment override, such as
// AUTHZ_SERVE_AUDIT_SHIP_URL or AUTHZ_MCP_AUDIT_SHIP_SECRET_FILE.
type ShipSettings struct {
	// URL is the sink's base URL, http or https; empty ships nothing.
	URL string `json:"url"`
	// Log is the name the sink keeps this log under; required with url.
	Log string `json:"log"`
	// Sink names the sink for the acknowledged position kept beside the
	// log (FILE.shipped.<sink>); DefaultShipSink when empty.
	Sink string `json:"sink"`
	// Secret signs every request to the sink; at least
	// audit.MinShipSecret bytes.
	Secret pcfg.Secret `json:"secret"`
	// PreviousSecret signs as well while the sink's secret is rotated.
	PreviousSecret pcfg.Secret `json:"previous_secret"`
	// CAFile holds the certificate authorities the sink's certificate must
	// chain to, instead of the system's.
	CAFile string `json:"ca_file"`
	// PrivateNetworks lets the egress guard connect to these private
	// ranges or addresses (CIDR or single address), where the sink is.
	PrivateNetworks []string `json:"private_networks"`
	// Interval is how often an up-to-date shipper looks for new records
	// (DefaultShipInterval when 0).
	Interval pcfg.Duration `json:"interval"`
}

// AuditShip is a checked audit shipping configuration. The zero value
// ships nothing.
type AuditShip struct {
	URL      string
	Log      string
	Sink     string
	Secrets  [][]byte // the secret, then the previous one
	CAFile   string
	Roots    *x509.CertPool // read from CAFile; nil trusts the system's
	Allow    []netip.Prefix
	Interval time.Duration
}

// Enabled reports whether the configuration ships the log.
func (a AuditShip) Enabled() bool { return a.URL != "" }

// Equal reports whether a and b ship the same way: the same sink, names,
// secrets, CA file, networks and interval.
func (a AuditShip) Equal(b AuditShip) bool {
	return a.URL == b.URL && a.Log == b.Log && a.Sink == b.Sink && a.CAFile == b.CAFile && a.Interval == b.Interval &&
		slices.Equal(a.Allow, b.Allow) && slices.EqualFunc(a.Secrets, b.Secrets, func(x, y []byte) bool { return string(x) == string(y) })
}

// String describes the configuration without its secrets.
func (a AuditShip) String() string {
	if !a.Enabled() {
		return "off"
	}
	return fmt.Sprintf("%s as %s", a.URL, a.Log)
}

// shipInput is audit_ship as either spelling gives it. An unread secret is
// one the configuration names but the check could not read (the loader
// reports that itself).
type shipInput struct {
	url, log, sink           string
	secret, previous         string
	secretSet, previousSet   bool
	secretUnread, prevUnread bool
	caFile                   string
	networks                 []string
	interval                 time.Duration
}

// shipProblem is one finding about a member, named as in the section.
type shipProblem struct{ member, msg string }

// buildShip applies the rules of audit_ship. auditLog is the section's
// audit log path; shipping needs one.
func buildShip(auditLog string, in shipInput) (AuditShip, []shipProblem) {
	var out AuditShip
	var probs []shipProblem
	bad := func(member, format string, args ...any) {
		probs = append(probs, shipProblem{member, fmt.Sprintf(format, args...)})
	}
	if in.url == "" {
		for _, m := range []struct {
			name string
			set  bool
		}{{"log", in.log != ""}, {"sink", in.sink != ""}, {"secret", in.secretSet}, {"previous_secret", in.previousSet},
			{"ca_file", in.caFile != ""}, {"private_networks", len(in.networks) > 0}, {"interval", in.interval != 0}} {
			if m.set {
				bad(m.name, "needs url")
			}
		}
		return out, probs
	}
	if auditLog == "" {
		bad("url", "needs audit_log: there is no audit log to ship")
	}
	if u, err := url.Parse(in.url); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		bad("url", "%q must be an http or https URL with a host and no query, fragment or user", in.url)
	}
	switch {
	case in.log == "":
		bad("log", "is required with url: the name the sink keeps this log under")
	default:
		if err := audit.CheckShipName(in.log); err != nil {
			bad("log", "%v", err)
		}
	}
	sink := in.sink
	if sink == "" {
		sink = DefaultShipSink
	} else if err := audit.CheckShipName(sink); err != nil {
		bad("sink", "%v", err)
	}
	var secrets [][]byte
	if !in.secretSet {
		bad("secret", "is required with url: the sink refuses unsigned requests")
	}
	for _, s := range []struct {
		name        string
		v           string
		set, unread bool
	}{{"secret", in.secret, in.secretSet, in.secretUnread}, {"previous_secret", in.previous, in.previousSet, in.prevUnread}} {
		switch {
		case !s.set || s.unread:
		case len(s.v) < audit.MinShipSecret:
			bad(s.name, "must be at least %d bytes", audit.MinShipSecret)
		default:
			secrets = append(secrets, []byte(s.v))
		}
	}
	if in.secretSet && in.previousSet && !in.secretUnread && !in.prevUnread && in.secret == in.previous {
		bad("previous_secret", "is the same as secret")
	}
	var roots *x509.CertPool
	if in.caFile != "" {
		var err error
		if roots, err = readCAs(in.caFile); err != nil {
			bad("ca_file", "%v", err)
		}
	}
	if len(in.networks) > MaxShipNetworks {
		bad("private_networks", "has more than %d entries", MaxShipNetworks)
	}
	allow, err := egress.ParseAllow(in.networks)
	if err != nil {
		bad("private_networks", "%s", strings.TrimPrefix(err.Error(), "egress: "))
	}
	interval := in.interval
	switch {
	case interval == 0:
		interval = DefaultShipInterval
	case interval < MinShipInterval || interval > MaxShipInterval:
		bad("interval", "must be between %s and %s", MinShipInterval, MaxShipInterval)
	}
	if len(probs) > 0 {
		return AuditShip{}, probs
	}
	return AuditShip{URL: in.url, Log: in.log, Sink: sink, Secrets: secrets, CAFile: in.caFile, Roots: roots,
		Allow: allow, Interval: interval}, nil
}

// readCAs reads a PEM file of certificate authorities.
func readCAs(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return pool, nil
}

func (s ShipSettings) input() shipInput {
	unread := func(x pcfg.Secret) bool {
		// A reference the check could not read; a blank override is read.
		return x.IsSet() && x.Value() == "" && (x.File != "" || x.Env != "")
	}
	return shipInput{url: s.URL, log: s.Log, sink: s.Sink,
		secret: strings.TrimSpace(s.Secret.Value()), secretSet: s.Secret.IsSet(), secretUnread: unread(s.Secret),
		previous: strings.TrimSpace(s.PreviousSecret.Value()), previousSet: s.PreviousSecret.IsSet(), prevUnread: unread(s.PreviousSecret),
		caFile: s.CAFile, networks: s.PrivateNetworks, interval: time.Duration(s.Interval)}
}

// CheckAuditShip applies the rules of a section's audit_ship to c, with
// auditLog the section's audit_log.
func CheckAuditShip(c *pcfg.Checker, auditLog string, s ShipSettings) {
	_, probs := buildShip(auditLog, s.input())
	base := c.Field("audit_ship")
	for _, p := range probs {
		c.Errorf(pcfg.KeyPath(base, p.member), "%s", p.msg)
	}
}

// Ship returns the configuration a checked section's audit_ship gives.
func (s ShipSettings) Ship(auditLog string) (AuditShip, error) {
	a, probs := buildShip(auditLog, s.input())
	if len(probs) > 0 {
		return AuditShip{}, fmt.Errorf("audit_ship.%s: %s", probs[0].member, probs[0].msg)
	}
	return a, nil
}

// ShipEnvNames lists the variables ShipFromEnv reads under prefix.
func ShipEnvNames(prefix string) []string {
	var out []string
	for _, m := range shipMembers {
		out = append(out, prefix+shipEnv(m))
		if m == "secret" || m == "previous_secret" {
			out = append(out, prefix+shipEnv(m)+pcfg.SecretFileSuffix)
		}
	}
	return out
}

var shipMembers = []string{"url", "log", "sink", "secret", "previous_secret", "ca_file", "private_networks", "interval"}

func shipEnv(member string) string { return "AUDIT_SHIP_" + strings.ToUpper(member) }

// ShipFromEnv reads audit shipping from the variables under prefix
// (GRANTD_, WICKET_ or AUTHZ_MCP_): AUDIT_SHIP_URL, _LOG, _SINK, _SECRET
// (or _SECRET_FILE), _PREVIOUS_SECRET (or _PREVIOUS_SECRET_FILE),
// _CA_FILE, _PRIVATE_NETWORKS (comma-separated) and _INTERVAL. auditLog is
// the subcommand's audit log path. An error starts with the variable's
// name and never repeats a secret.
func ShipFromEnv(getenv func(string) string, prefix, auditLog string) (AuditShip, error) {
	name := func(m string) string { return prefix + shipEnv(m) }
	in := shipInput{url: getenv(name("url")), log: getenv(name("log")), sink: getenv(name("sink")), caFile: getenv(name("ca_file"))}
	for _, n := range strings.Split(getenv(name("private_networks")), ",") {
		if n = strings.TrimSpace(n); n != "" {
			in.networks = append(in.networks, n)
		}
	}
	if v := getenv(name("interval")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return AuditShip{}, fmt.Errorf(`%s must be a duration such as "1s"`, name("interval"))
		}
		in.interval = d
	}
	for _, s := range []struct {
		member string
		v      *string
		set    *bool
	}{{"secret", &in.secret, &in.secretSet}, {"previous_secret", &in.previous, &in.previousSet}} {
		direct, file := getenv(name(s.member)), getenv(name(s.member)+pcfg.SecretFileSuffix)
		switch {
		case direct != "" && file != "":
			return AuditShip{}, fmt.Errorf("%s: set by both %s and %s%s; unset one", name(s.member), name(s.member), name(s.member), pcfg.SecretFileSuffix)
		case file != "":
			b, err := os.ReadFile(file)
			if err != nil {
				return AuditShip{}, fmt.Errorf("%s%s: %v", name(s.member), pcfg.SecretFileSuffix, err)
			}
			*s.v, *s.set = strings.TrimSpace(string(b)), true
		case direct != "":
			*s.v, *s.set = strings.TrimSpace(direct), true
		}
	}
	a, probs := buildShip(auditLog, in)
	if len(probs) > 0 {
		p := probs[0]
		msg := p.msg
		if p.member == "url" && auditLog == "" {
			msg = "needs the subcommand's audit log: there is no audit log to ship"
		}
		return AuditShip{}, fmt.Errorf("%s %s", name(p.member), msg)
	}
	return a, nil
}

// Shippers is the audit shippers of a process that runs several
// subcommands. Parts writing one audit file with the same audit_ship ship
// it once; two parts shipping one file differently, or two files to one
// log of one sink, are refused, since the sink would see two writers of
// one chain. The zero value is ready to use.
type Shippers struct {
	mu     sync.Mutex
	byFile map[string]*runningShipper // file and sink name
	byDest map[string]string          // url and log -> file
}

type runningShipper struct {
	cfg  AuditShip
	refs int
	stop func()
}

// ShipAudit starts shipping the audit log at path as cfg says, and
// returns the function that stops it: it ends the shipper's loop, ships
// what is left for up to ShipFlushTimeout, and closes it. A cfg that is
// not Enabled starts nothing. Under "authz run" the process's Shippers
// share one shipper between the parts that write the file.
func (h Host) ShipAudit(path string, cfg AuditShip, log *slog.Logger, reg *metrics.Registry) (func(), error) {
	if !cfg.Enabled() {
		return func() {}, nil
	}
	if h.Shippers == nil {
		return startShipper(path, cfg, log, reg)
	}
	return h.Shippers.ship(path, cfg, log, reg)
}

func shipKey(path string) string {
	key := filepath.Clean(path)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	return key
}

func (s *Shippers) ship(path string, cfg AuditShip, log *slog.Logger, reg *metrics.Registry) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byFile == nil {
		s.byFile, s.byDest = map[string]*runningShipper{}, map[string]string{}
	}
	file := shipKey(path)
	key := file + "\x00" + cfg.Sink
	dest := cfg.URL + "\x00" + cfg.Log
	if r, ok := s.byFile[key]; ok {
		if !r.cfg.Equal(cfg) {
			return nil, fmt.Errorf("audit_ship: the audit log %s is shipped to sink %q by another part with other settings (%s, here %s); every part writing one file must ship it the same way",
				file, cfg.Sink, r.cfg, cfg)
		}
		r.refs++
		return s.release(key, r), nil
	}
	if other, ok := s.byDest[dest]; ok && other != file {
		return nil, fmt.Errorf("audit_ship: %s already receives the audit log %s as %q; give %s another log name", cfg.URL, other, cfg.Log, file)
	}
	stop, err := startShipper(path, cfg, log, reg)
	if err != nil {
		return nil, err
	}
	r := &runningShipper{cfg: cfg, refs: 1, stop: stop}
	s.byFile[key], s.byDest[dest] = r, file
	return s.release(key, r), nil
}

// release returns a stop function for one holder of r; the last one stops
// the shipper.
func (s *Shippers) release(key string, r *runningShipper) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			r.refs--
			last := r.refs == 0
			if last {
				delete(s.byFile, key)
				delete(s.byDest, r.cfg.URL+"\x00"+r.cfg.Log)
			}
			s.mu.Unlock()
			if last {
				r.stop()
			}
		})
	}
}

// startShipper starts one shipper of the log at path.
func startShipper(path string, cfg AuditShip, log *slog.Logger, reg *metrics.Registry) (func(), error) {
	client := &http.Client{Transport: egress.New(cfg.Allow...).Transport(cfg.Roots), Timeout: shipTimeout}
	sink, err := audit.NewHTTPSink(cfg.URL, cfg.Log, cfg.Secrets, client)
	if err != nil {
		return nil, fmt.Errorf("audit_ship: %w", err)
	}
	labels := metrics.Labels("log", cfg.Log)
	shipped := reg.Counter("authz_audit_shipped_records_total", labels, "Audit records a sink acknowledged.")
	failures := reg.Counter("authz_audit_ship_failures_total", labels, "Failed rounds of audit shipping; each is retried with backoff.")
	position := reg.GaugeSeries("authz_audit_shipped_position", labels, "The sequence number of the last audit record a sink acknowledged.")
	log = log.With("log", cfg.Log, "sink", cfg.URL)
	sh, err := audit.NewShipper(audit.ShipConfig{Path: path, Log: cfg.Log, Name: cfg.Sink, Sink: sink, Interval: cfg.Interval,
		OnError: func(err error) {
			failures.Inc()
			log.Warn("audit shipping failed; retrying", "err", shipError(err))
		},
		OnShipped: func(n int, p audit.Position) {
			shipped.Add(uint64(n))
			position.Set(float64(p.Size))
		}})
	if err != nil {
		return nil, fmt.Errorf("audit_ship: %w", err)
	}
	position.Set(float64(sh.Acked().Size))
	log.Info("shipping the audit log", "acknowledged", sh.Acked().Size)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = sh.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
		// What was written before the stop goes out now rather than on
		// the next start.
		fctx, fcancel := context.WithTimeout(context.Background(), ShipFlushTimeout)
		defer fcancel()
		for {
			n, err := sh.ShipOnce(fctx)
			if err != nil {
				failures.Inc()
				log.Warn("audit records not shipped before stopping; the next start ships them", "err", shipError(err))
				break
			}
			if n == 0 {
				break
			}
		}
		log.Info("audit shipping stopped", "acknowledged", sh.Acked().Size)
		_ = sh.Close()
	}, nil
}

// shipError is err for the log, saying why the egress guard refused a
// connection when it did.
func shipError(err error) string {
	if errors.Is(err, egress.ErrBlocked) {
		return err.Error() + " (the egress guard refuses private addresses; list the sink's in audit_ship.private_networks)"
	}
	return err.Error()
}
