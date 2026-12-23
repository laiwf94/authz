package serve

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/events"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The event stream in authz serve
//
// $.serve.events lists webhook subscriptions. When it lists any, authz
// serve runs the platform's event stream (internal/platform/events)
// beside the API: the watch bridge publishes every relationship change of
// the store to the event bus, each with its consistency token, and the
// webhook sender delivers each subscription's queue to its endpoint,
// signed with the subscription's secret, in order and at least once,
// through the egress guard and without following redirects:
//
//	"events": {
//	  "ca_file": "/etc/authz/hooks-ca.pem", "private_networks": ["10.0.0.0/8"],
//	  "subscriptions": [
//	    {"id": "search", "tracks": ["authz"], "types": ["relationship.*"],
//	     "endpoint": "https://index.internal/hooks/authz",
//	     "secret": {"file": "/run/secrets/search-hook"}}]}
//
// The bus is kept in its own disk store in data_dir/events, so queued
// events and the bridge's place in the change feed survive a restart: a
// change acknowledged by the API before a crash is published when the
// server starts again, and an event queued but not delivered is
// delivered then. Without data_dir the bus is in memory, as the
// relationships are.
//
// The file's subscriptions are the bus's subscriptions: at start each
// listed one is created, or updated when it changed (its queue is kept),
// and a stored one the file no longer lists is deleted with its queue.
// The members apply on restart. Without a configuration file (GRANTD_
// variables only) there is no event stream.

// Event stream defaults and limits.
const (
	// EventsDir is the bus's directory under data_dir.
	EventsDir = "events"
	// MaxEventNetworks bounds events.private_networks.
	MaxEventNetworks = 16
	// eventsMemtable is the bus disk store's memtable size: queues are
	// short-lived, so a small memtable is flushed often and stays small.
	eventsMemtable = 4 << 20
	// eventsCompactEvery is how often the bus's history is discarded. A
	// revision is kept for at least one period, longer than any read of
	// the bus takes.
	eventsCompactEvery = 10 * time.Second
	// eventsFlushTimeout bounds the bridge's last round when authz serve
	// stops.
	eventsFlushTimeout = 5 * time.Second
)

// EventsSettings is $.serve.events. Members inside subscriptions have no
// environment variable; the others are AUTHZ_SERVE_EVENTS_ variables.
type EventsSettings struct {
	// Subscriptions are the webhook subscriptions; none runs no event
	// stream.
	Subscriptions []SubscriptionSettings `json:"subscriptions"`
	// CAFile holds the certificate authorities receivers' certificates
	// must chain to, instead of the system's.
	CAFile string `json:"ca_file"`
	// PrivateNetworks lets the egress guard connect to these private
	// ranges or addresses (CIDR or single address), where receivers are.
	PrivateNetworks []string `json:"private_networks"`
	// MaxLag is the delivery lag a subscription without max_lag_seconds
	// may reach before it is reported as lagging; 0 is
	// events.DefaultMaxLag.
	MaxLag pcfg.Duration `json:"max_lag"`
	// MaxAttempts bounds the tries of one event before it becomes a dead
	// letter; 0 is 8.
	MaxAttempts int `json:"max_attempts"`
	// MinBackoff and MaxBackoff bound the wait between tries; 0 is 1s and
	// 5m.
	MinBackoff pcfg.Duration `json:"min_backoff"`
	MaxBackoff pcfg.Duration `json:"max_backoff"`
}

// SubscriptionSettings is one of $.serve.events.subscriptions: an
// events.Subscription and the secrets its deliveries are signed with.
type SubscriptionSettings struct {
	ID            string   `json:"id"`
	Tracks        []string `json:"tracks"`
	Tenants       []string `json:"tenants"`
	Types         []string `json:"types"`
	Filter        string   `json:"filter"`
	Endpoint      string   `json:"endpoint"`
	Disabled      bool     `json:"disabled"`
	MaxPending    int      `json:"max_pending"`
	MaxLagSeconds int      `json:"max_lag_seconds"`
	// Secret signs every delivery: at least events.MinSecretBytes bytes.
	// The receiver verifies with it (events.VerifyWebhook).
	Secret pcfg.Secret `json:"secret"`
	// PreviousSecret signs as well while the receiver's secret is
	// rotated.
	PreviousSecret pcfg.Secret `json:"previous_secret"`
}

func (s SubscriptionSettings) subscription() events.Subscription {
	return events.Subscription{ID: s.ID, Tracks: s.Tracks, Tenants: s.Tenants, Types: s.Types, Filter: s.Filter,
		Endpoint: s.Endpoint, Disabled: s.Disabled, MaxPending: s.MaxPending, MaxLagSeconds: s.MaxLagSeconds}
}

// eventsConfig is a checked event stream configuration. The zero value
// runs none.
type eventsConfig struct {
	subs        []events.Subscription // compiled, in the file's order
	secrets     map[string][][]byte   // by subscription: the secret, then the previous one
	caFile      string
	roots       *x509.CertPool
	allow       []string // as written, for comparison
	maxLag      time.Duration
	maxAttempts int
	minBackoff  time.Duration
	maxBackoff  time.Duration
}

func (e eventsConfig) enabled() bool { return len(e.subs) > 0 }

// equal reports whether a and b run the same event stream.
func (e eventsConfig) equal(o eventsConfig) bool {
	return slices.EqualFunc(e.subs, o.subs, sameSubscription) && reflect.DeepEqual(e.secrets, o.secrets) && e.caFile == o.caFile &&
		slices.Equal(e.allow, o.allow) && e.maxLag == o.maxLag && e.maxAttempts == o.maxAttempts &&
		e.minBackoff == o.minBackoff && e.maxBackoff == o.maxBackoff
}

// sameSubscription reports whether a and b are the same subscription; an
// empty list and no list are the same.
func sameSubscription(a, b events.Subscription) bool {
	return a.ID == b.ID && slices.Equal(a.Tracks, b.Tracks) && slices.Equal(a.Tenants, b.Tenants) &&
		slices.Equal(a.Types, b.Types) && a.Filter == b.Filter && a.Endpoint == b.Endpoint && a.Disabled == b.Disabled &&
		a.MaxPending == b.MaxPending && a.MaxLagSeconds == b.MaxLagSeconds
}

// eventsProblem is one finding, at a path relative to $.serve.events.
type eventsProblem struct {
	path []any // member names and subscription indexes
	msg  string
}

// build applies the rules of $.serve.events.
func (s EventsSettings) build() (eventsConfig, []eventsProblem) {
	var probs []eventsProblem
	bad := func(msg string, path ...any) { probs = append(probs, eventsProblem{path, msg}) }
	unread := func(x pcfg.Secret) bool { return x.IsSet() && x.Value() == "" && (x.File != "" || x.Env != "") }
	out := eventsConfig{secrets: map[string][][]byte{}, caFile: s.CAFile, allow: s.PrivateNetworks,
		maxLag: time.Duration(s.MaxLag), maxAttempts: s.MaxAttempts,
		minBackoff: time.Duration(s.MinBackoff), maxBackoff: time.Duration(s.MaxBackoff)}
	if len(s.Subscriptions) > events.MaxSubscriptions {
		bad(fmt.Sprintf("lists %d subscriptions; at most %d", len(s.Subscriptions), events.MaxSubscriptions), "subscriptions")
	}
	seen := map[string]int{}
	for i, ss := range s.Subscriptions {
		m, err := events.Compile(ss.subscription())
		switch {
		case err != nil:
			bad(strings.ReplaceAll(err.Error(), events.ErrInvalid.Error()+": ", ""), "subscriptions", i)
		default:
			if j, dup := seen[ss.ID]; dup {
				bad(fmt.Sprintf("repeats the id %q of subscription %d", ss.ID, j), "subscriptions", i, "id")
			} else {
				seen[ss.ID] = i
				out.subs = append(out.subs, m.Subscription())
			}
		}
		var secrets [][]byte
		if !ss.Secret.IsSet() {
			bad("is required: every delivery is signed", "subscriptions", i, "secret")
		}
		for _, sec := range []struct {
			name string
			v    pcfg.Secret
		}{{"secret", ss.Secret}, {"previous_secret", ss.PreviousSecret}} {
			v := strings.TrimSpace(sec.v.Value())
			switch {
			case !sec.v.IsSet() || unread(sec.v):
			case len(v) < events.MinSecretBytes:
				bad(fmt.Sprintf("must be at least %d bytes", events.MinSecretBytes), "subscriptions", i, sec.name)
			default:
				secrets = append(secrets, []byte(v))
			}
		}
		if len(secrets) == 2 && string(secrets[0]) == string(secrets[1]) {
			bad("is the same as secret", "subscriptions", i, "previous_secret")
		}
		out.secrets[ss.ID] = secrets
	}
	set := s.CAFile != "" || len(s.PrivateNetworks) > 0 || s.MaxLag != 0 || s.MaxAttempts != 0 || s.MinBackoff != 0 || s.MaxBackoff != 0
	if set && len(s.Subscriptions) == 0 {
		bad("lists no subscription: the other members of events need at least one", "subscriptions")
	}
	if s.CAFile != "" {
		b, err := os.ReadFile(s.CAFile)
		switch {
		case err != nil:
			bad(err.Error(), "ca_file")
		default:
			out.roots = x509.NewCertPool()
			if !out.roots.AppendCertsFromPEM(b) {
				bad(fmt.Sprintf("%s holds no PEM certificate", s.CAFile), "ca_file")
			}
		}
	}
	if len(s.PrivateNetworks) > MaxEventNetworks {
		bad(fmt.Sprintf("has more than %d entries", MaxEventNetworks), "private_networks")
	}
	if _, err := egress.ParseAllow(s.PrivateNetworks); err != nil {
		bad(strings.TrimPrefix(err.Error(), "egress: "), "private_networks")
	}
	if out.maxLag < 0 || out.maxLag > events.MaxMaxLagSeconds*time.Second {
		bad(fmt.Sprintf("must be from 0s to %s", events.MaxMaxLagSeconds*time.Second), "max_lag")
	}
	if s.MaxAttempts < 0 || s.MaxAttempts > 100 {
		bad("must be from 1 to 100 (0 for 8)", "max_attempts")
	}
	if out.minBackoff < 0 || out.minBackoff > time.Hour {
		bad("must be from 0s to 1h", "min_backoff")
	}
	if out.maxBackoff < 0 || out.maxBackoff > 24*time.Hour {
		bad("must be from 0s to 24h", "max_backoff")
	} else if out.maxBackoff != 0 && out.maxBackoff < out.minBackoff {
		bad("must not be less than min_backoff", "max_backoff")
	}
	if len(probs) > 0 {
		return eventsConfig{}, probs
	}
	if len(out.subs) == 0 {
		return eventsConfig{}, nil
	}
	return out, nil
}

// checkEvents applies the rules of $.serve.events to c.
func checkEvents(c *pcfg.Checker, s EventsSettings) {
	_, probs := s.build()
	for _, p := range probs {
		c.Errorf(eventsPath(c.Field("events"), p.path), "%s", p.msg)
	}
}

func eventsPath(base string, path []any) string {
	for _, p := range path {
		switch v := p.(type) {
		case string:
			base = pcfg.KeyPath(base, v)
		case int:
			base = pcfg.IndexPath(base, v)
		}
	}
	return base
}

// config returns what a checked section's events gives.
func (s EventsSettings) config() (eventsConfig, error) {
	e, probs := s.build()
	if len(probs) > 0 {
		return eventsConfig{}, fmt.Errorf("%s: %s", eventsPath("$.serve.events", probs[0].path), probs[0].msg)
	}
	return e, nil
}

// openEventsStore opens the storage the bus is kept in: a disk store in
// dataDir/events, or memory without a data directory.
func openEventsStore(dataDir string) (storage.MVCC, error) {
	if dataDir == "" {
		return memstore.New(), nil
	}
	return diskstore.Open(filepath.Join(dataDir, EventsDir), diskstore.Options{MemtableSize: eventsMemtable})
}

// syncSubscriptions makes the bus's subscriptions those of cfg: it creates
// the missing ones, updates the changed ones and deletes the rest.
func syncSubscriptions(ctx context.Context, bus *events.Bus, want []events.Subscription) (created, updated, deleted int, err error) {
	have, err := bus.List()
	if err != nil {
		return 0, 0, 0, err
	}
	stored := map[string]events.Subscription{}
	for _, s := range have {
		stored[s.ID] = s
	}
	listed := map[string]bool{}
	for _, s := range want {
		listed[s.ID] = true
		old, ok := stored[s.ID]
		switch {
		case !ok:
			if err := bus.Create(ctx, s); err != nil {
				return created, updated, deleted, fmt.Errorf("subscription %s: %w", s.ID, err)
			}
			created++
		case !sameSubscription(old, s):
			if err := bus.Update(ctx, s); err != nil {
				return created, updated, deleted, fmt.Errorf("subscription %s: %w", s.ID, err)
			}
			updated++
		}
	}
	for _, s := range have {
		if listed[s.ID] {
			continue
		}
		if err := bus.Delete(ctx, s.ID); err != nil && !errors.Is(err, events.ErrNotFound) {
			return created, updated, deleted, fmt.Errorf("subscription %s: %w", s.ID, err)
		}
		deleted++
	}
	return created, updated, deleted, nil
}

// startEvents runs the event stream cfg describes until the function it
// returns is called: the bus in dataDir/events, the subscriptions, the
// watch bridge of st's Default tenant, the webhook sender and its
// monitor. With no subscriptions it runs nothing.
func startEvents(cfg eventsConfig, dataDir string, st *store.Store, tokens *token.Issuer, reg *metrics.Registry, log *slog.Logger) (func(), error) {
	if !cfg.enabled() {
		return func() {}, nil
	}
	m, err := openEventsStore(dataDir)
	if err != nil {
		return nil, fmt.Errorf("events: opening the bus: %w", err)
	}
	fail := func(err error) (func(), error) {
		m.Close()
		return nil, err
	}
	bus, err := events.Open(m, events.Options{})
	if err != nil {
		return fail(fmt.Errorf("events: %w", err))
	}
	ctx, cancel := context.WithCancel(context.Background())
	created, updated, deleted, err := syncSubscriptions(ctx, bus, cfg.subs)
	if err != nil {
		cancel()
		return fail(fmt.Errorf("events: %w", err))
	}
	allow, _ := egress.ParseAllow(cfg.allow) // checked by build
	mon, err := events.NewMonitor(events.MonitorConfig{Bus: bus, Registry: reg, MaxLag: cfg.maxLag, Log: log})
	if err != nil {
		cancel()
		return fail(err)
	}
	secrets := cfg.secrets
	sender, err := events.NewSender(events.SenderConfig{
		Bus: bus,
		Secrets: func(s events.Subscription) ([][]byte, error) {
			if ss := secrets[s.ID]; len(ss) > 0 {
				return ss, nil
			}
			return nil, fmt.Errorf("no signing secret for subscription %s", s.ID)
		},
		Guard: egress.New(allow...), RootCAs: cfg.roots,
		MaxAttempts: cfg.maxAttempts, MinBackoff: cfg.minBackoff, MaxBackoff: cfg.maxBackoff,
		OnResult: mon.OnResult, OnTry: mon.OnTry, Log: log,
	})
	if err != nil {
		cancel()
		return fail(err)
	}
	bridge, err := api.NewBridge(api.BridgeConfig{Store: st, Tokens: tokens, Bus: bus, Scope: tenant.In(tenant.Default), Logger: log})
	if err != nil {
		cancel()
		return fail(err)
	}
	// The bridge's first round runs before the API serves: a bus with no
	// cursor yet starts at the store's head, so a write the API accepts
	// once it serves is always after the cursor. A failure here is
	// retried by Run.
	if _, _, err := bridge.Sync(ctx); err != nil {
		log.Error("publishing relationship events failed; retrying", "error", err.Error())
	}
	where := "memory"
	if dataDir != "" {
		where = filepath.Join(dataDir, EventsDir)
	}
	log.Info("event stream", "bus", where, "subscriptions", len(cfg.subs), "created", created, "updated", updated, "deleted", deleted)
	var wg sync.WaitGroup
	wg.Go(func() { sender.Run(ctx) })
	wg.Go(func() { mon.Run(ctx) })
	wg.Go(func() { _ = bridge.Run(ctx) })
	wg.Go(func() { compactEvents(ctx, m, eventsCompactEvery) })
	return func() {
		// What the API accepted before it drained is queued before the
		// bridge stops: on log storage the store keeps no history across
		// a restart, so a change left behind would cost the consumers a
		// resync. Queued events are delivered after the next start.
		sctx, scancel := context.WithTimeout(ctx, eventsFlushTimeout)
		if _, _, err := bridge.Sync(sctx); err != nil {
			log.Error("publishing the last relationship events failed", "error", err.Error())
		}
		scancel()
		cancel()
		wg.Wait()
		if err := m.Close(); err != nil {
			log.Error("closing the event bus failed", "error", err.Error())
		}
	}, nil
}

// compactEvents discards the bus's history every period until ctx ends:
// up to the head it saw one period before, so no read in progress loses
// the revision it reads.
func compactEvents(ctx context.Context, m storage.MVCC, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var prev storage.Revision
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if prev > 0 {
			_ = m.Compact(prev) // a failure keeps the history; the next one tries again
		}
		prev = m.Head()
	}
}
