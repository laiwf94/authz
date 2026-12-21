package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/laiwf94/authz/internal/platform/cel"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Limits on subscriptions.
const (
	// MaxSubscriptions is the most subscriptions one store holds.
	MaxSubscriptions = 1000
	// MaxSelectors is the most entries in each of Tracks, Tenants and Types.
	MaxSelectors = 64
	// MaxFilterLen is the longest filter expression, in bytes.
	MaxFilterLen = 4096
	// MaxFilterCost is the cost limit of one filter evaluation (see
	// internal/platform/cel): enough for a few dozen comparisons and a
	// membership test against a list of a few hundred entries.
	MaxFilterCost = 10_000
	// DefaultMaxPending is a subscription's queue bound when MaxPending is 0.
	DefaultMaxPending = 10_000
	// MaxMaxPending is the largest queue bound a subscription can ask for.
	MaxMaxPending = 1_000_000
	// MaxEndpointLen is the longest endpoint URL.
	MaxEndpointLen = 2048
	// MaxMaxLagSeconds is the largest delivery lag bound a subscription
	// can set: a week.
	MaxMaxLagSeconds = 7 * 24 * 3600
)

// Subscription selects events and names where they are delivered. An event
// is queued for a subscription when it matches every selector the
// subscription sets: one of its tracks, one of its tenants, one of its
// types, and its filter. A selector left empty matches every event.
type Subscription struct {
	// ID names the subscription: 1 to 63 lowercase letters, digits and
	// inner hyphens.
	ID string `json:"id"`
	// Tracks are the tracks whose events match (platform, authz, authn,
	// agents).
	Tracks []string `json:"tracks,omitempty"`
	// Tenants are the tenants whose events match. "acme" matches every
	// event of tenant acme, its organizations' included; "acme/sales" only
	// those of organization sales in acme. An event of the whole platform
	// (no tenant) matches only a subscription that lists no tenants.
	Tenants []string `json:"tenants,omitempty"`
	// Types are the event types that match: an exact type
	// (approval.requested), every type under a prefix (approval.*), or *.
	Types []string `json:"types,omitempty"`
	// Filter is a CEL expression of type bool over the event (see
	// FilterVars). An event matches when it is true; false, or an error
	// such as a missing data field, does not match.
	Filter string `json:"filter,omitempty"`
	// Endpoint is the absolute http or https URL events are delivered to.
	Endpoint string `json:"endpoint"`
	// Disabled stops new events from being queued; the queue is kept.
	Disabled bool `json:"disabled,omitempty"`
	// MaxPending bounds the queue: an event that matches while this many
	// are waiting is not queued and is counted as dropped. 0 means
	// DefaultMaxPending.
	MaxPending int `json:"max_pending,omitempty"`
	// MaxLagSeconds is how old, in seconds, the oldest event waiting for
	// delivery may be before a Monitor reports the subscription as lagging.
	// 0 means the Monitor's own bound.
	MaxLagSeconds int `json:"max_lag_seconds,omitempty"`
}

// FilterVars are the variables a filter can use, with their CEL types:
//
//	id       string               the event ID
//	track    string               platform, authz, authn or agents
//	tenant   string               empty for an event of the whole platform
//	org      string               empty outside an organization
//	type     string               the event type
//	subject  string               empty when the event has none
//	time     timestamp            when it happened
//	data     map(string, dyn)     the event's Data, an empty map when none
var FilterVars = []cel.Var{
	{Name: "id", Type: cel.String},
	{Name: "track", Type: cel.String},
	{Name: "tenant", Type: cel.String},
	{Name: "org", Type: cel.String},
	{Name: "type", Type: cel.String},
	{Name: "subject", Type: cel.String},
	{Name: "time", Type: cel.Timestamp},
	{Name: "data", Type: cel.MapOf(cel.String, cel.Dyn)},
}

var filterEnv = func() *cel.Env {
	e, err := cel.NewEnv(FilterVars)
	if err != nil {
		panic(err)
	}
	return e
}()

// pending is the subscription's effective queue bound.
func (s *Subscription) pending() int {
	if s.MaxPending == 0 {
		return DefaultMaxPending
	}
	return s.MaxPending
}

// Validate checks the subscription without compiling its filter; Compile
// does both.
func (s *Subscription) Validate() error {
	if err := tenant.ValidID(s.ID); err != nil {
		return fmt.Errorf("%w: subscription ID: %v", ErrInvalid, err)
	}
	if len(s.Tracks) > MaxSelectors || len(s.Tenants) > MaxSelectors || len(s.Types) > MaxSelectors {
		return fmt.Errorf("%w: subscription %s: at most %d tracks, tenants and types each", ErrInvalid, s.ID, MaxSelectors)
	}
	for _, t := range s.Tracks {
		if _, ok := trackBit(t); !ok {
			return fmt.Errorf("%w: subscription %s: unknown track %q (want platform, authz, authn or agents)", ErrInvalid, s.ID, t)
		}
	}
	for _, t := range s.Tenants {
		ten, org, hasOrg := strings.Cut(t, "/")
		if err := tenant.ValidID(ten); err != nil {
			return fmt.Errorf("%w: subscription %s: tenant %q: %v", ErrInvalid, s.ID, t, err)
		}
		if hasOrg {
			if err := tenant.ValidID(org); err != nil {
				return fmt.Errorf("%w: subscription %s: tenant %q: organization: %v", ErrInvalid, s.ID, t, err)
			}
		}
	}
	for _, t := range s.Types {
		if t == "*" {
			continue
		}
		if p, ok := strings.CutSuffix(t, ".*"); ok {
			// A prefix is one or more whole parts: check it as a type
			// with a part added.
			if err := ValidType(p + ".x"); err != nil {
				return fmt.Errorf("%w: subscription %s: type pattern %q: use parts followed by .*", ErrInvalid, s.ID, t)
			}
			continue
		}
		if err := ValidType(t); err != nil {
			return fmt.Errorf("subscription %s: %w", s.ID, err)
		}
	}
	if len(s.Filter) > MaxFilterLen {
		return fmt.Errorf("%w: subscription %s: filter of %d bytes exceeds %d", ErrInvalid, s.ID, len(s.Filter), MaxFilterLen)
	}
	if err := validEndpoint(s.Endpoint); err != nil {
		return fmt.Errorf("%w: subscription %s: endpoint: %v", ErrInvalid, s.ID, err)
	}
	if s.MaxPending < 0 || s.MaxPending > MaxMaxPending {
		return fmt.Errorf("%w: subscription %s: max_pending must be from 1 to %d (0 for %d)", ErrInvalid, s.ID, MaxMaxPending, DefaultMaxPending)
	}
	if s.MaxLagSeconds < 0 || s.MaxLagSeconds > MaxMaxLagSeconds {
		return fmt.Errorf("%w: subscription %s: max_lag_seconds must be from 1 to %d (0 for the monitor's bound)", ErrInvalid, s.ID, MaxMaxLagSeconds)
	}
	return nil
}

func validEndpoint(e string) error {
	if e == "" {
		return fmt.Errorf("empty")
	}
	if len(e) > MaxEndpointLen {
		return fmt.Errorf("%d bytes exceeds %d", len(e), MaxEndpointLen)
	}
	u, err := url.Parse(e)
	if err != nil {
		return fmt.Errorf("%q is not a URL", e)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%q: want an http or https URL", e)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%q has no host", e)
	}
	if u.User != nil {
		return fmt.Errorf("%q carries credentials; give the signing secret instead", e)
	}
	if u.Fragment != "" || strings.Contains(e, "#") {
		return fmt.Errorf("%q has a fragment", e)
	}
	return nil
}

// Matcher is a compiled subscription: its selectors as sets and its filter
// as a prepared CEL program. It is safe for concurrent use.
type Matcher struct {
	sub      Subscription
	tracks   uint8               // bit per track; 0xff for any
	tenants  map[string]struct{} // "t" and "t/o"; nil for any
	types    map[string]struct{} // exact types; nil with anyType
	prefixes []string            // "approval." for "approval.*"
	anyType  bool
	filter   *cel.Program // nil for none
	raw      []byte       // the stored record it was compiled from, for a Bus
}

// Compile validates s and compiles its selectors and filter. The matcher
// keeps a copy of s.
func Compile(s Subscription) (*Matcher, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	s.Tracks = slices.Clone(s.Tracks)
	s.Tenants = slices.Clone(s.Tenants)
	s.Types = slices.Clone(s.Types)
	m := &Matcher{sub: s, tracks: 0xff, anyType: len(s.Types) == 0}
	if len(s.Tracks) > 0 {
		m.tracks = 0
		for _, t := range s.Tracks {
			b, _ := trackBit(t)
			m.tracks |= b
		}
	}
	if len(s.Tenants) > 0 {
		m.tenants = make(map[string]struct{}, len(s.Tenants))
		for _, t := range s.Tenants {
			m.tenants[t] = struct{}{}
		}
	}
	for _, t := range s.Types {
		switch {
		case t == "*":
			m.anyType = true
		case strings.HasSuffix(t, ".*"):
			m.prefixes = append(m.prefixes, strings.TrimSuffix(t, "*"))
		default:
			if m.types == nil {
				m.types = make(map[string]struct{}, len(s.Types))
			}
			m.types[t] = struct{}{}
		}
	}
	if m.anyType {
		m.types, m.prefixes = nil, nil
	}
	if s.Filter != "" {
		c, err := filterEnv.CompileAs(s.Filter, cel.Bool)
		if err != nil {
			return nil, fmt.Errorf("%w: subscription %s: filter: %v", ErrInvalid, s.ID, err)
		}
		m.filter = c.Program(MaxFilterCost)
	}
	return m, nil
}

// Subscription returns the subscription the matcher was compiled from.
func (m *Matcher) Subscription() Subscription {
	s := m.sub
	s.Tracks = slices.Clone(s.Tracks)
	s.Tenants = slices.Clone(s.Tenants)
	s.Types = slices.Clone(s.Types)
	return s
}

// Match reports whether e matches the subscription. A disabled
// subscription matches nothing. err is the filter's evaluation error, if
// any, and matched is then false.
func (m *Matcher) Match(e *Event) (matched bool, err error) {
	var in input
	return m.match(e, &in)
}

// input is one event's filter variables, built the first time a filter
// needs them and shared by every matcher the event is routed through.
type input struct {
	vars map[string]any
	err  error
}

func (in *input) get(e *Event) (map[string]any, error) {
	if in.vars != nil || in.err != nil {
		return in.vars, in.err
	}
	data := map[string]any{}
	if len(e.Data) > 0 {
		dec := json.NewDecoder(bytes.NewReader(e.Data))
		dec.UseNumber()
		if err := dec.Decode(&data); err != nil {
			in.err = fmt.Errorf("%w: event %s: data: %v", ErrInvalid, e.ID, err)
			return nil, in.err
		}
	}
	in.vars = map[string]any{
		"id": e.ID, "track": e.Track, "tenant": e.Tenant, "org": e.Org,
		"type": e.Type, "subject": e.Subject, "time": e.Time, "data": data,
	}
	return in.vars, nil
}

func (m *Matcher) match(e *Event, in *input) (bool, error) {
	if m.sub.Disabled {
		return false, nil
	}
	if b, _ := trackBit(e.Track); m.tracks&b == 0 {
		return false, nil
	}
	if m.tenants != nil {
		if e.Tenant == "" {
			return false, nil
		}
		_, ok := m.tenants[e.Tenant]
		if !ok && e.Org != "" {
			_, ok = m.tenants[e.Tenant+"/"+e.Org]
		}
		if !ok {
			return false, nil
		}
	}
	if !m.anyType {
		_, ok := m.types[e.Type]
		for i := 0; !ok && i < len(m.prefixes); i++ {
			ok = strings.HasPrefix(e.Type, m.prefixes[i])
		}
		if !ok {
			return false, nil
		}
	}
	if m.filter == nil {
		return true, nil
	}
	vars, err := in.get(e)
	if err != nil {
		return false, err
	}
	r, err := m.filter.Eval(vars)
	if err != nil {
		return false, fmt.Errorf("subscription %s: filter: %w", m.sub.ID, err)
	}
	ok, _ := r.Value.(bool)
	return ok, nil
}
