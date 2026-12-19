package events

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The tracks an event can come from.
const (
	TrackPlatform = "platform"
	TrackAuthz    = "authz"
	TrackAuthn    = "authn"
	TrackAgents   = "agents"
)

// tracks lists the tracks in the order of their bits in a matcher.
var tracks = [...]string{TrackPlatform, TrackAuthz, TrackAuthn, TrackAgents}

func trackBit(t string) (uint8, bool) {
	for i, n := range tracks {
		if n == t {
			return 1 << i, true
		}
	}
	return 0, false
}

// Limits on events.
const (
	// MaxTypeLen is the longest event type.
	MaxTypeLen = 128
	// MaxIDLen is the longest event ID.
	MaxIDLen = 128
	// MaxSubjectLen is the longest subject.
	MaxSubjectLen = 1024
	// MaxDataSize is the largest Data, in bytes once compacted.
	MaxDataSize = 64 << 10
)

// Errors returned by the package. They are wrapped with detail.
var (
	// ErrInvalid is a malformed event, subscription or argument.
	ErrInvalid = errors.New("events: invalid argument")
	// ErrNotFound is a subscription that does not exist.
	ErrNotFound = errors.New("events: subscription not found")
	// ErrExists is a subscription created twice.
	ErrExists = errors.New("events: subscription already exists")
	// ErrCorrupt is a stored record that does not decode or does not match
	// its key.
	ErrCorrupt = errors.New("events: corrupt record")
)

// Event is one thing that happened somewhere in the platform: an audit
// record, a relationship change, a sign-in. Producers fill Track, Type and
// Data, and Tenant and Org when the event belongs to one; Publish fills an
// empty ID and a zero Time.
type Event struct {
	// ID identifies the event, so a consumer that is handed it twice (the
	// delivery is at least once) can tell. Publish assigns "evt_" and 26
	// random base32 characters when it is empty.
	ID string `json:"id"`
	// Track is the part of the platform the event comes from: platform,
	// authz, authn or agents.
	Track string `json:"track"`
	// Tenant is the tenant the event belongs to, empty for an event of the
	// whole platform. Org is an organization in Tenant, or empty.
	Tenant string `json:"tenant,omitempty"`
	Org    string `json:"org,omitempty"`
	// Type is a dotted lowercase name such as relationship.written or
	// approval.requested: two or more parts of letters, digits and
	// underscores, each starting with a letter.
	Type string `json:"type"`
	// Time is when the event happened, in UTC.
	Time time.Time `json:"time"`
	// Subject is what the event is about (a resource, a user), optional.
	Subject string `json:"subject,omitempty"`
	// Data is the event's body: a JSON object, or empty for none.
	Data json.RawMessage `json:"data,omitempty"`
}

// ValidType checks an event type.
func ValidType(t string) error {
	if t == "" {
		return fmt.Errorf("%w: empty event type", ErrInvalid)
	}
	if len(t) > MaxTypeLen {
		return fmt.Errorf("%w: event type of %d bytes exceeds %d", ErrInvalid, len(t), MaxTypeLen)
	}
	parts, start := 0, true
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case c >= 'a' && c <= 'z':
		case (c >= '0' && c <= '9' || c == '_') && !start:
		case c == '.' && !start:
			parts++
			start = true
			continue
		default:
			return fmt.Errorf("%w: event type %q: use dotted parts of lowercase letters, digits and underscores, each starting with a letter", ErrInvalid, t)
		}
		start = false
	}
	if start || parts == 0 {
		return fmt.Errorf("%w: event type %q: use two or more dotted parts, each starting with a letter", ErrInvalid, t)
	}
	return nil
}

// Validate checks every field against its rules and limits.
func (e *Event) Validate() error {
	if e.ID == "" || len(e.ID) > MaxIDLen {
		return fmt.Errorf("%w: event ID must be 1 to %d bytes", ErrInvalid, MaxIDLen)
	}
	for i := 0; i < len(e.ID); i++ {
		if c := e.ID[i]; c <= ' ' || c >= 0x7f {
			return fmt.Errorf("%w: event ID %q: use printable ASCII without spaces", ErrInvalid, e.ID)
		}
	}
	if _, ok := trackBit(e.Track); !ok {
		return fmt.Errorf("%w: event %s: unknown track %q (want platform, authz, authn or agents)", ErrInvalid, e.ID, e.Track)
	}
	if e.Tenant != "" {
		if err := tenant.ValidID(e.Tenant); err != nil {
			return fmt.Errorf("%w: event %s: tenant: %v", ErrInvalid, e.ID, err)
		}
	}
	if e.Org != "" {
		if e.Tenant == "" {
			return fmt.Errorf("%w: event %s: an organization needs a tenant", ErrInvalid, e.ID)
		}
		if err := tenant.ValidID(e.Org); err != nil {
			return fmt.Errorf("%w: event %s: organization: %v", ErrInvalid, e.ID, err)
		}
	}
	if err := ValidType(e.Type); err != nil {
		return fmt.Errorf("event %s: %w", e.ID, err)
	}
	if e.Time.IsZero() {
		return fmt.Errorf("%w: event %s: zero time", ErrInvalid, e.ID)
	}
	if len(e.Subject) > MaxSubjectLen {
		return fmt.Errorf("%w: event %s: subject of %d bytes exceeds %d", ErrInvalid, e.ID, len(e.Subject), MaxSubjectLen)
	}
	if len(e.Data) > 0 {
		if !json.Valid(e.Data) {
			return fmt.Errorf("%w: event %s: data is not valid JSON", ErrInvalid, e.ID)
		}
		if d := bytes.TrimLeft(e.Data, " \t\r\n"); d[0] != '{' {
			return fmt.Errorf("%w: event %s: data must be a JSON object", ErrInvalid, e.ID)
		}
		if len(e.Data) > MaxDataSize {
			return fmt.Errorf("%w: event %s: data of %d bytes exceeds %d", ErrInvalid, e.ID, len(e.Data), MaxDataSize)
		}
	}
	return nil
}

// prepare fills an empty ID and a zero time, normalises the time to UTC
// and the data to compact JSON, and validates the result. It returns a
// copy; the caller's event is not changed.
func prepare(e Event, now time.Time) (Event, error) {
	if e.ID == "" {
		e.ID = "evt_" + rand.Text()
	}
	if e.Time.IsZero() {
		e.Time = now
	}
	e.Time = e.Time.UTC()
	if len(e.Data) > 0 {
		var b bytes.Buffer
		if err := json.Compact(&b, e.Data); err != nil {
			return Event{}, fmt.Errorf("%w: event %s: data is not valid JSON", ErrInvalid, e.ID)
		}
		e.Data = b.Bytes()
		if string(e.Data) == "{}" {
			e.Data = nil
		}
	}
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	return e, nil
}

// encode is an event's stored form: compact JSON with the fields in a
// fixed order.
func encode(e *Event) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'}), nil
}

// decode reads an event's stored form strictly: unknown fields, trailing
// data and an event that does not validate are refused.
func decode(b []byte) (Event, error) {
	var e Event
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Event{}, fmt.Errorf("%w: event: %v", ErrCorrupt, err)
	}
	if dec.More() {
		return Event{}, fmt.Errorf("%w: event: trailing data", ErrCorrupt)
	}
	if err := e.Validate(); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return e, nil
}
