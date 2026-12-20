package api

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/events"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The watch-to-events bridge.
//
// A Bridge follows one store's change feed, the one /v1/watch serves, and
// publishes every relationship change to the platform's event bus
// (internal/platform/events), where subscriptions select them by track
// ("authz"), tenant, type and filter and the webhook sender delivers them.
// Each event carries the consistency token of its revision, so a consumer
// can resume the feed with /v1/watch after that token, or read or check
// at least as fresh as the change it was told about.
//
// Event types:
//
//	relationship.written  a touch or create: the relationship exists from the revision on
//	relationship.deleted  a delete
//	relationship.resync   changes were lost to the consumer (see below)
//
// The data of a written or deleted event is relationshipEvent: the token,
// the change's index and the number of changes in its revision (a
// consumer that resumes with /v1/watch must have handled every change of
// the token's revision, the last being index count-1), the op, the
// relationship as text and in parts, its expiry and caveat. The event's
// subject is the resource ("doc:readme"), its tenant and organization
// those of the store's scope, its time the revision's commit time.
//
// The bridge's position in the feed is a cursor in the bus (see
// events.Bus.PublishAt): a revision and how many of its changes are
// queued. Every publish moves the cursor in the same commit that queues
// the events, on the condition that no other bridge moved it, so each
// change is queued exactly once however often the bridge restarts or
// however many copies of it run, and in the feed's order. A long revision
// (a delete by filter) is published in several commits.
//
// A bridge with no cursor starts at the store's head: it publishes what
// is written from then on. When the changes after its cursor are no
// longer kept (the bridge was stopped for longer than the store's
// retention), or the store no longer has the cursor's revision (it was
// replaced by an empty one), the bridge publishes relationship.resync with
// the reason ("expired" or "reset") and the token of the oldest revision
// the store keeps, and carries on from that revision. A consumer then
// reads the relationships it mirrors at that token (at_exact_snapshot)
// and applies the events that follow.
//
// Event IDs are derived from the source, the revision, the index and the
// change, so the same change always has the same ID.

// Relationship event types.
const (
	EventRelationshipWritten = "relationship.written"
	EventRelationshipDeleted = "relationship.deleted"
	EventRelationshipResync  = "relationship.resync"
)

// Reasons a relationship.resync gives.
const (
	ResyncExpired = "expired" // the changes after the cursor are no longer kept
	ResyncReset   = "reset"   // the store does not have the cursor's revision
)

// Bridge defaults.
const (
	DefaultBridgeBatch      = 256
	DefaultBridgeRetry      = time.Second
	maxBridgeRetry          = 30 * time.Second
	bridgeBatchBytes        = 1 << 20
	bridgeSourcePrefix      = "authz.relationships/"
	relationshipEventPrefix = "rel_"
)

// BridgeConfig configures a Bridge.
type BridgeConfig struct {
	Store  *store.Store
	Tokens *token.Issuer
	Bus    *events.Bus
	// Scope is the tenant or organization the store holds; its events
	// carry it. The zero Scope is the Default tenant, as for the store.
	Scope tenant.Scope
	// MaxBatch is the most events one commit queues; 0 means
	// DefaultBridgeBatch. A commit also stops at about 1 MiB of data.
	MaxBatch int
	// RetryDelay is Run's first wait after a failure, doubled on each
	// failure in a row up to 30 s; 0 means DefaultBridgeRetry.
	RetryDelay time.Duration
	Logger     *slog.Logger
}

// Bridge publishes a store's relationship changes to an event bus. It is
// safe for concurrent use; any number of bridges, in this process or
// others, may follow one store's feed into one bus.
type Bridge struct {
	st     *store.Store
	tokens *token.Issuer
	bus    *events.Bus
	scope  tenant.Scope
	source string
	batch  int
	retry  time.Duration
	log    *slog.Logger
}

// NewBridge checks cfg and returns a bridge. It reads nothing yet.
func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	if cfg.Store == nil || cfg.Tokens == nil || cfg.Bus == nil {
		return nil, errors.New("api: bridge: store, token issuer and bus are required")
	}
	if cfg.Scope == (tenant.Scope{}) {
		cfg.Scope = tenant.In(tenant.Default)
	}
	if err := tenant.ValidID(cfg.Scope.Tenant); err != nil {
		return nil, fmt.Errorf("api: bridge: tenant: %w", err)
	}
	if cfg.Scope.Org != "" {
		if err := tenant.ValidID(cfg.Scope.Org); err != nil {
			return nil, fmt.Errorf("api: bridge: organization: %w", err)
		}
	}
	if cfg.MaxBatch < 0 || cfg.RetryDelay < 0 {
		return nil, errors.New("api: bridge: MaxBatch and RetryDelay must not be negative")
	}
	b := &Bridge{st: cfg.Store, tokens: cfg.Tokens, bus: cfg.Bus, scope: cfg.Scope,
		source: BridgeSource(cfg.Scope), batch: cfg.MaxBatch, retry: cfg.RetryDelay, log: cfg.Logger}
	if b.batch == 0 {
		b.batch = DefaultBridgeBatch
	}
	if b.retry == 0 {
		b.retry = DefaultBridgeRetry
	}
	if b.log == nil {
		b.log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return b, nil
}

// BridgeSource is the name of the bus cursor of the bridge of scope:
// authz.relationships/tenant, or authz.relationships/tenant/org.
func BridgeSource(scope tenant.Scope) string {
	if scope.Org == "" {
		return bridgeSourcePrefix + scope.Tenant
	}
	return bridgeSourcePrefix + scope.Tenant + "/" + scope.Org
}

// bridgeCursor is a bridge's position: every change of every revision up
// to rev is queued when done is 0; otherwise those of the revisions
// before rev and the first done changes of rev.
type bridgeCursor struct {
	rev  store.Revision
	done uint64
}

func (c bridgeCursor) encode() []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, uint64(c.rev)), c.done)
}

func decodeBridgeCursor(b []byte) (bridgeCursor, bool) {
	if len(b) != 16 {
		return bridgeCursor{}, false
	}
	c := bridgeCursor{rev: store.Revision(binary.BigEndian.Uint64(b)), done: binary.BigEndian.Uint64(b[8:])}
	if c.done > 0 && c.rev == 0 {
		return bridgeCursor{}, false
	}
	return c, true
}

// relationshipEvent is the data of a relationship.written or
// relationship.deleted event.
type relationshipEvent struct {
	// Token is the consistency token of the change's revision.
	Token string `json:"token"`
	// Index is the change's place among the Count changes of its revision.
	Index int `json:"index"`
	Count int `json:"count"`
	// Op is touch (or create) for written, delete for deleted.
	Op              string        `json:"op"`
	Relationship    string        `json:"relationship"`
	ResourceType    string        `json:"resource_type"`
	ResourceID      string        `json:"resource_id"`
	Relation        string        `json:"relation"`
	SubjectType     string        `json:"subject_type"`
	SubjectID       string        `json:"subject_id"`
	SubjectRelation string        `json:"subject_relation,omitempty"`
	ExpiresAt       time.Time     `json:"expires_at,omitzero"`
	Caveat          *store.Caveat `json:"caveat,omitempty"`
}

// resyncEvent is the data of a relationship.resync event.
type resyncEvent struct {
	Reason string `json:"reason"`
	// Token is the revision the bridge carries on from: read the
	// relationships at it, then apply the events that follow.
	Token string `json:"token"`
}

// Sync publishes every change the store has committed after the bridge's
// cursor and returns how many events it queued and the head it caught up
// with. It returns early with an error when the bus or the store fails;
// what it queued before stays queued.
func (b *Bridge) Sync(ctx context.Context) (published int, head store.Revision, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return published, 0, err
		}
		raw, err := b.bus.Cursor(b.source)
		if err != nil {
			return published, 0, err
		}
		head = b.st.Head() // before Changes, so a write landing in between is not skipped
		if raw == nil {
			_, err := b.bus.PublishAt(ctx, b.source, nil, bridgeCursor{rev: head}.encode())
			if err = b.moved(err); err != nil {
				return published, 0, err
			}
			continue
		}
		cur, ok := decodeBridgeCursor(raw)
		if !ok || cur.rev > head {
			n, err := b.resync(ctx, raw, ResyncReset)
			published += n
			if err != nil {
				return published, 0, err
			}
			continue
		}
		after := cur.rev
		if cur.done > 0 {
			after--
		}
		changes, err := b.st.Changes(after, maxWatchChanges)
		switch {
		case errors.Is(err, store.ErrSnapshotExpired):
			n, err := b.resync(ctx, raw, ResyncExpired)
			published += n
			if err != nil {
				return published, 0, err
			}
			continue
		case err != nil:
			return published, 0, err
		}
		if cur.done > 0 {
			n := 0
			for n < len(changes) && changes[n].Revision == cur.rev {
				n++
			}
			// A cursor that is part way through a revision always has
			// changes of it left to queue.
			if uint64(n) <= cur.done {
				n, err := b.resync(ctx, raw, ResyncReset)
				published += n
				if err != nil {
					return published, 0, err
				}
				continue
			}
		}
		if len(changes) == 0 {
			if head > cur.rev {
				// Schema writes move the head without changes. The cursor
				// follows, so the retention window does not pass it by.
				_, err := b.bus.PublishAt(ctx, b.source, raw, bridgeCursor{rev: head}.encode())
				if err = b.moved(err); err != nil {
					return published, 0, err
				}
				continue
			}
			return published, head, nil
		}
		n, err := b.publish(ctx, raw, cur, changes)
		published += n
		if err = b.moved(err); err != nil {
			return published, 0, err
		}
	}
}

// moved turns ErrCursorMoved, another bridge having published first, into
// no error: the caller reads the cursor again.
func (b *Bridge) moved(err error) error {
	if errors.Is(err, events.ErrCursorMoved) {
		return nil
	}
	return err
}

// publish queues changes, which follow cur, in commits of at most b.batch
// events, each moving the cursor past the changes it queues.
func (b *Bridge) publish(ctx context.Context, raw []byte, cur bridgeCursor, changes []store.Change) (int, error) {
	published := 0
	var (
		evs   []events.Event
		size  int
		to    bridgeCursor
		times = map[store.Revision]time.Time{}
	)
	flush := func() error {
		if len(evs) == 0 {
			return nil
		}
		next := to.encode()
		if _, err := b.bus.PublishAt(ctx, b.source, raw, next, evs...); err != nil {
			return err
		}
		published += len(evs)
		raw, evs, size = next, evs[:0], 0
		return nil
	}
	for i := 0; i < len(changes); {
		rev := changes[i].Revision
		j := i
		for j < len(changes) && changes[j].Revision == rev {
			j++
		}
		count := j - i
		start := 0
		if rev == cur.rev && cur.done > 0 {
			start = int(cur.done)
		}
		t, ok := times[rev]
		if !ok {
			t, _ = b.st.RevisionTime(rev) // zero when unknown: Publish stamps it
			times[rev] = t
		}
		tok := b.tokens.Encode(rev)
		for k := start; k < count; k++ {
			e, err := b.event(changes[i+k], tok, k, count, t)
			if err != nil {
				return published, err
			}
			evs = append(evs, e)
			size += len(e.Data)
			if k == count-1 {
				to = bridgeCursor{rev: rev}
			} else {
				to = bridgeCursor{rev: rev, done: uint64(k + 1)}
			}
			if len(evs) >= b.batch || size >= bridgeBatchBytes {
				if err := flush(); err != nil {
					return published, err
				}
			}
		}
		i = j
	}
	return published, flush()
}

// event is the event of one change, the index-th of the count changes of
// its revision, whose token is tok and commit time t.
func (b *Bridge) event(c store.Change, tok string, index, count int, t time.Time) (events.Event, error) {
	r := c.Relationship
	d := relationshipEvent{Token: tok, Index: index, Count: count, Op: string(c.Op), Relationship: r.String(),
		ResourceType: r.ResourceType, ResourceID: r.ResourceID, Relation: r.Relation,
		SubjectType: r.SubjectType, SubjectID: r.SubjectID, SubjectRelation: r.SubjectRelation,
		ExpiresAt: c.ExpiresAt, Caveat: c.Caveat}
	// IDs of at most 128 bytes and a caveat context of at most
	// store.MaxCaveatContextSize keep the data well under
	// events.MaxDataSize.
	data, err := json.Marshal(d)
	if err != nil {
		return events.Event{}, fmt.Errorf("api: bridge: encoding %s: %w", r, err)
	}
	typ := EventRelationshipWritten
	if c.Op == store.OpDelete {
		typ = EventRelationshipDeleted
	}
	return events.Event{
		ID:      b.eventID(c.Revision, index, string(c.Op), d.Relationship),
		Track:   events.TrackAuthz,
		Tenant:  b.scope.Tenant,
		Org:     b.scope.Org,
		Type:    typ,
		Time:    t,
		Subject: r.ResourceType + ":" + r.ResourceID,
		Data:    data,
	}, nil
}

// eventID derives an event's ID from what identifies it.
func (b *Bridge) eventID(rev store.Revision, index int, parts ...string) string {
	h := sha256.New()
	var n [16]byte
	binary.BigEndian.PutUint64(n[:], uint64(rev))
	binary.BigEndian.PutUint64(n[8:], uint64(index))
	h.Write([]byte(b.source))
	h.Write([]byte{0})
	h.Write(n[:])
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return relationshipEventPrefix + hex.EncodeToString(h.Sum(nil)[:16])
}

// resync publishes relationship.resync and moves the cursor, which is at
// raw, to the oldest revision the store keeps.
func (b *Bridge) resync(ctx context.Context, raw []byte, reason string) (int, error) {
	from := b.st.MinRevision()
	tok := b.tokens.Encode(from)
	data, err := json.Marshal(resyncEvent{Reason: reason, Token: tok})
	if err != nil {
		return 0, err
	}
	b.log.Warn("relationship events resync: consumers must read the relationships again",
		"source", b.source, "reason", reason, "revision", uint64(from))
	e := events.Event{
		ID:     b.eventID(from, 0, EventRelationshipResync, reason, hex.EncodeToString(raw)),
		Track:  events.TrackAuthz,
		Tenant: b.scope.Tenant,
		Org:    b.scope.Org,
		Type:   EventRelationshipResync,
		Data:   data,
	}
	_, err = b.bus.PublishAt(ctx, b.source, raw, bridgeCursor{rev: from}.encode(), e)
	if err = b.moved(err); err != nil {
		return 0, err
	}
	return 1, nil
}

// Run publishes the store's changes as they are committed until ctx ends,
// and then returns ctx's error. A failure is logged and the bridge tries
// again after RetryDelay, doubled on each failure in a row.
func (b *Bridge) Run(ctx context.Context) error {
	delay := b.retry
	for {
		_, head, err := b.Sync(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			b.log.Error("publishing relationship events failed", "source", b.source, "error", err.Error(),
				"retry_seconds", delay.Seconds())
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
			delay = min(2*delay, maxBridgeRetry)
			continue
		}
		delay = b.retry
		if err := b.st.WaitForRevision(ctx, head); err != nil {
			return ctx.Err()
		}
	}
}
