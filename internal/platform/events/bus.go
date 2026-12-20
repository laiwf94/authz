package events

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// Keys in storage.SpaceEvents, part of the on-disk format:
//
//	"v"                 -> subscription set version (8 bytes, big-endian)
//	"s" id              -> the subscription as JSON
//	"n" id              -> next sequence number, dropped count (8 bytes each)
//	"a" id              -> last acknowledged sequence number (8 bytes)
//	"q" id <seq uint64> -> the queued event as JSON
//	"c" id              -> dead letters held, dead letters discarded (8 bytes each)
//	"d" id <seq uint64> -> a dead letter as JSON, by its queue sequence number
//	"p" source          -> a producer's cursor, as PublishAt last moved it
var versionKey = storage.SpaceEvents.Key("v")

func subKey(id string) []byte  { return storage.SpaceEvents.Key("s", id) }
func nextKey(id string) []byte { return storage.SpaceEvents.Key("n", id) }
func ackKey(id string) []byte  { return storage.SpaceEvents.Key("a", id) }

func queueKey(id string, seq uint64) []byte {
	return storage.AppendUint64(storage.SpaceEvents.Key("q", id), seq)
}

// parseKey splits a key of the space into its kind, subscription ID and,
// for a queue entry, its sequence number.
func parseKey(k []byte) (kind, id string, seq uint64, err error) {
	if len(k) == 0 || storage.Space(k[0]) != storage.SpaceEvents {
		return "", "", 0, fmt.Errorf("%w: key %q is not in the events space", ErrCorrupt, k)
	}
	rest := k[1:]
	if kind, rest, err = storage.ReadString(rest); err != nil {
		return "", "", 0, fmt.Errorf("%w: key %q: %v", ErrCorrupt, k, err)
	}
	if kind == "v" && len(rest) == 0 {
		return kind, "", 0, nil
	}
	if id, rest, err = storage.ReadString(rest); err != nil {
		return "", "", 0, fmt.Errorf("%w: key %q: %v", ErrCorrupt, k, err)
	}
	switch kind {
	case "s", "n", "a", "c", "p":
	case "q", "d":
		if seq, rest, err = storage.ReadUint64(rest); err != nil {
			return "", "", 0, fmt.Errorf("%w: key %q: %v", ErrCorrupt, k, err)
		}
	default:
		return "", "", 0, fmt.Errorf("%w: key %q: unknown kind %q", ErrCorrupt, k, kind)
	}
	if len(rest) != 0 {
		return "", "", 0, fmt.Errorf("%w: key %q: trailing bytes", ErrCorrupt, k)
	}
	return kind, id, seq, nil
}

// chunk is the most keys one sweep or acknowledgement commit deletes, so a
// long queue is removed in bounded commits.
const chunk = 1000

// Options configure a Bus.
type Options struct {
	// Clock gives the time Publish stamps on events without one. Nil
	// means the wall clock.
	Clock clock.Clock
}

// Bus keeps subscriptions and their queues in a storage.MVCC and routes
// published events into the queues of the subscriptions they match. It is
// safe for concurrent use, and several Bus values (in this process or
// others) can share one MVCC: every write is a conditional commit that
// runs again on a conflict, so each queue stays in one order without gaps
// whichever of them publishes.
type Bus struct {
	m   storage.MVCC
	clk clock.Clock

	mu     sync.Mutex // serialises publishing and subscription changes here
	ackMu  sync.Mutex // serialises acknowledgements here
	routes atomic.Pointer[routing]
}

// routing is the compiled subscription set at one version.
type routing struct {
	version  storage.Revision // the version key's ModRevision; 0 when absent
	matchers []*Matcher       // by ID
}

// Open opens the bus kept in m's events space. It compiles every stored
// subscription, refusing a record that does not decode or compile, and
// removes what a deleted subscription left behind (its queue is removed
// in chunks after the deletion commits, so a crash can leave some). The
// bus never compacts m; its owner does.
func Open(m storage.MVCC, opts Options) (*Bus, error) {
	b := &Bus{m: m, clk: clock.Or(opts.Clock)}
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	if _, err := b.current(r); err != nil {
		return nil, err
	}
	if err := b.sweep(); err != nil {
		return nil, err
	}
	return b, nil
}

// head returns a reader at the newest revision.
func (b *Bus) head() (storage.Reader, error) {
	for {
		r, err := b.m.Snapshot(b.m.Head())
		if !errors.Is(err, storage.ErrCompacted) {
			return r, err
		}
	}
}

// current returns the routing for r's revision, loading and compiling the
// subscriptions again when the version key has changed since the cached
// one.
func (b *Bus) current(r storage.Reader) (*routing, error) {
	it, ok, err := r.Get(versionKey)
	if err != nil {
		return nil, err
	}
	var v storage.Revision
	if ok {
		v = it.ModRevision
	}
	if rt := b.routes.Load(); rt != nil && rt.version == v {
		return rt, nil
	}
	// A subscription whose stored bytes are those of the cached routing
	// keeps its compiled matcher, so one change compiles one subscription.
	prev := map[string]*Matcher{}
	if old := b.routes.Load(); old != nil {
		for _, m := range old.matchers {
			prev[string(m.raw)] = m
		}
	}
	rt := &routing{version: v}
	var bad error
	err = r.Scan(storage.SpaceEvents.Range("s"), func(it storage.Item) bool {
		m, ok := prev[string(it.Value)]
		if !ok || !bytes.Equal(it.Key, subKey(m.sub.ID)) {
			if m, bad = decodeSub(it); bad != nil {
				return false
			}
		}
		rt.matchers = append(rt.matchers, m)
		return true
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	// Publish the newest routing only: a reader at an older revision must
	// not replace a newer one another caller loaded.
	for {
		old := b.routes.Load()
		if old != nil && old.version > v {
			break
		}
		if b.routes.CompareAndSwap(old, rt) {
			break
		}
	}
	return rt, nil
}

func decodeSub(it storage.Item) (*Matcher, error) {
	kind, id, _, err := parseKey(it.Key)
	if err != nil {
		return nil, err
	}
	if kind != "s" {
		return nil, fmt.Errorf("%w: key %q in the subscription range", ErrCorrupt, it.Key)
	}
	var s Subscription
	dec := json.NewDecoder(bytes.NewReader(it.Value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: subscription %q does not decode", ErrCorrupt, id)
	}
	if s.ID != id {
		return nil, fmt.Errorf("%w: subscription %q stored under %q", ErrCorrupt, s.ID, id)
	}
	m, err := Compile(s)
	if err != nil {
		return nil, fmt.Errorf("%w: stored subscription %s: %v", ErrCorrupt, id, err)
	}
	m.raw = bytes.Clone(it.Value)
	return m, nil
}

func encodeSub(s *Subscription) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a validated subscription always encodes
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
}

// queue is a subscription's queue counters as read at one revision.
type queue struct {
	next    uint64 // the sequence number the next event gets
	dropped uint64 // events not queued because the queue was full
	acked   uint64 // every event up to this one is acknowledged
	nmod    storage.Revision
	amod    storage.Revision
}

func (q *queue) pending() uint64 { return q.next - 1 - q.acked }

func readQueue(r storage.Reader, id string) (queue, error) {
	n, ok, err := r.Get(nextKey(id))
	if err != nil {
		return queue{}, err
	}
	if !ok || len(n.Value) != 16 {
		return queue{}, fmt.Errorf("%w: subscription %s has no queue counters", ErrCorrupt, id)
	}
	a, ok, err := r.Get(ackKey(id))
	if err != nil {
		return queue{}, err
	}
	if !ok || len(a.Value) != 8 {
		return queue{}, fmt.Errorf("%w: subscription %s has no acknowledged position", ErrCorrupt, id)
	}
	q := queue{
		next:    binary.BigEndian.Uint64(n.Value),
		dropped: binary.BigEndian.Uint64(n.Value[8:]),
		acked:   binary.BigEndian.Uint64(a.Value),
		nmod:    n.ModRevision,
		amod:    a.ModRevision,
	}
	if q.next == 0 || q.acked >= q.next {
		return queue{}, fmt.Errorf("%w: subscription %s: acknowledged %d of %d", ErrCorrupt, id, q.acked, q.next-1)
	}
	return q, nil
}

func nextValue(next, dropped uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, next), dropped)
}

func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// bumpVersion adds the version key's increment to batch, so every
// publisher's routing is invalidated by the commit.
func bumpVersion(r storage.Reader, batch *storage.Batch) error {
	it, ok, err := r.Get(versionKey)
	if err != nil {
		return err
	}
	var v uint64
	if ok && len(it.Value) == 8 {
		v = binary.BigEndian.Uint64(it.Value)
	}
	batch.Put(versionKey, u64(v+1))
	return nil
}

// retry runs fn against the head until its commit does not conflict.
func (b *Bus) retry(ctx context.Context, fn func(r storage.Reader) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := b.head()
		if err != nil {
			return err
		}
		if err = fn(r); !errors.Is(err, storage.ErrConflict) {
			return err
		}
	}
}

// Create adds a subscription with an empty queue. It fails with ErrExists
// if the ID is taken.
func (b *Bus) Create(ctx context.Context, s Subscription) error {
	m, err := Compile(s)
	if err != nil {
		return err
	}
	s = m.Subscription()
	b.mu.Lock()
	defer b.mu.Unlock()
	// What a deleted subscription with this ID left must go first, or the
	// new queue would start among its entries.
	if err := b.sweepQueue(ctx, s.ID); err != nil {
		return err
	}
	return b.retry(ctx, func(r storage.Reader) error {
		rt, err := b.current(r)
		if err != nil {
			return err
		}
		if _, ok := find(rt, s.ID); ok {
			return fmt.Errorf("%w: %s", ErrExists, s.ID)
		}
		if len(rt.matchers) >= MaxSubscriptions {
			return fmt.Errorf("%w: already %d subscriptions, the most a store holds", ErrInvalid, MaxSubscriptions)
		}
		var batch storage.Batch
		batch.Put(subKey(s.ID), encodeSub(&s))
		batch.Put(nextKey(s.ID), nextValue(1, 0))
		batch.Put(ackKey(s.ID), u64(0))
		batch.Delete(deadCountKey(s.ID))
		if err := bumpVersion(r, &batch); err != nil {
			return err
		}
		_, err = b.m.Commit(&batch,
			storage.Condition{Key: versionKey, Kind: storage.ModRevisionIs, Revision: rt.version},
			storage.Condition{Key: subKey(s.ID), Kind: storage.MustNotExist},
		)
		return err
	})
}

// Update replaces a subscription's selectors, filter, endpoint and
// settings, keeping its queue. Events already queued stay queued.
func (b *Bus) Update(ctx context.Context, s Subscription) error {
	m, err := Compile(s)
	if err != nil {
		return err
	}
	s = m.Subscription()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.retry(ctx, func(r storage.Reader) error {
		rt, err := b.current(r)
		if err != nil {
			return err
		}
		if _, ok := find(rt, s.ID); !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, s.ID)
		}
		var batch storage.Batch
		batch.Put(subKey(s.ID), encodeSub(&s))
		if err := bumpVersion(r, &batch); err != nil {
			return err
		}
		_, err = b.m.Commit(&batch,
			storage.Condition{Key: versionKey, Kind: storage.ModRevisionIs, Revision: rt.version},
			storage.Condition{Key: subKey(s.ID), Kind: storage.MustExist},
		)
		return err
	})
}

// Delete removes a subscription and its queue. The subscription stops
// matching in the first commit; its queue is then removed in chunks.
func (b *Bus) Delete(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.retry(ctx, func(r storage.Reader) error {
		rt, err := b.current(r)
		if err != nil {
			return err
		}
		if _, ok := find(rt, id); !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		var batch storage.Batch
		batch.Delete(subKey(id)).Delete(nextKey(id)).Delete(ackKey(id)).Delete(deadCountKey(id))
		if err := bumpVersion(r, &batch); err != nil {
			return err
		}
		_, err = b.m.Commit(&batch,
			storage.Condition{Key: versionKey, Kind: storage.ModRevisionIs, Revision: rt.version},
			storage.Condition{Key: subKey(id), Kind: storage.MustExist},
		)
		return err
	})
	if err != nil {
		return err
	}
	return b.sweepQueue(ctx, id)
}

func find(rt *routing, id string) (*Matcher, bool) {
	i, ok := slices.BinarySearchFunc(rt.matchers, id, func(m *Matcher, id string) int {
		switch {
		case m.sub.ID < id:
			return -1
		case m.sub.ID > id:
			return 1
		}
		return 0
	})
	if !ok {
		return nil, false
	}
	return rt.matchers[i], true
}

// sweepQueue removes the queue entries and dead letters of id while it
// has no subscription, in commits of at most chunk keys, each conditioned
// on the subscription still being absent.
func (b *Bus) sweepQueue(ctx context.Context, id string) error {
	for _, kind := range []string{"q", "d"} {
		if err := b.sweepRange(ctx, id, storage.SpaceEvents.Range(kind, id)); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bus) sweepRange(ctx context.Context, id string, rg storage.Range) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := b.head()
		if err != nil {
			return err
		}
		if _, ok, err := r.Get(subKey(id)); err != nil || ok {
			return err
		}
		var batch storage.Batch
		if err := r.Scan(rg, func(it storage.Item) bool {
			batch.Delete(it.Key)
			return batch.Len() < chunk
		}); err != nil {
			return err
		}
		if batch.Len() == 0 {
			return nil
		}
		_, err = b.m.Commit(&batch, storage.Condition{Key: subKey(id), Kind: storage.MustNotExist})
		if err != nil && !errors.Is(err, storage.ErrConflict) {
			return err
		}
	}
}

// sweep removes the counters and queue entries of every subscription that
// no longer exists. It visits one key of each such ID, not every entry.
func (b *Bus) sweep() error {
	r, err := b.head()
	if err != nil {
		return err
	}
	live := map[string]bool{}
	if err := r.Scan(storage.SpaceEvents.Range("s"), func(it storage.Item) bool {
		_, id, _, _ := parseKey(it.Key) // decoded strictly by current
		live[id] = true
		return true
	}); err != nil {
		return err
	}
	for _, kind := range []string{"n", "a", "c", "q", "d"} {
		rg := storage.SpaceEvents.Range(kind)
		for {
			var first []byte
			if err := r.Scan(rg, func(it storage.Item) bool {
				first = it.Key
				return false
			}); err != nil {
				return err
			}
			if first == nil {
				break
			}
			_, id, _, err := parseKey(first)
			if err != nil {
				return err
			}
			if !live[id] {
				if kind == "q" || kind == "d" {
					err = b.sweepQueue(context.Background(), id)
				} else {
					var batch storage.Batch
					_, err = b.m.Commit(batch.Delete(first), storage.Condition{Key: subKey(id), Kind: storage.MustNotExist})
					if errors.Is(err, storage.ErrConflict) {
						err = nil
					}
				}
				if err != nil {
					return err
				}
			}
			rg.Start = storage.SpaceEvents.Range(kind, id).End
		}
	}
	return nil
}

// Get returns a subscription.
func (b *Bus) Get(id string) (Subscription, error) {
	r, err := b.head()
	if err != nil {
		return Subscription{}, err
	}
	rt, err := b.current(r)
	if err != nil {
		return Subscription{}, err
	}
	m, ok := find(rt, id)
	if !ok {
		return Subscription{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return m.Subscription(), nil
}

// List returns every subscription, by ID.
func (b *Bus) List() ([]Subscription, error) {
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	rt, err := b.current(r)
	if err != nil {
		return nil, err
	}
	out := make([]Subscription, len(rt.matchers))
	for i, m := range rt.matchers {
		out[i] = m.Subscription()
	}
	return out, nil
}

// Receipt is what one Publish did.
type Receipt struct {
	// Revision is the commit that queued the events, or the head when no
	// event matched a subscription and nothing was written.
	Revision storage.Revision
	// Queued counts (event, subscription) pairs queued.
	Queued int
	// Dropped counts pairs not queued because the queue was full.
	Dropped int
	// FilterErrors counts pairs whose filter failed to evaluate (a missing
	// data field, a wrong type, the cost limit); they do not match.
	FilterErrors int
}

// Publish routes events, in order, into the queue of every subscription
// each matches, in one commit: either every event is queued or none is.
// An event matching a queue that is full is dropped for that subscription
// and counted. Events from successive Publish calls are queued in the
// order of their commits, so each queue holds events in the order they
// were published. Publish fills an empty ID and a zero time; it does not
// change the caller's events.
func (b *Bus) Publish(ctx context.Context, evs ...Event) (Receipt, error) {
	return b.publish(ctx, nil, evs)
}

// publish is Publish, moving cur in the same commit when it is set.
func (b *Bus) publish(ctx context.Context, cur *cursorMove, evs []Event) (Receipt, error) {
	now := b.clk.Now()
	prepared := make([]Event, len(evs))
	for i, e := range evs {
		var err error
		if prepared[i], err = prepare(e, now); err != nil {
			return Receipt{}, err
		}
	}
	encoded := make([][]byte, len(prepared))
	b.mu.Lock()
	defer b.mu.Unlock()
	var rc Receipt
	err := b.retry(ctx, func(r storage.Reader) error {
		rc = Receipt{Revision: r.Revision()}
		var cmod storage.Revision
		if cur != nil {
			var err error
			if cmod, err = cur.check(r); err != nil {
				return err
			}
		}
		rt, err := b.current(r)
		if err != nil {
			return err
		}
		queues := map[string]*queue{}
		var touched []string
		var batch storage.Batch
		for i := range prepared {
			e := &prepared[i]
			var in input
			for _, m := range rt.matchers {
				ok, err := m.match(e, &in)
				if err != nil {
					rc.FilterErrors++
				}
				if !ok {
					continue
				}
				id := m.sub.ID
				q := queues[id]
				if q == nil {
					st, err := readQueue(r, id)
					if err != nil {
						return err
					}
					q = &st
					queues[id] = q
					touched = append(touched, id)
				}
				if q.pending() >= uint64(m.sub.pending()) {
					q.dropped++
					rc.Dropped++
					continue
				}
				if encoded[i] == nil {
					if encoded[i], err = encode(e); err != nil {
						return err
					}
				}
				batch.Put(queueKey(id, q.next), encoded[i])
				q.next++
				rc.Queued++
			}
		}
		if len(touched) == 0 && (cur == nil || cur.still()) {
			return nil
		}
		conds := make([]storage.Condition, 0, len(touched)+2)
		conds = append(conds, storage.Condition{Key: versionKey, Kind: storage.ModRevisionIs, Revision: rt.version})
		if cur != nil {
			batch.Put(cur.key, cur.to)
			conds = append(conds, storage.Condition{Key: cur.key, Kind: storage.ModRevisionIs, Revision: cmod})
		}
		for _, id := range touched {
			q := queues[id]
			batch.Put(nextKey(id), nextValue(q.next, q.dropped))
			conds = append(conds, storage.Condition{Key: nextKey(id), Kind: storage.ModRevisionIs, Revision: q.nmod})
		}
		rc.Revision, err = b.m.Commit(&batch, conds...)
		return err
	})
	if err != nil {
		return Receipt{}, err
	}
	return rc, nil
}

// Delivery is one queued event and its place in its subscription's queue.
type Delivery struct {
	Seq   uint64
	Event Event
}

// QueueStats are a subscription's queue counters.
type QueueStats struct {
	// Queued is the sequence number of the newest event ever queued; 0
	// when none has been.
	Queued uint64
	// Acked is the newest acknowledged sequence number: every event up to
	// it has been handled.
	Acked uint64
	// Pending is how many events wait: Queued - Acked.
	Pending uint64
	// Dropped counts events not queued because the queue was full.
	Dropped uint64
	// DeadLetters is how many dead letters the subscription holds, and
	// DeadDiscarded how many were removed to make room for newer ones.
	DeadLetters   uint64
	DeadDiscarded uint64
	// Revision is the revision the counters were read at.
	Revision storage.Revision
}

// Stats returns a subscription's queue counters.
func (b *Bus) Stats(id string) (QueueStats, error) {
	r, err := b.head()
	if err != nil {
		return QueueStats{}, err
	}
	q, err := b.liveQueue(r, id)
	if err != nil {
		return QueueStats{}, err
	}
	dc, err := readDeadCount(r, id)
	if err != nil {
		return QueueStats{}, err
	}
	return QueueStats{Queued: q.next - 1, Acked: q.acked, Pending: q.pending(), Dropped: q.dropped,
		DeadLetters: dc.held, DeadDiscarded: dc.discarded, Revision: r.Revision()}, nil
}

func (b *Bus) liveQueue(r storage.Reader, id string) (queue, error) {
	if _, ok, err := r.Get(subKey(id)); err != nil {
		return queue{}, err
	} else if !ok {
		return queue{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return readQueue(r, id)
}

// Peek returns up to limit of the oldest unacknowledged events of a
// subscription's queue, in order. It does not remove them: Ack does.
func (b *Bus) Peek(id string, limit int) ([]Delivery, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit %d", ErrInvalid, limit)
	}
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	q, err := b.liveQueue(r, id)
	if err != nil {
		return nil, err
	}
	rg := storage.Range{Start: queueKey(id, q.acked+1), End: storage.SpaceEvents.Range("q", id).End}
	out := make([]Delivery, 0, min(uint64(limit), q.pending()))
	want := q.acked + 1
	var bad error
	if err := r.Scan(rg, func(it storage.Item) bool {
		_, kid, seq, err := parseKey(it.Key)
		if err == nil && (kid != id || seq != want) {
			err = fmt.Errorf("%w: subscription %s: found entry %d where %d belongs", ErrCorrupt, id, seq, want)
		}
		var e Event
		if err == nil {
			e, err = decode(it.Value)
		}
		if err != nil {
			bad = fmt.Errorf("subscription %s entry %d: %w", id, want, err)
			return false
		}
		out = append(out, Delivery{Seq: seq, Event: e})
		want++
		return len(out) < limit
	}); err != nil {
		return nil, err
	}
	if bad != nil {
		return nil, bad
	}
	if len(out) < limit && want < q.next {
		return nil, fmt.Errorf("%w: subscription %s: entry %d is missing", ErrCorrupt, id, want)
	}
	return out, nil
}

// Ack acknowledges every event of a subscription's queue up to and
// including seq and removes them. Acknowledging what is already
// acknowledged does nothing, so a delivery handled twice can be
// acknowledged twice; a seq not yet queued is refused. A long range is
// removed in several commits, each moving the acknowledged position on.
func (b *Bus) Ack(ctx context.Context, id string, seq uint64) error {
	b.ackMu.Lock()
	defer b.ackMu.Unlock()
	for {
		done := false
		err := b.retry(ctx, func(r storage.Reader) error {
			q, err := b.liveQueue(r, id)
			if err != nil {
				return err
			}
			if seq <= q.acked {
				done = true
				return nil
			}
			if seq >= q.next {
				return fmt.Errorf("%w: subscription %s: cannot acknowledge %d, the newest queued is %d", ErrInvalid, id, seq, q.next-1)
			}
			upto := min(seq, q.acked+chunk)
			var batch storage.Batch
			for s := q.acked + 1; s <= upto; s++ {
				batch.Delete(queueKey(id, s))
			}
			batch.Put(ackKey(id), u64(upto))
			_, err = b.m.Commit(&batch,
				storage.Condition{Key: ackKey(id), Kind: storage.ModRevisionIs, Revision: q.amod},
				storage.Condition{Key: subKey(id), Kind: storage.MustExist},
			)
			done = err == nil && upto == seq
			return err
		})
		if err != nil || done {
			return err
		}
	}
}

// Wait blocks until a subscription's queue holds an event after seq (its
// newest queued sequence number is greater than seq), or ctx ends.
func (b *Bus) Wait(ctx context.Context, id string, seq uint64) error {
	for {
		r, err := b.head()
		if err != nil {
			return err
		}
		q, err := b.liveQueue(r, id)
		if err != nil {
			return err
		}
		if q.next-1 > seq {
			return nil
		}
		if err := b.m.Wait(ctx, r.Revision()); err != nil {
			return err
		}
	}
}
