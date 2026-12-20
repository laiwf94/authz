package events

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Dead letters: events a consumer gave up on. A webhook sender that
// exhausts its attempts on the event at the head of a queue, or meets an
// answer a retry cannot change, moves it out of the queue into the
// subscription's dead letters in one commit, so the events behind it are
// delivered and nothing is lost. An operator lists the dead letters,
// replays them into the queue once the receiver is fixed, or discards them.

// DefaultMaxDeadLetters is the most dead letters a subscription holds;
// a new one beyond it removes the oldest, and DeadDiscarded counts it.
const DefaultMaxDeadLetters = 10_000

// maxDeadLetters is the bound in force; tests lower it.
var maxDeadLetters uint64 = DefaultMaxDeadLetters

// MaxDeadLetterError is the longest error text a dead letter keeps.
const MaxDeadLetterError = 1024

func deadCountKey(id string) []byte { return storage.SpaceEvents.Key("c", id) }

func deadKey(id string, seq uint64) []byte {
	return storage.AppendUint64(storage.SpaceEvents.Key("d", id), seq)
}

// DeadLetter is an event a consumer gave up on, and why.
type DeadLetter struct {
	// Seq is the event's sequence number in the queue it left; dead
	// letters are listed and replayed by it.
	Seq   uint64 `json:"seq"`
	Event Event  `json:"event"`
	// Attempts is how many deliveries were tried.
	Attempts int `json:"attempts"`
	// Status is the receiver's last HTTP status, 0 when it never answered.
	Status int `json:"status,omitempty"`
	// Error says why the last attempt failed.
	Error string `json:"error"`
	// FailedAt is when the consumer gave up.
	FailedAt time.Time `json:"failed_at"`
}

// deadCount is a subscription's dead-letter counters as read at one
// revision; mod is 0 when the record is absent (nothing ever failed).
type deadCount struct {
	held, discarded uint64
	mod             storage.Revision
}

func readDeadCount(r storage.Reader, id string) (deadCount, error) {
	it, ok, err := r.Get(deadCountKey(id))
	if err != nil || !ok {
		return deadCount{}, err
	}
	if len(it.Value) != 16 {
		return deadCount{}, fmt.Errorf("%w: subscription %s: dead-letter counters of %d bytes", ErrCorrupt, id, len(it.Value))
	}
	return deadCount{
		held:      binary.BigEndian.Uint64(it.Value),
		discarded: binary.BigEndian.Uint64(it.Value[8:]),
		mod:       it.ModRevision,
	}, nil
}

func (c deadCount) value() []byte { return nextValue(c.held, c.discarded) }

func (c deadCount) cond(id string) storage.Condition {
	return storage.Condition{Key: deadCountKey(id), Kind: storage.ModRevisionIs, Revision: c.mod}
}

func encodeDead(d *DeadLetter) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(d) // an event read from a queue always encodes
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
}

func decodeDead(it storage.Item, id string) (DeadLetter, error) {
	kind, kid, seq, err := parseKey(it.Key)
	if err != nil {
		return DeadLetter{}, err
	}
	var d DeadLetter
	dec := json.NewDecoder(bytes.NewReader(it.Value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || dec.More() {
		return DeadLetter{}, fmt.Errorf("%w: subscription %s: dead letter %d does not decode", ErrCorrupt, id, seq)
	}
	if kind != "d" || kid != id || d.Seq != seq {
		return DeadLetter{}, fmt.Errorf("%w: subscription %s: dead letter %d stored under %q", ErrCorrupt, id, d.Seq, it.Key)
	}
	if err := d.Event.Validate(); err != nil {
		return DeadLetter{}, fmt.Errorf("%w: subscription %s: dead letter %d: %v", ErrCorrupt, id, seq, err)
	}
	return d, nil
}

// DeadLetterInfo is why a consumer gave up on an event.
type DeadLetterInfo struct {
	Attempts int
	Status   int
	Error    string
}

// DeadLetter moves the event at the head of a subscription's queue, seq,
// into its dead letters and acknowledges it, in one commit. It reports
// whether it did: an event another consumer has already acknowledged is
// left alone (false, nil), so two consumers racing on one queue keep one
// dead letter. Only the oldest unacknowledged event can be moved, since
// the queue is delivered in order. When the subscription already holds
// DefaultMaxDeadLetters, the oldest is removed in the same commit.
func (b *Bus) DeadLetter(ctx context.Context, id string, seq uint64, info DeadLetterInfo) (bool, error) {
	if len(info.Error) > MaxDeadLetterError {
		info.Error = info.Error[:MaxDeadLetterError]
	}
	now := b.clk.Now().UTC()
	b.ackMu.Lock()
	defer b.ackMu.Unlock()
	moved := false
	err := b.retry(ctx, func(r storage.Reader) error {
		moved = false
		q, err := b.liveQueue(r, id)
		if err != nil {
			return err
		}
		if seq <= q.acked {
			return nil
		}
		if seq != q.acked+1 || seq >= q.next {
			return fmt.Errorf("%w: subscription %s: %d is not the head of the queue (acknowledged %d of %d)", ErrInvalid, id, seq, q.acked, q.next-1)
		}
		it, ok, err := r.Get(queueKey(id, seq))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: subscription %s: entry %d is missing", ErrCorrupt, id, seq)
		}
		e, err := decode(it.Value)
		if err != nil {
			return fmt.Errorf("subscription %s entry %d: %w", id, seq, err)
		}
		dc, err := readDeadCount(r, id)
		if err != nil {
			return err
		}
		var batch storage.Batch
		if dc.held >= maxDeadLetters {
			var oldest []byte
			if err := r.Scan(storage.SpaceEvents.Range("d", id), func(it storage.Item) bool {
				oldest = it.Key
				return false
			}); err != nil {
				return err
			}
			if oldest == nil {
				return fmt.Errorf("%w: subscription %s counts %d dead letters and holds none", ErrCorrupt, id, dc.held)
			}
			batch.Delete(oldest)
			dc.held--
			dc.discarded++
		}
		d := DeadLetter{Seq: seq, Event: e, Attempts: info.Attempts, Status: info.Status, Error: info.Error, FailedAt: now}
		batch.Put(deadKey(id, seq), encodeDead(&d))
		batch.Delete(queueKey(id, seq))
		batch.Put(ackKey(id), u64(seq))
		dc.held++
		batch.Put(deadCountKey(id), dc.value())
		_, err = b.m.Commit(&batch,
			storage.Condition{Key: ackKey(id), Kind: storage.ModRevisionIs, Revision: q.amod},
			storage.Condition{Key: subKey(id), Kind: storage.MustExist},
			dc.cond(id),
		)
		moved = err == nil
		return err
	})
	return moved, err
}

// DeadLetters returns up to limit of a subscription's dead letters with a
// sequence number after after, oldest first.
func (b *Bus) DeadLetters(id string, after uint64, limit int) ([]DeadLetter, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit %d", ErrInvalid, limit)
	}
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	if _, err := b.liveQueue(r, id); err != nil {
		return nil, err
	}
	if after == ^uint64(0) {
		return nil, nil
	}
	rg := storage.Range{Start: deadKey(id, after+1), End: storage.SpaceEvents.Range("d", id).End}
	var out []DeadLetter
	var bad error
	if err := r.Scan(rg, func(it storage.Item) bool {
		d, err := decodeDead(it, id)
		if err != nil {
			bad = err
			return false
		}
		out = append(out, d)
		return len(out) < limit
	}); err != nil {
		return nil, err
	}
	return out, bad
}

// sortedSeqs checks and orders the sequence numbers given to Replay and
// Discard.
func sortedSeqs(seqs []uint64) ([]uint64, error) {
	if len(seqs) == 0 || len(seqs) > chunk {
		return nil, fmt.Errorf("%w: give 1 to %d sequence numbers", ErrInvalid, chunk)
	}
	s := slices.Clone(seqs)
	slices.Sort(s)
	return slices.Compact(s), nil
}

// Replay moves dead letters back into their subscription's queue, oldest
// first, and reports how many it moved. Each gets a new sequence number
// at the end of the queue, behind the events queued since it failed, and
// keeps its event ID, so a receiver that recorded the ID can tell it is
// the same event. A sequence number that names no dead letter is skipped.
// Replay stops at the queue's bound: what did not fit stays a dead letter.
// At most 1,000 sequence numbers are taken per call.
func (b *Bus) Replay(ctx context.Context, id string, seqs ...uint64) (int, error) {
	seqs, err := sortedSeqs(seqs)
	if err != nil {
		return 0, err
	}
	b.mu.Lock() // queue entries are appended under the publish lock
	defer b.mu.Unlock()
	n := 0
	err = b.retry(ctx, func(r storage.Reader) error {
		n = 0
		rt, err := b.current(r)
		if err != nil {
			return err
		}
		m, ok := find(rt, id)
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		q, err := readQueue(r, id)
		if err != nil {
			return err
		}
		dc, err := readDeadCount(r, id)
		if err != nil {
			return err
		}
		var batch storage.Batch
		for _, seq := range seqs {
			if q.pending() >= uint64(m.sub.pending()) {
				break
			}
			it, ok, err := r.Get(deadKey(id, seq))
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			d, err := decodeDead(it, id)
			if err != nil {
				return err
			}
			if dc.held == 0 {
				return fmt.Errorf("%w: subscription %s holds dead letter %d and counts none", ErrCorrupt, id, seq)
			}
			enc, err := encode(&d.Event)
			if err != nil {
				return err
			}
			batch.Delete(it.Key)
			batch.Put(queueKey(id, q.next), enc)
			q.next++
			dc.held--
			n++
		}
		if n == 0 {
			return nil
		}
		batch.Put(nextKey(id), nextValue(q.next, q.dropped))
		batch.Put(deadCountKey(id), dc.value())
		_, err = b.m.Commit(&batch,
			storage.Condition{Key: nextKey(id), Kind: storage.ModRevisionIs, Revision: q.nmod},
			storage.Condition{Key: subKey(id), Kind: storage.MustExist},
			dc.cond(id),
		)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ReplayAll replays every dead letter of a subscription, in chunks, until
// none is left or the queue is full, and reports how many it moved.
func (b *Bus) ReplayAll(ctx context.Context, id string) (int, error) {
	total := 0
	var after uint64
	for {
		ds, err := b.DeadLetters(id, after, chunk)
		if err != nil || len(ds) == 0 {
			return total, err
		}
		seqs := make([]uint64, len(ds))
		for i, d := range ds {
			seqs[i] = d.Seq
		}
		n, err := b.Replay(ctx, id, seqs...)
		total += n
		if err != nil || n < len(ds) {
			return total, err
		}
		after = seqs[len(seqs)-1]
	}
}

// Discard removes dead letters for good and reports how many it removed.
// A sequence number that names no dead letter is skipped. At most 1,000
// are taken per call.
func (b *Bus) Discard(ctx context.Context, id string, seqs ...uint64) (int, error) {
	seqs, err := sortedSeqs(seqs)
	if err != nil {
		return 0, err
	}
	b.ackMu.Lock()
	defer b.ackMu.Unlock()
	n := 0
	err = b.retry(ctx, func(r storage.Reader) error {
		n = 0
		if _, err := b.liveQueue(r, id); err != nil {
			return err
		}
		dc, err := readDeadCount(r, id)
		if err != nil {
			return err
		}
		var batch storage.Batch
		for _, seq := range seqs {
			if _, ok, err := r.Get(deadKey(id, seq)); err != nil {
				return err
			} else if !ok {
				continue
			}
			if dc.held == 0 {
				return fmt.Errorf("%w: subscription %s holds dead letter %d and counts none", ErrCorrupt, id, seq)
			}
			batch.Delete(deadKey(id, seq))
			dc.held--
			n++
		}
		if n == 0 {
			return nil
		}
		batch.Put(deadCountKey(id), dc.value())
		_, err = b.m.Commit(&batch, storage.Condition{Key: subKey(id), Kind: storage.MustExist}, dc.cond(id))
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
