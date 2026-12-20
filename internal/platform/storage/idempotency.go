package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Idempotency keys. A client that retries a write after a timeout cannot
// tell whether the first attempt committed; with an idempotency key the
// store can. The commit that first uses a key also writes a record of it,
// in the same batch, under SpaceIdempotency: the record's ModRevision is
// the revision the write got, and its value a fingerprint of what was
// asked. A retry with the same key and fingerprint finds the record and is
// answered with that revision without writing anything; the same key with
// another fingerprint is ErrIdempotencyMismatch.
//
// A record lasts as long as its revision is inside the retention window:
// once the store is compacted past it (ModRevision below MinRevision) the
// record has expired, a retry is a new write, and PruneIdempotency removes
// it. The window a caller promises its clients is the store's.
//
// Records are part of the on-disk format:
//
//	key   SpaceIdempotency, scope, key (tuple strings)
//	value 0x01, fingerprint

// Limits on an idempotency key and its fingerprint.
const (
	MaxIdempotencyKey  = 256
	MaxFingerprintSize = 64
)

const idempotencyFormat = 0x01

var (
	// ErrIdempotencyMismatch is a key used again for a different request.
	ErrIdempotencyMismatch = errors.New("storage: idempotency key was used for a different request")
	// ErrIdempotencyInProgress is a key whose first commit is numbered but
	// not yet published, or failed after it was judged: the retry cannot
	// be answered yet. Errors carrying it also wrap ErrConflict.
	ErrIdempotencyInProgress = errors.New("storage: a write with this idempotency key is in progress")
)

// Idempotent names one idempotent write: the key its client sent, the
// scope the key is unique in (a tenant and an API, say, so the keys of
// different callers never meet), and a fingerprint of the request, which
// a retry must repeat. FingerprintBatch makes one from a batch.
type Idempotent struct {
	Scope       string
	Key         string
	Fingerprint []byte
}

// Validate checks the key and fingerprint against the limits.
func (q Idempotent) Validate() error {
	if q.Key == "" {
		return fmt.Errorf("%w: empty idempotency key", ErrInvalid)
	}
	if len(q.Key) > MaxIdempotencyKey {
		return fmt.Errorf("%w: idempotency key of %d bytes exceeds %d", ErrInvalid, len(q.Key), MaxIdempotencyKey)
	}
	if len(q.Fingerprint) > MaxFingerprintSize {
		return fmt.Errorf("%w: fingerprint of %d bytes exceeds %d", ErrInvalid, len(q.Fingerprint), MaxFingerprintSize)
	}
	return ValidateKey(q.RecordKey())
}

// RecordKey is the key of q's record.
func (q Idempotent) RecordKey() []byte { return SpaceIdempotency.Key(q.Scope, q.Key) }

func (q Idempotent) recordValue() []byte {
	return append([]byte{idempotencyFormat}, q.Fingerprint...)
}

// Lookup reads q's record in r. It returns the revision q's key committed
// and true when the record is live (its revision at or above floor, the
// store's MinRevision when r was taken) and its fingerprint is q's;
// ErrIdempotencyMismatch when it is live with another; and false when
// there is no record or it has expired.
func (q Idempotent) Lookup(r Reader, floor Revision) (Revision, bool, error) {
	if err := q.Validate(); err != nil {
		return 0, false, err
	}
	it, ok, err := r.Get(q.RecordKey())
	if err != nil || !ok || it.ModRevision < floor {
		return 0, false, err
	}
	return it.ModRevision, true, q.check(it)
}

// check compares a live record with q.
func (q Idempotent) check(it Item) error {
	if len(it.Value) == 0 || it.Value[0] != idempotencyFormat {
		return fmt.Errorf("%w: idempotency record %q has an unknown format", ErrInvalid, it.Key)
	}
	if !bytes.Equal(it.Value[1:], q.Fingerprint) {
		return fmt.Errorf("%w: key %q in scope %q committed revision %d", ErrIdempotencyMismatch, q.Key, q.Scope, it.ModRevision)
	}
	return nil
}

// Prepare decides, at r, whether q is a retry. A live record answers it:
// replay is the revision it committed and nothing should be written. A
// missing or expired one makes it a first attempt: put is the record to
// commit in the write's batch and cond the condition to judge first, that
// the record is still what r saw, so of two attempts with one key only
// one commits. If the commit fails, Resolve says what the failure means.
func (q Idempotent) Prepare(r Reader, floor Revision) (replay Revision, put Mutation, cond Condition, err error) {
	if err := q.Validate(); err != nil {
		return 0, Mutation{}, Condition{}, err
	}
	key := q.RecordKey()
	it, ok, err := r.Get(key)
	if err != nil {
		return 0, Mutation{}, Condition{}, err
	}
	if ok && it.ModRevision >= floor {
		if err := q.check(it); err != nil {
			return 0, Mutation{}, Condition{}, err
		}
		return it.ModRevision, Mutation{}, Condition{}, nil
	}
	cond = Condition{Key: key, Kind: MustNotExist}
	if ok {
		// Expired: replace it, unless another attempt does first.
		cond = Condition{Key: key, Kind: ModRevisionIs, Revision: it.ModRevision}
	}
	return 0, Mutation{Key: key, Value: q.recordValue()}, cond, nil
}

// Resolve interprets the error of a commit that carried q's record, given
// a reader r taken after it failed. A conflict is a retry's answer when q's
// record is now live at r: the revision it committed, or
// ErrIdempotencyMismatch. A conflict on the record itself with no live
// record at r means the first attempt is still in flight (or failed after
// it was judged): ErrIdempotencyInProgress, which a caller reports, or
// waits on and prepares again. Any other error is returned as it is.
func (q Idempotent) Resolve(r Reader, floor Revision, err error) (Revision, error) {
	if err == nil || !errors.Is(err, ErrConflict) {
		return 0, err
	}
	rev, ok, lerr := q.Lookup(r, floor)
	if lerr != nil {
		return 0, lerr
	}
	if ok {
		return rev, nil
	}
	if ce := (*ConflictError)(nil); errors.As(err, &ce) && bytes.Equal(ce.Condition.Key, q.RecordKey()) {
		return 0, fmt.Errorf("%w: %w: key %q in scope %q", ErrIdempotencyInProgress, ErrConflict, q.Key, q.Scope)
	}
	return 0, err
}

// withRecord returns a copy of b with put after its mutations, and conds
// with cond first, so a retry whose first attempt also changed what the
// caller's conditions check is told it is a retry.
func withRecord(b *Batch, put Mutation, cond Condition, conds []Condition) (*Batch, []Condition) {
	nb := &Batch{muts: make([]Mutation, 0, len(b.muts)+1)}
	nb.muts = append(append(nb.muts, b.muts...), put)
	return nb, append([]Condition{cond}, conds...)
}

// headReader returns a reader at the head and the MinRevision read before
// it, so a record the reader shows live was live when it was taken.
func headReader(m MVCC) (Reader, Revision, error) {
	for {
		floor := m.MinRevision()
		r, err := m.Snapshot(m.Head())
		if !errors.Is(err, ErrCompacted) {
			return r, floor, err
		}
	}
}

// CommitOnce commits b under conds as q's write, once: a retry of a write
// that committed returns its revision with replayed true and writes
// nothing. While the first attempt is in flight it waits for it, polling,
// until ctx ends.
func CommitOnce(ctx context.Context, m MVCC, q Idempotent, b *Batch, conds ...Condition) (rev Revision, replayed bool, err error) {
	if err := b.Validate(); err != nil {
		return 0, false, err
	}
	pause := time.Millisecond
	for {
		r, floor, err := headReader(m)
		if err != nil {
			return 0, false, err
		}
		replay, put, cond, err := q.Prepare(r, floor)
		if err != nil || replay != 0 {
			return replay, replay != 0, err
		}
		nb, nc := withRecord(b, put, cond, conds)
		rev, cerr := m.Commit(nb, nc...)
		if cerr == nil {
			return rev, false, nil
		}
		if r, floor, err = headReader(m); err != nil {
			return 0, false, err
		}
		rev, err = q.Resolve(r, floor, cerr)
		if err == nil {
			return rev, true, nil
		}
		if !errors.Is(err, ErrIdempotencyInProgress) {
			return 0, false, err
		}
		if werr := waitHead(ctx, m, r.Revision(), pause); werr != nil {
			return 0, false, fmt.Errorf("%w (%w)", err, werr)
		}
		pause = min(2*pause, 50*time.Millisecond)
	}
}

// waitHead waits until the head passes after or pause has gone by: an
// in-flight commit either publishes, which wakes it, or fails, which
// does not, so the wait is bounded.
func waitHead(ctx context.Context, m MVCC, after Revision, pause time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, pause)
	defer cancel()
	err := m.Wait(wctx, after)
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

// EnqueueOnce is CommitOnce on a Pipeliner, in two halves like Enqueue: a
// first attempt numbers its revision and returns wait; a retry of one
// that is published returns its revision, replayed true and a wait that
// returns nil. A retry whose first attempt is in flight is not waited
// for, since the caller may hold a lock that attempt needs to finish: it
// fails with ErrIdempotencyInProgress.
func EnqueueOnce(p Pipeliner, q Idempotent, b *Batch, conds ...Condition) (rev Revision, wait func() error, replayed bool, err error) {
	if err := b.Validate(); err != nil {
		return 0, nil, false, err
	}
	r, floor, err := headReader(p)
	if err != nil {
		return 0, nil, false, err
	}
	replay, put, cond, err := q.Prepare(r, floor)
	if err != nil {
		return 0, nil, false, err
	}
	if replay != 0 {
		return replay, noWait, true, nil
	}
	nb, nc := withRecord(b, put, cond, conds)
	rev, wait, cerr := p.Enqueue(nb, nc...)
	if cerr == nil {
		return rev, wait, false, nil
	}
	if r, floor, err = headReader(p); err != nil {
		return 0, nil, false, err
	}
	if rev, err = q.Resolve(r, floor, cerr); err != nil {
		return 0, nil, false, err
	}
	return rev, noWait, true, nil
}

func noWait() error { return nil }

// PruneIdempotency deletes up to limit expired records (a limit of zero
// or less means all of them), each on the condition that it is still the
// expired record, in batches of at most 1,024, and returns how many it
// deleted. A store owner calls it after Compact.
func PruneIdempotency(m MVCC, limit int) (int, error) {
	const batch = 1024
	n := 0
	for limit <= 0 || n < limit {
		r, floor, err := headReader(m)
		if err != nil {
			return n, err
		}
		want := batch
		if limit > 0 && limit-n < want {
			want = limit - n
		}
		var b Batch
		var conds []Condition
		err = r.Scan(SpaceIdempotency.Range(), func(it Item) bool {
			if it.ModRevision < floor {
				b.Delete(it.Key)
				conds = append(conds, Condition{Key: it.Key, Kind: ModRevisionIs, Revision: it.ModRevision})
			}
			return b.Len() < want
		})
		if err != nil || b.Len() == 0 {
			return n, err
		}
		if _, err := m.Commit(&b, conds...); err != nil {
			if errors.Is(err, ErrConflict) {
				// A key was used again meanwhile: scan again.
				continue
			}
			return n, err
		}
		n += b.Len()
	}
	return n, nil
}

// FingerprintBatch is a fingerprint of b's effective mutations and conds:
// two batches that write the same values under the same conditions have
// the same one. It is SHA-256 over a length-prefixed encoding.
func FingerprintBatch(b *Batch, conds ...Condition) []byte {
	h := sha256.New()
	var buf [binary.MaxVarintLen64]byte
	field := func(p []byte) {
		h.Write(buf[:binary.PutUvarint(buf[:], uint64(len(p)))])
		h.Write(p)
	}
	for _, m := range b.Effective() {
		if m.Delete {
			h.Write([]byte{'d'})
			field(m.Key)
		} else {
			h.Write([]byte{'p'})
			field(m.Key)
			field(m.Value)
		}
	}
	for _, c := range conds {
		h.Write([]byte{'c', byte(c.Kind)})
		field(c.Key)
		h.Write(buf[:binary.PutUvarint(buf[:], uint64(c.Revision))])
	}
	return h.Sum(nil)
}
