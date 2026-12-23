// Package storage defines the platform's store interfaces: an ordered
// byte-keyed KV and a multi-version MVCC store whose every committed batch
// gets the next revision. Every track keeps its durable state behind them
// (relationships and schemas for authz, sessions and the directory for
// authn, approvals, pins and the audit index for agents), each in its own
// key space (see Space), so one store can hold all three and the memory
// store and the disk store are interchangeable.
//
// The contract is written down once, as tests: internal/platform/storage/storetest
// runs the same conformance suite against every implementation.
//
// Semantics, for every implementation:
//
//   - Keys are non-empty byte strings of at most MaxKeySize bytes, ordered
//     by bytes.Compare. Values are at most MaxValueSize bytes and may be empty.
//   - Commit applies a Batch atomically. A non-empty batch gets revision
//     Head()+1; readers see all of it or none of it. Within a batch the last
//     operation on a key wins.
//   - Conditions are checked against the head, atomically with the commit;
//     if one fails nothing is written and the error wraps ErrConflict.
//   - A Reader from Snapshot(rev) sees exactly the state after rev, however
//     many commits follow. Revisions below MinRevision have been compacted:
//     Snapshot and reads on an existing Reader fail with ErrCompacted.
//   - Compact(rev) keeps what every revision from rev to the head needs and
//     drops the rest, including the change history up to rev.
//   - Slices handed to Commit are copied; slices returned by reads must not
//     be modified and stay valid after later commits.
package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
)

// Revision identifies a committed state. The empty store is revision 0;
// every committed batch gets the next one.
type Revision uint64

// Limits on keys and values.
const (
	MaxKeySize   = 4 << 10
	MaxValueSize = 16 << 20
)

// Errors returned by stores. Implementations wrap them with detail.
var (
	// ErrConflict means a commit's condition did not hold; nothing was written.
	ErrConflict = errors.New("storage: condition failed")
	// ErrCompacted means a revision is below the store's MinRevision.
	ErrCompacted = errors.New("storage: revision compacted")
	// ErrFutureRevision means a revision is newer than the store's head.
	ErrFutureRevision = errors.New("storage: revision not yet committed")
	// ErrInvalid means a malformed key, value, batch or range.
	ErrInvalid = errors.New("storage: invalid argument")
	// ErrClosed is returned by operations on a closed store.
	ErrClosed = errors.New("storage: store is closed")
)

// Item is one key's value at a revision. ModRevision is the revision that
// last wrote it.
type Item struct {
	Key         []byte
	Value       []byte
	ModRevision Revision
}

// Range is the half-open key interval [Start, End). A nil Start begins at
// the first key and a nil End runs to the last.
type Range struct {
	Start, End []byte
}

// All is the range of every key.
var All = Range{}

// Prefix is the range of every key that starts with p.
func Prefix(p []byte) Range {
	return Range{Start: bytes.Clone(p), End: PrefixEnd(p)}
}

// PrefixEnd is the smallest key greater than every key starting with p, or
// nil if there is none (p is empty or all 0xff).
func PrefixEnd(p []byte) []byte {
	end := bytes.Clone(p)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return nil
}

// Contains reports whether key is in r.
func (r Range) Contains(key []byte) bool {
	return (r.Start == nil || bytes.Compare(key, r.Start) >= 0) &&
		(r.End == nil || bytes.Compare(key, r.End) < 0)
}

// Validate rejects a range whose end is before its start.
func (r Range) Validate() error {
	if r.Start != nil && r.End != nil && bytes.Compare(r.Start, r.End) > 0 {
		return fmt.Errorf("%w: range end %q is before start %q", ErrInvalid, r.End, r.Start)
	}
	return nil
}

// Mutation is one operation in a batch: a put, or a delete when Delete is set.
type Mutation struct {
	Key    []byte
	Value  []byte
	Delete bool
}

// Batch is an ordered list of mutations committed together. The zero value
// is an empty batch. Put and Delete copy their arguments.
type Batch struct {
	muts []Mutation
}

// Put sets key to value.
func (b *Batch) Put(key, value []byte) *Batch {
	b.muts = append(b.muts, Mutation{Key: bytes.Clone(key), Value: append([]byte{}, value...)})
	return b
}

// Delete removes key. Deleting a key that does not exist is not an error.
func (b *Batch) Delete(key []byte) *Batch {
	b.muts = append(b.muts, Mutation{Key: bytes.Clone(key), Delete: true})
	return b
}

// Len is the number of operations in the batch.
func (b *Batch) Len() int { return len(b.muts) }

// Reset empties the batch for reuse.
func (b *Batch) Reset() { b.muts = b.muts[:0] }

// Mutations returns the batch's operations in order. The slice is the
// batch's own; it must not be modified.
func (b *Batch) Mutations() []Mutation { return b.muts }

// Validate checks every key and value against the limits.
func (b *Batch) Validate() error {
	if len(b.muts) == 0 {
		return fmt.Errorf("%w: empty batch", ErrInvalid)
	}
	for _, m := range b.muts {
		if err := ValidateKey(m.Key); err != nil {
			return err
		}
		if len(m.Value) > MaxValueSize {
			return fmt.Errorf("%w: value of %d bytes for key %q exceeds %d", ErrInvalid, len(m.Value), m.Key, MaxValueSize)
		}
	}
	return nil
}

// Effective returns the batch with only the last operation on each key, in
// key order: what a store applies.
func (b *Batch) Effective() []Mutation {
	last := make(map[string]int, len(b.muts))
	for i, m := range b.muts {
		last[string(m.Key)] = i
	}
	out := make([]Mutation, 0, len(last))
	for i, m := range b.muts {
		if last[string(m.Key)] == i {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(x, y Mutation) int { return bytes.Compare(x.Key, y.Key) })
	return out
}

// ValidateKey checks a key against the limits.
func ValidateKey(key []byte) error {
	if len(key) == 0 {
		return fmt.Errorf("%w: empty key", ErrInvalid)
	}
	if len(key) > MaxKeySize {
		return fmt.Errorf("%w: key of %d bytes exceeds %d", ErrInvalid, len(key), MaxKeySize)
	}
	return nil
}

// ConditionKind says what a Condition requires of its key at the head.
type ConditionKind uint8

const (
	// MustExist requires the key to have a value.
	MustExist ConditionKind = iota + 1
	// MustNotExist requires the key to have no value.
	MustNotExist
	// ModRevisionIs requires the key's last write to be at Revision; zero
	// means the key must not exist.
	ModRevisionIs
)

func (k ConditionKind) String() string {
	switch k {
	case MustExist:
		return "must exist"
	case MustNotExist:
		return "must not exist"
	case ModRevisionIs:
		return "mod revision is"
	}
	return fmt.Sprintf("ConditionKind(%d)", uint8(k))
}

// Condition guards a commit.
type Condition struct {
	Key      []byte
	Kind     ConditionKind
	Revision Revision
}

// Holds reports whether the condition is met by a key whose current item
// is it (ok false when the key has no value).
func (c Condition) Holds(it Item, ok bool) bool {
	switch c.Kind {
	case MustExist:
		return ok
	case MustNotExist:
		return !ok
	case ModRevisionIs:
		if c.Revision == 0 {
			return !ok
		}
		return ok && it.ModRevision == c.Revision
	}
	return false
}

// Validate checks the condition's key and kind.
func (c Condition) Validate() error {
	if err := ValidateKey(c.Key); err != nil {
		return err
	}
	if c.Kind < MustExist || c.Kind > ModRevisionIs {
		return fmt.Errorf("%w: unknown condition kind %d", ErrInvalid, c.Kind)
	}
	return nil
}

// Failed is the error a commit returns when a condition does not hold: a
// *ConflictError, which wraps ErrConflict.
func (c Condition) Failed() error { return &ConflictError{Condition: c} }

// ConflictError is a commit's failed condition. It wraps ErrConflict, and
// tells a caller that adds conditions of its own (see Idempotent) which
// one failed.
type ConflictError struct {
	Condition Condition
}

func (e *ConflictError) Error() string {
	c := e.Condition
	if c.Kind == ModRevisionIs {
		return fmt.Sprintf("%v: key %q: %s %d", ErrConflict, c.Key, c.Kind, c.Revision)
	}
	return fmt.Sprintf("%v: key %q %s", ErrConflict, c.Key, c.Kind)
}

func (e *ConflictError) Unwrap() error { return ErrConflict }

// Change is one committed batch, as Changes returns it: the effective
// mutations in key order.
type Change struct {
	Revision  Revision
	Mutations []Mutation
}

// Reader reads one consistent revision.
type Reader interface {
	// Revision is the revision the reader sees.
	Revision() Revision
	// Get returns key's item; ok is false when it has no value.
	Get(key []byte) (it Item, ok bool, err error)
	// Scan calls fn for each item in r in ascending key order until fn
	// returns false.
	Scan(r Range, fn func(Item) bool) error
}

// MVCC is a multi-version store. It is safe for concurrent use.
type MVCC interface {
	// Head is the newest committed revision.
	Head() Revision
	// MinRevision is the oldest revision that can still be read.
	MinRevision() Revision
	// Snapshot returns a reader at rev, which must be from MinRevision to Head.
	Snapshot(rev Revision) (Reader, error)
	// Commit applies b atomically if every condition holds at the head,
	// and returns its revision.
	Commit(b *Batch, conds ...Condition) (Revision, error)
	// Compact discards history older than rev, which becomes MinRevision.
	// A rev at or below MinRevision changes nothing; above Head is an error.
	Compact(rev Revision) error
	// Changes returns up to limit committed batches after revision after,
	// oldest first. after must be at least MinRevision.
	Changes(after Revision, limit int) ([]Change, error)
	// Wait blocks until Head is greater than after or ctx ends.
	Wait(ctx context.Context, after Revision) error
	// Close releases the store. Later calls fail with ErrClosed.
	Close() error
}

// Pipeliner is an MVCC whose commits can be numbered apart from waiting
// for them to be durable, so a caller that orders its commits under a
// lock of its own need not hold it across the disk.
type Pipeliner interface {
	MVCC
	// Enqueue checks conds after every commit numbered before it,
	// published or not, numbers b's revision and queues it. wait, which
	// must be called exactly once and not while holding a lock the
	// store's other committers need, returns once the revision is
	// published, or with the error that failed it. Commits numbered
	// after a failed one fail too, so a revision is never published
	// without its predecessors; a commit whose conditions were judged on
	// a failed commit's writes is judged again, after it is gone.
	Enqueue(b *Batch, conds ...Condition) (rev Revision, wait func() error, err error)
}

// KV is a single-version view: reads always see the newest state.
type KV interface {
	Get(key []byte) (it Item, ok bool, err error)
	Scan(r Range, fn func(Item) bool) error
	// Apply commits b atomically if every condition holds.
	Apply(b *Batch, conds ...Condition) error
	Close() error
}

// Head adapts an MVCC store to a KV that reads and writes at its head.
func Head(m MVCC) KV { return headKV{m} }

type headKV struct{ m MVCC }

// Reads through Head go to the newest revision. A compaction past that
// revision while the read runs (only possible when a store is compacted
// right up to its head) moves the read on to the new head: Get starts
// again, and Scan carries on after the last key it delivered, so a KV scan
// sees each key's newest value at some moment during the scan, never one
// key twice, and is not a snapshot. Use MVCC.Snapshot for that.

func (h headKV) Get(key []byte) (Item, bool, error) {
	for {
		r, err := h.m.Snapshot(h.m.Head())
		if err == nil {
			var it Item
			var ok bool
			it, ok, err = r.Get(key)
			if err == nil {
				return it, ok, nil
			}
		}
		if !errors.Is(err, ErrCompacted) {
			return Item{}, false, err
		}
	}
}

func (h headKV) Scan(rg Range, fn func(Item) bool) error {
	if err := rg.Validate(); err != nil {
		return err
	}
	for {
		r, err := h.m.Snapshot(h.m.Head())
		if err == nil {
			err = r.Scan(rg, func(it Item) bool {
				if !fn(it) {
					return false
				}
				// Resume after this key if the revision goes away.
				rg.Start = append(it.Key[:len(it.Key):len(it.Key)], 0)
				return true
			})
			if err == nil {
				return nil
			}
		}
		if !errors.Is(err, ErrCompacted) {
			return err
		}
	}
}

func (h headKV) Apply(b *Batch, conds ...Condition) error {
	_, err := h.m.Commit(b, conds...)
	return err
}

func (h headKV) Close() error { return h.m.Close() }

// CheckRestoreItem checks one item of a store's state at revision rev as
// a restore takes it (memstore.Restore, diskstore.Restore): a valid key
// after prev, the key before it (nil for the first item), a value within
// the limits, and a ModRevision from 1 to rev.
func CheckRestoreItem(prev []byte, it Item, rev Revision) error {
	if err := ValidateKey(it.Key); err != nil {
		return err
	}
	if prev != nil && bytes.Compare(prev, it.Key) >= 0 {
		return fmt.Errorf("%w: key %q does not follow %q", ErrInvalid, it.Key, prev)
	}
	if len(it.Value) > MaxValueSize {
		return fmt.Errorf("%w: value of %d bytes exceeds %d", ErrInvalid, len(it.Value), MaxValueSize)
	}
	if it.ModRevision == 0 || it.ModRevision > rev {
		return fmt.Errorf("%w: key %q written at revision %d, restoring revision %d", ErrInvalid, it.Key, it.ModRevision, rev)
	}
	return nil
}
