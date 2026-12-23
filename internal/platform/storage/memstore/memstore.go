// Package memstore is the in-memory storage.MVCC: a skip list of keys, each
// with its versions newest first, and the log of committed batches since
// the minimum revision. It is the reference the disk store is tested
// against and the store for deployments that keep their state in a
// write-ahead log of their own. Nothing survives Close.
package memstore

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"math/rand/v2"
	"slices"
	"sync"

	"github.com/laiwf94/authz/internal/platform/storage"
)

const maxLevel = 24

// scanChunk is how many items a scan copies out under the lock before it
// calls back, so a callback may itself use the store.
const scanChunk = 256

type version struct {
	rev     storage.Revision
	value   []byte
	deleted bool
}

type node struct {
	key      []byte
	versions []version // newest first
	next     []*node
}

// visibleAt returns the version a reader at rev sees.
func (n *node) visibleAt(rev storage.Revision) (version, bool) {
	for _, v := range n.versions {
		if v.rev <= rev {
			return v, !v.deleted
		}
	}
	return version{}, false
}

// Store is an in-memory multi-version store. It is safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	head    *node
	level   int
	rng     *rand.Rand
	rev     storage.Revision
	minRev  storage.Revision
	log     []storage.Change // revisions minRev+1 .. rev
	changed chan struct{}    // closed and replaced on every commit
	closed  bool
	keys    int
}

var _ storage.MVCC = (*Store)(nil)

// New returns an empty store at revision 0.
func New() *Store {
	return &Store{
		head:    &node{next: make([]*node, maxLevel)},
		level:   1,
		rng:     rand.New(rand.NewPCG(1, 2)),
		changed: make(chan struct{}),
	}
}

// Restore returns a store holding items at revision rev, which is both
// its head and its minimum revision: a follower's copy of a leader's
// checkpoint. Items must come in ascending key order, each with a value
// and the revision that last wrote it, from 1 to rev
// (storage.CheckRestoreItem); an item's error is returned as it is, and
// nothing is kept.
func Restore(rev storage.Revision, items iter.Seq2[storage.Item, error]) (*Store, error) {
	s := New()
	tail := make([]*node, maxLevel)
	for i := range tail {
		tail[i] = s.head
	}
	var prev []byte
	for it, err := range items {
		if err != nil {
			return nil, err
		}
		if err := storage.CheckRestoreItem(prev, it, rev); err != nil {
			return nil, fmt.Errorf("memstore: restoring revision %d: %w", rev, err)
		}
		n := &node{
			key:      bytes.Clone(it.Key),
			versions: []version{{rev: it.ModRevision, value: bytes.Clone(it.Value)}},
			next:     make([]*node, s.randomLevel()),
		}
		for i := range n.next {
			tail[i].next[i] = n
			tail[i] = n
		}
		s.level = max(s.level, len(n.next))
		s.keys++
		prev = n.key
	}
	s.rev, s.minRev = rev, rev
	return s, nil
}

// Head returns the newest committed revision.
func (s *Store) Head() storage.Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rev
}

// MinRevision returns the oldest readable revision.
func (s *Store) MinRevision() storage.Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.minRev
}

// Keys is the number of keys with at least one retained version, live or
// deleted: what the store holds in memory.
func (s *Store) Keys() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keys
}

// readableLocked checks that rev can be read now.
func (s *Store) readableLocked(rev storage.Revision) error {
	if s.closed {
		return storage.ErrClosed
	}
	if rev < s.minRev {
		return fmt.Errorf("%w: revision %d is below %d", storage.ErrCompacted, rev, s.minRev)
	}
	if rev > s.rev {
		return fmt.Errorf("%w: revision %d is past head %d", storage.ErrFutureRevision, rev, s.rev)
	}
	return nil
}

// Snapshot returns a reader at rev.
func (s *Store) Snapshot(rev storage.Revision) (storage.Reader, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.readableLocked(rev); err != nil {
		return nil, err
	}
	return &reader{s: s, rev: rev}, nil
}

// findGE returns the first node with key >= key, filling prev with the
// last node before it at each level when prev is not nil.
func (s *Store) findGE(key []byte, prev []*node) *node {
	x := s.head
	for i := s.level - 1; i >= 0; i-- {
		for x.next[i] != nil && bytes.Compare(x.next[i].key, key) < 0 {
			x = x.next[i]
		}
		if prev != nil {
			prev[i] = x
		}
	}
	return x.next[0]
}

func (s *Store) randomLevel() int {
	l := 1
	for l < maxLevel && s.rng.Uint32()&3 == 0 {
		l++
	}
	return l
}

// Commit applies b atomically if every condition holds at the head.
func (s *Store) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	if err := b.Validate(); err != nil {
		return 0, err
	}
	for _, c := range conds {
		if err := c.Validate(); err != nil {
			return 0, err
		}
	}
	muts := b.Effective()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, storage.ErrClosed
	}
	for _, c := range conds {
		var it storage.Item
		ok := false
		if n := s.findGE(c.Key, nil); n != nil && bytes.Equal(n.key, c.Key) {
			var v version
			if v, ok = n.visibleAt(s.rev); ok {
				it = storage.Item{Key: n.key, Value: v.value, ModRevision: v.rev}
			}
		}
		if !c.Holds(it, ok) {
			return 0, c.Failed()
		}
	}

	rev := s.rev + 1
	prev := make([]*node, maxLevel)
	for _, m := range muts {
		n := s.findGE(m.Key, prev)
		if n == nil || !bytes.Equal(n.key, m.Key) {
			if m.Delete {
				// Nothing to hide; the change log still records it.
				continue
			}
			n = &node{key: m.Key}
			l := s.randomLevel()
			if l > s.level {
				for i := s.level; i < l; i++ {
					prev[i] = s.head
				}
				s.level = l
			}
			n.next = make([]*node, l)
			for i := 0; i < l; i++ {
				n.next[i] = prev[i].next[i]
				prev[i].next[i] = n
			}
			s.keys++
		}
		n.versions = append(n.versions, version{})
		copy(n.versions[1:], n.versions)
		n.versions[0] = version{rev: rev, value: m.Value, deleted: m.Delete}
	}
	s.rev = rev
	s.log = append(s.log, storage.Change{Revision: rev, Mutations: muts})
	close(s.changed)
	s.changed = make(chan struct{})
	return rev, nil
}

// Compact discards history older than rev.
func (s *Store) Compact(rev storage.Revision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return storage.ErrClosed
	}
	if rev > s.rev {
		return fmt.Errorf("%w: compact to %d past head %d", storage.ErrFutureRevision, rev, s.rev)
	}
	if rev <= s.minRev {
		return nil
	}
	prev := make([]*node, maxLevel)
	for i := range prev {
		prev[i] = s.head
	}
	for n := s.head.next[0]; n != nil; {
		next := n.next[0]
		// Keep every version newer than rev and the newest at or below
		// it, unless that one is a deletion nobody can see behind.
		keep := len(n.versions)
		for i, v := range n.versions {
			if v.rev <= rev {
				keep = i + 1
				if v.deleted {
					keep = i
				}
				break
			}
		}
		if keep < len(n.versions) {
			n.versions = slices.Clone(n.versions[:keep])
		}
		if keep == 0 {
			for i := range n.next {
				prev[i].next[i] = n.next[i]
			}
			s.keys--
		} else {
			for i := range n.next {
				prev[i] = n
			}
		}
		n = next
	}
	for s.level > 1 && s.head.next[s.level-1] == nil {
		s.level--
	}
	drop := int(rev - s.minRev)
	s.log = append([]storage.Change(nil), s.log[drop:]...)
	s.minRev = rev
	return nil
}

// Changes returns up to limit batches committed after revision after.
func (s *Store) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit %d", storage.ErrInvalid, limit)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.readableLocked(after); err != nil {
		return nil, err
	}
	from := int(after - s.minRev)
	to := min(from+limit, len(s.log))
	return append([]storage.Change(nil), s.log[from:to]...), nil
}

// Wait blocks until the head is greater than after or ctx ends.
func (s *Store) Wait(ctx context.Context, after storage.Revision) error {
	for {
		s.mu.RLock()
		closed, rev, ch := s.closed, s.rev, s.changed
		s.mu.RUnlock()
		if closed {
			return storage.ErrClosed
		}
		if rev > after {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Close drops the contents; later calls fail with ErrClosed.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return storage.ErrClosed
	}
	s.closed = true
	s.head = &node{next: make([]*node, maxLevel)}
	s.log = nil
	s.keys = 0
	close(s.changed)
	return nil
}

type reader struct {
	s   *Store
	rev storage.Revision
}

func (r *reader) Revision() storage.Revision { return r.rev }

func (r *reader) Get(key []byte) (storage.Item, bool, error) {
	if err := storage.ValidateKey(key); err != nil {
		return storage.Item{}, false, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	if err := r.s.readableLocked(r.rev); err != nil {
		return storage.Item{}, false, err
	}
	n := r.s.findGE(key, nil)
	if n == nil || !bytes.Equal(n.key, key) {
		return storage.Item{}, false, nil
	}
	v, ok := n.visibleAt(r.rev)
	if !ok {
		return storage.Item{}, false, nil
	}
	return storage.Item{Key: n.key, Value: v.value, ModRevision: v.rev}, true, nil
}

// Scan copies items out a chunk at a time and calls fn without the lock.
func (r *reader) Scan(rg storage.Range, fn func(storage.Item) bool) error {
	if err := rg.Validate(); err != nil {
		return err
	}
	start := rg.Start
	inclusive := true
	// Most scans are short (one object's relationships), so the buffer
	// starts small and grows to a chunk only for scans that need it.
	buf := make([]storage.Item, 0, 16)
	for {
		buf = buf[:0]
		more, err := r.chunk(start, inclusive, rg.End, &buf)
		if err != nil {
			return err
		}
		for _, it := range buf {
			if !fn(it) {
				return nil
			}
		}
		if !more {
			return nil
		}
		start, inclusive = buf[len(buf)-1].Key, false
	}
}

// chunk fills buf with up to scanChunk visible items from start (after it
// when not inclusive) before end, and reports whether there may be more.
func (r *reader) chunk(start []byte, inclusive bool, end []byte, buf *[]storage.Item) (bool, error) {
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	if err := r.s.readableLocked(r.rev); err != nil {
		return false, err
	}
	var n *node
	if start == nil {
		n = r.s.head.next[0]
	} else {
		n = r.s.findGE(start, nil)
		if !inclusive && n != nil && bytes.Equal(n.key, start) {
			n = n.next[0]
		}
	}
	for ; n != nil; n = n.next[0] {
		if end != nil && bytes.Compare(n.key, end) >= 0 {
			return false, nil
		}
		v, ok := n.visibleAt(r.rev)
		if !ok {
			continue
		}
		if len(*buf) == scanChunk {
			return true, nil
		}
		*buf = append(*buf, storage.Item{Key: n.key, Value: v.value, ModRevision: v.rev})
	}
	return false, nil
}
