package diskstore

import (
	"math/rand/v2"
	"sync/atomic"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
)

const maxHeight = 20

// mnode is one version of a key in a memtable. A node never changes once
// it is linked in; only the next pointers of the list are written, and
// atomically, so readers walk the list without a lock.
type mnode struct {
	key     []byte
	rev     uint64
	deleted bool
	value   []byte
	next    []atomic.Pointer[mnode]
}

// nodeOverhead is what a node costs beyond its key and value, counted
// against the memtable's size: the struct, two pointers per level on
// average and the change-log entry.
const nodeOverhead = 120

// memtable holds the versions committed since the last flush, in internal
// key order (key ascending, revision descending), and the log of those
// commits for Changes. One writer at a time (the store's commit lock)
// inserts; any number of readers search and iterate concurrently.
type memtable struct {
	head   mnode
	height atomic.Int32
	rng    *rand.Rand // writer only
	size   atomic.Int64

	// The revisions this memtable holds, first..last, and their batches.
	// first is fixed when the memtable is created; last and log change
	// under the store's mu.
	first storage.Revision
	last  storage.Revision
	log   []storage.Change

	// walSeq is the newest write-ahead log file holding its batches: once
	// it is flushed, every log file up to it can go.
	walSeq uint64
}

func newMemtable(first storage.Revision, walSeq uint64) *memtable {
	m := &memtable{first: first, last: first - 1, walSeq: walSeq, rng: rand.New(rand.NewPCG(uint64(first), walSeq))}
	m.head.next = make([]atomic.Pointer[mnode], maxHeight)
	m.height.Store(1)
	return m
}

func (m *memtable) empty() bool { return m.last < m.first }

// less reports whether n sorts before (key, rev).
func (n *mnode) less(key []byte, rev uint64) bool {
	return segment.Compare(n.key, n.rev, key, rev) < 0
}

// seek returns the first node at or after (key, rev), filling prev with
// the last node before it on every level when prev is not nil.
func (m *memtable) seek(key []byte, rev uint64, prev []*mnode) *mnode {
	x := &m.head
	for i := int(m.height.Load()) - 1; i >= 0; i-- {
		for {
			n := x.next[i].Load()
			if n == nil || !n.less(key, rev) {
				break
			}
			x = n
		}
		if prev != nil {
			prev[i] = x
		}
	}
	return x.next[0].Load()
}

// add inserts the batch's effective mutations at rev. The caller holds
// the store's commit lock and publishes rev only after add returns.
func (m *memtable) add(rev storage.Revision, muts []storage.Mutation) {
	var prev [maxHeight]*mnode
	var bytes int64
	for _, mu := range muts {
		h := 1
		for h < maxHeight && m.rng.Uint32()&3 == 0 {
			h++
		}
		cur := int(m.height.Load())
		n := &mnode{key: mu.Key, rev: uint64(rev), deleted: mu.Delete, value: mu.Value, next: make([]atomic.Pointer[mnode], h)}
		m.seek(mu.Key, uint64(rev), prev[:cur])
		if h > cur {
			for i := cur; i < h; i++ {
				prev[i] = &m.head
			}
			m.height.Store(int32(h))
		}
		for i := 0; i < h; i++ {
			n.next[i].Store(prev[i].next[i].Load())
		}
		// Linked from the bottom up: a reader that finds the node on
		// a higher level always finds it on the levels below.
		for i := 0; i < h; i++ {
			prev[i].next[i].Store(n)
		}
		bytes += int64(len(mu.Key)+len(mu.Value)) + nodeOverhead
	}
	m.size.Add(bytes)
}

// get returns key's newest version at or before rev; found is false when
// the memtable has none, and the entry may be a deletion.
func (m *memtable) get(key []byte, rev storage.Revision) (segment.Entry, bool) {
	n := m.seek(key, uint64(rev), nil)
	if n == nil || string(n.key) != string(key) {
		return segment.Entry{}, false
	}
	return segment.Entry{Key: n.key, Rev: n.rev, Deleted: n.deleted, Value: n.value}, true
}

// memIter walks a memtable in internal-key order. Its entries' slices
// belong to the memtable, which never changes them.
type memIter struct {
	m *memtable
	n *mnode
}

func (it *memIter) seek(key []byte, rev uint64) bool {
	it.n = it.m.seek(key, rev, nil)
	return it.n != nil
}

func (it *memIter) first() bool {
	it.n = it.m.head.next[0].Load()
	return it.n != nil
}

func (it *memIter) next() bool {
	it.n = it.n.next[0].Load()
	return it.n != nil
}

func (it *memIter) entry() segment.Entry {
	return segment.Entry{Key: it.n.key, Rev: it.n.rev, Deleted: it.n.deleted, Value: it.n.value}
}

func (it *memIter) err() error { return nil }
