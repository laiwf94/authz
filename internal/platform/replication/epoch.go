package replication

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// The log's own records of who leads it. Both live in storage.SpaceMeta,
// which no track scopes or reads, so they travel with every stream and
// checkpoint like any other key.
var (
	// EpochKey holds the store's epoch history (see Epochs).
	EpochKey = storage.SpaceMeta.Key("replication", "epochs")
	// FenceKey holds the epoch that fenced this store's leader, written
	// by Fence.Observe so the fence survives a restart.
	FenceKey = storage.SpaceMeta.Key("replication", "fenced")
)

var (
	// ErrFenced is a commit through a fenced leader's store: a newer
	// epoch was promoted elsewhere, so this leader's writes would never
	// reach the followers.
	ErrFenced = errors.New("replication: this leader was fenced by a newer epoch")
	// ErrStaleLeader means the leader refused a stream because it is
	// fenced, or because the follower has seen a newer epoch than the
	// leader's, which fences it. The follower retries, so it picks up
	// again once it is pointed at the current leader.
	ErrStaleLeader = errors.New("replication: leader is stale: a newer epoch was promoted")
	// ErrDiverged means the follower holds revisions of an epoch the
	// leader's history does not continue, such as writes a stale leader
	// took after the promotion: its copy cannot be continued, and a
	// Follower replaces it with a checkpoint.
	ErrDiverged = errors.New("replication: follower's log diverged from the leader's")
)

// EpochStart is one promotion in a store's history: epoch Epoch began
// after revision Base, the newest revision the promoted store shared with
// the leader before it, and ID tells it apart from another promotion that
// took the same number from the same history.
type EpochStart struct {
	Epoch uint64
	Base  storage.Revision
	ID    uint64
}

// Epochs is a store's epoch history, oldest first. A store never promoted
// has none and is in epoch 0, which starts at revision 0.
type Epochs []EpochStart

// Current is the newest epoch, or the zero EpochStart when there is none.
func (e Epochs) Current() EpochStart {
	if len(e) == 0 {
		return EpochStart{}
	}
	return e[len(e)-1]
}

// find returns the entry for epoch n; epoch 0 is the implicit start.
func (e Epochs) find(n uint64) (EpochStart, bool) {
	if n == 0 {
		return EpochStart{}, true
	}
	for _, s := range e {
		if s.Epoch == n {
			return s, true
		}
	}
	return EpochStart{}, false
}

// Shared is the newest revision a log whose current epoch is fe certainly
// shares with this history: unlimited (ok false) when the history goes no
// further than fe, otherwise the base of the first epoch that came after
// fe here. A history that does not hold fe shares at most what came
// before both fe and the epoch of this history that took its place.
func (e Epochs) Shared(fe EpochStart) (rev storage.Revision, ok bool) {
	if mine, found := e.find(fe.Epoch); found && mine.ID == fe.ID && mine.Base == fe.Base {
		for _, s := range e {
			if s.Epoch > fe.Epoch {
				return s.Base, true
			}
		}
		return 0, false
	}
	rev = fe.Base
	for _, s := range e {
		if s.Epoch >= fe.Epoch {
			return min(rev, s.Base), true
		}
	}
	return rev, true
}

const epochsVersion = 1

// appendEpochs encodes e: a version byte, a count and each entry's epoch,
// base and ID as uvarints.
func appendEpochs(dst []byte, e Epochs) []byte {
	dst = append(dst, epochsVersion)
	dst = binary.AppendUvarint(dst, uint64(len(e)))
	for _, s := range e {
		dst = binary.AppendUvarint(dst, s.Epoch)
		dst = binary.AppendUvarint(dst, uint64(s.Base))
		dst = binary.AppendUvarint(dst, s.ID)
	}
	return dst
}

func parseEpochs(p []byte) (Epochs, error) {
	bad := func(what string) (Epochs, error) {
		return nil, fmt.Errorf("replication: epoch history: %s", what)
	}
	if len(p) == 0 || p[0] != epochsVersion {
		return bad("unknown format")
	}
	p = p[1:]
	uv := func() (uint64, bool) {
		v, n := binary.Uvarint(p)
		if n <= 0 {
			return 0, false
		}
		p = p[n:]
		return v, true
	}
	n, ok := uv()
	// An entry takes at least three bytes.
	if !ok || n > uint64(len(p))/3 {
		return bad("bad count")
	}
	e := make(Epochs, 0, n)
	for range n {
		var s EpochStart
		var base uint64
		var ok1, ok2, ok3 bool
		s.Epoch, ok1 = uv()
		base, ok2 = uv()
		s.ID, ok3 = uv()
		s.Base = storage.Revision(base)
		if !ok1 || !ok2 || !ok3 {
			return bad("truncated entry")
		}
		if prev := e.Current(); s.Epoch <= prev.Epoch || s.Base < prev.Base {
			return bad(fmt.Sprintf("epoch %d after base %d does not follow epoch %d after base %d", s.Epoch, s.Base, prev.Epoch, prev.Base))
		}
		e = append(e, s)
	}
	if len(p) != 0 {
		return bad("trailing bytes")
	}
	return e, nil
}

// ReadEpochs reads the epoch history r holds.
func ReadEpochs(r storage.Reader) (Epochs, error) {
	it, ok, err := r.Get(EpochKey)
	if err != nil || !ok {
		return nil, err
	}
	return parseEpochs(it.Value)
}

// readFenced reads the epoch r's fence marker holds, or 0.
func readFenced(r storage.Reader) (uint64, error) {
	it, ok, err := r.Get(FenceKey)
	if err != nil || !ok {
		return 0, err
	}
	v, n := binary.Uvarint(it.Value)
	if n <= 0 || n != len(it.Value) || v == 0 {
		return 0, errors.New("replication: malformed fence marker")
	}
	return v, nil
}

func headState(m storage.MVCC) (Epochs, uint64, storage.Revision, error) {
	snap, err := m.Snapshot(m.Head())
	if err != nil {
		return nil, 0, 0, err
	}
	e, err := ReadEpochs(snap)
	if err != nil {
		return nil, 0, 0, err
	}
	fenced, err := readFenced(snap)
	return e, fenced, snap.Revision(), err
}

// StoreEpoch is the current epoch of the history store holds at its head:
// what a follower presents when it opens a stream.
func StoreEpoch(store storage.MVCC) (EpochStart, error) {
	e, _, _, err := headState(store)
	return e.Current(), err
}

// Promote makes store a leader's, as an operator promotes a follower
// whose stream has stopped: it commits a new epoch to the store's history,
// numbered past every epoch the store has seen (its own and a fence
// marker's) and based on the store's head before the commit, and returns
// it. The commit is conditional on the history not changing meanwhile, so
// two promotions of one store cannot both succeed. Writes committed to
// store between reading its head and the promotion count as the new
// epoch's, which only makes followers of the old epoch that hold them
// start again from a checkpoint.
//
// Promote does not stop anything: stop the follower first, then build a
// Fence over the store, serve it, and tell the old leader with
// Client.Fence, which fences it at once instead of when the first
// follower of the new epoch reaches it.
func Promote(store storage.MVCC) (EpochStart, error) {
	snap, err := store.Snapshot(store.Head())
	if err != nil {
		return EpochStart{}, fmt.Errorf("replication: promote: %w", err)
	}
	it, had, err := snap.Get(EpochKey)
	if err != nil {
		return EpochStart{}, fmt.Errorf("replication: promote: %w", err)
	}
	var hist Epochs
	if had {
		if hist, err = parseEpochs(it.Value); err != nil {
			return EpochStart{}, err
		}
	}
	fenced, err := readFenced(snap)
	if err != nil {
		return EpochStart{}, err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return EpochStart{}, fmt.Errorf("replication: promote: %w", err)
	}
	next := EpochStart{Epoch: max(hist.Current().Epoch, fenced) + 1, Base: snap.Revision(), ID: binary.LittleEndian.Uint64(id[:])}
	hist = append(hist, next)
	var b storage.Batch
	b.Put(EpochKey, appendEpochs(nil, hist))
	cond := storage.Condition{Key: EpochKey, Kind: storage.ModRevisionIs}
	if had {
		cond.Revision = it.ModRevision
	}
	if _, err := store.Commit(&b, cond); err != nil {
		return EpochStart{}, fmt.Errorf("replication: promote: %w", err)
	}
	return next, nil
}

// Fence guards a leader's store with its epoch. Writes go through Store,
// which refuses them with ErrFenced once the fence has seen a newer epoch
// (Observe): from a follower that opens a stream with it, or from the new
// leader through Client.Fence. Observe writes a fence marker to the store
// first, so every write numbered after the marker is refused, and a
// leader restarted on the store comes back fenced.
type Fence struct {
	store storage.MVCC

	mu     sync.RWMutex // held for reading across every commit
	epochs Epochs
	fenced uint64 // the newer epoch seen, or 0
}

// NewFence reads store's epoch history and fence marker at its head.
func NewFence(store storage.MVCC) (*Fence, error) {
	e, fenced, _, err := headState(store)
	if err != nil {
		return nil, err
	}
	if fenced <= e.Current().Epoch {
		// A marker from before this store's own newer promotion.
		fenced = 0
	}
	return &Fence{store: store, epochs: e, fenced: fenced}, nil
}

// Epochs is the history the leader serves under.
func (f *Fence) Epochs() Epochs {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.epochs
}

// Epoch is the leader's current epoch.
func (f *Fence) Epoch() EpochStart { return f.Epochs().Current() }

// Fenced returns the newer epoch that fenced the leader, and whether one
// has.
func (f *Fence) Fenced() (uint64, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.fenced, f.fenced != 0
}

// Observe takes in an epoch seen elsewhere. One newer than the leader's
// fences it: the marker is committed, and from then on Store refuses
// every write. Observe reports whether the leader is fenced, and fails
// only when the marker cannot be written; the leader is fenced in memory
// even then.
func (f *Fence) Observe(epoch uint64) (bool, error) {
	f.mu.RLock()
	fenced, own := f.fenced, f.epochs.Current().Epoch
	f.mu.RUnlock()
	if epoch <= own || epoch <= fenced {
		return fenced != 0, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if epoch <= f.fenced {
		return true, nil
	}
	f.fenced = epoch
	var b storage.Batch
	b.Put(FenceKey, binary.AppendUvarint(nil, epoch))
	if _, err := f.store.Commit(&b); err != nil {
		return true, fmt.Errorf("replication: writing the fence marker: %w", err)
	}
	return true, nil
}

// Store is the leader's store behind the fence: commits fail with
// ErrFenced once the leader is fenced, and a batch or condition that
// touches EpochKey or FenceKey fails with storage.ErrInvalid, since only
// Promote and Observe write them. Everything else goes to the store; it
// is a storage.Pipeliner when the store is one. Close closes the store.
func (f *Fence) Store() storage.MVCC {
	if _, ok := f.store.(storage.Pipeliner); ok {
		return fencedPipeliner{fencedStore{f}}
	}
	return fencedStore{f}
}

func (f *Fence) check(b *storage.Batch, conds []storage.Condition) error {
	if f.fenced != 0 {
		return fmt.Errorf("%w: epoch %d, fenced by epoch %d", ErrFenced, f.epochs.Current().Epoch, f.fenced)
	}
	for _, m := range b.Mutations() {
		if reserved(m.Key) {
			return fmt.Errorf("%w: key %q is written only by promotion and fencing", storage.ErrInvalid, m.Key)
		}
	}
	for _, c := range conds {
		if reserved(c.Key) {
			return fmt.Errorf("%w: key %q is written only by promotion and fencing", storage.ErrInvalid, c.Key)
		}
	}
	return nil
}

func reserved(k []byte) bool { return bytes.Equal(k, EpochKey) || bytes.Equal(k, FenceKey) }

type fencedStore struct{ f *Fence }

func (s fencedStore) Head() storage.Revision        { return s.f.store.Head() }
func (s fencedStore) MinRevision() storage.Revision { return s.f.store.MinRevision() }
func (s fencedStore) Snapshot(rev storage.Revision) (storage.Reader, error) {
	return s.f.store.Snapshot(rev)
}
func (s fencedStore) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	s.f.mu.RLock()
	defer s.f.mu.RUnlock()
	if err := s.f.check(b, conds); err != nil {
		return 0, err
	}
	return s.f.store.Commit(b, conds...)
}
func (s fencedStore) Compact(rev storage.Revision) error { return s.f.store.Compact(rev) }
func (s fencedStore) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	return s.f.store.Changes(after, limit)
}
func (s fencedStore) Wait(ctx context.Context, after storage.Revision) error {
	return s.f.store.Wait(ctx, after)
}
func (s fencedStore) Close() error { return s.f.store.Close() }

type fencedPipeliner struct{ fencedStore }

// Enqueue numbers b only while the leader is not fenced, so a write is
// either numbered before the fence marker or refused.
func (s fencedPipeliner) Enqueue(b *storage.Batch, conds ...storage.Condition) (storage.Revision, func() error, error) {
	s.f.mu.RLock()
	defer s.f.mu.RUnlock()
	if err := s.f.check(b, conds); err != nil {
		return 0, nil, err
	}
	return s.f.store.(storage.Pipeliner).Enqueue(b, conds...)
}

// Query parameters a follower presents its epoch with.
const (
	epochParam     = "epoch"
	epochBaseParam = "epoch_base"
	epochIDParam   = "epoch_id"
)

func setEpochQuery(q interface{ Set(k, v string) }, e EpochStart) {
	q.Set(epochParam, strconv.FormatUint(e.Epoch, 10))
	q.Set(epochBaseParam, strconv.FormatUint(uint64(e.Base), 10))
	q.Set(epochIDParam, strconv.FormatUint(e.ID, 16))
}

// parseEpochQuery reads a follower's epoch; ok is false when it sent none.
func parseEpochQuery(get func(string) string, has func(string) bool) (e EpochStart, ok bool, err error) {
	if !has(epochParam) {
		if has(epochBaseParam) || has(epochIDParam) {
			return e, false, errors.New("epoch_base and epoch_id come with epoch")
		}
		return e, false, nil
	}
	var base uint64
	e.Epoch, err = strconv.ParseUint(get(epochParam), 10, 64)
	if err == nil {
		base, err = strconv.ParseUint(get(epochBaseParam), 10, 64)
	}
	if err == nil {
		e.ID, err = strconv.ParseUint(get(epochIDParam), 16, 64)
	}
	if err != nil {
		return e, false, errors.New("epoch, epoch_base and epoch_id must be numbers")
	}
	e.Base = storage.Revision(base)
	if e.Epoch == 0 && (e.Base != 0 || e.ID != 0) {
		return e, false, errors.New("epoch 0 has no base or id")
	}
	return e, true, nil
}
