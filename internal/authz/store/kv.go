package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/laiwf94/authz/internal/authz/schema"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// A store opened with Options.Storage keeps its relationships and schema in
// a storage.MVCC instead of the in-memory index and the JSON log, so they
// can live on disk (internal/platform/diskstore) and exceed memory. The
// store's revisions are the MVCC's: every write or schema change is one
// committed batch, so a snapshot read at a revision is a storage snapshot
// at the same revision, and history survives restarts as long as the
// storage keeps it.
//
// Layout, in the authz key spaces (part of the on-disk format):
//
//	relationships  (resource type, resource id, relation, subject type, subject id, subject relation) -> version
//	schemas        ("schema") -> the canonical schema source
//	schemas        ("time")   -> the commit time of the batch, 8 bytes big-endian Unix nanoseconds
//
// A relationship's key orders its tuple element by element, so one object
// relation (ReadDirect) and one resource type (ObjectIDs, filtered reads)
// are prefix scans. Every batch writes "time", so the time key read at a
// revision is that revision's commit time. A version value is empty for a
// relationship with neither expiry nor caveat; otherwise it is a flags
// byte, then the expiry (8 bytes, flag 1) and then the caveat's identity,
// its name, a NUL and its canonical JSON context (flag 2), to the end.
//
// A relationship that expires keeps its value: visibility at a revision
// compares the expiry with the revision's commit time, exactly as the
// in-memory index does, and the value goes when the relationship is
// touched again or deleted.
//
// The Store must be the only writer to its MVCC, which it does not close.

var (
	schemaKey = storage.SpaceSchemas.Key("schema")
	timeKey   = storage.SpaceSchemas.Key("time")
)

const (
	flagExpires = 1 << iota
	flagCaveat
)

func relKey(r Relationship) []byte {
	return storage.SpaceRelationships.Key(r.ResourceType, r.ResourceID, r.Relation, r.SubjectType, r.SubjectID, r.SubjectRelation)
}

func decodeRelKey(k []byte) (Relationship, error) {
	if len(k) == 0 || k[0] != byte(storage.SpaceRelationships) {
		return Relationship{}, fmt.Errorf("key %q is not a relationship key", k)
	}
	return decodeRelParts(k, prefix{}, 1)
}

// prefix is the leading parts of every key a scan visits, known from its
// range, so decoding a key only allocates the parts after them.
type prefix struct {
	parts []string
	n     int // the encoded length, with the space byte
}

func newPrefix(parts ...string) prefix {
	return prefix{parts: parts, n: len(storage.SpaceRelationships.Key(parts...))}
}

func (p prefix) rng() storage.Range { return storage.SpaceRelationships.Range(p.parts...) }

// decodeRelParts decodes key k, whose first p.n bytes encode p.parts.
func decodeRelParts(k []byte, p prefix, start int) (Relationship, error) {
	var parts [6]string
	copy(parts[:], p.parts)
	b := k[start:]
	if p.n > 0 {
		b = k[p.n:]
	}
	for i := len(p.parts); i < len(parts); i++ {
		var err error
		if parts[i], b, err = storage.ReadString(b); err != nil {
			return Relationship{}, fmt.Errorf("relationship key %q: %v", k, err)
		}
	}
	if len(b) != 0 {
		return Relationship{}, fmt.Errorf("relationship key %q has %d bytes after its tuple", k, len(b))
	}
	return Relationship{ResourceType: parts[0], ResourceID: parts[1], Relation: parts[2], SubjectType: parts[3], SubjectID: parts[4], SubjectRelation: parts[5]}, nil
}

func encodeVersion(expires int64, cv *caveatVal) []byte {
	if expires == 0 && cv == nil {
		return nil
	}
	var flags byte
	if expires != 0 {
		flags |= flagExpires
	}
	if cv != nil {
		flags |= flagCaveat
	}
	b := []byte{flags}
	if expires != 0 {
		b = binary.BigEndian.AppendUint64(b, uint64(expires))
	}
	if cv != nil {
		b = append(b, cv.key...)
	}
	return b
}

func decodeVersion(b []byte) (version, error) {
	var v version
	if len(b) == 0 {
		return v, nil
	}
	flags, b := b[0], b[1:]
	if flags&^(flagExpires|flagCaveat) != 0 || flags == 0 {
		return v, fmt.Errorf("relationship value has flags 0x%02x", flags)
	}
	if flags&flagExpires != 0 {
		if len(b) < 8 {
			return v, errors.New("relationship value is cut in its expiry")
		}
		v.expires = int64(binary.BigEndian.Uint64(b))
		b = b[8:]
		if v.expires <= 0 {
			return v, fmt.Errorf("relationship value has expiry %d", v.expires)
		}
	}
	if flags&flagCaveat != 0 {
		name, ctx, ok := bytes.Cut(b, []byte{0})
		if !ok || !typeRe.Match(name) {
			return v, fmt.Errorf("relationship value has a malformed caveat %q", b)
		}
		c, err := decodeContext(ctx)
		if err != nil || (c == nil && string(ctx) != "null") {
			return v, fmt.Errorf("relationship value has a malformed caveat context %q", ctx)
		}
		v.caveat = &caveatVal{c: &Caveat{Name: string(name), Context: c}, key: string(b)}
	} else if len(b) != 0 {
		return v, fmt.Errorf("relationship value has %d bytes after its fields", len(b))
	}
	return v, nil
}

// storageErr maps an error of the MVCC to the store's errors.
func storageErr(err error) error {
	switch {
	case errors.Is(err, storage.ErrCompacted):
		return fmt.Errorf("%w: %v", ErrSnapshotExpired, err)
	case errors.Is(err, storage.ErrFutureRevision):
		return ErrFutureRevision
	}
	return fmt.Errorf("%w: storage: %v", ErrUnavailable, err)
}

func corrupt(err error) error { return fmt.Errorf("%w: storage holds %v", ErrUnavailable, err) }

// openKV loads the head, the commit times of the retained revisions and
// the schema from m. History beyond the retention window is compacted
// first, so the times it reads are bounded by it.
func (s *Store) openKV(m storage.MVCC) error {
	s.kv = m
	head := m.Head()
	if r := storage.Revision(s.retention); head > r && m.MinRevision() < head-r {
		if err := m.Compact(head - r); err != nil {
			return storageErr(err)
		}
	}
	minRev := m.MinRevision()
	s.head, s.minRev = Revision(head), Revision(minRev)
	s.times = make([]int64, 0, head-minRev+1)
	var last int64
	for rev := minRev; rev <= head; rev++ {
		r, err := m.Snapshot(rev)
		if err != nil {
			return storageErr(err)
		}
		it, ok, err := r.Get(timeKey)
		if err != nil {
			return storageErr(err)
		}
		if ok {
			if len(it.Value) != 8 {
				return corrupt(fmt.Errorf("a commit time of %d bytes at revision %d", len(it.Value), rev))
			}
			last = max(last, int64(binary.BigEndian.Uint64(it.Value)))
		}
		s.times = append(s.times, last)
	}
	r, err := m.Snapshot(head)
	if err != nil {
		return storageErr(err)
	}
	it, ok, err := r.Get(schemaKey)
	if err != nil {
		return storageErr(err)
	}
	if ok {
		sc, err := schema.Parse(string(it.Value))
		if err != nil {
			return corrupt(fmt.Errorf("a schema that does not parse: %v", err))
		}
		s.schema, s.schemaSrc = sc, string(it.Value)
	}
	return nil
}

// kvCommit writes revision rev, committed at t: the changes, the schema
// source when src is not nil, and the commit time.
func (s *Store) kvCommit(rev Revision, t int64, changes []Change, src *string) error {
	var b storage.Batch
	for _, c := range changes {
		if c.Op == OpDelete {
			b.Delete(relKey(c.Relationship))
		} else {
			b.Put(relKey(c.Relationship), encodeVersion(expiryNano(c.ExpiresAt), c.cav))
		}
	}
	if src != nil {
		b.Put(schemaKey, []byte(*src))
	}
	b.Put(timeKey, binary.BigEndian.AppendUint64(nil, uint64(t)))
	got, err := s.kv.Commit(&b)
	if err != nil {
		return storageErr(err)
	}
	if Revision(got) != rev {
		return fmt.Errorf("%w: storage committed revision %d where %d was next: another writer shares it", ErrUnavailable, got, rev)
	}
	return nil
}

func (s *Store) kvReader(rev Revision) (storage.Reader, error) {
	r, err := s.kv.Snapshot(storage.Revision(rev))
	if err != nil {
		return nil, storageErr(err)
	}
	return r, nil
}

// kvLive returns r's version when it exists, unexpired, for a write
// committed at t.
func (s *Store) kvLive(r Relationship, t int64) (version, bool, error) {
	rd, err := s.kvReader(s.head)
	if err != nil {
		return version{}, false, err
	}
	it, ok, err := rd.Get(relKey(r))
	if err != nil || !ok {
		return version{}, false, storageErrOrNil(err)
	}
	v, err := decodeVersion(it.Value)
	if err != nil {
		return version{}, false, corrupt(fmt.Errorf("%s: %v", r, err))
	}
	if v.expires != 0 && t >= v.expires {
		return version{}, false, nil
	}
	v.created = Revision(it.ModRevision)
	return v, true, nil
}

func storageErrOrNil(err error) error {
	if err == nil {
		return nil
	}
	return storageErr(err)
}

// kvScan calls fn with every relationship under p visible at rev,
// committed at t, that keep accepts, until fn returns false.
func (s *Store) kvScan(rev Revision, t int64, p prefix, keep func(Relationship) bool, fn func(Relationship, version) bool) error {
	rd, err := s.kvReader(rev)
	if err != nil {
		return err
	}
	var bad error
	err = rd.Scan(p.rng(), func(it storage.Item) bool {
		r, err := decodeRelParts(it.Key, p, 1)
		if err != nil {
			bad = err
			return false
		}
		if !keep(r) {
			return true
		}
		v, err := decodeVersion(it.Value)
		if err != nil {
			bad = fmt.Errorf("%s: %v", r, err)
			return false
		}
		if v.expires != 0 && t >= v.expires {
			return true
		}
		v.created = Revision(it.ModRevision)
		return fn(r, v)
	})
	if bad != nil {
		return corrupt(bad)
	}
	return storageErrOrNil(err)
}

func all(Relationship) bool { return true }

// filterPrefix is the longest key prefix every match of f shares.
func filterPrefix(f Filter) prefix {
	switch {
	case f.ResourceID != "" && f.Relation != "":
		return newPrefix(f.ResourceType, f.ResourceID, f.Relation)
	case f.ResourceID != "":
		return newPrefix(f.ResourceType, f.ResourceID)
	}
	return newPrefix(f.ResourceType)
}

// kvChanges is Changes over the MVCC's change history. Within a revision
// the changes are in key order.
func (s *Store) kvChanges(after Revision, limit int) ([]Change, error) {
	var out []Change
	cur := storage.Revision(after)
	for cur < storage.Revision(s.head) {
		batches, err := s.kv.Changes(cur, 64)
		if err != nil {
			return nil, storageErr(err)
		}
		if len(batches) == 0 {
			break
		}
		for _, b := range batches {
			if b.Revision > storage.Revision(s.head) || (limit > 0 && len(out) >= limit) {
				return out, nil
			}
			for _, m := range b.Mutations {
				if len(m.Key) == 0 || m.Key[0] != byte(storage.SpaceRelationships) {
					continue
				}
				r, err := decodeRelKey(m.Key)
				if err != nil {
					return nil, corrupt(err)
				}
				c := Change{Revision: Revision(b.Revision), Op: OpDelete, Relationship: r}
				if !m.Delete {
					v, err := decodeVersion(m.Value)
					if err != nil {
						return nil, corrupt(fmt.Errorf("%s: %v", r, err))
					}
					c.Op, c.ExpiresAt, c.Caveat, c.cav = OpTouch, expiryTime(v.expires), v.caveat.caveat(), v.caveat
				}
				out = append(out, c)
			}
			cur = b.Revision
		}
	}
	return out, nil
}

// kvObjectIDs lists, in order, the IDs of objects of resourceType with a
// relationship visible at rev, committed at t. Keys of one object are
// adjacent and IDs sort as their tuple encoding does, so no set is needed.
func (s *Store) kvObjectIDs(rev Revision, t int64, resourceType string) ([]string, error) {
	var ids []string
	var bad error
	err := s.kvScan(rev, t, newPrefix(resourceType), func(r Relationship) bool {
		return len(ids) == 0 || ids[len(ids)-1] != r.ResourceID
	}, func(r Relationship, _ version) bool {
		ids = append(ids, r.ResourceID)
		if len(ids) > maxCandidatesPerType {
			bad = ErrTooManyCandidate
			return false
		}
		return true
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// eachLiveLocked calls fn with every relationship open at the head that
// has not expired by commit time t, until fn returns false: in text order
// from the in-memory index, in key order from an MVCC, which it streams
// without holding them all.
func (s *Store) eachLiveLocked(t int64, fn func(Stored) bool) error {
	if s.kv == nil {
		for _, st := range s.liveLocked(t) {
			if !fn(st) {
				break
			}
		}
		return nil
	}
	return s.kvScan(s.head, t, newPrefix(), all, func(r Relationship, v version) bool {
		return fn(Stored{Relationship: r, ExpiresAt: expiryTime(v.expires), Caveat: v.caveat.caveat()})
	})
}

// brokenHeap keeps the first relationships in text order that a schema
// breaks: a max-heap whose root is the last one kept.
type brokenHeap []Broken

func (h brokenHeap) Len() int { return len(h) }
func (h brokenHeap) Less(i, j int) bool {
	return compareText(h[i].Relationship, h[j].Relationship) > 0
}
func (h brokenHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *brokenHeap) Push(x any)   { *h = append(*h, x.(Broken)) }
func (h *brokenHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func (h brokenHeap) sorted() []Broken {
	out := append([]Broken{}, h...)
	sort.Slice(out, func(i, j int) bool { return compareText(out[i].Relationship, out[j].Relationship) < 0 })
	return out
}
