package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/laiwf94/authz/internal/authz/schema"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// A store opened with Options.Storage keeps its relationships and schema
// in tenant transactions on the rows of one scope, a tenant or an
// organization (internal/platform/tenant), of a storage.MVCC, instead of
// the in-memory index and the JSON log, so they can live on disk
// (internal/platform/diskstore), exceed memory, and share one MVCC with
// other tenants' stores and other tracks' key spaces. Every write or
// schema change is one tenant.Update, so a snapshot read at a revision is
// a tenant.ViewAt at the matching MVCC revision, and history survives
// restarts as long as the MVCC keeps it.
//
// Layout, the scope's rows in the authz key spaces (part of the on-disk
// format; the tenant store puts the scope's tenant and organization in
// front of each row's parts):
//
//	relationships  (resource type, resource id, relation, subject type, subject id, subject relation) -> version
//	schemas        ("schema") -> the canonical schema source
//	schemas        ("time")   -> the commit time of the batch, 8 bytes big-endian Unix nanoseconds
//	schemas        ("base")   -> the MVCC revision of the store's revision 0, 8 bytes big-endian
//
// A relationship's row orders its tuple element by element, so one object
// relation (ReadDirect) and one resource type (ObjectIDs, filtered reads)
// are prefix scans. Every batch writes "time", so the time row read at a
// revision is the commit time of the scope's last batch at or before it.
// A version value is empty for a relationship with neither expiry nor
// caveat; otherwise it is a flags byte, then the expiry (8 bytes, flag 1)
// and then the caveat's identity, its name, a NUL and its canonical JSON
// context (flag 2), to the end.
//
// A relationship that expires keeps its value: visibility at a revision
// compares the expiry with the revision's commit time, exactly as the
// in-memory index does, and the value goes when the relationship is
// touched again or deleted.
//
// Revisions are the MVCC's, shared with its other writers, less the
// scope's base: store revision r is MVCC revision r+base. A scope whose
// store first opens with nothing stored takes the MVCC head as its base
// and records it with its first commit, so a new tenant's store starts at
// revision 0 as the in-memory index does; a scope that holds rows without
// a base (relationships stored before tenancy, which tenant.New moved
// into the Default tenant) has base 0. Commits of other writers leave
// gaps between the store's revisions: a revision in a gap reads as the
// one before it, commit time included. Rows adopted from before tenancy
// are only seen from the revision their adoption finished
// (tenant.Store.ScopedSince), so the store's history starts there.
//
// The store must be the only writer of its scope's rows. It compacts the
// MVCC to its retention window, which bounds the history every user of the
// MVCC can read.

// Spaces are the key spaces the tenant store given as Options.Storage
// must scope.
var Spaces = []storage.Space{storage.SpaceRelationships, storage.SpaceSchemas}

// NewTenants returns a tenant store over m that scopes Spaces, with the
// Default tenant made sure of: what a single-tenant deployment passes as
// Options.Storage. The first one over an MVCC that holds relationships
// stored before tenancy moves them into the Default tenant.
func NewTenants(m storage.MVCC) (*tenant.Store, error) {
	ts, err := tenant.New(m, tenant.Options{Spaces: Spaces})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	if err != nil {
		return nil, storageErr(err)
	}
	return ts, nil
}

var (
	schemaRow = []string{"schema"}
	timeRow   = []string{"time"}
	baseRow   = []string{"base"}
)

const (
	flagExpires = 1 << iota
	flagCaveat
)

// relParts is r's row.
func relParts(r Relationship) []string {
	return []string{r.ResourceType, r.ResourceID, r.Relation, r.SubjectType, r.SubjectID, r.SubjectRelation}
}

// relFromParts is the relationship of a row: prefix, the parts a scan was
// given, then the parts after them.
func relFromParts(prefix, parts []string) (Relationship, error) {
	if len(prefix)+len(parts) != 6 {
		return Relationship{}, fmt.Errorf("relationship row %q has %d parts, not 6", append(append([]string{}, prefix...), parts...), len(prefix)+len(parts))
	}
	var p [6]string
	copy(p[:], prefix)
	copy(p[len(prefix):], parts)
	return Relationship{ResourceType: p[0], ResourceID: p[1], Relation: p[2], SubjectType: p[3], SubjectID: p[4], SubjectRelation: p[5]}, nil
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

// storageErr maps an error of the MVCC or the tenant store to the store's
// errors.
func storageErr(err error) error {
	switch {
	case errors.Is(err, storage.ErrCompacted):
		return fmt.Errorf("%w: %v", ErrSnapshotExpired, err)
	case errors.Is(err, storage.ErrFutureRevision):
		return ErrFutureRevision
	case errors.Is(err, replication.ErrFenced):
		return fmt.Errorf("%w: %v", ErrFenced, err)
	case errors.Is(err, tenant.ErrDisabled), errors.Is(err, tenant.ErrNotFound):
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return fmt.Errorf("%w: storage: %v", ErrUnavailable, err)
}

func corrupt(err error) error { return fmt.Errorf("%w: storage holds %v", ErrUnavailable, err) }

func decodeTime(b []byte, rev storage.Revision) (int64, error) {
	if len(b) != 8 {
		return 0, corrupt(fmt.Errorf("a commit time of %d bytes at revision %d", len(b), rev))
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

// openKV loads the base, the head, the commit times of the retained
// revisions and the schema of scope in ts. History beyond the retention
// window is compacted first, so the times it reads are bounded by it.
func (s *Store) openKV(ts *tenant.Store, scope tenant.Scope) error {
	for _, sp := range Spaces {
		if !ts.Scopes(sp) {
			return invalid("the tenant store of Options.Storage does not scope the %s space", sp)
		}
	}
	s.ts, s.scope, s.kv = ts, scope, ts.MVCC()
	// last is the scope's last commit, which wrote the time row.
	var last storage.Revision
	err := ts.View(scope, func(tx *tenant.Tx) error {
		_, mod, hasTime, err := tx.GetRevision(storage.SpaceSchemas, timeRow...)
		if err != nil {
			return err
		}
		b, ok, err := tx.Get(storage.SpaceSchemas, baseRow...)
		switch {
		case err != nil:
			return err
		case ok && len(b) != 8:
			return corrupt(fmt.Errorf("a base revision of %d bytes", len(b)))
		case ok:
			s.base, s.based = storage.Revision(binary.BigEndian.Uint64(b)), true
			if s.base >= mod {
				// The first commit recorded it, after the base.
				return corrupt(fmt.Errorf("base revision %d not before the last commit %d", s.base, mod))
			}
		case hasTime:
			// Written before the store recorded a base: by a store
			// that was the MVCC's only writer, revision for revision.
			s.based = true
		default:
			s.base = tx.Revision()
		}
		last = max(mod, s.base)
		s.kvLast = mod
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return err
		}
		return storageErr(err)
	}
	// The head is the scope's last commit, or the oldest revision kept
	// when the MVCC's history no longer reaches back to it: the
	// revisions after it, which other writers committed, read the same.
	s.head = Revision(last - s.base)

	lo := s.kv.MinRevision()
	for _, sp := range Spaces {
		since, err := ts.ScopedSince(sp)
		if err != nil {
			return storageErr(err)
		}
		lo = max(lo, since)
	}
	if r := s.retention; s.head > r && lo < storage.Revision(s.head-r)+s.base {
		keep := storage.Revision(s.head-r) + s.base
		if err := s.kv.Compact(keep); err != nil {
			return storageErr(err)
		}
		lo = max(lo, keep)
	}
	if lo > s.base {
		s.minRev = Revision(lo - s.base)
	}
	s.head = max(s.head, s.minRev)
	s.times = make([]int64, 0, s.head-s.minRev+1)
	var lastT int64
	for rev := s.minRev; rev <= s.head; rev++ {
		err := s.kvView(rev, func(tx *tenant.Tx) error {
			v, ok, err := tx.Get(storage.SpaceSchemas, timeRow...)
			if err != nil || !ok {
				return err
			}
			t, err := decodeTime(v, tx.Revision())
			lastT = max(lastT, t)
			return err
		})
		if err != nil {
			return err
		}
		s.times = append(s.times, lastT)
	}
	if err := s.kvLoadIdem(); err != nil {
		return err
	}
	return s.kvView(s.head, func(tx *tenant.Tx) error {
		v, ok, err := tx.Get(storage.SpaceSchemas, schemaRow...)
		if err != nil || !ok {
			return err
		}
		sc, err := schema.Parse(string(v))
		if err != nil {
			return corrupt(fmt.Errorf("a schema that does not parse: %v", err))
		}
		s.schema, s.schemaSrc = sc, string(v)
		return nil
	})
}

// kvView runs fn on the scope's rows at store revision rev. An error fn
// returns that is already the store's (corrupt) comes back as it is; any
// other is mapped, a malformed row key to corrupt.
func (s *Store) kvView(rev Revision, fn func(*tenant.Tx) error) error {
	return kvViewErr(s.ts.ViewAt(s.scope, storage.Revision(rev)+s.base, fn))
}

// kvViewErr maps the error of a view as kvView does.
func kvViewErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrUnavailable):
		return err
	case errors.Is(err, storage.ErrInvalid):
		return corrupt(err)
	}
	return storageErr(err)
}

// kvCommit commits the changes, the schema source when src is not nil,
// and commit time t as one tenant transaction, and returns the store
// revision it committed. Nothing may be in flight.
func (s *Store) kvCommit(t int64, changes []Change, src *string) (Revision, error) {
	rev, wait, err := s.kvEnqueue(t, changes, src, nil, nil)
	if err != nil {
		return 0, storageErr(err)
	}
	if err := wait(); err != nil {
		return 0, storageErr(err)
	}
	s.kvPublished(rev)
	return rev, nil
}

// kvEnqueue numbers the next revision on the MVCC, after the newest
// numbered one, and queues its commit of the changes, the schema source
// when src is not nil, and commit time t, as one tenant transaction.
// wait, which must be called exactly once without s.mu, reports whether
// it reached the disk.
//
// The commit is conditioned on the scope's time row having been last
// written by the newest commit the store numbered, in flight or published:
// the store judged the write on exactly the rows those commits leave. A
// commit of another writer of the scope fails it, and so does the failure
// of an in-flight commit it was judged after, once the MVCC has taken that
// one back. Errors are the MVCC's: one wrapping storage.ErrConflict means
// the write must be judged again once the in-flight writes settle.
//
// idem, when not nil, is the write's idempotency record and drops the
// keys of expired idempotency rows to delete; both go into the same
// transaction.
func (s *Store) kvEnqueue(t int64, changes []Change, src *string, idem *idemRecord, drops []string) (Revision, func() error, error) {
	after := s.kvLast
	if n := len(s.inflight); n > 0 {
		after = storage.Revision(s.inflight[n-1].rev) + s.base
	}
	mrev, wait, err := s.ts.Enqueue(s.scope, func(tx *tenant.Tx) error {
		if err := tx.Require(storage.SpaceSchemas, after, timeRow...); err != nil {
			return err
		}
		for _, c := range changes {
			var err error
			if c.Op == OpDelete {
				err = tx.Delete(storage.SpaceRelationships, relParts(c.Relationship)...)
			} else {
				err = tx.Put(storage.SpaceRelationships, encodeVersion(expiryNano(c.ExpiresAt), c.cav), relParts(c.Relationship)...)
			}
			if err != nil {
				return err
			}
		}
		if src != nil {
			if err := tx.Put(storage.SpaceSchemas, []byte(*src), schemaRow...); err != nil {
				return err
			}
		}
		if err := kvIdemTx(tx, idem, drops); err != nil {
			return err
		}
		if !s.based {
			if err := tx.Put(storage.SpaceSchemas, binary.BigEndian.AppendUint64(nil, uint64(s.base)), baseRow...); err != nil {
				return err
			}
		}
		return tx.Put(storage.SpaceSchemas, binary.BigEndian.AppendUint64(nil, uint64(t)), timeRow...)
	})
	if err != nil {
		return 0, nil, err
	}
	if last := storage.Revision(s.lastLocked()) + s.base; mrev <= last {
		// The condition makes this impossible; never publish it.
		werr := wait()
		return 0, nil, fmt.Errorf("storage committed revision %d, not after the newest numbered %d (%v)", mrev, last, werr)
	}
	return Revision(mrev - s.base), wait, nil
}

// kvPublished records that rev, a commit of the store, is published: the
// scope records its base and its time row was last written at rev.
func (s *Store) kvPublished(rev Revision) {
	s.based = true
	s.kvLast = storage.Revision(rev) + s.base
}

// kvPending returns r's change in the newest in-flight write that changes
// it: the version it opened at its revision, or ok false for a delete.
// found is false when no in-flight write changes r.
func (s *Store) kvPending(r Relationship) (v version, ok, found bool) {
	p, found := s.pending[r]
	if !found {
		return version{}, false, false
	}
	if p.op == OpDelete {
		return version{}, false, true
	}
	return version{created: p.rev, expires: p.expires, caveat: p.cav}, true, true
}

// pendingChange is the newest in-flight change of a relationship on an
// MVCC store.
type pendingChange struct {
	rev     Revision
	op      Op
	expires int64
	cav     *caveatVal
}

// kvQueue adds the changes of in-flight revision rev to the pending
// changes, which the store judges later writes on, as the index holds an
// in-flight write's versions for the write-ahead log.
func (s *Store) kvQueue(rev Revision, changes []Change) {
	if s.pending == nil {
		s.pending = make(map[Relationship]pendingChange, len(changes))
	}
	for _, c := range changes {
		s.pending[c.Relationship] = pendingChange{rev: rev, op: c.Op, expires: expiryNano(c.ExpiresAt), cav: c.cav}
	}
}

// kvUnqueue drops the pending changes of revision rev, now published or
// failed, that no later in-flight write replaced.
func (s *Store) kvUnqueue(rev Revision, changes []Change) {
	for _, c := range changes {
		if p, ok := s.pending[c.Relationship]; ok && p.rev == rev {
			delete(s.pending, c.Relationship)
		}
	}
}

// kvLiveLocked returns r's version when it exists, unexpired, for a write
// committed at t after the newest numbered revision: its newest in-flight
// change, or else what the MVCC holds at the head.
func (s *Store) kvLiveLocked(r Relationship, t int64) (version, bool, error) {
	if v, ok, found := s.kvPending(r); found {
		if !ok || (v.expires != 0 && t >= v.expires) {
			return version{}, false, nil
		}
		return v, true, nil
	}
	return s.kvLive(r, t)
}

// kvScanLatest is kvScan after the newest numbered revision: the head's
// rows that no in-flight write changes, then the relationships in-flight
// writes leave in place that match f, in no particular order.
func (s *Store) kvScanLatest(t int64, f Filter, fn func(Relationship, version) bool) error {
	stopped := false
	err := s.kvScan(s.head, t, filterPrefix(f), func(r Relationship) bool {
		_, changed := s.pending[r]
		return !changed && f.matches(r)
	}, func(r Relationship, v version) bool {
		if !fn(r, v) {
			stopped = true
			return false
		}
		return true
	})
	if err != nil || stopped {
		return err
	}
	for r, p := range s.pending {
		if p.op == OpDelete || !f.matches(r) || (p.expires != 0 && t >= p.expires) {
			continue
		}
		if !fn(r, version{created: p.rev, expires: p.expires, caveat: p.cav}) {
			return nil
		}
	}
	return nil
}

// kvLive returns r's version when it exists at the head, unexpired, for
// a write committed at t.
func (s *Store) kvLive(r Relationship, t int64) (v version, ok bool, err error) {
	err = s.kvView(s.head, func(tx *tenant.Tx) error {
		val, mod, found, err := tx.GetRevision(storage.SpaceRelationships, relParts(r)...)
		if err != nil || !found {
			return err
		}
		if v, err = decodeVersion(val); err != nil {
			return corrupt(fmt.Errorf("%s: %v", r, err))
		}
		ok = v.expires == 0 || t < v.expires
		v.created = s.storeRev(mod)
		return nil
	})
	if err != nil || !ok {
		return version{}, false, err
	}
	return v, true, nil
}

// storeRev is the store revision of MVCC revision mrev, which is at or
// after the base for every row of the scope but adopted ones (base 0).
func (s *Store) storeRev(mrev storage.Revision) Revision {
	if mrev < s.base {
		return 0
	}
	return Revision(mrev - s.base)
}

// kvScan calls fn with every relationship whose row starts with prefix
// visible at rev, committed at t, that keep accepts, until fn returns
// false.
func (s *Store) kvScan(rev Revision, t int64, prefix []string, keep func(Relationship) bool, fn func(Relationship, version) bool) error {
	var bad error
	err := s.kvView(rev, func(tx *tenant.Tx) error {
		return tx.ScanRevision(storage.SpaceRelationships, prefix, func(parts []string, value []byte, mod storage.Revision) bool {
			r, err := relFromParts(prefix, parts)
			if err != nil {
				bad = err
				return false
			}
			if !keep(r) {
				return true
			}
			v, err := decodeVersion(value)
			if err != nil {
				bad = fmt.Errorf("%s: %v", r, err)
				return false
			}
			if v.expires != 0 && t >= v.expires {
				return true
			}
			v.created = s.storeRev(mod)
			return fn(r, v)
		})
	})
	if bad != nil {
		return corrupt(bad)
	}
	return err
}

func all(Relationship) bool { return true }

// filterPrefix is the longest row prefix every match of f shares.
func filterPrefix(f Filter) []string {
	switch {
	case f.ResourceID != "" && f.Relation != "":
		return []string{f.ResourceType, f.ResourceID, f.Relation}
	case f.ResourceID != "":
		return []string{f.ResourceType, f.ResourceID}
	}
	return []string{f.ResourceType}
}

// kvChanges is Changes over the scope's change feed. Within a revision
// the changes are in key order.
func (s *Store) kvChanges(after Revision, limit int) ([]Change, error) {
	batches, _, err := s.ts.Changes(s.scope, storage.SpaceRelationships, storage.Revision(after)+s.base, limit)
	if err != nil {
		return nil, storageErr(err)
	}
	var out []Change
	for _, b := range batches {
		rev := s.storeRev(b.Revision)
		if rev > s.head {
			break
		}
		for _, row := range b.Rows {
			r, err := relFromParts(nil, row.Parts)
			if err != nil {
				return nil, corrupt(err)
			}
			c := Change{Revision: rev, Op: OpDelete, Relationship: r}
			if !row.Delete {
				v, err := decodeVersion(row.Value)
				if err != nil {
					return nil, corrupt(fmt.Errorf("%s: %v", r, err))
				}
				c.Op, c.ExpiresAt, c.Caveat, c.cav = OpTouch, expiryTime(v.expires), v.caveat.caveat(), v.caveat
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// kvObjectIDs lists, in order, the IDs of objects of resourceType with a
// relationship visible at rev, committed at t. Rows of one object are
// adjacent and IDs sort as their tuple encoding does, so no set is needed.
func (s *Store) kvObjectIDs(rev Revision, t int64, resourceType string) ([]string, error) {
	var ids []string
	var bad error
	err := s.kvScan(rev, t, []string{resourceType}, func(r Relationship) bool {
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
	return s.kvScan(s.head, t, nil, all, func(r Relationship, v version) bool {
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
