package store

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Idempotency keys. A client that sends a write and loses the answer (a
// timeout, a dropped connection) cannot tell whether it committed, and a
// plain retry may apply it twice: a create then fails with a conflict, a
// delete by filter removes the next page. A write that carries an
// idempotency key (WriteOnce, DeleteRequest.IdempotencyKey) is committed
// at most once per key: the commit also records the key, a fingerprint of
// the request and the answer, and a retry with the same key and request
// gets that answer back, marked replayed, without judging or writing
// anything. The same key with another request is ErrIdempotencyMismatch.
// A retry that arrives while the first attempt waits for the disk waits
// for it and replays its answer; if the first attempt failed, the retry
// is judged as a new write.
//
// A keyed write always commits a revision, even when it changes no
// relationship, so its answer can be replayed: without one, a retried
// touch could recreate what another client deleted in between. Refused
// writes (a conflict, an unmet precondition) are not recorded: a retry
// is judged again.
//
// A record lasts for the store's retention window: while its revision is
// within Options.Retention revisions of the head. After that its key is
// free and a retry is a new write. Records are kept in memory, all of
// them in the window, so a lookup costs a map access; a key's fingerprint
// is SHA-256 over the request as the store validated it.
//
// The write-ahead log carries each record in its write's record ("idem")
// and the live ones in every checkpoint ("idems"). A store on an MVCC
// keeps each one as a row of its scope in the same transaction as the
// write:
//
//	schemas  ("idempotency", key) -> 0x01, fingerprint (32 bytes), flags (1: partial), uvarint deleted
//
// whose ModRevision is the write's revision; it reads them all when it
// opens and deletes the rows of expired ones in later commits.

// MaxIdempotencyKey is the longest idempotency key, in bytes.
const MaxIdempotencyKey = 256

// maxIdemDrops is the most expired idempotency rows one commit deletes.
const maxIdemDrops = 256

// ErrIdempotencyMismatch is an idempotency key used again, inside the
// retention window, for a different request.
var ErrIdempotencyMismatch = errors.New("store: idempotency key was used for a different request")

var idemRow = "idempotency"

const idemFormat = 0x01

// ValidIdempotencyKey checks a client's idempotency key: 1 to
// MaxIdempotencyKey bytes of printable ASCII without spaces.
func ValidIdempotencyKey(key string) error {
	if key == "" || len(key) > MaxIdempotencyKey {
		return invalid("an idempotency key must be 1 to %d bytes", MaxIdempotencyKey)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return invalid("an idempotency key must be printable ASCII without spaces")
		}
	}
	return nil
}

// idemRecord is a committed (or in-flight) keyed write and its answer.
type idemRecord struct {
	key     string
	fp      [sha256.Size]byte
	rev     Revision
	deleted int
	partial bool
}

// fingerprinter hashes a request in a length-prefixed encoding.
type fingerprinter struct {
	sum []byte
}

func newFingerprint(kind string) *fingerprinter {
	f := &fingerprinter{}
	f.str(kind)
	return f
}

func (f *fingerprinter) str(s string) {
	f.sum = binary.AppendUvarint(f.sum, uint64(len(s)))
	f.sum = append(f.sum, s...)
}

func (f *fingerprinter) num(n int64) { f.sum = binary.AppendVarint(f.sum, n) }

func (f *fingerprinter) flag(b bool) {
	if b {
		f.sum = append(f.sum, 1)
	} else {
		f.sum = append(f.sum, 0)
	}
}

func (f *fingerprinter) filter(fl Filter) {
	f.str(fl.ResourceType)
	f.str(fl.ResourceID)
	f.str(fl.Relation)
	f.str(fl.SubjectType)
	f.str(fl.SubjectID)
	f.str(fl.SubjectRelation)
}

func (f *fingerprinter) preconds(ps []Precondition) {
	f.num(int64(len(ps)))
	for _, p := range ps {
		f.flag(p.MustExist)
		f.filter(p.Filter)
	}
}

func (f *fingerprinter) done() [sha256.Size]byte { return sha256.Sum256(f.sum) }

// writeFingerprint is the fingerprint of a validated write: its updates in
// order, each with its expiry and its caveat in canonical form, and its
// preconditions.
func writeFingerprint(updates []Update, cavs []*caveatVal, preconds []Precondition) [sha256.Size]byte {
	f := newFingerprint("write")
	f.num(int64(len(updates)))
	for i, u := range updates {
		f.str(string(u.Op))
		f.str(u.Relationship.String())
		f.num(expiryNano(u.ExpiresAt))
		if cavs[i] != nil {
			f.flag(true)
			f.str(cavs[i].key)
		} else {
			f.flag(false)
		}
	}
	f.preconds(preconds)
	return f.done()
}

// deleteFingerprint is the fingerprint of a validated delete by filter,
// with its limit resolved.
func deleteFingerprint(req DeleteRequest, limit int) [sha256.Size]byte {
	f := newFingerprint("delete")
	f.filter(req.Filter)
	f.num(int64(limit))
	f.flag(req.AllowPartial)
	f.preconds(req.Preconditions)
	return f.done()
}

// idemState is what a lookup found for a key.
type idemState int

const (
	idemNew      idemState = iota // no live record: a first attempt
	idemReplay                    // a published record with this request
	idemInFlight                  // the first attempt waits for the disk
)

// idemLookupLocked finds key's live record and compares it with fp.
func (s *Store) idemLookupLocked(key string, fp [sha256.Size]byte) (*idemRecord, idemState, error) {
	rec := s.idem[key]
	if rec == nil || s.idemExpired(rec) {
		return nil, idemNew, nil
	}
	if rec.fp != fp {
		return nil, idemNew, fmt.Errorf("%w: key %q committed revision %d", ErrIdempotencyMismatch, key, rec.rev)
	}
	if rec.rev > s.head {
		return rec, idemInFlight, nil
	}
	return rec, idemReplay, nil
}

// idemExpired says whether rec is outside the retention window.
func (s *Store) idemExpired(rec *idemRecord) bool {
	return rec.rev+s.retention <= s.head
}

// idemAddLocked records rec, numbered after every record held.
func (s *Store) idemAddLocked(rec *idemRecord) {
	if s.idem == nil {
		s.idem = map[string]*idemRecord{}
	}
	s.idem[rec.key] = rec
	s.idemOrder = append(s.idemOrder, rec)
	delete(s.idemDrop, rec.key)
}

// idemRemoveLocked takes back rec, the record of a write that failed. It
// is the newest record or close to it, so the search starts at the end.
func (s *Store) idemRemoveLocked(rec *idemRecord) {
	for i := len(s.idemOrder) - 1; i >= 0; i-- {
		if s.idemOrder[i] == rec {
			s.idemOrder = append(s.idemOrder[:i], s.idemOrder[i+1:]...)
			break
		}
	}
	if s.idem[rec.key] == rec {
		delete(s.idem, rec.key)
	}
}

// idemExpireLocked forgets the records that left the retention window,
// oldest first. On an MVCC their rows are deleted by later commits.
func (s *Store) idemExpireLocked() {
	n := 0
	for n < len(s.idemOrder) && s.idemExpired(s.idemOrder[n]) {
		rec := s.idemOrder[n]
		if s.idem[rec.key] == rec {
			delete(s.idem, rec.key)
			if s.kv != nil {
				s.idemDropKey(rec.key)
			}
		}
		s.idemOrder[n] = nil
		n++
	}
	if n > 0 {
		s.idemOrder = append([]*idemRecord(nil), s.idemOrder[n:]...)
	}
}

func (s *Store) idemDropKey(key string) {
	if s.idemDrop == nil {
		s.idemDrop = map[string]struct{}{}
	}
	s.idemDrop[key] = struct{}{}
}

// idemTakeDropsLocked takes up to maxIdemDrops keys of expired rows for
// the next commit to delete, leaving out except, the key that commit
// records.
func (s *Store) idemTakeDropsLocked(except string) []string {
	var out []string
	for k := range s.idemDrop {
		if len(out) == maxIdemDrops {
			break
		}
		if k == except {
			continue
		}
		out = append(out, k)
		delete(s.idemDrop, k)
	}
	return out
}

// idemKey is rec's key, or "" for none.
func idemKey(rec *idemRecord) string {
	if rec == nil {
		return ""
	}
	return rec.key
}

// idemReturnDropsLocked gives back the drops of a commit that failed,
// except keys that a later record uses again.
func (s *Store) idemReturnDropsLocked(keys []string) {
	for _, k := range keys {
		if _, used := s.idem[k]; !used {
			s.idemDropKey(k)
		}
	}
}

// IdempotencyRecords is the number of idempotency records the store holds
// in its retention window.
func (s *Store) IdempotencyRecords() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.idem)
}

// walIdem is an idempotency record in the write-ahead log: in a write's
// record without Rev (the record's own), in a checkpoint with it.
type walIdem struct {
	Rev         Revision `json:"rev,omitempty"`
	Key         string   `json:"key"`
	Fingerprint []byte   `json:"fp"`
	Deleted     int      `json:"deleted,omitempty"`
	Partial     bool     `json:"partial,omitempty"`
}

func (rec *idemRecord) wal(withRev bool) *walIdem {
	w := &walIdem{Key: rec.key, Fingerprint: rec.fp[:], Deleted: rec.deleted, Partial: rec.partial}
	if withRev {
		w.Rev = rec.rev
	}
	return w
}

// idemFromWAL checks a logged record and returns it at rev.
func idemFromWAL(w walIdem, rev Revision) (*idemRecord, error) {
	if err := ValidIdempotencyKey(w.Key); err != nil {
		return nil, fmt.Errorf("idempotency record: %v", err)
	}
	if len(w.Fingerprint) != sha256.Size || w.Deleted < 0 || w.Deleted > MaxDeletesPerFilter {
		return nil, fmt.Errorf("idempotency record %q is malformed", w.Key)
	}
	rec := &idemRecord{key: w.Key, rev: rev, deleted: w.Deleted, partial: w.Partial}
	copy(rec.fp[:], w.Fingerprint)
	return rec, nil
}

// idemCheckpointLocked lists the live records up to rev, for a checkpoint
// at rev.
func (s *Store) idemCheckpointLocked(rev Revision) []walIdem {
	var out []walIdem
	for _, rec := range s.idemOrder {
		if rec.rev > rev {
			break
		}
		if !s.idemExpired(rec) && s.idem[rec.key] == rec {
			out = append(out, *rec.wal(true))
		}
	}
	return out
}

// idemReplayCheckpoint replaces the records with a checkpoint's.
func (s *Store) idemReplayCheckpoint(rec walRecord) error {
	s.idem, s.idemOrder = nil, nil
	for _, w := range rec.Idems {
		if w.Rev == 0 || w.Rev > rec.Rev {
			return fmt.Errorf("checkpoint: idempotency record %q at revision %d", w.Key, w.Rev)
		}
		r, err := idemFromWAL(w, w.Rev)
		if err != nil {
			return fmt.Errorf("checkpoint: %v", err)
		}
		if n := len(s.idemOrder); n > 0 && s.idemOrder[n-1].rev > r.rev {
			return fmt.Errorf("checkpoint: idempotency records out of order at %q", w.Key)
		}
		s.idemAddLocked(r)
	}
	return nil
}

func encodeIdemRow(rec *idemRecord) []byte {
	b := append([]byte{idemFormat}, rec.fp[:]...)
	var flags byte
	if rec.partial {
		flags = 1
	}
	b = append(b, flags)
	return binary.AppendUvarint(b, uint64(rec.deleted))
}

func decodeIdemRow(key string, b []byte) (*idemRecord, error) {
	if len(b) < 2+sha256.Size || b[0] != idemFormat || b[1+sha256.Size]&^1 != 0 {
		return nil, fmt.Errorf("idempotency row %q is malformed", key)
	}
	rec := &idemRecord{key: key, partial: b[1+sha256.Size] == 1}
	copy(rec.fp[:], b[1:])
	n, used := binary.Uvarint(b[2+sha256.Size:])
	if used <= 0 || 2+sha256.Size+used != len(b) || n > MaxDeletesPerFilter {
		return nil, fmt.Errorf("idempotency row %q is malformed", key)
	}
	rec.deleted = int(n)
	return rec, nil
}

// kvLoadIdem reads the scope's idempotency rows at the head: the live
// ones become records and the expired ones rows to delete.
func (s *Store) kvLoadIdem() error {
	var recs []*idemRecord
	var bad error
	err := s.kvView(s.head, func(tx *tenant.Tx) error {
		return tx.ScanRevision(storage.SpaceSchemas, []string{idemRow}, func(parts []string, value []byte, mod storage.Revision) bool {
			if len(parts) != 1 {
				bad = fmt.Errorf("idempotency row %q has %d parts", parts, len(parts)+1)
				return false
			}
			rec, err := decodeIdemRow(parts[0], value)
			if err != nil {
				bad = err
				return false
			}
			rec.rev = s.storeRev(mod)
			recs = append(recs, rec)
			return true
		})
	})
	if bad != nil {
		return corrupt(bad)
	}
	if err != nil {
		return err
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].rev < recs[j].rev })
	for _, rec := range recs {
		if s.idemExpired(rec) {
			s.idemDropKey(rec.key)
			continue
		}
		s.idemAddLocked(rec)
	}
	return nil
}

// kvIdemTx writes rec's row and deletes the rows of drops in tx.
func kvIdemTx(tx *tenant.Tx, rec *idemRecord, drops []string) error {
	for _, k := range drops {
		if err := tx.Delete(storage.SpaceSchemas, idemRow, k); err != nil {
			return err
		}
	}
	if rec == nil {
		return nil
	}
	return tx.Put(storage.SpaceSchemas, encodeIdemRow(rec), idemRow, rec.key)
}
