package store

import (
	"encoding/binary"
	"fmt"

	"github.com/laiwf94/authz/internal/authz/schema"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// A follower's store (Options.Follower) reads an MVCC that a replication
// stream writes: every batch the leader's store committed is committed to
// the follower's MVCC at the same revision, so the follower's rows are the
// leader's at every revision it has applied. The store never writes; its
// cached view of the scope (its head, the commit time of every revision in
// the retention window and the schema) moves on only when Sync is called,
// which the follower does after applying each change.
//
// Revisions are the leader's: the follower's MVCC numbers its batches as
// the leader's did, and the base row the leader's store recorded with its
// first commit gives the same store revisions, so a consistency token the
// leader issued names the same state on the follower. Until that first
// commit arrives the follower takes its own head as a provisional base, as
// the leader did when it opened; Sync reloads everything if the recorded
// base turns out to be another one.
//
// The follower compacts its own MVCC to the retention window as the leader
// compacts its own: compaction is not replicated, and the follower's
// history is whatever it has applied since its MVCC began. When the MVCC
// underneath is replaced by a checkpoint (replication.Follower restores
// one into a new store when it falls behind the leader's window), its
// history starts at the checkpoint's revision; Sync sees the oldest
// revision move past what it holds and reloads from the new MVCC.

// Sync takes in the commits the MVCC under a follower's store gained
// since the last Sync, wakes watchers if the head moved, and returns the
// head. Reads see a commit only once a Sync has taken it in. It is an
// error on a store that is not a follower's.
func (s *Store) Sync() (Revision, error) {
	if !s.follower {
		return 0, invalid("Sync is for a follower's store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, prevMin := s.head, s.minRev
	if err := s.followLocked(); err != nil {
		return s.head, err
	}
	if s.head != prev || s.minRev != prevMin {
		close(s.notify)
		s.notify = make(chan struct{})
	}
	if s.head > s.retention && s.head-s.retention > s.minRev+gcEvery {
		s.gcLocked(s.head - s.retention)
	}
	return s.head, nil
}

// followLocked brings the cached view up to the MVCC's head: from the last
// commit it took in when the history since is still there and the base has
// not changed, else from scratch.
func (s *Store) followLocked() error {
	mh := s.kv.Head()
	var (
		last, schemaMod storage.Revision
		base            storage.Revision
		hasBase         bool
		src             []byte
	)
	err := s.ts.ViewAt(s.scope, mh, func(tx *tenant.Tx) error {
		_, mod, _, err := tx.GetRevision(storage.SpaceSchemas, timeRow...)
		if err != nil {
			return err
		}
		last = mod
		b, ok, err := tx.Get(storage.SpaceSchemas, baseRow...)
		switch {
		case err != nil:
			return err
		case ok && len(b) != 8:
			return corrupt(fmt.Errorf("a base revision of %d bytes", len(b)))
		case ok:
			base, hasBase = storage.Revision(binary.BigEndian.Uint64(b)), true
		}
		v, smod, ok, err := tx.GetRevision(storage.SpaceSchemas, schemaRow...)
		if err != nil {
			return err
		}
		if ok {
			src, schemaMod = v, smod
		}
		return nil
	})
	if err != nil {
		return kvViewErr(err)
	}
	switch {
	case hasBase && base != s.base,
		// Rows written before the store recorded a base have base 0.
		!hasBase && last != 0 && s.base != 0,
		s.kv.MinRevision() > storage.Revision(s.minRev)+s.base,
		last < s.kvLast:
		return s.reloadLocked()
	}
	if last == s.kvLast {
		return nil
	}
	s.based = true
	// Every revision from the last one taken in to the scope's newest
	// commit gets its commit time: a commit of the scope's its own, one
	// of another writer the time before it.
	for r := s.kvLast + 1; r <= last; r++ {
		if r <= s.base {
			continue
		}
		var t int64
		var mine bool
		err := s.ts.ViewAt(s.scope, r, func(tx *tenant.Tx) error {
			v, mod, ok, err := tx.GetRevision(storage.SpaceSchemas, timeRow...)
			if err != nil || !ok || mod != r {
				return err
			}
			mine = true
			t, err = decodeTime(v, r)
			return err
		})
		if err != nil {
			return kvViewErr(err)
		}
		if mine {
			s.setTimeLocked(Revision(r-s.base), t)
		}
	}
	if schemaMod > s.kvLast {
		sc, err := schema.Parse(string(src))
		if err != nil {
			return corrupt(fmt.Errorf("a schema that does not parse: %v", err))
		}
		s.schema, s.schemaSrc = sc, string(src)
	}
	s.kvLast = last
	s.head = Revision(last - s.base)
	return nil
}

// reloadLocked rebuilds the cached view from the MVCC as Open does.
func (s *Store) reloadLocked() error {
	ts, scope := s.ts, s.scope
	s.base, s.based, s.kvLast = 0, false, 0
	s.head, s.minRev = 0, 0
	s.schema, s.schemaSrc = nil, ""
	s.idem, s.idemOrder, s.idemDrop = nil, nil, nil
	return s.openKV(ts, scope)
}
