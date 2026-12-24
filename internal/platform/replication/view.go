package replication

import (
	"context"
	"errors"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// ErrReadOnly is a commit through a follower's View: only the replication
// stream writes a follower's store.
var ErrReadOnly = errors.New("replication: a follower's store is written only by its stream")

// View is the follower's store as the users of a follower read it: every
// call goes to the store the follower has at that moment, so a reader
// built on the view (tenant.New, the authz store with Options.Follower)
// carries on across a checkpoint that replaces the store. Commit fails
// with ErrReadOnly, since a write of the follower's own would take a
// revision the leader gives to another batch; Compact goes through, as
// compaction only drops the follower's own history. Close does nothing:
// the follower's owner closes its store.
//
// A Reader taken from the view before a checkpoint replaced the store
// reads the old store, which the follower closes, so its reads fail with
// storage.ErrClosed; one taken afterwards reads the new store.
func (f *Follower) View() storage.MVCC { return view{f} }

type view struct{ f *Follower }

func (v view) Head() storage.Revision        { return v.f.Store().Head() }
func (v view) MinRevision() storage.Revision { return v.f.Store().MinRevision() }
func (v view) Snapshot(rev storage.Revision) (storage.Reader, error) {
	return v.f.Store().Snapshot(rev)
}
func (v view) Commit(*storage.Batch, ...storage.Condition) (storage.Revision, error) {
	return 0, ErrReadOnly
}
func (v view) Compact(rev storage.Revision) error { return v.f.Store().Compact(rev) }
func (v view) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	return v.f.Store().Changes(after, limit)
}
func (v view) Wait(ctx context.Context, after storage.Revision) error {
	return v.f.Store().Wait(ctx, after)
}
func (v view) Close() error { return nil }
