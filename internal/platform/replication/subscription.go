package replication

import (
	"context"
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Source is what a leader streams from. Every storage.MVCC is one.
type Source interface {
	Head() storage.Revision
	MinRevision() storage.Revision
	Snapshot(rev storage.Revision) (storage.Reader, error)
	Changes(after storage.Revision, limit int) ([]storage.Change, error)
	Wait(ctx context.Context, after storage.Revision) error
}

var (
	// ErrBehind means the revision a follower asked to start after is
	// below the leader's minimum revision: the history it needs is gone,
	// and it must start again from a checkpoint. It wraps
	// storage.ErrCompacted.
	ErrBehind = fmt.Errorf("replication: follower is behind the retention window: %w", storage.ErrCompacted)
	// ErrAhead means a follower has applied a revision the leader does
	// not have: it followed another leader, or the leader lost writes.
	// Its state cannot be continued from this leader. It wraps
	// storage.ErrFutureRevision.
	ErrAhead = fmt.Errorf("replication: follower is ahead of the leader: %w", storage.ErrFutureRevision)
)

// DefaultBatchLimit is how many committed batches a Subscription reads
// from its source at a time.
const DefaultBatchLimit = 256

// Subscription yields a source's committed batches after a revision, in
// revision order with none missing, waiting for new ones as they commit.
// It is not safe for concurrent use.
type Subscription struct {
	src   Source
	after storage.Revision
	limit int
}

// Subscribe starts a subscription after revision after: the first batch
// it yields is after+1. It fails with ErrBehind when after is below the
// source's minimum revision and ErrAhead when it is past the head.
// limit caps the batches one Next returns; zero means DefaultBatchLimit.
func Subscribe(src Source, after storage.Revision, limit int) (*Subscription, error) {
	if limit <= 0 {
		limit = DefaultBatchLimit
	}
	if min := src.MinRevision(); after < min {
		return nil, fmt.Errorf("%w: revision %d, minimum %d", ErrBehind, after, min)
	}
	if head := src.Head(); after > head {
		return nil, fmt.Errorf("%w: revision %d, head %d", ErrAhead, after, head)
	}
	return &Subscription{src: src, after: after, limit: limit}, nil
}

// Revision is the newest revision the subscription has yielded, or the
// one it started after.
func (s *Subscription) Revision() storage.Revision { return s.after }

// Next waits until at least one batch past Revision has committed and
// returns up to the limit of them, oldest first. It returns ctx's error
// when ctx ends first, ErrBehind when the source compacted past
// Revision meanwhile, and the source's error otherwise. After an error
// the subscription stays where it was and Next may be called again.
func (s *Subscription) Next(ctx context.Context) ([]storage.Change, error) {
	if err := s.src.Wait(ctx, s.after); err != nil {
		return nil, err
	}
	cs, err := s.src.Changes(s.after, s.limit)
	if errors.Is(err, storage.ErrCompacted) {
		return nil, fmt.Errorf("%w: revision %d: %v", ErrBehind, s.after, err)
	}
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("replication: head is past %d but the source returned no change after it", s.after)
	}
	for i, c := range cs {
		if c.Revision != s.after+storage.Revision(i)+1 {
			return nil, fmt.Errorf("replication: source returned revision %d after %d", c.Revision, s.after+storage.Revision(i))
		}
	}
	s.after = cs[len(cs)-1].Revision
	return cs, nil
}

// Apply commits c to dst, whose head must be the revision before it, and
// checks that dst numbered it c's revision. A follower that applies every
// change of a stream with Apply holds the leader's state at every
// revision it has applied, and nothing else.
func Apply(dst storage.MVCC, c storage.Change) error {
	if head := dst.Head(); head+1 != c.Revision {
		return fmt.Errorf("replication: applying revision %d on head %d", c.Revision, head)
	}
	var b storage.Batch
	for _, m := range c.Mutations {
		if m.Delete {
			b.Delete(m.Key)
		} else {
			b.Put(m.Key, m.Value)
		}
	}
	rev, err := dst.Commit(&b)
	if err != nil {
		return fmt.Errorf("replication: applying revision %d: %w", c.Revision, err)
	}
	if rev != c.Revision {
		return fmt.Errorf("replication: revision %d was committed as %d", c.Revision, rev)
	}
	return nil
}
