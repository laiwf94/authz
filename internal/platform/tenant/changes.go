package tenant

import (
	"bytes"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Change is one committed batch as the change feed of a scope sees it: the
// rows of one space and one scope that the batch wrote, in key order.
type Change struct {
	Revision storage.Revision
	Rows     []RowChange
}

// RowChange is one row a batch wrote: its parts after the scope, and its
// new value, or Delete when the batch removed it.
type RowChange struct {
	Parts  []string
	Value  []byte
	Delete bool
}

// changesPage is how many batches Changes asks the MVCC for at a time.
const changesPage = 256

// Changes is the change feed of scope's rows in space sp: the batches
// committed after revision after, up to the head when it is called, that
// wrote at least one of them, oldest first. Batches that wrote none (other
// scopes', other spaces', the registry's) are passed over, so the
// revisions it returns have gaps. It stops before the first batch that
// would start once limit rows are collected, so it never splits a batch
// and returns at least one batch when there is one; zero or less is no
// limit. next is the revision to pass as after to carry on: the last
// batch it returned or passed over, which is the head when the feed is
// read to the end.
//
// The scope must exist and be enabled at the head. A revision after below
// the MVCC's MinRevision is its error, wrapping storage.ErrCompacted, and
// one after the head wraps storage.ErrFutureRevision.
func (s *Store) Changes(scope Scope, sp storage.Space, after storage.Revision, limit int) (out []Change, next storage.Revision, err error) {
	if !s.spaces[sp] {
		return nil, 0, fmt.Errorf("%w: space %s is not scoped by this store", ErrInvalid, sp)
	}
	tx, _, err := s.open(scope, false)
	if err != nil {
		return nil, 0, err
	}
	head := tx.r.Revision()
	if after > head {
		return nil, 0, fmt.Errorf("%w: revision %d is after the head %d", storage.ErrFutureRevision, after, head)
	}
	pre := append([]byte{byte(sp)}, tx.prefix...)
	rows := 0
	next = after
	for next < head {
		batches, err := s.m.Changes(next, changesPage)
		if err != nil {
			return nil, 0, err
		}
		if len(batches) == 0 {
			return nil, 0, fmt.Errorf("%w: no batches after revision %d below the head %d", storage.ErrInvalid, next, head)
		}
		for _, b := range batches {
			if b.Revision > head {
				return out, next, nil
			}
			c, err := scopeChange(b, pre)
			if err != nil {
				return nil, 0, err
			}
			if len(c.Rows) > 0 {
				if limit > 0 && rows >= limit {
					return out, next, nil
				}
				out = append(out, c)
				rows += len(c.Rows)
			}
			next = b.Revision
		}
	}
	return out, next, nil
}

// scopeChange keeps the mutations of b whose keys start with pre, the
// space byte and a scope prefix, as rows of that scope.
func scopeChange(b storage.Change, pre []byte) (Change, error) {
	c := Change{Revision: b.Revision}
	for _, m := range b.Mutations {
		if !bytes.HasPrefix(m.Key, pre) {
			continue
		}
		var parts []string
		for rest := m.Key[len(pre):]; len(rest) > 0; {
			var p string
			var err error
			if p, rest, err = storage.ReadString(rest); err != nil {
				return Change{}, fmt.Errorf("tenant: row key %q at revision %d: %w", m.Key, b.Revision, err)
			}
			parts = append(parts, p)
		}
		c.Rows = append(c.Rows, RowChange{Parts: parts, Value: m.Value, Delete: m.Delete})
	}
	return c, nil
}

// ScopesIn returns the scopes whose rows of space sp the mutations of b
// wrote, each once, in the order their first row appears. It is for a
// reader of the MVCC's own change feed, such as a follower of a
// replicated store, that wants to know which scopes a batch touched
// without asking each scope's feed. Every key of sp must be a scoped row
// key; one that is not is an error wrapping storage.ErrInvalid.
func ScopesIn(b storage.Change, sp storage.Space) ([]Scope, error) {
	var out []Scope
	seen := map[Scope]bool{}
	for _, m := range b.Mutations {
		if len(m.Key) == 0 || storage.Space(m.Key[0]) != sp {
			continue
		}
		t, rest, err := storage.ReadString(m.Key[1:])
		var o string
		if err == nil {
			o, _, err = storage.ReadString(rest)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: tenant: row key %q at revision %d: %v", storage.ErrInvalid, m.Key, b.Revision, err)
		}
		if sc := InOrg(t, o); !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out, nil
}
