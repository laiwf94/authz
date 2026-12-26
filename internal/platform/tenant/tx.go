package tenant

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// ErrFinished is a call on a Tx after the function it was given to has
// returned.
var ErrFinished = errors.New("tenant: transaction is finished")

// Tx reads and writes the rows of one scope. Reads see one revision of the
// store, with the transaction's own writes applied; writes are committed
// together when the Update function returns nil. A Tx is not safe for
// concurrent use and is only valid inside the function it was given to.
type Tx struct {
	s        *Store
	scope    Scope
	r        storage.Reader
	prefix   []byte // tenant and organization, tuple encoded
	writable bool
	done     bool

	b       storage.Batch
	pending map[string]pendingWrite
	reads   map[string]storage.Revision
	key     []byte
}

type pendingWrite struct {
	value []byte
	del   bool
}

// Scope is the scope the transaction is bound to.
func (tx *Tx) Scope() Scope { return tx.scope }

// Revision is the revision the transaction reads.
func (tx *Tx) Revision() storage.Revision { return tx.r.Revision() }

// rowKey builds the key of a row of the scope into tx.key: the space, the
// scope prefix and parts. It needs at least one part.
func (tx *Tx) rowKey(sp storage.Space, parts []string) ([]byte, error) {
	if tx.done {
		return nil, ErrFinished
	}
	if !tx.s.spaces[sp] {
		return nil, fmt.Errorf("%w: space %s is not scoped by this store", ErrInvalid, sp)
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: a row key needs at least one part", ErrInvalid)
	}
	k := append(tx.key[:0], byte(sp))
	k = append(k, tx.prefix...)
	for _, p := range parts {
		k = storage.AppendString(k, p)
	}
	tx.key = k
	return k, storage.ValidateKey(k)
}

// Get returns the value of the row parts in space sp. In an Update, the
// row's revision is checked again when the transaction commits: if another
// commit changed it in between, the function runs again.
func (tx *Tx) Get(sp storage.Space, parts ...string) ([]byte, bool, error) {
	v, _, ok, err := tx.GetRevision(sp, parts...)
	return v, ok, err
}

// GetRevision is Get that also returns the revision that last wrote the
// row: zero for a row the transaction itself wrote.
func (tx *Tx) GetRevision(sp storage.Space, parts ...string) ([]byte, storage.Revision, bool, error) {
	k, err := tx.rowKey(sp, parts)
	if err != nil {
		return nil, 0, false, err
	}
	if p, ok := tx.pending[string(k)]; ok {
		if p.del {
			return nil, 0, false, nil
		}
		return p.value, 0, true, nil
	}
	it, ok, err := tx.r.Get(k)
	if err != nil {
		return nil, 0, false, err
	}
	if tx.writable {
		if _, seen := tx.reads[string(k)]; !seen {
			rev := storage.Revision(0)
			if ok {
				rev = it.ModRevision
			}
			tx.reads[string(k)] = rev
		}
	}
	if !ok {
		return nil, 0, false, nil
	}
	return it.Value, it.ModRevision, true, nil
}

// Scan calls fn, in key order, with the parts after prefix and the value
// of every row in space sp whose parts start with prefix, until fn returns
// false. The parts slice is reused between calls. A scan reads the
// transaction's revision and its own writes; unlike Get it is not checked
// again at commit, so a read-modify-write that must not lose a concurrent
// change reads the rows it depends on with Get.
func (tx *Tx) Scan(sp storage.Space, prefix []string, fn func(parts []string, value []byte) bool) error {
	return tx.ScanRevision(sp, prefix, func(parts []string, value []byte, _ storage.Revision) bool {
		return fn(parts, value)
	})
}

// ScanRevision is Scan that also passes the revision that last wrote each
// row: zero for a row the transaction itself wrote.
func (tx *Tx) ScanRevision(sp storage.Space, prefix []string, fn func(parts []string, value []byte, rev storage.Revision) bool) error {
	return tx.scan(sp, prefix, nil, fn)
}

// ScanAfter is Scan that starts after the rows whose next part, after
// prefix, is after or sorts before it: a page of a listing resumes at
// the first row past the last one the previous page returned, without
// reading the rows before it.
func (tx *Tx) ScanAfter(sp storage.Space, prefix []string, after string, fn func(parts []string, value []byte) bool) error {
	return tx.scan(sp, prefix, &after, func(parts []string, value []byte, _ storage.Revision) bool {
		return fn(parts, value)
	})
}

func (tx *Tx) scan(sp storage.Space, prefix []string, after *string, fn func(parts []string, value []byte, rev storage.Revision) bool) error {
	if tx.done {
		return ErrFinished
	}
	if !tx.s.spaces[sp] {
		return fmt.Errorf("%w: space %s is not scoped by this store", ErrInvalid, sp)
	}
	n := 1 + len(tx.prefix)
	for _, p := range prefix {
		n += len(p) + 2
	}
	start := append(append(make([]byte, 0, n+8), byte(sp)), tx.prefix...)
	for _, p := range prefix {
		start = storage.AppendString(start, p)
	}
	rg := storage.Prefix(start)
	if after != nil {
		// Every key whose next part is after, with or without more
		// parts, starts with start+after's encoding; the first key past
		// them all is that prefix's end.
		rg.Start = storage.PrefixEnd(storage.AppendString(bytes.Clone(start), *after))
	}

	// The transaction's own writes in the range, in key order, merged
	// into the snapshot's rows.
	var mine []string
	for k := range tx.pending {
		if rg.Contains([]byte(k)) {
			mine = append(mine, k)
		}
	}
	slices.Sort(mine)

	// Only the parts after prefix are decoded: the key's bytes up to them
	// are start's, which the range guarantees and emit checks.
	parts := make([]string, 0, 8)
	var derr error
	stopped := false
	emit := func(key, value []byte, rev storage.Revision) bool {
		if !bytes.HasPrefix(key, start) {
			derr = fmt.Errorf("%w: key %q outside the scanned scope", ErrInvalid, key)
			return false
		}
		parts = parts[:0]
		rest := key[len(start):]
		for len(rest) > 0 {
			var p string
			if p, rest, derr = storage.ReadString(rest); derr != nil {
				return false
			}
			parts = append(parts, p)
		}
		if !fn(parts, value, rev) {
			stopped = true
			return false
		}
		return true
	}
	i := 0
	err := tx.r.Scan(rg, func(it storage.Item) bool {
		for i < len(mine) && mine[i] < string(it.Key) {
			p := tx.pending[mine[i]]
			i++
			if !p.del && !emit([]byte(mine[i-1]), p.value, 0) {
				return false
			}
		}
		if i < len(mine) && mine[i] == string(it.Key) {
			p := tx.pending[mine[i]]
			i++
			if p.del {
				return true
			}
			return emit(it.Key, p.value, 0)
		}
		return emit(it.Key, it.Value, it.ModRevision)
	})
	if err != nil {
		return err
	}
	if derr != nil {
		return derr
	}
	for ; !stopped && i < len(mine); i++ {
		if p := tx.pending[mine[i]]; !p.del && !emit([]byte(mine[i]), p.value, 0) {
			break
		}
	}
	return derr
}

// Require makes the commit of an Update or Enqueue conditional on the
// row parts in space sp having been last written at revision rev (zero:
// not existing), judged after every commit numbered before it, in place of
// what a Get of the row read. It lets a caller that knows of commits not
// yet published, its own, condition on them. A read-only transaction
// fails with ErrReadOnly.
func (tx *Tx) Require(sp storage.Space, rev storage.Revision, parts ...string) error {
	if !tx.writable && !tx.done {
		return ErrReadOnly
	}
	k, err := tx.rowKey(sp, parts)
	if err != nil {
		return err
	}
	tx.reads[string(k)] = rev
	return nil
}

// Put sets the row parts in space sp to value.
func (tx *Tx) Put(sp storage.Space, value []byte, parts ...string) error {
	if !tx.writable && !tx.done {
		return ErrReadOnly
	}
	k, err := tx.rowKey(sp, parts)
	if err != nil {
		return err
	}
	if len(value) > storage.MaxValueSize {
		return fmt.Errorf("%w: value of %d bytes exceeds %d", ErrInvalid, len(value), storage.MaxValueSize)
	}
	v := append([]byte{}, value...)
	tx.pending[string(k)] = pendingWrite{value: v}
	tx.b.Put(k, v)
	return nil
}

// Delete removes the row parts in space sp. Deleting a row that does not
// exist is not an error.
func (tx *Tx) Delete(sp storage.Space, parts ...string) error {
	if !tx.writable && !tx.done {
		return ErrReadOnly
	}
	k, err := tx.rowKey(sp, parts)
	if err != nil {
		return err
	}
	tx.pending[string(k)] = pendingWrite{del: true}
	tx.b.Delete(k)
	return nil
}

// open starts a transaction on scope at the head. It checks that the
// tenant, and the organization when the scope has one, exist and are
// enabled at the revision read, and returns the conditions a commit needs
// for that to still hold.
func (s *Store) open(scope Scope, writable bool) (*Tx, []storage.Condition, error) {
	if err := scope.Validate(); err != nil {
		return nil, nil, err
	}
	r, err := s.head()
	if err != nil {
		return nil, nil, err
	}
	return s.openOn(r, scope, writable)
}

// openOn is open on reader r, which must be at the head.
func (s *Store) openOn(r storage.Reader, scope Scope, writable bool) (*Tx, []storage.Condition, error) {
	tk, ok, trev, orev, err := s.scopeState(r, scope)
	if err != nil {
		return nil, nil, err
	}
	tx := &Tx{s: s, scope: scope, r: r, prefix: scopePrefix(scope), writable: writable}
	if !writable {
		return tx, nil, nil
	}
	tx.pending = make(map[string]pendingWrite)
	tx.reads = make(map[string]storage.Revision)
	conds := []storage.Condition{{Key: tk, Kind: storage.ModRevisionIs, Revision: trev}}
	if ok != nil {
		conds = append(conds, storage.Condition{Key: ok, Kind: storage.ModRevisionIs, Revision: orev})
	}
	return tx, conds, nil
}

// scopeState checks that scope's tenant, and its organization if it has
// one, exist and are enabled at r, and returns their record keys (ok is
// nil for a whole tenant) and the revisions that wrote them.
func (s *Store) scopeState(r storage.Reader, scope Scope) (tk, ok []byte, trev, orev storage.Revision, err error) {
	tk = tenantKey(scope.Tenant)
	disabled, trev, err := s.recordState(r, tk, func() (bool, storage.Revision, error) {
		t, rev, err := readTenant(r, scope.Tenant)
		return t.Disabled, rev, err
	})
	if err != nil {
		return nil, nil, 0, 0, err
	}
	if disabled {
		return nil, nil, 0, 0, fmt.Errorf("%w: tenant %q", ErrDisabled, scope.Tenant)
	}
	if scope.Org != "" {
		ok = orgKey(scope.Tenant, scope.Org)
		disabled, orev, err = s.recordState(r, ok, func() (bool, storage.Revision, error) {
			o, rev, err := readOrg(r, scope.Tenant, scope.Org)
			return o.Disabled, rev, err
		})
		if err != nil {
			return nil, nil, 0, 0, err
		}
		if disabled {
			return nil, nil, 0, 0, fmt.Errorf("%w: organization %q", ErrDisabled, scope)
		}
	}
	return tk, ok, trev, orev, nil
}

// recordState is whether the tenant or organization record at key, read
// at r, is disabled, and the revision that wrote it. It decodes the
// record with read only when that revision differs from the one it last
// decoded for key: a revision of an MVCC names one value of a key, so a
// transaction opens with one point read of the record rather than a JSON
// decode.
func (s *Store) recordState(r storage.Reader, key []byte, read func() (bool, storage.Revision, error)) (bool, storage.Revision, error) {
	it, ok, err := r.Get(key)
	if err != nil {
		return false, 0, err
	}
	if ok {
		s.statesMu.RLock()
		st, hit := s.states[string(key)]
		s.statesMu.RUnlock()
		if hit && st.rev == it.ModRevision {
			return st.disabled, st.rev, nil
		}
	}
	disabled, rev, err := read()
	if err != nil {
		return false, 0, err
	}
	s.statesMu.Lock()
	s.states[string(key)] = recordState{rev: rev, disabled: disabled}
	s.statesMu.Unlock()
	return disabled, rev, nil
}

// recordState is what a transaction needs of a tenant or organization
// record: whether it is disabled, as of the revision that wrote it.
type recordState struct {
	rev      storage.Revision
	disabled bool
}

// View runs fn in a read-only transaction on scope.
func (s *Store) View(scope Scope, fn func(*Tx) error) error {
	tx, _, err := s.open(scope, false)
	if err != nil {
		return err
	}
	defer func() { tx.done = true }()
	return fn(tx)
}

// ViewAt runs fn in a read-only transaction on scope that reads revision
// rev, which must be from the MVCC's MinRevision to its head: the scope's
// rows as they were after rev. The scope must exist and be enabled now,
// at the head, whether or not it existed at rev; a scope that did not
// holds no rows there. A rev that is compacted or not yet committed is
// the MVCC's error, wrapping storage.ErrCompacted or
// storage.ErrFutureRevision.
func (s *Store) ViewAt(scope Scope, rev storage.Revision, fn func(*Tx) error) error {
	if err := scope.Validate(); err != nil {
		return err
	}
	head, err := s.head()
	if err != nil {
		return err
	}
	tx, _, err := s.openOn(head, scope, false)
	if err != nil {
		return err
	}
	if rev != head.Revision() {
		if tx.r, err = s.m.Snapshot(rev); err != nil {
			return err
		}
	}
	defer func() { tx.done = true }()
	return fn(tx)
}

// Update runs fn in a transaction on scope and commits its writes when it
// returns nil, together with checks that the scope is still enabled and
// that every row fn read with Get, or named with Require, is unchanged.
// If another commit got in first, fn runs again on a new transaction, up
// to the store's retries; it must not have effects outside the Tx. Update
// returns the commit's revision, or the revision read when fn wrote
// nothing.
func (s *Store) Update(scope Scope, fn func(*Tx) error) (storage.Revision, error) {
	rev, wait, err := s.Enqueue(scope, fn)
	if err != nil {
		return 0, err
	}
	if err := wait(); err != nil {
		return 0, err
	}
	return rev, nil
}

// Enqueue is Update in two halves, on an MVCC that is a
// storage.Pipeliner: it numbers the commit's revision and returns it with
// wait, which must be called exactly once and returns once the revision is
// published or failed. Conditions are judged after every commit numbered
// before it, published or not, so a caller that enqueues under a lock of
// its own can wait for the disk outside it. On any other MVCC the commit
// is made at once and wait returns nil. When fn writes nothing, the
// revision is the one read and wait returns nil.
func (s *Store) Enqueue(scope Scope, fn func(*Tx) error) (storage.Revision, func() error, error) {
	p, pipelined := s.m.(storage.Pipeliner)
	for attempt := 0; ; attempt++ {
		tx, conds, err := s.open(scope, true)
		if err != nil {
			return 0, nil, err
		}
		err = fn(tx)
		tx.done = true
		if err != nil {
			return 0, nil, err
		}
		if tx.b.Len() == 0 {
			return tx.r.Revision(), noWait, nil
		}
		for k, rev := range tx.reads {
			conds = append(conds, storage.Condition{Key: []byte(k), Kind: storage.ModRevisionIs, Revision: rev})
		}
		var rev storage.Revision
		wait := noWait
		if pipelined {
			rev, wait, err = p.Enqueue(&tx.b, conds...)
		} else {
			rev, err = s.m.Commit(&tx.b, conds...)
		}
		if err == nil {
			return rev, wait, nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return 0, nil, err
		}
	}
}

func noWait() error { return nil }
