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
	k, err := tx.rowKey(sp, parts)
	if err != nil {
		return nil, false, err
	}
	if p, ok := tx.pending[string(k)]; ok {
		if p.del {
			return nil, false, nil
		}
		return p.value, true, nil
	}
	it, ok, err := tx.r.Get(k)
	if err != nil {
		return nil, false, err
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
		return nil, false, nil
	}
	return it.Value, true, nil
}

// Scan calls fn, in key order, with the parts after prefix and the value
// of every row in space sp whose parts start with prefix, until fn returns
// false. The parts slice is reused between calls. A scan reads the
// transaction's revision and its own writes; unlike Get it is not checked
// again at commit, so a read-modify-write that must not lose a concurrent
// change reads the rows it depends on with Get.
func (tx *Tx) Scan(sp storage.Space, prefix []string, fn func(parts []string, value []byte) bool) error {
	if tx.done {
		return ErrFinished
	}
	if !tx.s.spaces[sp] {
		return fmt.Errorf("%w: space %s is not scoped by this store", ErrInvalid, sp)
	}
	base := append([]byte{byte(sp)}, tx.prefix...)
	start := bytes.Clone(base)
	for _, p := range prefix {
		start = storage.AppendString(start, p)
	}
	rg := storage.Prefix(start)

	// The transaction's own writes in the range, in key order, merged
	// into the snapshot's rows.
	var mine []string
	for k := range tx.pending {
		if rg.Contains([]byte(k)) {
			mine = append(mine, k)
		}
	}
	slices.Sort(mine)

	var parts []string
	var derr error
	stopped := false
	emit := func(key, value []byte) bool {
		if !bytes.HasPrefix(key, start) {
			derr = fmt.Errorf("%w: key %q outside the scanned scope", ErrInvalid, key)
			return false
		}
		parts = parts[:0]
		rest := key[len(base):]
		for len(rest) > 0 {
			var p string
			if p, rest, derr = storage.ReadString(rest); derr != nil {
				return false
			}
			parts = append(parts, p)
		}
		if !fn(parts[len(prefix):], value) {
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
			if !p.del && !emit([]byte(mine[i-1]), p.value) {
				return false
			}
		}
		if i < len(mine) && mine[i] == string(it.Key) {
			p := tx.pending[mine[i]]
			i++
			if p.del {
				return true
			}
			return emit(it.Key, p.value)
		}
		return emit(it.Key, it.Value)
	})
	if err != nil {
		return err
	}
	if derr != nil {
		return derr
	}
	for ; !stopped && i < len(mine); i++ {
		if p := tx.pending[mine[i]]; !p.del && !emit([]byte(mine[i]), p.value) {
			break
		}
	}
	return derr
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
	t, trev, err := readTenant(r, scope.Tenant)
	if err != nil {
		return nil, nil, err
	}
	if t.Disabled {
		return nil, nil, fmt.Errorf("%w: tenant %q", ErrDisabled, scope.Tenant)
	}
	conds := []storage.Condition{{Key: tenantKey(scope.Tenant), Kind: storage.ModRevisionIs, Revision: trev}}
	if scope.Org != "" {
		o, orev, err := readOrg(r, scope.Tenant, scope.Org)
		if err != nil {
			return nil, nil, err
		}
		if o.Disabled {
			return nil, nil, fmt.Errorf("%w: organization %q", ErrDisabled, scope)
		}
		conds = append(conds, storage.Condition{Key: orgKey(scope.Tenant, scope.Org), Kind: storage.ModRevisionIs, Revision: orev})
	}
	tx := &Tx{s: s, scope: scope, r: r, prefix: scopePrefix(scope), writable: writable}
	if writable {
		tx.pending = make(map[string]pendingWrite)
		tx.reads = make(map[string]storage.Revision)
	}
	return tx, conds, nil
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

// Update runs fn in a transaction on scope and commits its writes when it
// returns nil, together with checks that the scope is still enabled and
// that every row fn read with Get is unchanged. If another commit got in
// first, fn runs again on a new transaction, up to the store's retries; it
// must not have effects outside the Tx. Update returns the commit's
// revision, or the revision read when fn wrote nothing.
func (s *Store) Update(scope Scope, fn func(*Tx) error) (storage.Revision, error) {
	for attempt := 0; ; attempt++ {
		tx, conds, err := s.open(scope, true)
		if err != nil {
			return 0, err
		}
		err = fn(tx)
		tx.done = true
		if err != nil {
			return 0, err
		}
		if tx.b.Len() == 0 {
			return tx.r.Revision(), nil
		}
		for k, rev := range tx.reads {
			conds = append(conds, storage.Condition{Key: []byte(k), Kind: storage.ModRevisionIs, Revision: rev})
		}
		rev, err := s.m.Commit(&tx.b, conds...)
		if err == nil {
			return rev, nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return 0, err
		}
	}
}
