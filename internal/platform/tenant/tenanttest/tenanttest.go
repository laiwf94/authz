// Package tenanttest checks tenant isolation from the rows themselves:
// Snapshot reads every row of a tenant.Store's MVCC at its head and files
// it under the scope its key names, so a test can call any API in one
// scope and then prove, with Changed, that no row of any other scope was
// written, and, with Leaks, that nothing it answered came from another
// scope's rows.
package tenanttest

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Owner is who a row belongs to: a scope's row in a space the store
// scopes, or, with Scoped false, a row of a space the store does not
// scope (the tenant registry, the tenancy markers), which belongs to no
// tenant.
type Owner struct {
	Space  storage.Space
	Scoped bool
	Scope  tenant.Scope
}

func (o Owner) String() string {
	if !o.Scoped {
		return o.Space.String() + " (unscoped)"
	}
	return o.Space.String() + " of " + o.Scope.String()
}

// Rows are the rows of a store at one revision: by owner, each row's
// value by its key.
type Rows map[Owner]map[string]string

// Snapshot reads every row of ts at the head. A key in a scoped space
// that does not start with a well-formed scope is an error: a row no
// scope owns could be read from any of them.
func Snapshot(ts *tenant.Store) (Rows, error) {
	m := ts.MVCC()
	r, err := m.Snapshot(m.Head())
	if err != nil {
		return nil, err
	}
	out := Rows{}
	var bad error
	err = r.Scan(storage.All, func(it storage.Item) bool {
		o, err := owner(ts, it.Key)
		if err != nil {
			bad = err
			return false
		}
		rows := out[o]
		if rows == nil {
			rows = map[string]string{}
			out[o] = rows
		}
		rows[string(it.Key)] = string(it.Value)
		return true
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// owner files key under its scope when its space is scoped.
func owner(ts *tenant.Store, key []byte) (Owner, error) {
	if len(key) == 0 {
		return Owner{}, fmt.Errorf("tenanttest: empty key")
	}
	sp := storage.Space(key[0])
	if !ts.Scopes(sp) {
		return Owner{Space: sp}, nil
	}
	tn, rest, err := storage.ReadString(key[1:])
	if err != nil {
		return Owner{}, fmt.Errorf("tenanttest: %s row %q names no tenant: %w", sp, key, err)
	}
	org, _, err := storage.ReadString(rest)
	if err != nil {
		return Owner{}, fmt.Errorf("tenanttest: %s row %q names no organization: %w", sp, key, err)
	}
	sc := tenant.Scope{Tenant: tn, Org: org}
	if err := sc.Validate(); err != nil {
		return Owner{}, fmt.Errorf("tenanttest: %s row %q: %w", sp, key, err)
	}
	return Owner{Space: sp, Scoped: true, Scope: sc}, nil
}

// Changed lists, in order, the owners whose rows differ between before
// and after, apart from those of the scopes in allowed. An unscoped
// owner is never allowed: a call in one scope has no business writing
// the registry every tenant shares.
func Changed(before, after Rows, allowed ...tenant.Scope) []Owner {
	var out []Owner
	seen := map[Owner]bool{}
	check := func(o Owner) {
		if seen[o] {
			return
		}
		seen[o] = true
		if o.Scoped && slices.Contains(allowed, o.Scope) {
			return
		}
		if !sameRows(before[o], after[o]) {
			out = append(out, o)
		}
	}
	for o := range before {
		check(o)
	}
	for o := range after {
		check(o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func sameRows(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Markers are strings that belong to one scope each, such as the IDs of
// the sessions, members or objects a test made there: text that may only
// ever be read in its own scope.
type Markers map[string]tenant.Scope

// Add files marker under sc. A marker already filed under another scope
// is a mistake in the test, which would make Leaks meaningless for it.
func (m Markers) Add(sc tenant.Scope, marker string) error {
	if marker == "" {
		return fmt.Errorf("tenanttest: empty marker for %s", sc)
	}
	if old, ok := m[marker]; ok && old != sc {
		return fmt.Errorf("tenanttest: marker %q is %s's and %s's", marker, old, sc)
	}
	m[marker] = sc
	return nil
}

// Leaks lists, in order, the markers of scopes other than those in
// allowed that occur in b, each as "marker (scope)".
func (m Markers) Leaks(b []byte, allowed ...tenant.Scope) []string {
	var out []string
	for mk, sc := range m {
		if slices.Contains(allowed, sc) {
			continue
		}
		if bytes.Contains(b, []byte(mk)) {
			out = append(out, mk+" ("+sc.String()+")")
		}
	}
	sort.Strings(out)
	return out
}

// Describe is a short account of what differs for o between before and
// after, for a failure message: the keys added, removed and changed.
func Describe(before, after Rows, o Owner) string {
	var added, removed, changed []string
	for k, v := range after[o] {
		if w, ok := before[o][k]; !ok {
			added = append(added, fmt.Sprintf("%q", k))
		} else if w != v {
			changed = append(changed, fmt.Sprintf("%q", k))
		}
	}
	for k := range before[o] {
		if _, ok := after[o][k]; !ok {
			removed = append(removed, fmt.Sprintf("%q", k))
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	var parts []string
	for _, p := range []struct {
		name string
		keys []string
	}{{"added", added}, {"removed", removed}, {"changed", changed}} {
		if len(p.keys) > 0 {
			parts = append(parts, p.name+" "+strings.Join(p.keys, ", "))
		}
	}
	if len(parts) == 0 {
		return o.String() + ": unchanged"
	}
	return o.String() + ": " + strings.Join(parts, "; ")
}
