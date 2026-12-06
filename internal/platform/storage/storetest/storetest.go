// Package storetest is the conformance suite for storage.MVCC and
// storage.KV: every store implementation runs it, so the memory store and
// the disk store answer every read the same way. A store's own tests call
// Run (or RunKV) with a function that opens it.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Factory opens the store under test.
type Factory struct {
	// Open opens the store kept in dir; dir is empty the first time. The
	// suite closes what it opens.
	Open func(t testing.TB, dir string) storage.MVCC
	// Durable says that closing a store and opening dir again gives back
	// its committed state, minimum revision and change history.
	Durable bool
}

// Run runs the MVCC conformance suite.
func Run(t *testing.T, f Factory) {
	tests := []struct {
		name string
		fn   func(*testing.T, Factory)
	}{
		{"Empty", testEmpty},
		{"PutGetDelete", testPutGetDelete},
		{"BatchLastWins", testBatchLastWins},
		{"Invalid", testInvalid},
		{"CallerBuffers", testCallerBuffers},
		{"ScanOrderAndRanges", testScan},
		{"ScanCallbackCommits", testScanCallbackCommits},
		{"Snapshots", testSnapshots},
		{"Conditions", testConditions},
		{"Changes", testChanges},
		{"Compact", testCompact},
		{"Wait", testWait},
		{"Closed", testClosed},
		{"Concurrent", testConcurrent},
		{"Model", testModel},
	}
	if f.Durable {
		tests = append(tests, struct {
			name string
			fn   func(*testing.T, Factory)
		}{"Reopen", testReopen})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, f) })
	}
}

func open(t *testing.T, f Factory) (storage.MVCC, string) {
	t.Helper()
	dir := t.TempDir()
	s := f.Open(t, dir)
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func k(s string) []byte { return []byte(s) }

func commit(t testing.TB, s storage.MVCC, b *storage.Batch, conds ...storage.Condition) storage.Revision {
	t.Helper()
	rev, err := s.Commit(b, conds...)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return rev
}

func put(t testing.TB, s storage.MVCC, kv ...string) storage.Revision {
	t.Helper()
	var b storage.Batch
	for i := 0; i < len(kv); i += 2 {
		b.Put(k(kv[i]), k(kv[i+1]))
	}
	return commit(t, s, &b)
}

func del(t testing.TB, s storage.MVCC, keys ...string) storage.Revision {
	t.Helper()
	var b storage.Batch
	for _, key := range keys {
		b.Delete(k(key))
	}
	return commit(t, s, &b)
}

func snap(t testing.TB, s storage.MVCC, rev storage.Revision) storage.Reader {
	t.Helper()
	r, err := s.Snapshot(rev)
	if err != nil {
		t.Fatalf("Snapshot(%d): %v", rev, err)
	}
	if r.Revision() != rev {
		t.Fatalf("Snapshot(%d).Revision() = %d", rev, r.Revision())
	}
	return r
}

// get returns key's value at rev, or "<none>".
func get(t testing.TB, s storage.MVCC, rev storage.Revision, key string) string {
	t.Helper()
	it, ok, err := snap(t, s, rev).Get(k(key))
	if err != nil {
		t.Fatalf("Get(%q) at %d: %v", key, rev, err)
	}
	if !ok {
		return "<none>"
	}
	if string(it.Key) != key {
		t.Fatalf("Get(%q) returned key %q", key, it.Key)
	}
	return string(it.Value)
}

// dump renders every item at rev as "key=value@rev" lines.
func dump(t testing.TB, r storage.Reader, rg storage.Range) []string {
	t.Helper()
	var out []string
	if err := r.Scan(rg, func(it storage.Item) bool {
		out = append(out, fmt.Sprintf("%q=%q@%d", it.Key, it.Value, it.ModRevision))
		return true
	}); err != nil {
		t.Fatalf("Scan(%q, %q): %v", rg.Start, rg.End, err)
	}
	return out
}

func testEmpty(t *testing.T, f Factory) {
	s, _ := open(t, f)
	if s.Head() != 0 || s.MinRevision() != 0 {
		t.Fatalf("empty store at head %d, min %d", s.Head(), s.MinRevision())
	}
	r := snap(t, s, 0)
	if got := get(t, s, 0, "a"); got != "<none>" {
		t.Fatalf("Get on empty store = %s", got)
	}
	if got := dump(t, r, storage.All); len(got) != 0 {
		t.Fatalf("Scan on empty store = %v", got)
	}
	if _, err := s.Snapshot(1); !errors.Is(err, storage.ErrFutureRevision) {
		t.Fatalf("Snapshot(1) on empty store: %v, want ErrFutureRevision", err)
	}
	if ch, err := s.Changes(0, 10); err != nil || len(ch) != 0 {
		t.Fatalf("Changes(0) on empty store = %v, %v", ch, err)
	}
}

func testPutGetDelete(t *testing.T, f Factory) {
	s, _ := open(t, f)
	r1 := put(t, s, "a", "1", "b", "")
	if r1 != 1 || s.Head() != 1 {
		t.Fatalf("first commit at %d, head %d", r1, s.Head())
	}
	r2 := put(t, s, "a", "2")
	r3 := del(t, s, "b", "never-written")
	if r2 != 2 || r3 != 3 {
		t.Fatalf("revisions %d, %d, want 2, 3", r2, r3)
	}
	for _, c := range []struct {
		rev       storage.Revision
		key, want string
	}{
		{1, "a", "1"}, {1, "b", ""}, {2, "a", "2"}, {2, "b", ""},
		{3, "a", "2"}, {3, "b", "<none>"}, {3, "never-written", "<none>"}, {0, "a", "<none>"},
	} {
		if got := get(t, s, c.rev, c.key); got != c.want {
			t.Errorf("Get(%q) at %d = %q, want %q", c.key, c.rev, got, c.want)
		}
	}
	it, ok, err := snap(t, s, 3).Get(k("a"))
	if err != nil || !ok || it.ModRevision != 2 {
		t.Fatalf("Get(a) at 3 = %+v, %v, %v; want ModRevision 2", it, ok, err)
	}
	// A key deleted and written again starts a new life.
	r4 := put(t, s, "b", "again")
	if got := dump(t, snap(t, s, r4), storage.All); !slices.Equal(got, []string{`"a"="2"@2`, `"b"="again"@4`}) {
		t.Fatalf("after rewrite: %v", got)
	}
}

func testBatchLastWins(t *testing.T, f Factory) {
	s, _ := open(t, f)
	var b storage.Batch
	b.Put(k("x"), k("1")).Put(k("y"), k("1")).Delete(k("x")).Put(k("y"), k("2")).Put(k("z"), k("1")).Delete(k("z")).Put(k("z"), k("3"))
	if b.Len() != 7 {
		t.Fatalf("Len = %d", b.Len())
	}
	rev := commit(t, s, &b)
	if got := dump(t, snap(t, s, rev), storage.All); !slices.Equal(got, []string{`"y"="2"@1`, `"z"="3"@1`}) {
		t.Fatalf("batch result: %v", got)
	}
	b.Reset()
	if b.Len() != 0 {
		t.Fatalf("Len after Reset = %d", b.Len())
	}
}

func testInvalid(t *testing.T, f Factory) {
	s, _ := open(t, f)
	put(t, s, "a", "1")
	cases := map[string]*storage.Batch{
		"empty batch":  {},
		"empty key":    new(storage.Batch).Put(nil, k("v")),
		"empty delete": new(storage.Batch).Delete([]byte{}),
		"long key":     new(storage.Batch).Put(make([]byte, storage.MaxKeySize+1), nil),
		"long value":   new(storage.Batch).Put(k("a"), make([]byte, storage.MaxValueSize+1)),
		"one bad key":  new(storage.Batch).Put(k("b"), k("1")).Put(nil, nil),
	}
	for name, b := range cases {
		if _, err := s.Commit(b); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("%s: Commit = %v, want ErrInvalid", name, err)
		}
	}
	for name, c := range map[string]storage.Condition{
		"no key":   {Kind: storage.MustExist},
		"no kind":  {Key: k("a")},
		"bad kind": {Key: k("a"), Kind: 99},
	} {
		if _, err := s.Commit(new(storage.Batch).Put(k("b"), nil), c); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("condition %s: Commit = %v, want ErrInvalid", name, err)
		}
	}
	if s.Head() != 1 {
		t.Fatalf("invalid commits moved head to %d", s.Head())
	}
	// A key at the limit is fine.
	put(t, s, string(bytes.Repeat([]byte{0xff}, storage.MaxKeySize)), "max")
	r := snap(t, s, s.Head())
	if _, _, err := r.Get(nil); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("Get(nil) = %v, want ErrInvalid", err)
	}
	if err := r.Scan(storage.Range{Start: k("b"), End: k("a")}, func(storage.Item) bool { return true }); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("Scan of a reversed range = %v, want ErrInvalid", err)
	}
	if _, err := s.Changes(0, 0); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("Changes with limit 0 = %v, want ErrInvalid", err)
	}
	if err := s.Compact(s.Head() + 1); !errors.Is(err, storage.ErrFutureRevision) {
		t.Errorf("Compact past head = %v, want ErrFutureRevision", err)
	}
}

func testCallerBuffers(t *testing.T, f Factory) {
	s, _ := open(t, f)
	key, val := k("key"), k("value")
	var b storage.Batch
	b.Put(key, val)
	key[0], val[0] = 'X', 'X'
	commit(t, s, &b)
	if got := get(t, s, 1, "key"); got != "value" {
		t.Fatalf("store kept the caller's buffer: %q", got)
	}
	// Reads stay valid after the key is overwritten.
	it, _, _ := snap(t, s, 1).Get(k("key"))
	put(t, s, "key", "other")
	if string(it.Value) != "value" {
		t.Fatalf("an earlier read changed to %q", it.Value)
	}
}

// keyset is keys chosen to catch ordering mistakes: shared prefixes,
// embedded and trailing zero bytes, 0xff bytes and a key at the size limit.
func keyset() []string {
	ks := []string{"a", "a\x00", "a\x00\x00", "a\x01", "aa", "ab", "b", "\x00", "\x00\x00", "\x01",
		"\xff", "\xff\xff", "\xff\x00", "m", "ma", "mz", "m\xff", "z"}
	ks = append(ks, string(bytes.Repeat([]byte{'q'}, storage.MaxKeySize)))
	for i := 0; i < 600; i++ { // more than one internal scan chunk
		ks = append(ks, fmt.Sprintf("n/%04d", i))
	}
	return ks
}

func testScan(t *testing.T, f Factory) {
	s, _ := open(t, f)
	ks := keyset()
	var b storage.Batch
	for i, key := range ks {
		b.Put(k(key), k(fmt.Sprint(i)))
	}
	rev := commit(t, s, &b)
	sorted := slices.Clone(ks)
	sort.Strings(sorted)
	r := snap(t, s, rev)

	ranges := []storage.Range{
		storage.All,
		{Start: k("a")},
		{End: k("m")},
		{Start: k("a"), End: k("b")},
		{Start: k("a\x00"), End: k("a\x01")},
		{Start: k("n/0100"), End: k("n/0500")},
		{Start: k("b"), End: k("b")},
		{Start: k("zz")},
		{Start: k("\xff")},
		storage.Prefix(k("a")),
		storage.Prefix(k("m")),
		storage.Prefix(k("\xff")),
		storage.Prefix(k("n/")),
		storage.Prefix(nil),
	}
	for _, rg := range ranges {
		var want []string
		for _, key := range sorted {
			if rg.Contains(k(key)) {
				want = append(want, key)
			}
		}
		var got []string
		if err := r.Scan(rg, func(it storage.Item) bool {
			got = append(got, string(it.Key))
			if it.ModRevision != rev {
				t.Errorf("item %q has ModRevision %d", it.Key, it.ModRevision)
			}
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("Scan(%q, %q): got %d keys, want %d\ngot  %q\nwant %q", rg.Start, rg.End, len(got), len(want), head(got), head(want))
		}
	}

	// Stopping early, at every point of a scan that spans chunks.
	for _, stop := range []int{1, 2, 255, 256, 257, 300, len(sorted)} {
		n := 0
		if err := r.Scan(storage.All, func(storage.Item) bool { n++; return n < stop }); err != nil {
			t.Fatal(err)
		}
		if n != stop {
			t.Errorf("scan stopped after %d items, want %d", n, stop)
		}
	}

	// Deleted keys are skipped, including long runs of them.
	b.Reset()
	for i := 0; i < 550; i++ {
		b.Delete(k(fmt.Sprintf("n/%04d", i)))
	}
	rev = commit(t, s, &b)
	got := dump(t, snap(t, s, rev), storage.Prefix(k("n/")))
	if len(got) != 50 || got[0] != fmt.Sprintf("%q=%q@1", "n/0550", fmt.Sprint(19+550)) {
		t.Fatalf("after deleting 550 keys: %d left, first %q", len(got), head(got))
	}
}

func head(s []string) []string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func testScanCallbackCommits(t *testing.T, f Factory) {
	s, _ := open(t, f)
	var b storage.Batch
	for i := 0; i < 1000; i++ {
		b.Put(k(fmt.Sprintf("k%04d", i)), k("old"))
	}
	rev := commit(t, s, &b)
	r := snap(t, s, rev)
	n := 0
	// The callback writes to the store it is scanning; the scan still sees
	// its own revision.
	if err := r.Scan(storage.All, func(it storage.Item) bool {
		if string(it.Value) != "old" {
			t.Fatalf("scan at %d saw %q=%q", rev, it.Key, it.Value)
		}
		var w storage.Batch
		w.Put(it.Key, k("new")).Put(k("k9999-"+string(it.Key)), k("new"))
		commit(t, s, &w)
		n++
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if n != 1000 {
		t.Fatalf("scan saw %d items, want 1000", n)
	}
}

func testSnapshots(t *testing.T, f Factory) {
	s, _ := open(t, f)
	var revs []storage.Revision
	for i := 0; i < 20; i++ {
		var b storage.Batch
		b.Put(k(fmt.Sprintf("k%02d", i)), k(fmt.Sprint(i)))
		b.Put(k("counter"), k(fmt.Sprint(i)))
		if i%3 == 0 && i > 0 {
			b.Delete(k(fmt.Sprintf("k%02d", i-1)))
		}
		revs = append(revs, commit(t, s, &b))
	}
	readers := make([]storage.Reader, len(revs))
	for i, rev := range revs {
		readers[i] = snap(t, s, rev)
	}
	put(t, s, "counter", "later", "k00", "later")
	for i, r := range readers {
		if got := get(t, s, r.Revision(), "counter"); got != fmt.Sprint(i) {
			t.Errorf("counter at %d = %q", r.Revision(), got)
		}
		n := 0
		r.Scan(storage.Prefix(k("k")), func(it storage.Item) bool { n++; return true })
		want := i + 1 - i/3
		if n != want {
			t.Errorf("%d keys at revision %d, want %d", n, r.Revision(), want)
		}
	}
}

func testConditions(t *testing.T, f Factory) {
	s, _ := open(t, f)
	put(t, s, "a", "1") // 1
	put(t, s, "b", "1") // 2
	del(t, s, "b")      // 3
	put(t, s, "a", "2") // 4
	cond := func(key string, kind storage.ConditionKind, rev storage.Revision) storage.Condition {
		return storage.Condition{Key: k(key), Kind: kind, Revision: rev}
	}
	for _, c := range []struct {
		cond storage.Condition
		ok   bool
	}{
		{cond("a", storage.MustExist, 0), true},
		{cond("b", storage.MustExist, 0), false},
		{cond("c", storage.MustExist, 0), false},
		{cond("a", storage.MustNotExist, 0), false},
		{cond("b", storage.MustNotExist, 0), true},
		{cond("c", storage.MustNotExist, 0), true},
		{cond("a", storage.ModRevisionIs, 4), true},
		{cond("a", storage.ModRevisionIs, 1), false},
		{cond("a", storage.ModRevisionIs, 0), false},
		{cond("b", storage.ModRevisionIs, 0), true},
		{cond("b", storage.ModRevisionIs, 2), false},
		{cond("c", storage.ModRevisionIs, 0), true},
	} {
		head := s.Head()
		var b storage.Batch
		b.Put(k("written"), k(fmt.Sprint(head)))
		_, err := s.Commit(&b, c.cond, cond("a", storage.MustExist, 0))
		if c.ok != (err == nil) {
			t.Errorf("%s %q %d: Commit = %v, want ok %v", c.cond.Kind, c.cond.Key, c.cond.Revision, err, c.ok)
		}
		if err != nil && !errors.Is(err, storage.ErrConflict) {
			t.Errorf("failed condition returned %v, want ErrConflict", err)
		}
		if !c.ok && (s.Head() != head || get(t, s, s.Head(), "written") == fmt.Sprint(head)) {
			t.Errorf("a failed condition wrote")
		}
	}
	// Compare and swap: two writers read the same revision, one wins.
	it, _, _ := snap(t, s, s.Head()).Get(k("a"))
	guard := cond("a", storage.ModRevisionIs, it.ModRevision)
	if _, err := s.Commit(new(storage.Batch).Put(k("a"), k("first")), guard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(new(storage.Batch).Put(k("a"), k("second")), guard); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("second compare and swap: %v, want ErrConflict", err)
	}
	if got := get(t, s, s.Head(), "a"); got != "first" {
		t.Fatalf("a = %q", got)
	}
	// A condition on a key the same batch writes sees the head before it.
	if _, err := s.Commit(new(storage.Batch).Put(k("new"), k("1")), cond("new", storage.MustNotExist, 0)); err != nil {
		t.Fatal(err)
	}
}

func testChanges(t *testing.T, f Factory) {
	s, _ := open(t, f)
	var b storage.Batch
	b.Put(k("b"), k("1")).Put(k("a"), k("1")).Delete(k("a")).Delete(k("c"))
	commit(t, s, &b)
	put(t, s, "a", "2")
	del(t, s, "b")
	render := func(chs []storage.Change) []string {
		var out []string
		for _, ch := range chs {
			for _, m := range ch.Mutations {
				if m.Delete {
					out = append(out, fmt.Sprintf("%d del %s", ch.Revision, m.Key))
				} else {
					out = append(out, fmt.Sprintf("%d put %s=%s", ch.Revision, m.Key, m.Value))
				}
			}
		}
		return out
	}
	all := []string{"1 del a", "1 put b=1", "1 del c", "2 put a=2", "3 del b"}
	for _, c := range []struct {
		after storage.Revision
		limit int
		want  []string
	}{
		{0, 100, all}, {0, 1, all[:3]}, {0, 2, all[:4]}, {1, 100, all[3:]}, {2, 1, all[4:]}, {3, 100, nil},
	} {
		chs, err := s.Changes(c.after, c.limit)
		if err != nil {
			t.Fatal(err)
		}
		if got := render(chs); !slices.Equal(got, c.want) {
			t.Errorf("Changes(%d, %d) = %q, want %q", c.after, c.limit, got, c.want)
		}
	}
	if _, err := s.Changes(4, 1); !errors.Is(err, storage.ErrFutureRevision) {
		t.Errorf("Changes past head = %v, want ErrFutureRevision", err)
	}
}

func testCompact(t *testing.T, f Factory) {
	s, _ := open(t, f)
	put(t, s, "a", "1", "b", "1", "c", "1") // 1
	put(t, s, "a", "2")                     // 2
	del(t, s, "b")                          // 3
	put(t, s, "a", "3", "d", "1")           // 4
	del(t, s, "d")                          // 5
	old := snap(t, s, 2)
	at3 := snap(t, s, 3)
	before := [][]string{nil}
	for rev := storage.Revision(1); rev <= 5; rev++ {
		before = append(before, dump(t, snap(t, s, rev), storage.All))
	}
	if err := s.Compact(3); err != nil {
		t.Fatal(err)
	}
	if s.MinRevision() != 3 || s.Head() != 5 {
		t.Fatalf("after Compact(3): min %d, head %d", s.MinRevision(), s.Head())
	}
	for rev := storage.Revision(0); rev < 3; rev++ {
		if _, err := s.Snapshot(rev); !errors.Is(err, storage.ErrCompacted) {
			t.Errorf("Snapshot(%d) after Compact(3) = %v, want ErrCompacted", rev, err)
		}
	}
	if _, _, err := old.Get(k("a")); !errors.Is(err, storage.ErrCompacted) {
		t.Errorf("Get on a reader compacted under it = %v, want ErrCompacted", err)
	}
	if err := old.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, storage.ErrCompacted) {
		t.Errorf("Scan on a reader compacted under it = %v, want ErrCompacted", err)
	}
	for rev := storage.Revision(3); rev <= 5; rev++ {
		if got := dump(t, snap(t, s, rev), storage.All); !slices.Equal(got, before[rev]) {
			t.Errorf("revision %d after compaction: %q, want %q", rev, got, before[rev])
		}
	}
	if got := dump(t, at3, storage.All); !slices.Equal(got, before[3]) {
		t.Errorf("a reader at the new minimum changed: %q", got)
	}
	if _, err := s.Changes(2, 10); !errors.Is(err, storage.ErrCompacted) {
		t.Errorf("Changes(2) after Compact(3) = %v, want ErrCompacted", err)
	}
	if chs, err := s.Changes(3, 10); err != nil || len(chs) != 2 || chs[0].Revision != 4 {
		t.Errorf("Changes(3) after Compact(3) = %+v, %v", chs, err)
	}
	// Going backwards changes nothing; compacting to the head keeps the head.
	if err := s.Compact(1); err != nil || s.MinRevision() != 3 {
		t.Errorf("Compact(1) = %v, min %d", err, s.MinRevision())
	}
	if err := s.Compact(5); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, snap(t, s, 5), storage.All); !slices.Equal(got, before[5]) {
		t.Errorf("head after Compact(head): %q, want %q", got, before[5])
	}
	if chs, err := s.Changes(5, 10); err != nil || len(chs) != 0 {
		t.Errorf("Changes(head) = %v, %v", chs, err)
	}
	// Writes go on from the head, and deleted keys can come back.
	put(t, s, "b", "again", "d", "again")
	if got := dump(t, snap(t, s, 6), storage.All); len(got) != 4 {
		t.Errorf("after writing past a compaction: %q", got)
	}
}

func testWait(t *testing.T, f Factory) {
	s, _ := open(t, f)
	put(t, s, "a", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Wait(ctx, 0); err != nil {
		t.Fatalf("Wait for a committed revision: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait(ctx, 1) }()
	select {
	case err := <-done:
		t.Fatalf("Wait returned before a commit: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	put(t, s, "a", "2")
	if err := <-done; err != nil {
		t.Fatalf("Wait: %v", err)
	}
	short, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	if err := s.Wait(short, s.Head()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait past its context = %v", err)
	}
	// Close wakes waiters.
	go func() { done <- s.Wait(ctx, s.Head()) }()
	time.Sleep(10 * time.Millisecond)
	s.Close()
	if err := <-done; !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("Wait across Close = %v, want ErrClosed", err)
	}
}

func testClosed(t *testing.T, f Factory) {
	s := f.Open(t, t.TempDir())
	put(t, s, "a", "1")
	r := snap(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(new(storage.Batch).Put(k("a"), nil)); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Commit after Close = %v", err)
	}
	if _, err := s.Snapshot(1); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Snapshot after Close = %v", err)
	}
	if _, _, err := r.Get(k("a")); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Get after Close = %v", err)
	}
	if err := r.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Scan after Close = %v", err)
	}
	if _, err := s.Changes(0, 1); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Changes after Close = %v", err)
	}
	if err := s.Compact(1); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Compact after Close = %v", err)
	}
	if err := s.Wait(context.Background(), 5); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Wait after Close = %v", err)
	}
	if err := s.Close(); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
}

// testConcurrent has writers move value between account keys in
// conditional transfers while readers check that every snapshot's total is
// unchanged and a compactor trims history. The race detector watches.
func testConcurrent(t *testing.T, f Factory) {
	s, _ := open(t, f)
	const accounts, writers, readers, transfers = 8, 4, 4, 150
	var b storage.Batch
	for i := 0; i < accounts; i++ {
		b.Put(k(fmt.Sprintf("acct/%d", i)), k("100"))
	}
	commit(t, s, &b)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, writers+readers+1)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed))
			for done := 0; done < transfers; {
				from, to := rng.Intn(accounts), rng.Intn(accounts)
				if from == to {
					continue
				}
				r, err := s.Snapshot(s.Head())
				if errors.Is(err, storage.ErrCompacted) {
					continue
				}
				if err != nil {
					errs <- err
					return
				}
				fi, _, err1 := r.Get(k(fmt.Sprintf("acct/%d", from)))
				ti, _, err2 := r.Get(k(fmt.Sprintf("acct/%d", to)))
				if errors.Is(err1, storage.ErrCompacted) || errors.Is(err2, storage.ErrCompacted) {
					continue
				}
				if err := errors.Join(err1, err2); err != nil {
					errs <- err
					return
				}
				var fv, tv int
				fmt.Sscan(string(fi.Value), &fv)
				fmt.Sscan(string(ti.Value), &tv)
				var tx storage.Batch
				tx.Put(fi.Key, k(fmt.Sprint(fv-1))).Put(ti.Key, k(fmt.Sprint(tv+1)))
				_, err = s.Commit(&tx,
					storage.Condition{Key: fi.Key, Kind: storage.ModRevisionIs, Revision: fi.ModRevision},
					storage.Condition{Key: ti.Key, Kind: storage.ModRevisionIs, Revision: ti.ModRevision})
				if errors.Is(err, storage.ErrConflict) {
					continue
				}
				if err != nil {
					errs <- err
					return
				}
				done++
			}
		}(int64(w))
	}
	var rwg sync.WaitGroup
	for i := 0; i < readers; i++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rev := s.Head()
				r, err := s.Snapshot(rev)
				if errors.Is(err, storage.ErrCompacted) {
					continue
				}
				if err != nil {
					errs <- err
					return
				}
				total, n := 0, 0
				err = r.Scan(storage.Prefix(k("acct/")), func(it storage.Item) bool {
					var v int
					fmt.Sscan(string(it.Value), &v)
					total += v
					n++
					return true
				})
				if errors.Is(err, storage.ErrCompacted) {
					continue
				}
				if err != nil {
					errs <- err
					return
				}
				if total != accounts*100 || n != accounts {
					errs <- fmt.Errorf("revision %d: %d accounts holding %d", rev, n, total)
					return
				}
			}
		}()
	}
	rwg.Add(1)
	go func() {
		defer rwg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			if h := s.Head(); h > 5 {
				if err := s.Compact(h - 5); err != nil {
					errs <- err
					return
				}
			}
		}
	}()
	wg.Wait()
	close(stop)
	rwg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := s.Head(); got != 1+writers*transfers {
		t.Fatalf("head %d after %d transfers", got, writers*transfers)
	}
}

// model is the suite's reference store: the full map at every revision.
type model struct {
	revs []map[string]storage.Item
}

func (m *model) head() map[string]storage.Item { return m.revs[len(m.revs)-1] }

// testModel runs random batches, conditions and compactions against the
// store and the model and compares every readable revision after each.
func testModel(t *testing.T, f Factory) {
	s, _ := open(t, f)
	rng := rand.New(rand.NewSource(7))
	m := &model{revs: []map[string]storage.Item{{}}}
	minRev := storage.Revision(0)
	keys := make([]string, 40)
	for i := range keys {
		keys[i] = string([]byte{byte('a' + i%5), byte(i / 5), 'k'})[:1+i%3]
		keys[i] += fmt.Sprint(i)
	}
	for step := 0; step < 300; step++ {
		if rng.Intn(20) == 0 && s.Head() > minRev {
			to := minRev + storage.Revision(rng.Intn(int(s.Head()-minRev)+1))
			if err := s.Compact(to); err != nil {
				t.Fatal(err)
			}
			minRev = max(minRev, to)
			continue
		}
		var b storage.Batch
		next := make(map[string]storage.Item, len(m.head()))
		for key, it := range m.head() {
			next[key] = it
		}
		rev := storage.Revision(len(m.revs))
		for n := 1 + rng.Intn(6); n > 0; n-- {
			key := keys[rng.Intn(len(keys))]
			if rng.Intn(3) == 0 {
				b.Delete(k(key))
				delete(next, key)
			} else {
				v := fmt.Sprintf("v%d", rng.Intn(1000))
				b.Put(k(key), k(v))
				next[key] = storage.Item{Key: k(key), Value: k(v), ModRevision: rev}
			}
		}
		var conds []storage.Condition
		want := true
		if rng.Intn(4) == 0 {
			key := keys[rng.Intn(len(keys))]
			it, ok := m.head()[key]
			c := storage.Condition{Key: k(key), Kind: storage.ConditionKind(1 + rng.Intn(3))}
			if c.Kind == storage.ModRevisionIs {
				c.Revision = it.ModRevision
				if rng.Intn(3) == 0 {
					c.Revision++
				}
			}
			conds = append(conds, c)
			want = c.Holds(it, ok)
		}
		got, err := s.Commit(&b, conds...)
		if want != (err == nil) {
			t.Fatalf("step %d: Commit = %v, want ok %v", step, err, want)
		}
		if err != nil {
			continue
		}
		if got != rev {
			t.Fatalf("step %d: committed at %d, want %d", step, got, rev)
		}
		m.revs = append(m.revs, next)
		for r := minRev; r <= s.Head(); r++ {
			compareModel(t, s, m, r)
		}
	}
}

func compareModel(t *testing.T, s storage.MVCC, m *model, rev storage.Revision) {
	t.Helper()
	state := m.revs[rev]
	keys := make([]string, 0, len(state))
	for key := range state {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var want []string
	for _, key := range keys {
		it := state[key]
		want = append(want, fmt.Sprintf("%q=%q@%d", key, it.Value, it.ModRevision))
	}
	r := snap(t, s, rev)
	got := dump(t, r, storage.All)
	if !slices.Equal(got, want) {
		t.Fatalf("revision %d:\ngot  %q\nwant %q", rev, got, want)
	}
	for key, it := range state {
		g, ok, err := r.Get(k(key))
		if err != nil || !ok || !bytes.Equal(g.Value, it.Value) || g.ModRevision != it.ModRevision {
			t.Fatalf("Get(%q) at %d = %+v %v %v, want %+v", key, rev, g, ok, err, it)
		}
	}
}

// RunReopen runs only the suite's reopen test, for a store whose Close
// keeps it open, where the closed-store tests cannot apply.
func RunReopen(t *testing.T, f Factory) { testReopen(t, f) }

func testReopen(t *testing.T, f Factory) {
	dir := t.TempDir()
	s := f.Open(t, dir)
	put(t, s, "a", "1", "b", "1")
	put(t, s, "a", "2")
	del(t, s, "b")
	put(t, s, "c", "1")
	if err := s.Compact(2); err != nil {
		t.Fatal(err)
	}
	var want [][]string
	for rev := storage.Revision(2); rev <= 4; rev++ {
		want = append(want, dump(t, snap(t, s, rev), storage.All))
	}
	wantCh, _ := s.Changes(2, 10)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.Open(t, dir)
	defer s.Close()
	if s.Head() != 4 || s.MinRevision() != 2 {
		t.Fatalf("reopened at head %d, min %d; want 4, 2", s.Head(), s.MinRevision())
	}
	for i, rev := 0, storage.Revision(2); rev <= 4; i, rev = i+1, rev+1 {
		if got := dump(t, snap(t, s, rev), storage.All); !slices.Equal(got, want[i]) {
			t.Errorf("revision %d after reopen: %q, want %q", rev, got, want[i])
		}
	}
	gotCh, err := s.Changes(2, 10)
	if err != nil || fmt.Sprint(gotCh) != fmt.Sprint(wantCh) {
		t.Errorf("changes after reopen = %v, %v; want %v", gotCh, err, wantCh)
	}
	if rev := put(t, s, "d", "1"); rev != 5 {
		t.Errorf("first commit after reopen at %d, want 5", rev)
	}
}

// RunKV runs the KV conformance suite against a single-version store.
func RunKV(t *testing.T, openKV func(t testing.TB, dir string) storage.KV) {
	o := func(t *testing.T) storage.KV {
		s := openKV(t, t.TempDir())
		t.Cleanup(func() { s.Close() })
		return s
	}
	dump := func(t *testing.T, s storage.KV, rg storage.Range) []string {
		t.Helper()
		var out []string
		if err := s.Scan(rg, func(it storage.Item) bool {
			out = append(out, fmt.Sprintf("%s=%s", it.Key, it.Value))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	t.Run("ApplyGetScan", func(t *testing.T) {
		s := o(t)
		if err := s.Apply(new(storage.Batch).Put(k("b"), k("1")).Put(k("a"), k("1")).Put(k("c"), k("1"))); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply(new(storage.Batch).Delete(k("c")).Put(k("a"), k("2"))); err != nil {
			t.Fatal(err)
		}
		it, ok, err := s.Get(k("a"))
		if err != nil || !ok || string(it.Value) != "2" {
			t.Fatalf("Get(a) = %+v, %v, %v", it, ok, err)
		}
		if _, ok, _ := s.Get(k("c")); ok {
			t.Fatal("deleted key is still there")
		}
		if got := dump(t, s, storage.All); !slices.Equal(got, []string{"a=2", "b=1"}) {
			t.Fatalf("Scan = %v", got)
		}
		if got := dump(t, s, storage.Range{Start: k("b")}); !slices.Equal(got, []string{"b=1"}) {
			t.Fatalf("Scan from b = %v", got)
		}
	})
	t.Run("Conditions", func(t *testing.T) {
		s := o(t)
		create := func() error {
			return s.Apply(new(storage.Batch).Put(k("lock"), k("held")), storage.Condition{Key: k("lock"), Kind: storage.MustNotExist})
		}
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if err := create(); !errors.Is(err, storage.ErrConflict) {
			t.Fatalf("second create = %v, want ErrConflict", err)
		}
	})
	t.Run("Invalid", func(t *testing.T) {
		s := o(t)
		if err := s.Apply(new(storage.Batch)); !errors.Is(err, storage.ErrInvalid) {
			t.Fatalf("empty batch = %v", err)
		}
		if _, _, err := s.Get(nil); !errors.Is(err, storage.ErrInvalid) {
			t.Fatalf("Get(nil) = %v", err)
		}
	})
	t.Run("Closed", func(t *testing.T) {
		s := openKV(t, t.TempDir())
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := s.Apply(new(storage.Batch).Put(k("a"), nil)); !errors.Is(err, storage.ErrClosed) {
			t.Errorf("Apply after Close = %v", err)
		}
		if _, _, err := s.Get(k("a")); !errors.Is(err, storage.ErrClosed) {
			t.Errorf("Get after Close = %v", err)
		}
		if err := s.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, storage.ErrClosed) {
			t.Errorf("Scan after Close = %v", err)
		}
	})
}
