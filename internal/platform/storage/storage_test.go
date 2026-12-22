package storage_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/storetest"
)

// TestHeadKV runs the KV suite on Head over the memory store, and the MVCC
// suite under it, so this package's batch and condition checks are tested
// where they are defined.
func TestHeadKV(t *testing.T) {
	storetest.RunKV(t, func(testing.TB, string) storage.KV { return storage.Head(memstore.New()) })
	storetest.Run(t, storetest.Factory{Open: func(testing.TB, string) storage.MVCC { return memstore.New() }})
}

// TestHeadKVCompacted reads through Head while the store compacts to each
// new head, the one case where the head it read can vanish before the read.
func TestHeadKVCompacted(t *testing.T) {
	m := memstore.New()
	kv := storage.Head(m)
	defer kv.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			if err := kv.Apply(new(storage.Batch).Put([]byte("k"), []byte("v"))); err != nil {
				t.Error(err)
				return
			}
			if err := m.Compact(m.Head()); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		if _, _, err := kv.Get([]byte("k")); err != nil {
			t.Fatal(err)
		}
		if err := kv.Scan(storage.All, func(storage.Item) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrefixEnd(t *testing.T) {
	for _, c := range []struct{ in, want []byte }{
		{nil, nil},
		{[]byte{}, nil},
		{[]byte("a"), []byte("b")},
		{[]byte("a\xff"), []byte("b")},
		{[]byte("a\xff\xff"), []byte("b")},
		{[]byte("\xff\xff"), nil},
		{[]byte("ab"), []byte("ac")},
	} {
		if got := storage.PrefixEnd(c.in); !bytes.Equal(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("PrefixEnd(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	p := []byte("a\xff")
	storage.PrefixEnd(p)
	if string(p) != "a\xff" {
		t.Fatalf("PrefixEnd changed its argument to %q", p)
	}
}

func TestRange(t *testing.T) {
	r := storage.Prefix([]byte("ab"))
	for key, want := range map[string]bool{"a": false, "ab": true, "ab\x00": true, "ab\xff\xff": true, "ac": false, "b": false} {
		if r.Contains([]byte(key)) != want {
			t.Errorf("Prefix(ab).Contains(%q) = %v", key, !want)
		}
	}
	if !storage.All.Contains([]byte("anything")) {
		t.Error("All misses a key")
	}
	if err := (storage.Range{Start: []byte("b"), End: []byte("a")}).Validate(); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("reversed range: %v", err)
	}
	if err := (storage.Range{Start: []byte("a"), End: []byte("a")}).Validate(); err != nil {
		t.Errorf("empty range: %v", err)
	}
}

func TestBatchEffective(t *testing.T) {
	var b storage.Batch
	for i := 0; i < 100; i++ {
		key := []byte{byte('z' - i%26)}
		if i%7 == 0 {
			b.Delete(key)
		} else {
			b.Put(key, []byte{byte(i)})
		}
	}
	eff := b.Effective()
	if len(eff) != 26 {
		t.Fatalf("%d effective mutations, want 26", len(eff))
	}
	if !slices.IsSortedFunc(eff, func(x, y storage.Mutation) int { return bytes.Compare(x.Key, y.Key) }) {
		t.Fatal("effective mutations are not in key order")
	}
	// The last write to 'z' - 21 = 'e' was i = 99.
	if m := eff['e'-'a']; m.Delete || m.Value[0] != 99 {
		t.Fatalf("e: %+v", m)
	}
	if len(b.Mutations()) != 100 {
		t.Fatalf("Mutations: %d", len(b.Mutations()))
	}
}

func TestConditionStrings(t *testing.T) {
	for kind, want := range map[storage.ConditionKind]string{
		storage.MustExist: "must exist", storage.MustNotExist: "must not exist",
		storage.ModRevisionIs: "mod revision is", 9: "ConditionKind(9)",
	} {
		if kind.String() != want {
			t.Errorf("%d: %q", kind, kind.String())
		}
	}
	err := storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 3}.Failed()
	if !errors.Is(err, storage.ErrConflict) || !strings.Contains(err.Error(), "mod revision is 3") {
		t.Errorf("Failed() = %v", err)
	}
	if (storage.Condition{Kind: 9}).Holds(storage.Item{}, true) {
		t.Error("an unknown condition held")
	}
}

func TestTupleOrder(t *testing.T) {
	strs := []string{"", "\x00", "\x00\x00", "\x00\x01", "\x00\xff", "\x01", "a", "a\x00", "a\x00b", "a\x01", "ab", "b", "\xff", "\xff\x00"}
	for _, a := range strs {
		for _, b := range strs {
			ea, eb := storage.AppendString(nil, a), storage.AppendString(nil, b)
			if got, want := bytes.Compare(ea, eb), strings.Compare(a, b); got != want {
				t.Errorf("compare(%q, %q) encoded = %d, want %d", a, b, got, want)
			}
			// Tuples compare element by element.
			ta := storage.AppendString(storage.AppendString(nil, a), b)
			tb := storage.AppendString(storage.AppendString(nil, b), a)
			want := strings.Compare(a, b)
			if want == 0 {
				want = strings.Compare(b, a)
			}
			if got := bytes.Compare(ta, tb); got != want {
				t.Errorf("compare((%q,%q), (%q,%q)) = %d, want %d", a, b, b, a, got, want)
			}
		}
	}
	for _, c := range [][2]uint64{{0, 1}, {1, 256}, {255, 256}, {1 << 40, 1<<40 + 1}, {1<<64 - 2, 1<<64 - 1}} {
		if bytes.Compare(storage.AppendUint64(nil, c[0]), storage.AppendUint64(nil, c[1])) >= 0 {
			t.Errorf("%d does not sort before %d", c[0], c[1])
		}
	}
}

func TestTupleRoundTrip(t *testing.T) {
	k := storage.AppendUint64(storage.AppendString(storage.AppendString(nil, "doc\x00x"), ""), 42)
	s1, rest, err := storage.ReadString(k)
	if err != nil || s1 != "doc\x00x" {
		t.Fatalf("first string = %q, %v", s1, err)
	}
	s2, rest, err := storage.ReadString(rest)
	if err != nil || s2 != "" {
		t.Fatalf("second string = %q, %v", s2, err)
	}
	n, rest, err := storage.ReadUint64(rest)
	if err != nil || n != 42 || len(rest) != 0 {
		t.Fatalf("integer = %d, rest %q, %v", n, rest, err)
	}
	for _, bad := range []string{"abc", "a\x00", "a\x00\x02", "a\x00\xffb"} {
		if _, _, err := storage.ReadString([]byte(bad)); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("ReadString(%q) = %v, want ErrInvalid", bad, err)
		}
	}
	if _, _, err := storage.ReadUint64([]byte{1, 2, 3}); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("ReadUint64 of 3 bytes = %v", err)
	}
}

func TestSpaceKeys(t *testing.T) {
	k := storage.SpaceRelationships.Key("doc", "readme", "viewer", "user", "a\x00b")
	sp, parts, err := storage.SplitKey(k)
	if err != nil || sp != storage.SpaceRelationships || !slices.Equal(parts, []string{"doc", "readme", "viewer", "user", "a\x00b"}) {
		t.Fatalf("SplitKey = %v, %q, %v", sp, parts, err)
	}
	if !storage.SpaceRelationships.Range("doc").Contains(k) || !storage.SpaceRelationships.Range().Contains(k) {
		t.Fatal("a relationship key is outside its space's range")
	}
	if storage.SpaceRelationships.Range("do").Contains(k) || storage.SpaceSessions.Range().Contains(k) {
		t.Fatal("a range holds a key it should not")
	}
	// Each space's range is disjoint from the others and they are in order.
	spaces := []storage.Space{storage.SpaceMeta, storage.SpaceTenants, storage.SpaceEvents, storage.SpaceIdempotency, storage.SpaceRelationships, storage.SpaceSchemas, storage.SpaceSessions,
		storage.SpaceDirectory, storage.SpaceConfig, storage.SpaceMembers, storage.SpaceApprovals, storage.SpacePins, storage.SpaceAudit}
	for i := 1; i < len(spaces); i++ {
		if bytes.Compare(spaces[i-1].Range().End, spaces[i].Range().Start) > 0 {
			t.Errorf("%s overlaps %s", spaces[i-1], spaces[i])
		}
	}
	if got := storage.Space(0x7f).String(); got != "Space(0x7f)" {
		t.Errorf("unknown space = %q", got)
	}
	if got := storage.SpaceConfig.String(); got != "config" {
		t.Errorf("SpaceConfig = %q", got)
	}
	if got := storage.SpaceMembers.String(); got != "members" {
		t.Errorf("SpaceMembers = %q", got)
	}
	if got := storage.SpacePins.String(); got != "pins" {
		t.Errorf("SpacePins = %q", got)
	}
	if _, _, err := storage.SplitKey(nil); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("SplitKey(nil) = %v", err)
	}
	if _, _, err := storage.SplitKey([]byte{0x10, 'a'}); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("SplitKey of a torn key = %v", err)
	}
	if sp, parts, err := storage.SplitKey([]byte{0x20}); err != nil || sp != storage.SpaceSessions || parts != nil {
		t.Errorf("SplitKey of a bare space = %v, %q, %v", sp, parts, err)
	}
}

// FuzzTuple checks that tuple keys decode to what was encoded and sort as
// their strings do.
func FuzzTuple(f *testing.F) {
	f.Add("a", "b")
	f.Add("a\x00", "a")
	f.Add("\x00\xff", "\x00\x01")
	f.Add("", "\xff")
	f.Fuzz(func(t *testing.T, a, b string) {
		ka := storage.SpaceRelationships.Key(a, b)
		kb := storage.SpaceRelationships.Key(b, a)
		_, parts, err := storage.SplitKey(ka)
		if err != nil || len(parts) != 2 || parts[0] != a || parts[1] != b {
			t.Fatalf("SplitKey(Key(%q, %q)) = %q, %v", a, b, parts, err)
		}
		want := strings.Compare(a, b)
		if want == 0 {
			want = strings.Compare(b, a)
		}
		if got := bytes.Compare(ka, kb); got != want {
			t.Fatalf("Key(%q, %q) vs Key(%q, %q) = %d, want %d", a, b, b, a, got, want)
		}
		if !storage.SpaceRelationships.Range(a).Contains(ka) {
			t.Fatalf("Range(%q) misses Key(%q, %q)", a, a, b)
		}
		// Arbitrary bytes never panic the decoder.
		storage.SplitKey([]byte(a))
	})
}

// flaky is a store whose readers fail with ErrCompacted, or another error,
// after delivering a set number of scan items, the first few times.
type flaky struct {
	*memstore.Store
	failures int
	after    int
	err      error
}

type flakyReader struct {
	storage.Reader
	f *flaky
}

func (f *flaky) Snapshot(rev storage.Revision) (storage.Reader, error) {
	r, err := f.Store.Snapshot(rev)
	if err != nil {
		return nil, err
	}
	return flakyReader{r, f}, nil
}

func (r flakyReader) Get(key []byte) (storage.Item, bool, error) {
	if r.f.failures > 0 {
		r.f.failures--
		return storage.Item{}, false, r.f.err
	}
	return r.Reader.Get(key)
}

func (r flakyReader) Scan(rg storage.Range, fn func(storage.Item) bool) error {
	if r.f.failures == 0 {
		return r.Reader.Scan(rg, fn)
	}
	r.f.failures--
	n := 0
	r.Reader.Scan(rg, func(it storage.Item) bool {
		if n == r.f.after {
			return false
		}
		n++
		return fn(it)
	})
	return r.f.err
}

func TestHeadKVResumes(t *testing.T) {
	m := memstore.New()
	var b storage.Batch
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		b.Put([]byte(k), []byte(k))
	}
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	f := &flaky{Store: m, failures: 2, after: 2, err: storage.ErrCompacted}
	kv := storage.Head(f)
	var got []string
	if err := kv.Scan(storage.Range{End: []byte("e")}, func(it storage.Item) bool {
		got = append(got, string(it.Key))
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("scan across compactions saw %q", got)
	}
	f.failures, f.after = 1, 1
	got = nil
	kv.Scan(storage.All, func(it storage.Item) bool { got = append(got, string(it.Key)); return len(got) < 3 })
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("stopped scan across a compaction saw %q", got)
	}
	f.failures = 3
	if it, ok, err := kv.Get([]byte("c")); err != nil || !ok || string(it.Value) != "c" {
		t.Fatalf("Get across compactions = %+v, %v, %v", it, ok, err)
	}
	boom := errors.New("boom")
	f.failures, f.err = 1, boom
	if err := kv.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, boom) {
		t.Fatalf("Scan = %v, want the reader's error", err)
	}
	if err := kv.Scan(storage.Range{Start: []byte("b"), End: []byte("a")}, func(storage.Item) bool { return true }); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("reversed range = %v", err)
	}
}
