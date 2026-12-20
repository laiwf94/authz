package events

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// TestPublishAt moves a producer's cursor with the events it queues: a
// stale from queues nothing, and the cursor and the queue survive a
// restart together.
func TestPublishAt(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if c, err := b.Cursor("feed"); err != nil || c != nil {
			t.Fatalf("Cursor of a new source = %x, %v", c, err)
		}
		// A first publish needs from nil: an empty from is refused.
		if _, err := b.PublishAt(ctx, "feed", []byte{}, []byte("1"), relEvent(1, "")); !errors.Is(err, ErrInvalid) {
			t.Fatalf("PublishAt from empty = %v", err)
		}
		if _, err := b.PublishAt(ctx, "feed", []byte("0"), []byte("1"), relEvent(1, "")); !errors.Is(err, ErrCursorMoved) {
			t.Fatalf("PublishAt from a cursor the source does not have = %v", err)
		}
		rc, err := b.PublishAt(ctx, "feed", nil, []byte("1"), relEvent(1, ""), relEvent(2, ""))
		if err != nil || rc.Queued != 2 {
			t.Fatalf("PublishAt = %+v, %v", rc, err)
		}
		// A second producer that read no cursor, or the old one, queues
		// nothing.
		for _, from := range [][]byte{nil, []byte("0")} {
			if _, err := b.PublishAt(ctx, "feed", from, []byte("2"), relEvent(9, "")); !errors.Is(err, ErrCursorMoved) {
				t.Fatalf("PublishAt from %q = %v", from, err)
			}
		}
		// Only the cursor moves when there are no events, and a move to
		// where it is commits nothing.
		if _, err := b.PublishAt(ctx, "feed", []byte("1"), []byte("2")); err != nil {
			t.Fatal(err)
		}
		before := m.Head()
		if rc, err := b.PublishAt(ctx, "feed", []byte("2"), []byte("2")); err != nil || m.Head() != before || rc.Revision != before {
			t.Fatalf("PublishAt in place = %+v, %v: head %d, was %d", rc, err, m.Head(), before)
		}
		if _, err := b.PublishAt(ctx, "feed", []byte("2"), []byte("3"), relEvent(3, "")); err != nil {
			t.Fatal(err)
		}
		// Cursors are moved back as readily as forward.
		if _, err := b.PublishAt(ctx, "feed", []byte("3"), []byte("0")); err != nil {
			t.Fatal(err)
		}
		// Sources are independent.
		if _, err := b.PublishAt(ctx, "other", nil, []byte("x"), relEvent(4, "")); err != nil {
			t.Fatal(err)
		}
		b = openBus(t, reopen())
		if c, err := b.Cursor("feed"); err != nil || string(c) != "0" {
			t.Fatalf("Cursor after restart = %q, %v", c, err)
		}
		if c, err := b.Cursor("other"); err != nil || string(c) != "x" {
			t.Fatalf("Cursor of other = %q, %v", c, err)
		}
		if got := subjects(peekAll(t, b, "s")); fmt.Sprint(got) != "[doc:1 doc:2 doc:3 doc:4]" {
			t.Fatalf("queue = %v", got)
		}
		// Deleting a subscription leaves the cursors.
		if err := b.Delete(ctx, "s"); err != nil {
			t.Fatal(err)
		}
		b = openBus(t, reopen())
		if c, err := b.Cursor("feed"); err != nil || string(c) != "0" {
			t.Fatalf("Cursor after delete = %q, %v", c, err)
		}
	})
}

func TestPublishAtArguments(t *testing.T) {
	b := openBus(t, memstore.New())
	long := strings.Repeat("x", MaxCursorLen+1)
	for _, c := range []struct {
		source   string
		from, to []byte
	}{
		{"", nil, []byte("1")},
		{"a b", nil, []byte("1")},
		{"a\x7f", nil, []byte("1")},
		{strings.Repeat("s", MaxIDLen+1), nil, []byte("1")},
		{"s", nil, nil},
		{"s", nil, []byte{}},
		{"s", nil, []byte(long)},
		{"s", []byte(long), []byte("1")},
	} {
		if _, err := b.PublishAt(ctx, c.source, c.from, c.to); !errors.Is(err, ErrInvalid) {
			t.Errorf("PublishAt(%q, %q, %q) = %v", c.source, c.from, c.to, err)
		}
	}
	if _, err := b.Cursor(""); !errors.Is(err, ErrInvalid) {
		t.Errorf("Cursor(\"\") = %v", err)
	}
	// A bad event refuses the whole call, cursor included.
	if _, err := b.PublishAt(ctx, "s", nil, []byte("1"), Event{Track: "nope", Type: "a.b"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("PublishAt of a bad event = %v", err)
	}
	if c, _ := b.Cursor("s"); c != nil {
		t.Fatalf("cursor moved by a refused call: %q", c)
	}
	// The longest cursor is kept whole.
	longest := []byte(strings.Repeat("y", MaxCursorLen))
	if _, err := b.PublishAt(ctx, "s", nil, longest); err != nil {
		t.Fatal(err)
	}
	if c, _ := b.Cursor("s"); string(c) != string(longest) {
		t.Fatalf("cursor = %d bytes", len(c))
	}
	if _, _, _, err := parseKey(cursorKey("s")); err != nil {
		t.Fatalf("parseKey of a cursor key = %v", err)
	}
	if _, _, _, err := parseKey(append(cursorKey("s"), 1)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("parseKey of a cursor key with trailing bytes = %v", err)
	}
}

// TestPublishAtProducersRace runs several producers of one feed over
// several buses on one store, each reading the cursor and publishing the
// next items: every item is queued exactly once, in order.
func TestPublishAtProducersRace(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, _ func() storage.MVCC) {
		setup := openBus(t, m)
		s := sub("s")
		s.MaxPending = MaxMaxPending
		if err := setup.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		const items, producers = 300, 6
		var wg sync.WaitGroup
		moved := make([]int, producers)
		for p := range producers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				b := openBus(t, m)
				for {
					raw, err := b.Cursor("feed")
					if err != nil {
						t.Error(err)
						return
					}
					var at uint64
					if raw != nil {
						at = binary.BigEndian.Uint64(raw)
					}
					if at >= items {
						return
					}
					// Each producer publishes a different number at once.
					n := min(uint64(p%3+1), items-at)
					var evs []Event
					for i := at + 1; i <= at+n; i++ {
						evs = append(evs, relEvent(int(i), ""))
					}
					_, err = b.PublishAt(ctx, "feed", raw, u64(at+n), evs...)
					if errors.Is(err, ErrCursorMoved) {
						moved[p]++
						continue
					}
					if err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		wg.Wait()
		got := peekAll(t, setup, "s")
		if len(got) != items {
			t.Fatalf("queued %d events, want %d", len(got), items)
		}
		for i, d := range got {
			if want := fmt.Sprintf("doc:%d", i+1); d.Event.Subject != want {
				t.Fatalf("event %d is %s, want %s", i, d.Event.Subject, want)
			}
		}
		total := 0
		for _, n := range moved {
			total += n
		}
		t.Logf("%d publishes found the cursor moved", total)
	})
}
