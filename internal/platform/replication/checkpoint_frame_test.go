package replication

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// encodeCheckpoint encodes a checkpoint of n items frames at revision 50
// and returns its bytes, preamble first, and its frames.
func encodeCheckpoint(t testing.TB, rng *rand.Rand, n int) ([]byte, []Frame) {
	t.Helper()
	b := []byte(Preamble)
	c := Checkpoint{Revision: 50, MinRevision: 40, Head: 50}
	want := []Frame{{Kind: FrameCheckpoint, Checkpoint: c}}
	b = AppendCheckpoint(b, c)
	key := 0
	for i := 0; i < n; i++ {
		var items []storage.Item
		for j := 0; j < 1+rng.IntN(4); j++ {
			key++
			v := make([]byte, rng.IntN(20))
			for k := range v {
				v[k] = byte(rng.IntN(256))
			}
			items = append(items, storage.Item{Key: fmt.Appendf(nil, "key/%05d", key), Value: v, ModRevision: storage.Revision(1 + rng.IntN(50))})
		}
		var err error
		if b, err = AppendItems(b, items); err != nil {
			t.Fatal(err)
		}
		want = append(want, Frame{Kind: FrameItems, Items: items})
		c.Items += uint64(len(items))
	}
	b = AppendCheckpointEnd(b, c)
	want = append(want, Frame{Kind: FrameCheckpointEnd, Checkpoint: Checkpoint{Revision: c.Revision, Items: c.Items}})
	return b, want
}

func TestCheckpointFramesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	b, want := encodeCheckpoint(t, rng, 30)
	got, err := readAll(b)
	if err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d frames, want %d", len(got), len(want))
	}
	for i := range want {
		if !sameFrame(got[i], want[i]) {
			t.Fatalf("frame %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	for _, k := range []FrameKind{FrameCheckpoint, FrameItems, FrameCheckpointEnd} {
		if s := k.String(); s == "" || s[0] == 'F' {
			t.Errorf("kind %c has no name: %q", k, s)
		}
	}
}

// TestCheckpointFramesFlippedAtEveryByte flips each byte of a checkpoint
// in turn: no flip may read back as the same frames without an error.
func TestCheckpointFramesFlippedAtEveryByte(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	b, want := encodeCheckpoint(t, rng, 6)
	for i := len(Preamble); i < len(b); i++ {
		c := bytes.Clone(b)
		c[i] ^= 0x41
		got, err := readAll(c)
		if err == io.EOF && len(got) == len(want) {
			t.Fatalf("flip at byte %d read back cleanly", i)
		}
		if err != io.EOF && !errors.Is(err, ErrCorrupt) && err != io.ErrUnexpectedEOF {
			t.Fatalf("flip at byte %d: %v", i, err)
		}
	}
}

func TestCheckpointFrameRefusesMalformedPayloads(t *testing.T) {
	item := func(key string, rev uint64, value string) []byte {
		p := append([]byte{byte(len(key))}, key...)
		p = append(p, byte(rev), byte(len(value)))
		return append(p, value...)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for name, f := range map[string][]byte{
		"checkpoint past head":   appendFrame(nil, FrameCheckpoint, []byte{9, 1, 5}),
		"checkpoint below min":   appendFrame(nil, FrameCheckpoint, []byte{1, 2, 5}),
		"checkpoint short":       appendFrame(nil, FrameCheckpoint, []byte{9}),
		"checkpoint trailing":    appendFrame(nil, FrameCheckpoint, []byte{5, 1, 5, 0}),
		"no items":               appendFrame(nil, FrameItems, []byte{0}),
		"more items than bytes":  appendFrame(nil, FrameItems, cat([]byte{9}, item("a", 1, ""))),
		"empty key":              appendFrame(nil, FrameItems, cat([]byte{1}, item("", 1, "v"), []byte{0, 0})),
		"no revision":            appendFrame(nil, FrameItems, cat([]byte{1}, item("a", 0, "v"))),
		"out of order":           appendFrame(nil, FrameItems, cat([]byte{2}, item("b", 1, ""), item("a", 1, ""))),
		"repeated key":           appendFrame(nil, FrameItems, cat([]byte{2}, item("a", 1, ""), item("a", 1, ""))),
		"value past the payload": appendFrame(nil, FrameItems, cat([]byte{1}, []byte{1, 'a', 1, 9, 'v'})),
		"items trailing":         appendFrame(nil, FrameItems, cat([]byte{1}, item("a", 1, "v"), []byte{7})),
		"end short":              appendFrame(nil, FrameCheckpointEnd, []byte{5}),
	} {
		_, err := NewFrameReader(bytes.NewReader(f)).Read()
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAppendItemsRefusesWhatCannotBeRestored(t *testing.T) {
	it := func(k string, rev storage.Revision) storage.Item {
		return storage.Item{Key: []byte(k), ModRevision: rev}
	}
	for name, items := range map[string][]storage.Item{
		"none":         nil,
		"empty key":    {it("", 1)},
		"no revision":  {it("a", 0)},
		"out of order": {it("b", 1), it("a", 1)},
		"repeated":     {it("a", 1), it("a", 2)},
		"huge value":   {{Key: []byte("a"), ModRevision: 1, Value: make([]byte, storage.MaxValueSize+1)}},
	} {
		if _, err := AppendItems(nil, items); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	var big []storage.Item
	v := make([]byte, storage.MaxValueSize)
	for i := 0; i < MaxFrameSize/storage.MaxValueSize+1; i++ {
		big = append(big, storage.Item{Key: fmt.Appendf(nil, "k%03d", i), Value: v, ModRevision: 1})
	}
	if _, err := AppendItems(nil, big); err == nil {
		t.Errorf("items over MaxFrameSize encoded")
	}
}
