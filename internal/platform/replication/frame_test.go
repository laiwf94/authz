package replication

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

func randomChange(rng *rand.Rand, rev storage.Revision) storage.Change {
	n := 1 + rng.IntN(8)
	keys := map[string]bool{}
	for len(keys) < n {
		k := make([]byte, 1+rng.IntN(12))
		for i := range k {
			k[i] = byte(rng.IntN(256))
		}
		keys[string(k)] = true
	}
	var b storage.Batch
	for k := range keys {
		if rng.IntN(4) == 0 {
			b.Delete([]byte(k))
		} else {
			v := make([]byte, rng.IntN(40))
			for i := range v {
				v[i] = byte(rng.IntN(256))
			}
			b.Put([]byte(k), v)
		}
	}
	return storage.Change{Revision: rev, Mutations: b.Effective()}
}

func sameChange(a, b storage.Change) bool {
	if a.Revision != b.Revision || len(a.Mutations) != len(b.Mutations) {
		return false
	}
	for i := range a.Mutations {
		x, y := a.Mutations[i], b.Mutations[i]
		if !bytes.Equal(x.Key, y.Key) || x.Delete != y.Delete || (!x.Delete && !bytes.Equal(x.Value, y.Value)) {
			return false
		}
	}
	return true
}

// encodeStream returns a preamble and the frames of changes 1..n with a
// heartbeat after every third change and an error frame at the end.
func encodeStream(t testing.TB, rng *rand.Rand, n int) ([]byte, []Frame) {
	t.Helper()
	b := []byte(Preamble)
	var want []Frame
	for i := 1; i <= n; i++ {
		c := randomChange(rng, storage.Revision(i))
		var err error
		if b, err = AppendChange(b, c); err != nil {
			t.Fatal(err)
		}
		want = append(want, Frame{Kind: FrameChange, Change: c})
		if i%3 == 0 {
			h := Heartbeat{Head: storage.Revision(i + 2), MinRevision: storage.Revision(i / 2), Time: time.Unix(0, int64(i)*1e9+7)}
			b = AppendHeartbeat(b, h)
			want = append(want, Frame{Kind: FrameHeartbeat, Heartbeat: h})
		}
	}
	e := &StreamError{Code: CodeSnapshotExpired, Message: "gone"}
	b = AppendError(b, e)
	want = append(want, Frame{Kind: FrameError, Err: e})
	return b, want
}

func sameFrame(a, b Frame) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case FrameChange:
		return sameChange(a.Change, b.Change)
	case FrameHeartbeat:
		return a.Heartbeat.Head == b.Heartbeat.Head && a.Heartbeat.MinRevision == b.Heartbeat.MinRevision && a.Heartbeat.Time.Equal(b.Heartbeat.Time)
	case FrameError:
		return *a.Err == *b.Err
	case FrameCheckpoint, FrameCheckpointEnd:
		return a.Checkpoint == b.Checkpoint
	case FrameItems:
		if len(a.Items) != len(b.Items) {
			return false
		}
		for i := range a.Items {
			x, y := a.Items[i], b.Items[i]
			if !bytes.Equal(x.Key, y.Key) || !bytes.Equal(x.Value, y.Value) || x.ModRevision != y.ModRevision {
				return false
			}
		}
		return true
	}
	return false
}

func readAll(b []byte) ([]Frame, error) {
	fr := NewFrameReader(bytes.NewReader(b))
	if err := fr.ReadPreamble(); err != nil {
		return nil, err
	}
	var got []Frame
	for {
		f, err := fr.Read()
		if err != nil {
			return got, err
		}
		got = append(got, f)
	}
}

func TestFramesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	b, want := encodeStream(t, rng, 60)
	got, err := readAll(b)
	if err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d frames, want %d", len(got), len(want))
	}
	for i := range want {
		if !sameFrame(got[i], want[i]) {
			t.Fatalf("frame %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if !errors.Is(got[len(got)-1].Err, ErrBehind) {
		t.Fatalf("snapshot_expired does not unwrap to ErrBehind")
	}
}

// TestFramesTruncatedAtEveryByte cuts a stream at every length: the reader
// must return a prefix of the frames, exactly, and then io.EOF at a frame
// boundary or io.ErrUnexpectedEOF inside one.
func TestFramesTruncatedAtEveryByte(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	b, want := encodeStream(t, rng, 12)
	for cut := len(Preamble); cut < len(b); cut++ {
		got, err := readAll(b[:cut])
		for i := range got {
			if !sameFrame(got[i], want[i]) {
				t.Fatalf("cut %d: frame %d differs", cut, i)
			}
		}
		if err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Fatalf("cut %d: %v", cut, err)
		}
	}
	for cut := 0; cut < len(Preamble); cut++ {
		if _, err := readAll(b[:cut]); err == nil || errors.Is(err, ErrCorrupt) {
			t.Fatalf("preamble cut at %d: %v", cut, err)
		}
	}
}

// TestFramesFlippedAtEveryByte flips each byte of a stream in turn: the
// reader must never return a frame that was not written, only the frames
// before the damaged one and then an error.
func TestFramesFlippedAtEveryByte(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	b, want := encodeStream(t, rng, 12)
	for i := range b {
		for _, mask := range []byte{0x01, 0x80, 0xff} {
			d := bytes.Clone(b)
			d[i] ^= mask
			got, err := readAll(d)
			if err == io.EOF {
				t.Fatalf("byte %d ^ %#x: damaged stream read cleanly", i, mask)
			}
			for j := range got {
				if !sameFrame(got[j], want[j]) {
					t.Fatalf("byte %d ^ %#x: frame %d differs", i, mask, j)
				}
			}
		}
	}
}

func TestFrameRefusesMalformedPayloads(t *testing.T) {
	frame := func(kind FrameKind, p []byte) []byte { return append([]byte(Preamble), appendFrame(nil, kind, p)...) }
	cases := map[string][]byte{
		"unknown kind":    frame('X', nil),
		"zero revision":   frame(FrameChange, []byte{0, 1, 0, 1, 'a', 0}),
		"no mutations":    frame(FrameChange, []byte{1, 0}),
		"bad op":          frame(FrameChange, []byte{1, 1, 2, 1, 'a'}),
		"empty key":       frame(FrameChange, []byte{1, 1, 1, 0}),
		"keys unordered":  frame(FrameChange, []byte{1, 2, 1, 1, 'b', 1, 1, 'a'}),
		"keys repeated":   frame(FrameChange, []byte{1, 2, 1, 1, 'a', 1, 1, 'a'}),
		"short value":     frame(FrameChange, []byte{1, 1, 0, 1, 'a', 5, 'x'}),
		"trailing":        frame(FrameChange, []byte{1, 1, 1, 1, 'a', 9}),
		"bad varint":      frame(FrameChange, []byte{0xff}),
		"short":           frame(FrameChange, []byte{1, 1}),
		"min after head":  frame(FrameHeartbeat, []byte{1, 2, 0}),
		"heartbeat short": frame(FrameHeartbeat, []byte{1}),
		"long code":       frame(FrameError, append([]byte{65}, strings.Repeat("x", 65)...)),
		"mutation count":  frame(FrameChange, []byte{1, 0x80, 0x80, 0x04}),
	}
	for name, b := range cases {
		if _, err := readAll(b); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v, want ErrCorrupt", name, err)
		}
	}
	big := append([]byte(Preamble), byte(FrameChange), 0x7f, 0xff, 0xff, 0xff)
	if _, err := readAll(big); !errors.Is(err, ErrCorrupt) {
		t.Errorf("oversized frame: %v", err)
	}
	if _, err := readAll([]byte("HTTP/1.1")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("wrong preamble: %v", err)
	}
}

func TestAppendChangeRefusesWhatCannotBeApplied(t *testing.T) {
	for name, c := range map[string]storage.Change{
		"no revision":  {Mutations: []storage.Mutation{{Key: []byte("a")}}},
		"empty":        {Revision: 1},
		"empty key":    {Revision: 1, Mutations: []storage.Mutation{{}}},
		"out of order": {Revision: 1, Mutations: []storage.Mutation{{Key: []byte("b")}, {Key: []byte("a")}}},
		"huge value":   {Revision: 1, Mutations: []storage.Mutation{{Key: []byte("a"), Value: make([]byte, storage.MaxValueSize+1)}}},
	} {
		if _, err := AppendChange(nil, c); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	big, v := storage.Change{Revision: 1}, make([]byte, storage.MaxValueSize)
	for i := 0; i < MaxFrameSize/storage.MaxValueSize+1; i++ {
		big.Mutations = append(big.Mutations, storage.Mutation{Key: fmt.Appendf(nil, "k%03d", i), Value: v})
	}
	if _, err := AppendChange(nil, big); err == nil {
		t.Errorf("change over MaxFrameSize encoded")
	}
	if FrameKind('Z').String() == "" || FrameChange.String() != "change" || FrameHeartbeat.String() != "heartbeat" || FrameError.String() != "error" {
		t.Errorf("kind names")
	}
}

func FuzzFrame(f *testing.F) {
	rng := rand.New(rand.NewPCG(7, 8))
	b, _ := encodeStream(f, rng, 4)
	f.Add(b[len(Preamble):])
	f.Add(AppendHeartbeat(nil, Heartbeat{Head: 9, MinRevision: 3, Time: time.Unix(5, 0)}))
	cp, _ := encodeCheckpoint(f, rng, 5)
	f.Add(cp[len(Preamble):])
	f.Fuzz(func(t *testing.T, data []byte) {
		fr := NewFrameReader(bytes.NewReader(data))
		for {
			fm, err := fr.Read()
			if err != nil {
				return
			}
			// Whatever decodes must encode to the same frame.
			var out []byte
			switch fm.Kind {
			case FrameChange:
				if out, err = AppendChange(nil, fm.Change); err != nil {
					t.Fatalf("decoded change does not encode: %v", err)
				}
			case FrameHeartbeat:
				out = AppendHeartbeat(nil, fm.Heartbeat)
			case FrameError:
				out = AppendError(nil, fm.Err)
			case FrameCheckpoint:
				out = AppendCheckpoint(nil, fm.Checkpoint)
			case FrameCheckpointEnd:
				out = AppendCheckpointEnd(nil, fm.Checkpoint)
			case FrameItems:
				if out, err = AppendItems(nil, fm.Items); err != nil {
					t.Fatalf("decoded items do not encode: %v", err)
				}
			}
			back, err := NewFrameReader(bytes.NewReader(out)).Read()
			if err != nil || !sameFrame(back, fm) {
				t.Fatalf("re-encoded frame reads back as %+v, %v", back, err)
			}
		}
	})
}
