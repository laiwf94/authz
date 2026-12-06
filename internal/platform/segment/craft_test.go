package segment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// These tests build segments whose checksums are right but whose structure
// is not, as a bug or a crafted file could, and check that every one is
// refused with ErrCorrupt rather than read.

type rawEntry struct {
	shared, unshared, vlen, tag uint64
	key, value                  []byte
}

func ent(key string, rev uint64, value string) rawEntry {
	return rawEntry{unshared: uint64(len(key)), vlen: uint64(len(value)), tag: rev << 1, key: []byte(key), value: []byte(value)}
}

func (e rawEntry) encode() []byte {
	var b []byte
	for _, v := range []uint64{e.shared, e.unshared, e.vlen, e.tag} {
		b = binary.AppendUvarint(b, v)
	}
	return append(append(b, e.key...), e.value...)
}

// rawBlock lays out entries with a restart at each index in restarts (nil:
// every entry), then the restart count and the CRC.
func rawBlock(entries []rawEntry, restarts []int) []byte {
	var body []byte
	var offs []uint32
	for i, e := range entries {
		if restarts == nil || containsInt(restarts, i) {
			offs = append(offs, uint32(len(body)))
		}
		body = append(body, e.encode()...)
	}
	return sealBlock(body, offs)
}

func sealBlock(body []byte, offs []uint32) []byte {
	for _, o := range offs {
		body = binary.LittleEndian.AppendUint32(body, o)
	}
	body = binary.LittleEndian.AppendUint32(body, uint32(len(offs)))
	return binary.LittleEndian.AppendUint32(body, crcOf(body))
}

func containsInt(xs []int, x int) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

type indexEntry struct {
	key     string
	rev     uint64
	deleted bool
	handle  []byte // nil: the block's real offset and size
}

type craft struct {
	blocks  [][]byte
	index   []indexEntry // nil: each block's last entry as rawBlock wrote it
	lasts   []indexEntry // the default index
	bloom   []byte       // nil: one that contains every key
	entries uint64       // 0: one per... set explicitly
	keys    uint64
	minRev  uint64
	maxRev  uint64
	version uint32
	// bloomShift moves the bloom offset in the footer.
	bloomShift int64
}

func (c craft) bytes() []byte {
	var out []byte
	var handles [][]byte
	for _, b := range c.blocks {
		var h []byte
		h = binary.AppendUvarint(h, uint64(len(out)))
		h = binary.AppendUvarint(h, uint64(len(b)))
		handles = append(handles, h)
		out = append(out, b...)
	}
	bloom := c.bloom
	if bloom == nil {
		// All ones: every key may be present.
		bloom = bytes.Repeat([]byte{0xff}, 8)
		bloom = append(bloom, 3)
		bloom = binary.LittleEndian.AppendUint32(bloom, crcOf(bloom))
	}
	bloomOff := int64(len(out))
	out = append(out, bloom...)
	idx := c.index
	if idx == nil {
		idx = c.lasts
	}
	var ib blockBuilder
	ib.interval = 1
	for i, e := range idx {
		h := e.handle
		if h == nil && i < len(handles) {
			h = handles[i]
		}
		ib.add([]byte(e.key), e.rev, e.deleted, h)
	}
	index := ib.finish()
	indexOff := int64(len(out))
	out = append(out, index...)
	version := c.version
	if version == 0 {
		version = Version
	}
	var f [footerSize]byte
	binary.LittleEndian.PutUint64(f[0:], uint64(indexOff))
	binary.LittleEndian.PutUint32(f[8:], uint32(len(index)))
	binary.LittleEndian.PutUint64(f[12:], uint64(bloomOff+c.bloomShift))
	binary.LittleEndian.PutUint32(f[20:], uint32(len(bloom)))
	binary.LittleEndian.PutUint64(f[24:], c.entries)
	binary.LittleEndian.PutUint64(f[32:], c.keys)
	binary.LittleEndian.PutUint64(f[40:], c.minRev)
	binary.LittleEndian.PutUint64(f[48:], c.maxRev)
	binary.LittleEndian.PutUint32(f[56:], version)
	binary.LittleEndian.PutUint32(f[60:], crcOf(f[:60]))
	binary.LittleEndian.PutUint64(f[64:], magic)
	return append(out, f[:]...)
}

// valid is a two-block segment the reader accepts: a@5, a@3 | b@4.
func valid() craft {
	return craft{
		blocks:  [][]byte{rawBlock([]rawEntry{ent("a", 5, "x"), ent("a", 3, "y")}, nil), rawBlock([]rawEntry{ent("b", 4, "z")}, nil)},
		lasts:   []indexEntry{{key: "a", rev: 3}, {key: "b", rev: 4}},
		entries: 3, keys: 2, minRev: 3, maxRev: 5,
	}
}

// readEverything opens b, iterates it, and looks up and seeks every key
// the index names; it returns the first error.
func readEverything(b []byte) error {
	r, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return err
	}
	it := r.NewIter()
	for ok := it.First(); ok; ok = it.Next() {
	}
	if it.Err() != nil {
		return it.Err()
	}
	for i := range r.lastKeys {
		if _, _, err := r.Get(r.lastKeys[i], r.lastRevs[i]); err != nil {
			return err
		}
		if !it.Seek(r.lastKeys[i], r.lastRevs[i]) {
			return it.Err()
		}
	}
	return nil
}

func TestCraftedValidSegmentReads(t *testing.T) {
	if err := readEverything(valid().bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestCraftedCorruptSegments(t *testing.T) {
	cases := map[string]func(c *craft){
		"future version":       func(c *craft) { c.version = Version + 1 },
		"min rev above max":    func(c *craft) { c.minRev = 9 },
		"more keys than items": func(c *craft) { c.keys = 4 },
		"revision too large":   func(c *craft) { c.maxRev = MaxRevision + 1 },
		"sections overlap":     func(c *craft) { c.bloomShift = -1 },
		"bloom past the end":   func(c *craft) { c.bloomShift = 1 << 40 },
		"no entries counted":   func(c *craft) { c.entries, c.keys, c.minRev, c.maxRev = 0, 0, 0, 0 },
		"too few entries":      func(c *craft) { c.entries, c.keys = 1, 1 },
		"bloom without probes": func(c *craft) {
			c.bloom = append(bytes.Repeat([]byte{0xff}, 8), 0)
			c.bloom = binary.LittleEndian.AppendUint32(c.bloom, crcOf(c.bloom))
		},
		"bloom too short": func(c *craft) { c.bloom = binary.LittleEndian.AppendUint32([]byte{3}, crcOf([]byte{3})) },
		"index entry deleted": func(c *craft) {
			c.lasts[0].deleted = true
		},
		"index handle garbage": func(c *craft) { c.lasts[1].handle = []byte{0x80} },
		"index handle trailing bytes": func(c *craft) {
			c.lasts[1].handle = binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(c.blocks[0]))), uint64(len(c.blocks[1])))
			c.lasts[1].handle = append(c.lasts[1].handle, 0)
		},
		"index handle size garbage": func(c *craft) {
			c.lasts[1].handle = append(binary.AppendUvarint(nil, uint64(len(c.blocks[0]))), 0x80)
		},
		"index gap": func(c *craft) {
			c.lasts[1].handle = binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(c.blocks[0])+1)), uint64(len(c.blocks[1])-1))
		},
		"tiny block": func(c *craft) {
			c.lasts[0].handle = binary.AppendUvarint(binary.AppendUvarint(nil, 0), 4)
		},
		"block past the data": func(c *craft) {
			c.lasts[1].handle = binary.AppendUvarint(binary.AppendUvarint(nil, uint64(len(c.blocks[0]))), 1<<20)
		},
		"index misses a block": func(c *craft) { c.index = c.lasts[:1] },
		"index out of order": func(c *craft) {
			c.index = []indexEntry{{key: "b", rev: 4, handle: binary.AppendUvarint(binary.AppendUvarint(nil, 0), uint64(len(c.blocks[0])))}, {key: "a", rev: 3}}
		},
		"empty data block": func(c *craft) { c.blocks[1] = sealBlock(nil, nil) },
		"restart count too large": func(c *craft) {
			c.blocks[1] = sealBlock(ent("b", 4, "z").encode(), []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8})
		},
		"first restart not at zero": func(c *craft) {
			body := append(ent("a", 5, "x").encode(), ent("a", 3, "y").encode()...)
			c.blocks[0] = sealBlock(body, []uint32{uint32(len(ent("a", 5, "x").encode()))})
		},
		"restarts not increasing": func(c *craft) {
			body := append(ent("a", 5, "x").encode(), ent("a", 3, "y").encode()...)
			c.blocks[0] = sealBlock(body, []uint32{0, 0})
		},
		"restart past the entries": func(c *craft) {
			body := ent("b", 4, "z").encode()
			c.blocks[1] = sealBlock(body, []uint32{0, uint32(len(body))})
		},
		"entry header truncated": func(c *craft) {
			c.blocks[1] = sealBlock([]byte{0x00, 0x01, 0x80}, []uint32{0})
		},
		"entry overruns": func(c *craft) {
			e := ent("b", 4, "z")
			e.vlen = 50
			c.blocks[1] = rawBlock([]rawEntry{e}, nil)
		},
		"key overruns": func(c *craft) {
			e := ent("b", 4, "z")
			e.unshared = 50
			c.blocks[1] = rawBlock([]rawEntry{e}, nil)
		},
		"restart entry shares": func(c *craft) {
			e := ent("b", 4, "z")
			e.shared = 1
			c.blocks[1] = rawBlock([]rawEntry{e}, nil)
		},
		"empty key": func(c *craft) {
			c.blocks[1] = rawBlock([]rawEntry{{tag: 4 << 1}}, nil)
		},
		"deletion with a value": func(c *craft) {
			e := ent("b", 4, "z")
			e.tag |= 1
			c.blocks[1] = rawBlock([]rawEntry{e}, nil)
		},
		"versions out of order": func(c *craft) {
			c.blocks[0] = rawBlock([]rawEntry{ent("a", 3, "y"), ent("a", 5, "x")}, []int{0})
			c.lasts[0].rev = 5
		},
		"keys out of order across a restart": func(c *craft) {
			c.blocks[0] = rawBlock([]rawEntry{ent("a", 5, "x"), ent("A", 3, "y")}, nil)
			c.lasts[0].key = "A"
		},
		"block ends before its index key": func(c *craft) { c.lasts[0].key = "aa" },
		"block ends after its index key": func(c *craft) {
			c.blocks[0] = rawBlock([]rawEntry{ent("a", 5, "x"), ent("ab", 3, "y")}, nil)
		},
		"blocks out of order": func(c *craft) {
			c.blocks[1] = rawBlock([]rawEntry{ent("A", 1, "z"), ent("b", 4, "z")}, nil)
		},
		"block checksum": func(c *craft) {
			c.blocks[1] = bytes.Clone(c.blocks[1])
			c.blocks[1][0] ^= 1
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := valid()
			mutate(&c)
			if err := readEverything(c.bytes()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("read as %v", err)
			}
		})
	}
}

// A restart that points into the middle of an entry is found by the
// binary search of a lookup even when a scan from the start never meets it.
func TestSeekThroughABadRestart(t *testing.T) {
	c := valid()
	body := []byte{}
	for _, e := range []rawEntry{ent("a", 9, "1"), ent("a", 8, "2"), ent("a", 7, "3"), ent("a", 5, "x"), ent("a", 3, "y")} {
		body = append(body, e.encode()...)
	}
	c.blocks[0] = sealBlock(body, []uint32{0, 2, 4})
	c.entries, c.keys, c.maxRev = 6, 2, 9
	b := c.bytes()
	r, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Get([]byte("a"), 3); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Get: %v", err)
	}
	it := r.NewIter()
	if it.Seek([]byte("a"), 3) || !errors.Is(it.Err(), ErrCorrupt) {
		t.Fatalf("Seek: %v", it.Err())
	}
}
