package segment

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// blockBuilder accumulates the entries of one block.
type blockBuilder struct {
	interval int
	buf      []byte
	restarts []uint32
	count    int // entries since the last restart
	last     []byte
}

func (b *blockBuilder) empty() bool { return len(b.buf) == 0 }

// size is the block's size so far, without its restarts and CRC.
func (b *blockBuilder) size() int { return len(b.buf) }

func (b *blockBuilder) add(key []byte, rev uint64, deleted bool, value []byte) {
	shared := 0
	if b.count == b.interval || len(b.restarts) == 0 {
		b.restarts = append(b.restarts, uint32(len(b.buf)))
		b.count = 0
	} else {
		n := min(len(b.last), len(key))
		for shared < n && b.last[shared] == key[shared] {
			shared++
		}
	}
	tag := rev << 1
	if deleted {
		tag |= 1
	}
	b.buf = binary.AppendUvarint(b.buf, uint64(shared))
	b.buf = binary.AppendUvarint(b.buf, uint64(len(key)-shared))
	b.buf = binary.AppendUvarint(b.buf, uint64(len(value)))
	b.buf = binary.AppendUvarint(b.buf, tag)
	b.buf = append(b.buf, key[shared:]...)
	b.buf = append(b.buf, value...)
	b.last = append(b.last[:0], key...)
	b.count++
}

// finish appends the restarts, their count and the CRC and returns the
// block's bytes, which stay valid until reset.
func (b *blockBuilder) finish() []byte {
	for _, r := range b.restarts {
		b.buf = binary.LittleEndian.AppendUint32(b.buf, r)
	}
	b.buf = binary.LittleEndian.AppendUint32(b.buf, uint32(len(b.restarts)))
	return binary.LittleEndian.AppendUint32(b.buf, crcOf(b.buf))
}

func (b *blockBuilder) reset() {
	b.buf = b.buf[:0]
	b.restarts = b.restarts[:0]
	b.count = 0
	b.last = b.last[:0]
}

// block is a decoded block: its entries and its restart offsets.
type block struct {
	data     []byte // the entries
	restarts []byte // nrestarts uint32s
	n        int    // number of restarts
}

// parseBlock checks raw's CRC and splits it. raw is the block as written.
// Only the index block of an empty segment may have no entries.
func parseBlock(raw []byte, mayBeEmpty bool) (block, error) {
	if len(raw) < 8 {
		return block{}, corrupt("block of %d bytes", len(raw))
	}
	body := raw[:len(raw)-4]
	if crcOf(body) != binary.LittleEndian.Uint32(raw[len(raw)-4:]) {
		return block{}, corrupt("block checksum mismatch")
	}
	n := binary.LittleEndian.Uint32(body[len(body)-4:])
	body = body[:len(body)-4]
	if n == 0 && len(body) == 0 && mayBeEmpty {
		return block{}, nil
	}
	if n == 0 || uint64(n)*4 > uint64(len(body)) {
		return block{}, corrupt("block has %d restarts in %d bytes", n, len(body))
	}
	split := len(body) - int(n)*4
	b := block{data: body[:split], restarts: body[split:], n: int(n)}
	prev := -1
	for i := range b.n {
		r := int(b.restart(i))
		if r <= prev || r >= len(b.data) || (i == 0 && r != 0) {
			return block{}, corrupt("block restart %d at %d", i, r)
		}
		prev = r
	}
	return b, nil
}

func (b block) restart(i int) uint32 {
	return binary.LittleEndian.Uint32(b.restarts[4*i:])
}

// blockIter walks the entries of one block.
type blockIter struct {
	b       block
	next    int // offset of the entry after the current one
	restart int // index of the restart at or before the current entry
	key     []byte
	prev    []byte // the previous entry's key, for the order check
	rev     uint64
	deleted bool
	value   []byte
	valid   bool
	err     error
}

func (it *blockIter) init(b block) {
	*it = blockIter{b: b, key: it.key[:0], prev: it.prev[:0]}
}

// decodeAt decodes the entry at off, whose key shares a prefix with
// it.key, and makes it current.
func (it *blockIter) decodeAt(off int) bool {
	d := it.b.data
	if off >= len(d) {
		it.valid = false
		return false
	}
	p := d[off:]
	var vals [4]uint64
	for i := range vals {
		v, n := binary.Uvarint(p)
		if n <= 0 {
			return it.fail(corrupt("entry header at %d", off))
		}
		vals[i] = v
		p = p[n:]
	}
	shared, unshared, vlen, tag := vals[0], vals[1], vals[2], vals[3]
	if shared > uint64(len(it.key)) || unshared > uint64(len(p)) || vlen > uint64(len(p))-unshared {
		return it.fail(corrupt("entry at %d overruns its block", off))
	}
	if shared+unshared == 0 {
		return it.fail(corrupt("entry at %d has an empty key", off))
	}
	deleted := tag&1 == 1
	if deleted && vlen > 0 {
		return it.fail(corrupt("deletion marker at %d has a value", off))
	}
	it.key = append(it.key[:shared], p[:unshared]...)
	p = p[unshared:]
	it.value = p[:vlen:vlen]
	it.rev, it.deleted = tag>>1, deleted
	it.next = len(d) - len(p) + int(vlen)
	it.valid = true
	return true
}

func (it *blockIter) fail(err error) bool {
	it.err, it.valid = err, false
	return false
}

func (it *blockIter) first() bool {
	it.key, it.restart = it.key[:0], 0
	return it.decodeAt(0)
}

// nextEntry moves to the following entry, checking that the order holds.
func (it *blockIter) nextEntry() bool {
	if !it.valid {
		return false
	}
	if it.next >= len(it.b.data) {
		it.valid = false
		return false
	}
	it.prev = append(it.prev[:0], it.key...)
	prevRev := it.rev
	if it.restart+1 < it.b.n && it.next == int(it.b.restart(it.restart+1)) {
		it.restart++
		it.key = it.key[:0]
	}
	if !it.decodeAt(it.next) {
		return false
	}
	return it.ordered(it.prev, prevRev)
}

// ordered fails the iterator unless the current entry follows (key, rev).
func (it *blockIter) ordered(key []byte, rev uint64) bool {
	if Compare(key, rev, it.key, it.rev) >= 0 {
		return it.fail(corrupt("entries out of order in block"))
	}
	return true
}

// seek moves to the first entry at or after (key, rev).
func (it *blockIter) seek(key []byte, rev uint64) bool {
	// The last restart whose entry is before the target; entries from
	// there on are decoded one by one.
	var err error
	i := sort.Search(it.b.n, func(i int) bool {
		if err != nil {
			return true
		}
		it.key = it.key[:0]
		if !it.decodeAt(int(it.b.restart(i))) {
			err = it.err
			return true
		}
		return Compare(it.key, it.rev, key, rev) >= 0
	})
	if err != nil {
		return it.fail(err)
	}
	start := max(i-1, 0)
	it.restart, it.key = start, it.key[:0]
	if !it.decodeAt(int(it.b.restart(start))) {
		return false
	}
	for Compare(it.key, it.rev, key, rev) < 0 {
		if !it.nextEntry() {
			return false
		}
	}
	return true
}

// keyEqual reports whether the current entry's key is key.
func (it *blockIter) keyEqual(key []byte) bool { return bytes.Equal(it.key, key) }
