package segment

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"sync"
)

// Reader reads a segment. It is safe for concurrent use as long as its
// io.ReaderAt is (an *os.File is); each Iter is for one goroutine.
type Reader struct {
	r     io.ReaderAt
	info  Info
	bloom bloom
	// One element per data block: its last internal key and where it is.
	lastKeys [][]byte
	lastRevs []uint64
	offs     []int64
	sizes    []int
}

// Open reads and checks the footer, the index and the bloom filter of the
// size-byte segment in r, and the first data block when there is one.
func Open(r io.ReaderAt, size int64) (*Reader, error) {
	if size < footerSize {
		return nil, corrupt("%d bytes is too short for a segment", size)
	}
	var f [footerSize]byte
	if _, err := r.ReadAt(f[:], size-footerSize); err != nil {
		return nil, fmt.Errorf("segment: reading footer: %w", err)
	}
	if binary.LittleEndian.Uint64(f[64:]) != magic {
		return nil, corrupt("bad magic")
	}
	if crcOf(f[:60]) != binary.LittleEndian.Uint32(f[60:]) {
		return nil, corrupt("footer checksum mismatch")
	}
	if v := binary.LittleEndian.Uint32(f[56:]); v != Version {
		return nil, corrupt("format version %d, this build reads %d", v, Version)
	}
	indexOff := binary.LittleEndian.Uint64(f[0:])
	indexLen := uint64(binary.LittleEndian.Uint32(f[8:]))
	bloomOff := binary.LittleEndian.Uint64(f[12:])
	bloomLen := uint64(binary.LittleEndian.Uint32(f[20:]))
	end := uint64(size - footerSize)
	if bloomOff > end || bloomLen > end-bloomOff || bloomOff+bloomLen != indexOff || indexLen > end-indexOff || indexOff+indexLen != end {
		return nil, corrupt("sections do not tile the file")
	}
	s := &Reader{r: r}
	s.info = Info{
		Entries: binary.LittleEndian.Uint64(f[24:]),
		Keys:    binary.LittleEndian.Uint64(f[32:]),
		MinRev:  binary.LittleEndian.Uint64(f[40:]),
		MaxRev:  binary.LittleEndian.Uint64(f[48:]),
		Size:    size,
	}
	if s.info.MinRev > s.info.MaxRev || s.info.Keys > s.info.Entries || s.info.MaxRev > MaxRevision {
		return nil, corrupt("footer counts")
	}

	raw, err := s.read(int64(bloomOff), int(bloomLen))
	if err != nil {
		return nil, err
	}
	if s.bloom, err = parseBloom(raw); err != nil {
		return nil, err
	}
	if raw, err = s.read(int64(indexOff), int(indexLen)); err != nil {
		return nil, err
	}
	if err := s.parseIndex(raw, bloomOff); err != nil {
		return nil, err
	}
	s.info.Blocks = len(s.offs)
	if (s.info.Blocks == 0) != (s.info.Entries == 0) || uint64(s.info.Blocks) > s.info.Entries {
		return nil, corrupt("%d blocks for %d entries", s.info.Blocks, s.info.Entries)
	}
	if s.info.Blocks > 0 {
		s.info.Largest = s.lastKeys[len(s.lastKeys)-1]
		b, err := s.block(0, nil)
		if err != nil {
			return nil, err
		}
		var it blockIter
		it.init(b)
		if !it.first() {
			return nil, it.err
		}
		s.info.Smallest = bytes.Clone(it.key)
	}
	return s, nil
}

// parseIndex decodes the index block: one entry per data block, in order,
// the blocks tiling the file up to the bloom filter.
func (s *Reader) parseIndex(raw []byte, dataEnd uint64) error {
	b, err := parseBlock(raw, true)
	if err != nil {
		return fmt.Errorf("index: %w", err)
	}
	var it blockIter
	it.init(b)
	var next uint64
	for ok := it.first(); ok; ok = it.nextEntry() {
		off, n := binary.Uvarint(it.value)
		if n <= 0 {
			return corrupt("index block handle")
		}
		ln, m := binary.Uvarint(it.value[n:])
		if m <= 0 || n+m != len(it.value) {
			return corrupt("index block handle")
		}
		if off != next || ln < 8 || ln > dataEnd-off {
			return corrupt("data block at %d of %d bytes", off, ln)
		}
		next = off + ln
		s.lastKeys = append(s.lastKeys, bytes.Clone(it.key))
		s.lastRevs = append(s.lastRevs, it.rev)
		s.offs = append(s.offs, int64(off))
		s.sizes = append(s.sizes, int(ln))
	}
	if it.err != nil {
		return fmt.Errorf("index: %w", it.err)
	}
	if next != dataEnd {
		return corrupt("data blocks end at %d, the bloom filter starts at %d", next, dataEnd)
	}
	return nil
}

func (s *Reader) read(off int64, n int) ([]byte, error) {
	return s.readInto(make([]byte, n), off)
}

// readInto fills buf from off.
func (s *Reader) readInto(buf []byte, off int64) ([]byte, error) {
	if _, err := s.r.ReadAt(buf, off); err != nil {
		if err == io.EOF {
			return nil, corrupt("short read at %d", off)
		}
		return nil, fmt.Errorf("segment: read at %d: %w", off, err)
	}
	return buf, nil
}

// block reads and checks data block i into buf, or into a new buffer when
// buf is nil.
func (s *Reader) block(i int, buf *[]byte) (block, error) {
	var raw []byte
	var err error
	if buf == nil {
		raw, err = s.read(s.offs[i], s.sizes[i])
	} else {
		if cap(*buf) < s.sizes[i] {
			*buf = make([]byte, s.sizes[i])
		}
		raw, err = s.readInto((*buf)[:s.sizes[i]], s.offs[i])
	}
	if err != nil {
		return block{}, err
	}
	b, err := parseBlock(raw, false)
	if err != nil {
		return block{}, fmt.Errorf("data block %d: %w", i, err)
	}
	return b, nil
}

// Info describes the segment. Its slices must not be modified.
func (s *Reader) Info() Info { return s.info }

// MayContain reports whether the segment may hold a version of key: false
// is certain, true is right about 99% of the time at 10 bits per key.
func (s *Reader) MayContain(key []byte) bool {
	return s.info.Entries > 0 && s.bloom.mayContain(hashKey(key))
}

// Get returns the newest version of key at or before rev, deletion markers
// included; ok is false when the segment has none. The entry's slices are
// the caller's.
func (s *Reader) Get(key []byte, rev uint64) (e Entry, ok bool, err error) {
	if !s.MayContain(key) {
		return Entry{}, false, nil
	}
	i := s.find(key, rev)
	if i == len(s.offs) {
		return Entry{}, false, nil
	}
	// Get copies what it returns, so its block buffer goes back to a pool.
	buf := blockBufs.Get().(*[]byte)
	defer func() {
		if cap(*buf) <= maxPooledBlock {
			blockBufs.Put(buf)
		}
	}()
	b, err := s.block(i, buf)
	if err != nil {
		return Entry{}, false, err
	}
	var it blockIter
	it.init(b)
	if !it.seek(key, rev) {
		if it.err != nil {
			return Entry{}, false, it.err
		}
		return Entry{}, false, corrupt("data block %d ends before its index key", i)
	}
	if !it.keyEqual(key) {
		return Entry{}, false, nil
	}
	return Entry{Key: bytes.Clone(it.key), Rev: it.rev, Deleted: it.deleted, Value: bytes.Clone(it.value)}, true, nil
}

// blockBufs holds the block buffers of finished Gets, up to
// maxPooledBlock bytes each: a block holding one large value is not kept.
var blockBufs = sync.Pool{New: func() any { return new([]byte) }}

const maxPooledBlock = 64 << 10

// find returns the first block whose last internal key is at or after
// (key, rev): the only block that can hold the first entry there.
func (s *Reader) find(key []byte, rev uint64) int {
	return sort.Search(len(s.offs), func(i int) bool {
		return Compare(s.lastKeys[i], s.lastRevs[i], key, rev) >= 0
	})
}

// Iter walks a segment's entries in internal-key order.
type Iter struct {
	s   *Reader
	blk int // current block; len(s.offs) when exhausted
	it  blockIter
	err error
	ok  bool
}

// NewIter returns an iterator positioned before the first entry.
func (s *Reader) NewIter() *Iter {
	return &Iter{s: s, blk: -1}
}

// load makes block i current, not yet positioned.
func (x *Iter) load(i int) bool {
	x.blk = i
	if i >= len(x.s.offs) {
		x.ok = false
		return false
	}
	b, err := x.s.block(i, nil)
	if err != nil {
		x.err, x.ok = err, false
		return false
	}
	x.it.init(b)
	return true
}

// settle records the outcome of a move within the current block.
func (x *Iter) settle(ok bool) bool {
	x.ok = ok
	if !ok && x.it.err != nil {
		x.err = x.it.err
	}
	return ok
}

// First moves to the first entry.
func (x *Iter) First() bool {
	if x.err != nil {
		return false
	}
	if !x.load(0) {
		return false
	}
	return x.settle(x.it.first())
}

// Seek moves to the first entry at or after (key, rev): for a key that is
// in the segment, the newest version at or before rev if there is one.
func (x *Iter) Seek(key []byte, rev uint64) bool {
	if x.err != nil {
		return false
	}
	if !x.load(x.s.find(key, rev)) {
		return false
	}
	if !x.settle(x.it.seek(key, rev)) && x.err == nil {
		x.err = corrupt("data block %d ends before its index key", x.blk)
	}
	return x.ok
}

// Next moves to the following entry. It checks the order across blocks
// and that each block ends with the key the index names for it.
func (x *Iter) Next() bool {
	if !x.ok {
		return false
	}
	if x.it.nextEntry() {
		return true
	}
	if x.it.err != nil {
		return x.settle(false)
	}
	i := x.blk
	if Compare(x.it.key, x.it.rev, x.s.lastKeys[i], x.s.lastRevs[i]) != 0 {
		x.err, x.ok = corrupt("data block %d does not end with its index key", i), false
		return false
	}
	if !x.load(i + 1) {
		return false
	}
	if !x.settle(x.it.first()) {
		return false
	}
	if Compare(x.s.lastKeys[i], x.s.lastRevs[i], x.it.key, x.it.rev) >= 0 {
		x.err, x.ok = corrupt("data block %d does not follow block %d", i+1, i), false
		return false
	}
	return true
}

// Valid reports whether the iterator is at an entry.
func (x *Iter) Valid() bool { return x.ok }

// Entry returns the current entry. Its slices are valid until the iterator
// moves; copy them to keep them.
func (x *Iter) Entry() Entry {
	return Entry{Key: x.it.key, Rev: x.it.rev, Deleted: x.it.deleted, Value: x.it.value}
}

// Err returns the error that stopped the iterator, if any.
func (x *Iter) Err() error { return x.err }
