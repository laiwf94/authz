// Package segment writes and reads immutable sorted segment files: the
// on-disk runs the disk store (internal/platform/diskstore) flushes its
// memtable into and compacts. A segment holds versioned entries, each a
// key, a revision, a value or a deletion marker, in internal-key order:
// keys ascending by bytes.Compare and, for one key, revisions descending,
// so the first entry at or after (key, rev) is the version a reader at
// rev sees.
//
// The file is a run of data blocks, a bloom filter block, an index block
// and a fixed-size footer:
//
//	data block 0 | ... | data block n-1 | bloom | index | footer
//
// A data block is a run of entries with prefix-compressed keys, then its
// restart offsets, then their count, then a CRC-32C of everything before
// it in the block:
//
//	entry*  restart uint32*  nrestarts uint32  crc uint32
//	entry = shared uvarint | unshared uvarint | vlen uvarint |
//	        rev<<1|deleted uvarint | key[shared:] | value
//
// Every RestartInterval-th entry stores its whole key (shared is 0) and its
// offset is a restart point, so a lookup binary-searches the restarts and
// decodes at most RestartInterval entries. The index block has the same
// format; it holds one entry per data block whose key and revision are the
// block's last internal key and whose value is the block's offset and size
// as uvarints. The bloom block holds the filter over the distinct keys and
// its CRC. The footer is 72 bytes, all little-endian:
//
//	index offset uint64 | index size uint32 | bloom offset uint64 |
//	bloom size uint32 | entries uint64 | keys uint64 | min rev uint64 |
//	max rev uint64 | version uint32 | crc uint32 (of the 60 bytes before
//	it) | magic uint64
//
// Every byte of a segment is covered by a CRC: Open checks the footer, the
// index and the bloom filter, and each data block is checked when it is
// read, so a damaged segment fails with ErrCorrupt instead of answering
// wrongly. Segments are written once and never modified; the writer does
// not sync, the caller fsyncs and renames the finished file into place.
package segment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Version is the format version this package writes and reads.
const Version = 1

const (
	magic      = 0x31766765736a7a61 // "azjsegv1" little-endian
	footerSize = 72
	// MaxRevision is the largest revision an entry can carry: the tag
	// shifts it left by one to make room for the deletion bit.
	MaxRevision = 1<<63 - 1
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

func crcOf(p []byte) uint32 { return crc32.Checksum(p, crcTable) }

// Errors.
var (
	// ErrCorrupt means the segment's bytes are damaged or not a segment.
	ErrCorrupt = errors.New("segment: corrupt")
	// ErrOrder means entries were added out of internal-key order.
	ErrOrder = errors.New("segment: entries out of order")
)

func corrupt(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrCorrupt}, args...)...)
}

// Entry is one version of a key.
type Entry struct {
	Key     []byte
	Rev     uint64
	Deleted bool   // a deletion marker; Value is empty
	Value   []byte // empty for a deletion
}

// Compare orders internal keys: by key ascending, then by revision
// descending.
func Compare(k1 []byte, r1 uint64, k2 []byte, r2 uint64) int {
	if c := bytes.Compare(k1, k2); c != 0 {
		return c
	}
	switch {
	case r1 > r2:
		return -1
	case r1 < r2:
		return 1
	}
	return 0
}

// Options configures a Writer. Zero fields take their defaults.
type Options struct {
	// BlockSize is the size a data block is cut at, before its restarts and
	// CRC: a block ends with the first entry that reaches it. Default 4 KiB.
	BlockSize int
	// RestartInterval is how many entries share a restart point. Default 16.
	RestartInterval int
	// BloomBitsPerKey sizes the filter: about 1% false positives at 10.
	// Default 10.
	BloomBitsPerKey int
}

func (o Options) withDefaults() Options {
	if o.BlockSize <= 0 {
		o.BlockSize = 4 << 10
	}
	if o.RestartInterval <= 0 {
		o.RestartInterval = 16
	}
	if o.BloomBitsPerKey <= 0 {
		o.BloomBitsPerKey = 10
	}
	return o
}

// Info describes a finished segment.
type Info struct {
	Entries  uint64 // versions, deletion markers included
	Keys     uint64 // distinct keys
	Blocks   int    // data blocks
	MinRev   uint64 // smallest revision; 0 when empty
	MaxRev   uint64 // largest revision; 0 when empty
	Size     int64  // bytes in the file
	Smallest []byte // first key; nil when empty
	Largest  []byte // last key; nil when empty
}

// Writer writes one segment to an io.Writer. Entries must be added in
// strictly increasing internal-key order.
type Writer struct {
	w      io.Writer
	opts   Options
	off    int64
	data   blockBuilder
	index  blockBuilder
	hashes []uint64 // one per distinct key, for the bloom filter
	info   Info
	last   []byte // the last entry's key
	lastRv uint64
	any    bool
	done   bool
	err    error
}

// NewWriter returns a writer that writes a segment to w.
func NewWriter(w io.Writer, opts Options) *Writer {
	opts = opts.withDefaults()
	return &Writer{
		w:     w,
		opts:  opts,
		data:  blockBuilder{interval: opts.RestartInterval},
		index: blockBuilder{interval: 1},
	}
}

// Add appends e. Its key and value are copied.
func (w *Writer) Add(e Entry) error {
	if w.err != nil {
		return w.err
	}
	if w.done {
		return errors.New("segment: add after finish")
	}
	if len(e.Key) == 0 {
		return errors.New("segment: empty key")
	}
	if e.Rev > MaxRevision {
		return fmt.Errorf("segment: revision %d exceeds %d", e.Rev, uint64(MaxRevision))
	}
	if e.Deleted && len(e.Value) > 0 {
		return errors.New("segment: a deletion marker has no value")
	}
	newKey := true
	if w.any {
		c := Compare(w.last, w.lastRv, e.Key, e.Rev)
		if c >= 0 {
			return fmt.Errorf("%w: %q@%d after %q@%d", ErrOrder, e.Key, e.Rev, w.last, w.lastRv)
		}
		newKey = !bytes.Equal(w.last, e.Key)
	}
	if newKey {
		w.hashes = append(w.hashes, hashKey(e.Key))
		w.info.Keys++
		if !w.any {
			w.info.Smallest = bytes.Clone(e.Key)
		}
	}
	if !w.any || e.Rev < w.info.MinRev {
		w.info.MinRev = e.Rev
	}
	w.info.MaxRev = max(w.info.MaxRev, e.Rev)
	w.info.Entries++
	w.data.add(e.Key, e.Rev, e.Deleted, e.Value)
	w.last = append(w.last[:0], e.Key...)
	w.lastRv = e.Rev
	w.any = true
	if w.data.size() >= w.opts.BlockSize {
		w.flushBlock()
	}
	return w.err
}

// flushBlock writes the pending data block and indexes it by its last
// internal key.
func (w *Writer) flushBlock() {
	if w.data.empty() {
		return
	}
	off, n := w.writeBlock(&w.data)
	var h []byte
	h = binary.AppendUvarint(h, uint64(off))
	h = binary.AppendUvarint(h, uint64(n))
	w.index.add(w.last, w.lastRv, false, h)
	w.info.Blocks++
}

// writeBlock finishes b, writes it and resets it.
func (w *Writer) writeBlock(b *blockBuilder) (int64, int) {
	buf := b.finish()
	off := w.write(buf)
	b.reset()
	return off, len(buf)
}

func (w *Writer) write(p []byte) int64 {
	off := w.off
	if w.err != nil {
		return off
	}
	n, err := w.w.Write(p)
	w.off += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return off
}

// Finish writes the last data block, the bloom filter, the index and the
// footer. The writer cannot be used after it.
func (w *Writer) Finish() (Info, error) {
	if w.err != nil {
		return Info{}, w.err
	}
	if w.done {
		return Info{}, errors.New("segment: finish called twice")
	}
	w.done = true
	w.flushBlock()

	bloom := buildBloom(w.hashes, w.opts.BloomBitsPerKey)
	bloom = binary.LittleEndian.AppendUint32(bloom, crcOf(bloom))
	bloomOff := w.write(bloom)
	indexOff, indexLen := w.writeBlock(&w.index)

	var f [footerSize]byte
	binary.LittleEndian.PutUint64(f[0:], uint64(indexOff))
	binary.LittleEndian.PutUint32(f[8:], uint32(indexLen))
	binary.LittleEndian.PutUint64(f[12:], uint64(bloomOff))
	binary.LittleEndian.PutUint32(f[20:], uint32(len(bloom)))
	binary.LittleEndian.PutUint64(f[24:], w.info.Entries)
	binary.LittleEndian.PutUint64(f[32:], w.info.Keys)
	binary.LittleEndian.PutUint64(f[40:], w.info.MinRev)
	binary.LittleEndian.PutUint64(f[48:], w.info.MaxRev)
	binary.LittleEndian.PutUint32(f[56:], Version)
	binary.LittleEndian.PutUint32(f[60:], crcOf(f[:60]))
	binary.LittleEndian.PutUint64(f[64:], magic)
	w.write(f[:])
	if w.err != nil {
		return Info{}, w.err
	}
	if w.any {
		w.info.Largest = bytes.Clone(w.last)
	}
	w.info.Size = w.off
	return w.info, nil
}
