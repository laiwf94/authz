package replication

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Preamble opens every stream, so a follower that reaches something else
// (a proxy's page, an older server) fails at once instead of reading it
// as frames.
const Preamble = "AZREPL1\n"

// MaxFrameSize bounds one frame's payload. A change frame holds one
// committed batch; the APIs bound a batch far below this.
const MaxFrameSize = 256 << 20

// frameHeader is the kind byte and the payload length; the CRC-32C of the
// header and payload follows the payload.
const frameHeader = 5

// FrameKind says what a frame carries.
type FrameKind byte

const (
	// FrameChange carries one committed batch.
	FrameChange FrameKind = 'C'
	// FrameHeartbeat carries the leader's head, minimum revision and clock.
	FrameHeartbeat FrameKind = 'H'
	// FrameError ends a stream with the reason the leader stopped it.
	FrameError FrameKind = 'E'
	// FrameCheckpoint opens a checkpoint: the revision it holds and the
	// leader's minimum revision and head when it started.
	FrameCheckpoint FrameKind = 'S'
	// FrameItems carries items of a checkpoint, in key order.
	FrameItems FrameKind = 'I'
	// FrameCheckpointEnd closes a checkpoint with how many items it held.
	FrameCheckpointEnd FrameKind = 'D'
)

func (k FrameKind) String() string {
	switch k {
	case FrameChange:
		return "change"
	case FrameHeartbeat:
		return "heartbeat"
	case FrameError:
		return "error"
	case FrameCheckpoint:
		return "checkpoint"
	case FrameItems:
		return "items"
	case FrameCheckpointEnd:
		return "checkpoint end"
	}
	return fmt.Sprintf("FrameKind(%#x)", byte(k))
}

// Heartbeat is the leader's state when it sent the frame. A follower
// compares Head with what it has applied to know its lag, and Time with
// its own clock to know the leader is still there.
type Heartbeat struct {
	Head        storage.Revision
	MinRevision storage.Revision
	Time        time.Time
}

// Checkpoint describes a checkpoint: its opening frame gives Revision,
// MinRevision and Head, its closing frame Revision and Items.
type Checkpoint struct {
	// Revision is the revision whose state the checkpoint holds.
	Revision storage.Revision
	// MinRevision and Head are the leader's when the checkpoint started.
	MinRevision, Head storage.Revision
	// Items is how many items the checkpoint held.
	Items uint64
}

// Frame is one decoded frame. Exactly one of Change, Heartbeat, Err,
// Checkpoint and Items is meaningful, as Kind says.
type Frame struct {
	Kind       FrameKind
	Change     storage.Change
	Heartbeat  Heartbeat
	Err        *StreamError
	Checkpoint Checkpoint
	Items      []storage.Item
}

// ErrCorrupt means a stream's bytes are not a valid frame: a bad checksum,
// an unknown kind, a malformed payload or a frame over MaxFrameSize.
var ErrCorrupt = errors.New("replication: corrupt frame")

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func appendFrame(dst []byte, kind FrameKind, payload []byte) []byte {
	start := len(dst)
	dst = append(dst, byte(kind))
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload)))
	dst = append(dst, payload...)
	return binary.BigEndian.AppendUint32(dst, crc32.Checksum(dst[start:], castagnoli))
}

// AppendChange appends c as a change frame. It fails when c has no
// mutations, a mutation breaks the storage limits or key order, or the
// frame would pass MaxFrameSize.
func AppendChange(dst []byte, c storage.Change) ([]byte, error) {
	if c.Revision == 0 || len(c.Mutations) == 0 {
		return dst, fmt.Errorf("replication: change at revision %d with %d mutations", c.Revision, len(c.Mutations))
	}
	// Check everything and size the payload before building it.
	size := 2 * binary.MaxVarintLen64
	for i, m := range c.Mutations {
		if err := storage.ValidateKey(m.Key); err != nil {
			return dst, err
		}
		if i > 0 && bytes.Compare(c.Mutations[i-1].Key, m.Key) >= 0 {
			return dst, fmt.Errorf("replication: revision %d: keys out of order at %q", c.Revision, m.Key)
		}
		if !m.Delete && len(m.Value) > storage.MaxValueSize {
			return dst, fmt.Errorf("%w: value of %d bytes", storage.ErrInvalid, len(m.Value))
		}
		size += 1 + 2*binary.MaxVarintLen64 + len(m.Key)
		if !m.Delete {
			size += len(m.Value)
		}
		if size > MaxFrameSize {
			return dst, fmt.Errorf("replication: revision %d is over %d bytes", c.Revision, MaxFrameSize)
		}
	}
	p := make([]byte, 0, size)
	p = binary.AppendUvarint(p, uint64(c.Revision))
	p = binary.AppendUvarint(p, uint64(len(c.Mutations)))
	for _, m := range c.Mutations {
		if m.Delete {
			p = append(p, 1)
		} else {
			p = append(p, 0)
		}
		p = binary.AppendUvarint(p, uint64(len(m.Key)))
		p = append(p, m.Key...)
		if !m.Delete {
			p = binary.AppendUvarint(p, uint64(len(m.Value)))
			p = append(p, m.Value...)
		}
	}
	return appendFrame(dst, FrameChange, p), nil
}

// AppendHeartbeat appends h as a heartbeat frame.
func AppendHeartbeat(dst []byte, h Heartbeat) []byte {
	p := binary.AppendUvarint(nil, uint64(h.Head))
	p = binary.AppendUvarint(p, uint64(h.MinRevision))
	p = binary.AppendVarint(p, h.Time.UnixNano())
	return appendFrame(dst, FrameHeartbeat, p)
}

// AppendError appends e as an error frame.
func AppendError(dst []byte, e *StreamError) []byte {
	p := binary.AppendUvarint(nil, uint64(len(e.Code)))
	p = append(p, e.Code...)
	p = append(p, e.Message...)
	return appendFrame(dst, FrameError, p)
}

// AppendCheckpoint appends a checkpoint's opening frame.
func AppendCheckpoint(dst []byte, c Checkpoint) []byte {
	p := binary.AppendUvarint(nil, uint64(c.Revision))
	p = binary.AppendUvarint(p, uint64(c.MinRevision))
	p = binary.AppendUvarint(p, uint64(c.Head))
	return appendFrame(dst, FrameCheckpoint, p)
}

// AppendCheckpointEnd appends a checkpoint's closing frame.
func AppendCheckpointEnd(dst []byte, c Checkpoint) []byte {
	p := binary.AppendUvarint(nil, uint64(c.Revision))
	p = binary.AppendUvarint(p, c.Items)
	return appendFrame(dst, FrameCheckpointEnd, p)
}

// ItemsSize is what an item adds to an items frame's payload.
func ItemsSize(it storage.Item) int {
	return 3*binary.MaxVarintLen64 + len(it.Key) + len(it.Value)
}

// AppendItems appends items as an items frame. It fails when there are
// none, an item breaks the storage limits, the key order or has no
// revision, or the frame would pass MaxFrameSize.
func AppendItems(dst []byte, items []storage.Item) ([]byte, error) {
	if len(items) == 0 {
		return dst, errors.New("replication: items frame with no items")
	}
	size := binary.MaxVarintLen64
	for i, it := range items {
		if err := storage.ValidateKey(it.Key); err != nil {
			return dst, err
		}
		if i > 0 && bytes.Compare(items[i-1].Key, it.Key) >= 0 {
			return dst, fmt.Errorf("replication: checkpoint keys out of order at %q", it.Key)
		}
		if len(it.Value) > storage.MaxValueSize {
			return dst, fmt.Errorf("%w: value of %d bytes", storage.ErrInvalid, len(it.Value))
		}
		if it.ModRevision == 0 {
			return dst, fmt.Errorf("replication: checkpoint item %q has no revision", it.Key)
		}
		if size += ItemsSize(it); size > MaxFrameSize {
			return dst, fmt.Errorf("replication: items frame is over %d bytes", MaxFrameSize)
		}
	}
	p := make([]byte, 0, size)
	p = binary.AppendUvarint(p, uint64(len(items)))
	for _, it := range items {
		p = binary.AppendUvarint(p, uint64(len(it.Key)))
		p = append(p, it.Key...)
		p = binary.AppendUvarint(p, uint64(it.ModRevision))
		p = binary.AppendUvarint(p, uint64(len(it.Value)))
		p = append(p, it.Value...)
	}
	return appendFrame(dst, FrameItems, p), nil
}

// FrameReader decodes frames from a stream.
type FrameReader struct {
	r   *bufio.Reader
	buf bytes.Buffer
}

// NewFrameReader reads frames from r, which must start after the preamble.
func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{r: bufio.NewReaderSize(r, 64<<10)}
}

// ReadPreamble reads and checks the preamble.
func (fr *FrameReader) ReadPreamble() error {
	var p [len(Preamble)]byte
	if _, err := io.ReadFull(fr.r, p[:]); err != nil {
		return fmt.Errorf("replication: reading preamble: %w", err)
	}
	if string(p[:]) != Preamble {
		return fmt.Errorf("%w: stream does not start with %q", ErrCorrupt, Preamble)
	}
	return nil
}

// Read returns the next frame. It returns io.EOF at a clean end between
// frames, io.ErrUnexpectedEOF when the stream ends inside one, and an
// error wrapping ErrCorrupt when the bytes are not a valid frame. A
// returned change's slices are its own.
func (fr *FrameReader) Read() (Frame, error) {
	var h [frameHeader]byte
	if _, err := io.ReadFull(fr.r, h[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxFrameSize {
		return Frame{}, fmt.Errorf("%w: frame of %d bytes", ErrCorrupt, n)
	}
	// Grow with what arrives rather than trusting the length up front.
	fr.buf.Reset()
	fr.buf.Grow(int(min(n, 64<<10)))
	if _, err := io.CopyN(&fr.buf, fr.r, int64(n)); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	var sum [4]byte
	if _, err := io.ReadFull(fr.r, sum[:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	payload := fr.buf.Bytes()
	crc := crc32.Update(crc32.Checksum(h[:], castagnoli), castagnoli, payload)
	if crc != binary.BigEndian.Uint32(sum[:]) {
		return Frame{}, fmt.Errorf("%w: checksum mismatch", ErrCorrupt)
	}
	return decodePayload(FrameKind(h[0]), payload)
}

func decodePayload(kind FrameKind, p []byte) (Frame, error) {
	d := decoder{p: p}
	f := Frame{Kind: kind}
	switch kind {
	case FrameChange:
		f.Change.Revision = storage.Revision(d.uvarint())
		n := d.uvarint()
		if d.err == nil && (f.Change.Revision == 0 || n == 0 || n > uint64(len(d.p))) {
			d.fail("revision %d with %d mutations", f.Change.Revision, n)
		}
		if d.err == nil {
			f.Change.Mutations = make([]storage.Mutation, 0, n)
		}
		for i := uint64(0); i < n && d.err == nil; i++ {
			var m storage.Mutation
			switch op := d.byte(); op {
			case 0:
			case 1:
				m.Delete = true
			default:
				d.fail("unknown operation %d", op)
			}
			m.Key = d.bytes(storage.MaxKeySize)
			if d.err == nil && len(m.Key) == 0 {
				d.fail("empty key")
			}
			if !m.Delete {
				m.Value = d.bytes(storage.MaxValueSize)
			}
			if d.err == nil && i > 0 && bytes.Compare(f.Change.Mutations[i-1].Key, m.Key) >= 0 {
				d.fail("keys out of order")
			}
			f.Change.Mutations = append(f.Change.Mutations, m)
		}
	case FrameHeartbeat:
		f.Heartbeat.Head = storage.Revision(d.uvarint())
		f.Heartbeat.MinRevision = storage.Revision(d.uvarint())
		ns := d.varint()
		if d.err == nil && f.Heartbeat.MinRevision > f.Heartbeat.Head {
			d.fail("minimum revision %d after head %d", f.Heartbeat.MinRevision, f.Heartbeat.Head)
		}
		f.Heartbeat.Time = time.Unix(0, ns)
	case FrameCheckpoint:
		f.Checkpoint.Revision = storage.Revision(d.uvarint())
		f.Checkpoint.MinRevision = storage.Revision(d.uvarint())
		f.Checkpoint.Head = storage.Revision(d.uvarint())
		if c := f.Checkpoint; d.err == nil && (c.Revision < c.MinRevision || c.Revision > c.Head) {
			d.fail("revision %d outside %d to %d", c.Revision, c.MinRevision, c.Head)
		}
	case FrameItems:
		n := d.uvarint()
		// An item takes at least three bytes.
		if d.err == nil && (n == 0 || n > uint64(len(d.p))/3) {
			d.fail("%d items", n)
		}
		if d.err == nil {
			f.Items = make([]storage.Item, 0, n)
		}
		for i := uint64(0); i < n && d.err == nil; i++ {
			var it storage.Item
			it.Key = d.bytes(storage.MaxKeySize)
			it.ModRevision = storage.Revision(d.uvarint())
			it.Value = d.bytes(storage.MaxValueSize)
			switch {
			case d.err != nil:
			case len(it.Key) == 0:
				d.fail("empty key")
			case it.ModRevision == 0:
				d.fail("item with no revision")
			case i > 0 && bytes.Compare(f.Items[i-1].Key, it.Key) >= 0:
				d.fail("keys out of order")
			}
			f.Items = append(f.Items, it)
		}
	case FrameCheckpointEnd:
		f.Checkpoint.Revision = storage.Revision(d.uvarint())
		f.Checkpoint.Items = d.uvarint()
	case FrameError:
		code := d.bytes(64)
		f.Err = &StreamError{Code: string(code), Message: string(d.p)}
		d.p = nil
	default:
		return Frame{}, fmt.Errorf("%w: unknown kind %#x", ErrCorrupt, byte(kind))
	}
	if d.err == nil && len(d.p) > 0 {
		d.fail("%d trailing bytes", len(d.p))
	}
	if d.err != nil {
		return Frame{}, fmt.Errorf("%w: %s frame: %v", ErrCorrupt, kind, d.err)
	}
	return f, nil
}

type decoder struct {
	p   []byte
	err error
}

func (d *decoder) fail(format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf(format, args...)
	}
}

func (d *decoder) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.p)
	if n <= 0 {
		d.fail("bad varint")
		return 0
	}
	d.p = d.p[n:]
	return v
}

func (d *decoder) varint() int64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Varint(d.p)
	if n <= 0 {
		d.fail("bad varint")
		return 0
	}
	d.p = d.p[n:]
	return v
}

func (d *decoder) byte() byte {
	if d.err != nil {
		return 0
	}
	if len(d.p) == 0 {
		d.fail("short payload")
		return 0
	}
	b := d.p[0]
	d.p = d.p[1:]
	return b
}

// bytes reads a length-prefixed string of at most limit bytes, copied.
func (d *decoder) bytes(limit int) []byte {
	n := d.uvarint()
	if d.err != nil {
		return nil
	}
	if n > uint64(limit) || n > uint64(len(d.p)) {
		d.fail("length %d", n)
		return nil
	}
	b := bytes.Clone(d.p[:n])
	if b == nil {
		b = []byte{}
	}
	d.p = d.p[n:]
	return b
}
