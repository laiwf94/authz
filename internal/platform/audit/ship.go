package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Shipping
//
// A Shipper copies the log, in batches and in order, to a remote
// append-only sink (a SIEM collector, an archive, cmd/authz-sink). A batch
// holds whole records of one segment, a contiguous range of sequence
// numbers, the hash of the record before the range ("prev") and the hash of
// its last record ("head"):
//
//	{"log":"node-1","segment":"audit.jsonl.00000000000000002389","first":2400,"last":2611,
//	 "prev":"<hex>","head":"<hex>","count":212,"bytes":81234}
//	<record 2400, its exact bytes>
//	…
//	<record 2611>
//
// The header is one JSON line and each record follows as the line it is in
// the log, so the sink stores the very bytes the chain hashes. The segment
// is the name the file holding the records has, or will have once it is
// rotated out: SegmentPath of its first record, so it does not change when
// the active file rotates. A sink accepts a batch only if it starts right
// after the sink's last record and its prev is that record's hash, every
// record links to the one before it, and head is the hash of the last: a
// gap, a repeat, a reordering or an edit is refused, and the sink answers
// with the position it holds.
//
// The position the sink acknowledged (a record count and the hash of the
// last record) is kept beside the log as FILE.shipped.NAME (ShippedPath),
// replaced atomically after every acknowledgement. On start the shipper
// asks the sink for its position and compares:
//
//   - the same position: ship on from it;
//   - the sink is ahead (it stored a batch whose answer was lost in a crash):
//     if the log's record at the sink's position has the sink's hash, take
//     the sink's position, otherwise the two chains differ (ErrShipDiverged);
//   - the sink is behind: it lost records it had acknowledged, which an
//     append-only sink must not, so nothing is shipped (ErrSinkBehind) until
//     an operator looks and removes FILE.shipped.NAME.
//
// The shipper checks the chain of what it reads as well: a batch whose
// first record does not link to the acknowledged head, or a log that holds
// fewer records than were acknowledged, is ErrShipDiverged. Records that
// retention removed before they were shipped are ErrShipGap.
//
// Delivery is at least once in the sense that a batch is sent again until
// it is acknowledged, and exactly once in the sink's store, which refuses
// anything it already holds.

// Batch limits.
const (
	DefaultShipRecords = 1000
	DefaultShipBytes   = 1 << 20
	MaxShipRecords     = 100000
	MaxShipBytes       = 64 << 20
)

// Errors of shipping.
var (
	// ErrShipDiverged means the log and the acknowledged position, or the
	// log and the sink, disagree about a record's hash, or the log holds
	// fewer records than were acknowledged.
	ErrShipDiverged = errors.New("audit: the log and the shipped records differ")
	// ErrSinkBehind means the sink holds fewer records than it acknowledged.
	ErrSinkBehind = errors.New("audit: the sink holds fewer records than it acknowledged")
	// ErrShipGap means the records after the acknowledged position were
	// removed by retention before they were shipped.
	ErrShipGap = errors.New("audit: records that were never shipped have been removed")
)

// Position is how much of a log a sink holds: Size records, the last of
// which hashes to Head (Genesis when Size is 0).
type Position struct {
	Size uint64 `json:"size"`
	Head string `json:"head"`
}

// BatchHeader is the first line of a batch.
type BatchHeader struct {
	Log     string `json:"log"`
	Segment string `json:"segment"`
	First   uint64 `json:"first"`
	Last    uint64 `json:"last"`
	Prev    string `json:"prev"`
	Head    string `json:"head"`
	Count   int    `json:"count"`
	Bytes   int    `json:"bytes"`
}

// Batch is a header and its records, each the exact bytes of its line
// without the newline.
type Batch struct {
	BatchHeader
	Records [][]byte
}

// Encode returns the batch as it is sent: the header line, then each record
// on its own line.
func (b Batch) Encode() ([]byte, error) {
	h := b.BatchHeader
	h.Count = len(b.Records)
	h.Bytes = 0
	for _, r := range b.Records {
		h.Bytes += len(r) + 1
	}
	hl, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(hl)+1+h.Bytes)
	out = append(append(out, hl...), '\n')
	for _, r := range b.Records {
		out = append(append(out, r...), '\n')
	}
	return out, nil
}

// DecodeBatch reads an encoded batch, holding at most maxBytes of records,
// and checks that its header describes its records and that they form a
// chain from Prev to Head with consecutive sequence numbers. It does not
// check where the batch fits; the sink does.
func DecodeBatch(body []byte, maxBytes int) (Batch, error) {
	nl := bytes.IndexByte(body, '\n')
	if nl < 0 {
		return Batch{}, errors.New("no header line")
	}
	var b Batch
	dec := json.NewDecoder(bytes.NewReader(body[:nl]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b.BatchHeader); err != nil {
		return Batch{}, fmt.Errorf("header: %v", err)
	}
	h := b.BatchHeader
	if !validLogName(h.Log) {
		return Batch{}, fmt.Errorf("log name %q is not 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", h.Log)
	}
	if h.Count < 1 || h.Count > MaxShipRecords || h.Bytes < 0 || h.Bytes > maxBytes {
		return Batch{}, fmt.Errorf("a batch holds 1 to %d records and at most %d bytes, not %d records of %d bytes", MaxShipRecords, maxBytes, h.Count, h.Bytes)
	}
	if h.First == 0 || h.Last < h.First || h.Last-h.First != uint64(h.Count-1) {
		return Batch{}, fmt.Errorf("records %d to %d are not %d records", h.First, h.Last, h.Count)
	}
	if !isHash(h.Prev) || !isHash(h.Head) {
		return Batch{}, errors.New("prev and head must be lowercase hex SHA-256 hashes")
	}
	segFirst, ok := segmentNumber(h.Segment)
	if !ok || segFirst > h.First || !fileNameRE.MatchString(h.Segment[:strings.LastIndexByte(h.Segment, '.')]) {
		return Batch{}, fmt.Errorf("segment %q is not the name of a segment holding record %d", h.Segment, h.First)
	}
	rest := body[nl+1:]
	if len(rest) != h.Bytes {
		return Batch{}, fmt.Errorf("the header says %d bytes of records, the body has %d", h.Bytes, len(rest))
	}
	b.Records = make([][]byte, 0, h.Count)
	prev := h.Prev
	for i := 0; i < h.Count; i++ {
		j := bytes.IndexByte(rest, '\n')
		if j < 0 {
			return Batch{}, fmt.Errorf("record %d: no newline", h.First+uint64(i))
		}
		line := rest[:j]
		rest = rest[j+1:]
		seq := h.First + uint64(i)
		var r struct {
			Seq   uint64 `json:"seq"`
			Prev  string `json:"prev"`
			Event string `json:"event"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return Batch{}, fmt.Errorf("record %d: %v", seq, err)
		}
		if r.Seq != seq {
			return Batch{}, fmt.Errorf("record %d has sequence number %d", seq, r.Seq)
		}
		if r.Prev != prev {
			return Batch{}, fmt.Errorf("record %d does not link to the record before it", seq)
		}
		if r.Event == EventSegmentStarted && seq != segFirst {
			return Batch{}, fmt.Errorf("record %d starts a segment, but the batch is of segment %s", seq, h.Segment)
		}
		sum := sha256.Sum256(line)
		prev = hex.EncodeToString(sum[:])
		b.Records = append(b.Records, line)
	}
	if len(rest) != 0 {
		return Batch{}, fmt.Errorf("%d bytes after the last record", len(rest))
	}
	if prev != h.Head {
		return Batch{}, fmt.Errorf("record %d does not hash to the head %s", h.Last, h.Head)
	}
	return b, nil
}

// segmentNumber returns the first record a segment's name gives.
func segmentNumber(name string) (uint64, bool) {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 || !validSegmentFile(name) {
		return 0, false
	}
	return segmentFirst(name[:i], name)
}

// fileNameRE is what a shipped log's file name may be.
var fileNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

var logNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func validLogName(s string) bool { return logNameRE.MatchString(s) && !strings.Contains(s, "..") }

// CheckShipName reports whether s may name a shipped log or a sink: 1 to 64
// of a-z, 0-9, '.', '_' and '-', starting with a letter or digit, and no
// "..".
func CheckShipName(s string) error {
	if !validLogName(s) {
		return fmt.Errorf("%q must be 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", s)
	}
	return nil
}

// ShippedPath is where the log at path keeps the position the sink named
// name acknowledged.
func ShippedPath(path, name string) string { return path + ".shipped." + name }

const shippedMagic = "authz audit shipped"

func (p Position) encode() []byte {
	return fmt.Appendf(nil, "%s\n%d\n%s\n", shippedMagic, p.Size, p.Head)
}

func parsePosition(b []byte) (Position, error) {
	lines := strings.Split(string(b), "\n")
	if len(lines) != 4 || lines[0] != shippedMagic || lines[3] != "" {
		return Position{}, errors.New("not an acknowledged position")
	}
	n, err := parseNum(lines[1])
	if err != nil {
		return Position{}, errors.New("bad record count")
	}
	p := Position{Size: n, Head: lines[2]}
	if !isHash(p.Head) || (n == 0) != (p.Head == Genesis) {
		return Position{}, errors.New("bad head hash")
	}
	return p, nil
}

// ReadShipped returns the position recorded in FILE.shipped.NAME, or
// Size 0 and Genesis when there is none.
func ReadShipped(path, name string) (Position, error) {
	b, err := os.ReadFile(ShippedPath(path, name))
	if errors.Is(err, os.ErrNotExist) {
		return Position{Head: Genesis}, nil
	}
	if err != nil {
		return Position{}, fmt.Errorf("audit: %w", err)
	}
	p, err := parsePosition(b)
	if err != nil {
		return Position{}, fmt.Errorf("audit: %s: %v", ShippedPath(path, name), err)
	}
	return p, nil
}

// Sink is where a Shipper sends batches.
type Sink interface {
	// Head returns the position the sink holds.
	Head(ctx context.Context) (Position, error)
	// Ship stores a batch and returns the position after it. A batch that
	// does not continue what the sink holds is refused with a
	// *ConflictError naming the sink's position.
	Ship(ctx context.Context, b Batch) (Position, error)
}

// ConflictError is a sink refusing a batch that does not continue its
// records.
type ConflictError struct {
	Pos Position
	Msg string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("audit: the sink holds %d records (head %s) and refused the batch: %s", e.Pos.Size, shortHash(e.Pos.Head), e.Msg)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// ShipConfig configures a Shipper.
type ShipConfig struct {
	// Path is the log's active file.
	Path string
	// Log is the name the sink knows the log by, and Name the name of the
	// sink, for FILE.shipped.NAME; both as validLogName allows.
	Log  string
	Name string
	Sink Sink
	// MaxRecords and MaxBytes bound a batch (DefaultShipRecords and
	// DefaultShipBytes if zero). A record longer than MaxBytes goes alone.
	MaxRecords int
	MaxBytes   int
	// Interval is how often Run looks for new records when it has shipped
	// all there are (1 s if zero). MinBackoff and MaxBackoff bound the wait
	// after a failure, doubling from one to the other with jitter (1 s and
	// 1 min if zero).
	Interval   time.Duration
	MinBackoff time.Duration
	MaxBackoff time.Duration
	// OnError, if set, is told about every failed round of Run.
	OnError func(error)
	// OnShipped, if set, is told about every record the sink acknowledged,
	// once: after each batch, how many records it held and the position
	// acknowledged, and when the shipper finds the sink holding more than
	// it recorded (an answer lost after the sink stored a batch), how many
	// more and the sink's position.
	OnShipped func(n int, p Position)
}

// Shipper ships one log to one sink. Its methods are safe for concurrent
// use, but a log should have one shipper per sink.
type Shipper struct {
	cfg ShipConfig

	mu     sync.Mutex
	acked  Position
	synced bool // acked agrees with the sink
	rd     shipReader
}

// NewShipper checks cfg and reads the acknowledged position.
func NewShipper(cfg ShipConfig) (*Shipper, error) {
	if cfg.Path == "" || cfg.Sink == nil {
		return nil, errors.New("audit: a shipper needs a log path and a sink")
	}
	if !validLogName(cfg.Log) || !validLogName(cfg.Name) {
		return nil, fmt.Errorf("audit: log name %q and sink name %q must each be 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", cfg.Log, cfg.Name)
	}
	if cfg.MaxRecords == 0 {
		cfg.MaxRecords = DefaultShipRecords
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = DefaultShipBytes
	}
	if cfg.MaxRecords < 1 || cfg.MaxRecords > MaxShipRecords || cfg.MaxBytes < 1 || cfg.MaxBytes > MaxShipBytes {
		return nil, fmt.Errorf("audit: a batch holds 1 to %d records and 1 to %d bytes", MaxShipRecords, MaxShipBytes)
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff < cfg.MinBackoff {
		cfg.MaxBackoff = max(time.Minute, cfg.MinBackoff)
	}
	p, err := ReadShipped(cfg.Path, cfg.Name)
	if err != nil {
		return nil, err
	}
	return &Shipper{cfg: cfg, acked: p, rd: shipReader{path: cfg.Path}}, nil
}

// Acked returns the position the sink last acknowledged.
func (s *Shipper) Acked() Position {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acked
}

// Close releases the file the shipper reads.
func (s *Shipper) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rd.close()
	return nil
}

// ShipOnce sends at most one batch: the records after the acknowledged
// position, up to the batch limits and the end of their segment. It
// returns how many records the sink acknowledged, 0 when there were none
// to send.
func (s *Shipper) ShipOnce(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.synced {
		if err := s.reconcile(ctx); err != nil {
			return 0, err
		}
	}
	from := s.acked.Size + 1
	recs, seg, err := s.rd.read(from, s.cfg.MaxRecords, s.cfg.MaxBytes)
	if err != nil {
		if errors.Is(err, errShipBefore) && s.acked.Size > 0 {
			err = fmt.Errorf("%w: record %d is older than the oldest one kept", ErrShipGap, from)
		} else if errors.Is(err, errShipBefore) {
			// Nothing was acknowledged yet and the log starts later
			// (retention removed its beginning): start at its oldest
			// record, linking to the record before it.
			from, err = s.rd.oldest()
			if err == nil {
				recs, seg, err = s.rd.read(from, s.cfg.MaxRecords, s.cfg.MaxBytes)
			}
		}
		if err != nil {
			return 0, err
		}
	}
	if len(recs) == 0 {
		return 0, nil
	}
	b := Batch{BatchHeader: BatchHeader{Log: s.cfg.Log, Segment: seg, First: from, Last: from + uint64(len(recs)) - 1}, Records: recs}
	prev := s.acked.Head
	if from != s.acked.Size+1 {
		prev = ""
	}
	head, err := chainOf(from, recs, &prev)
	if err != nil {
		s.rd.close()
		return 0, err
	}
	b.Prev, b.Head = prev, head
	p, err := s.cfg.Sink.Ship(ctx, b)
	if err != nil {
		// The sink refused the batch, or may have stored it and lost the
		// answer: the next round asks it where it is.
		s.synced = false
		return 0, err
	}
	if p.Size != b.Last || p.Head != b.Head {
		s.synced = false
		return 0, fmt.Errorf("audit: the sink answered position %d (head %s) to a batch ending at %d (head %s)", p.Size, shortHash(p.Head), b.Last, shortHash(b.Head))
	}
	if err := s.save(p); err != nil {
		return 0, err
	}
	if s.cfg.OnShipped != nil {
		s.cfg.OnShipped(len(recs), p)
	}
	return len(recs), nil
}

// chainOf checks that recs, records from on, link up from *prev (any first
// link when *prev is empty, which is then set to it) and returns the hash
// of the last.
func chainOf(from uint64, recs [][]byte, prev *string) (string, error) {
	link := *prev
	for i, line := range recs {
		var r struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return "", fmt.Errorf("audit: record %d: %v", from+uint64(i), err)
		}
		if i == 0 && link == "" {
			link = r.Prev
			*prev = r.Prev
		}
		if r.Prev != link {
			if i == 0 {
				return "", fmt.Errorf("%w: record %d does not link to the acknowledged record %d", ErrShipDiverged, from, from-1)
			}
			return "", fmt.Errorf("%w: record %d does not link to record %d; run authz audit verify", ErrShipDiverged, from+uint64(i), from+uint64(i)-1)
		}
		sum := sha256.Sum256(line)
		link = hex.EncodeToString(sum[:])
	}
	return link, nil
}

func (s *Shipper) save(p Position) error {
	if err := writeFileAtomic(ShippedPath(s.cfg.Path, s.cfg.Name), p.encode()); err != nil {
		// The sink holds the batch; the next round asks it and catches up.
		s.synced = false
		return fmt.Errorf("audit: recording the acknowledged position: %w", err)
	}
	s.acked = p
	return nil
}

// reconcile compares the acknowledged position with the sink's.
func (s *Shipper) reconcile(ctx context.Context) error {
	q, err := s.cfg.Sink.Head(ctx)
	if err != nil {
		return err
	}
	a := s.acked
	switch {
	case q.Size < a.Size:
		return fmt.Errorf("%w: it holds %d records (head %s), but acknowledged %d; remove %s to ship again from its position",
			ErrSinkBehind, q.Size, shortHash(q.Head), a.Size, ShippedPath(s.cfg.Path, s.cfg.Name))
	case q.Size == a.Size:
		if q.Head != a.Head {
			return fmt.Errorf("%w: the sink's record %d hashes to %s, the acknowledged one to %s", ErrShipDiverged, q.Size, shortHash(q.Head), shortHash(a.Head))
		}
	default:
		h, err := s.rd.hashOf(q.Size)
		if err != nil {
			return err
		}
		if h != q.Head {
			return fmt.Errorf("%w: the sink's record %d hashes to %s, the log's to %s", ErrShipDiverged, q.Size, shortHash(q.Head), shortHash(h))
		}
		if err := s.save(q); err != nil {
			return err
		}
		if s.cfg.OnShipped != nil {
			s.cfg.OnShipped(int(q.Size-a.Size), q)
		}
	}
	s.synced = true
	return nil
}

// Run ships until ctx ends: a batch after another while there are records,
// then a look every Interval, and after a failure a wait that doubles from
// MinBackoff to MaxBackoff. It returns ctx's error.
func (s *Shipper) Run(ctx context.Context) error {
	backoff := s.cfg.MinBackoff
	for {
		n, err := s.ShipOnce(ctx)
		var wait time.Duration
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if s.cfg.OnError != nil {
				s.cfg.OnError(err)
			}
			wait = backoff/2 + rand.N(backoff/2+1)
			backoff = min(backoff*2, s.cfg.MaxBackoff)
		case n == 0:
			backoff = s.cfg.MinBackoff
			wait = s.cfg.Interval
		default:
			backoff = s.cfg.MinBackoff
			if err := ctx.Err(); err != nil {
				return err
			}
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// errShipBefore means the record asked for is before the oldest one kept
// and nothing was acknowledged, so shipping may start at the oldest.
var errShipBefore = errors.New("audit: the record is before the oldest one kept")

// shipReader reads records in order across the segments of a log, keeping
// its place in the file it last read so that each batch costs only its own
// records.
type shipReader struct {
	path  string
	f     *os.File
	first uint64 // the first record of f
	off   int64  // where record next starts in f
	next  uint64
	act   bool // f was the active file when opened
}

func (r *shipReader) close() {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
}

// oldest returns the first record the log still holds, or the one it
// will hold first.
func (r *shipReader) oldest() (uint64, error) {
	first, err := activeFirst(r.path)
	if err != nil {
		return 0, err
	}
	segs, base, err := liveSegments(r.path)
	switch {
	case err != nil:
		return 0, err
	case len(segs) > 0:
		n, _ := segmentFirst(filepath.Base(r.path), filepath.Base(segs[0]))
		return n, nil
	case first != 0:
		return first, nil
	case base != nil:
		return base.size + 1, nil
	}
	return 1, nil
}

func activeFirst(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("audit: %w", err)
	}
	defer f.Close()
	n, err := firstSeq(f)
	if err != nil {
		return 0, fmt.Errorf("audit: %s: %w", path, err)
	}
	return n, nil
}

// hashOf returns the hash of record seq.
func (r *shipReader) hashOf(seq uint64) (string, error) {
	recs, _, err := r.read(seq, 1, 1)
	if errors.Is(err, errShipBefore) {
		return "", fmt.Errorf("%w: record %d was removed by retention", ErrShipGap, seq)
	}
	if err != nil {
		return "", err
	}
	if len(recs) == 0 {
		return "", fmt.Errorf("%w: the sink holds record %d, which the log does not", ErrShipDiverged, seq)
	}
	sum := sha256.Sum256(recs[0])
	return hex.EncodeToString(sum[:]), nil
}

// read returns records from on, at most n of them and about maxBytes
// (always at least one when there is one), all from one file, and the
// segment name of that file. None means record from is not written yet.
func (r *shipReader) read(from uint64, n, maxBytes int) ([][]byte, string, error) {
	for try := 0; ; try++ {
		if r.f == nil || r.next != from {
			if err := r.locate(from); err != nil {
				if errors.Is(err, errChanged) && try < 5 {
					continue
				}
				return nil, "", err
			}
		}
		recs, err := r.lines(n, maxBytes)
		if err != nil || len(recs) > 0 {
			return recs, filepath.Base(SegmentPath(r.path, r.first)), err
		}
		// The end of the file. A rotated-out segment has no more; the
		// active file may have been rotated, and then its writers wrote
		// their last records to it before the path moved on.
		if r.act {
			moved, err := movedAway(r.f, r.path)
			if err != nil {
				return nil, "", fmt.Errorf("audit: %w", err)
			}
			if !moved {
				return nil, "", nil
			}
			r.act = false
			if recs, err := r.lines(n, maxBytes); err != nil || len(recs) > 0 {
				return recs, filepath.Base(SegmentPath(r.path, r.first)), err
			}
		}
		r.close()
		if try >= 5 {
			return nil, "", fmt.Errorf("audit: %s: record %d could not be found; run authz audit verify", r.path, from)
		}
	}
}

// lines reads whole records from the file's position: at most n, and no
// more than maxBytes unless the first alone is longer.
func (r *shipReader) lines(n, maxBytes int) ([][]byte, error) {
	if _, err := r.f.Seek(r.off, io.SeekStart); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	br := bufio.NewReaderSize(r.f, 64<<10)
	var out [][]byte
	size := 0
	for len(out) < n {
		line, err := readLine(br)
		if err == io.EOF || err == errTorn {
			break // the end, or a record still being written
		}
		if err != nil {
			return nil, fmt.Errorf("audit: %s: %w", r.f.Name(), err)
		}
		if len(out) > 0 && size+len(line)+1 > maxBytes {
			break
		}
		var rec struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("audit: %s: record %d: %v", r.f.Name(), r.next, err)
		}
		if rec.Seq != r.next {
			name := r.f.Name()
			r.close()
			return nil, fmt.Errorf("%w: %s holds record %d where record %d belongs", ErrShipDiverged, name, rec.Seq, r.next)
		}
		out = append(out, bytes.Clone(line))
		size += len(line) + 1
		r.off += int64(len(line)) + 1
		r.next++
	}
	return out, nil
}

// locate opens the file holding record from, or the active file when from
// is the next record to be written, and moves to it. errShipBefore means
// from is older than the oldest record kept; errChanged that the files
// changed under it (a rotation or a removal), so it may be tried again.
func (r *shipReader) locate(from uint64) error {
	r.close()
	// The active file first, then the segments: a rotation links the old
	// active file to its segment name before it replaces it, so the list
	// is at least as new as the active file opened.
	af, err := os.Open(r.path)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	first, err := firstSeq(af)
	if err != nil {
		af.Close()
		return fmt.Errorf("audit: %s: %w", r.path, err)
	}
	segs, base, err := liveSegments(r.path)
	if err != nil {
		af.Close()
		return err
	}
	if base != nil && from <= base.size {
		af.Close()
		return errShipBefore
	}
	if first != 0 && first <= from {
		return r.skipTo(af, first, from, true)
	}
	for i := len(segs) - 1; i >= 0; i-- {
		sf, _ := segmentFirst(filepath.Base(r.path), filepath.Base(segs[i]))
		if sf > from {
			continue
		}
		af.Close()
		f, err := os.Open(segs[i])
		if errors.Is(err, os.ErrNotExist) {
			return errChanged
		}
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		return r.skipTo(f, sf, from, false)
	}
	if len(segs) > 0 || first != 0 {
		af.Close()
		return errShipBefore // every file starts after from
	}
	// No records at all yet: from must be the first to come.
	start := uint64(1)
	if base != nil {
		start = base.size + 1
	}
	if from != start {
		af.Close()
		return fmt.Errorf("%w: the log holds no records, but record %d was acknowledged", ErrShipDiverged, from-1)
	}
	r.f, r.first, r.off, r.next, r.act = af, from, 0, from, true
	return nil
}

// skipTo reads f, whose first record is first, up to record from.
func (r *shipReader) skipTo(f *os.File, first, from uint64, act bool) error {
	r.f, r.first, r.off, r.next, r.act = f, first, 0, first, act
	br := bufio.NewReaderSize(f, 64<<10)
	for r.next < from {
		line, err := readLine(br)
		if err == io.EOF || err == errTorn {
			n := r.next - 1
			r.close()
			if act {
				// A file only grows, and record from-1 was acknowledged.
				return fmt.Errorf("%w: the log holds %d records, but record %d was acknowledged", ErrShipDiverged, n, from-1)
			}
			return errChanged
		}
		if err != nil {
			r.close()
			return fmt.Errorf("audit: %s: %w", f.Name(), err)
		}
		r.off += int64(len(line)) + 1
		r.next++
	}
	return nil
}

// Signing
//
// Requests to a sink are signed with a secret the shipper and the sink
// share: "audit-timestamp" carries the Unix time in seconds, and
// "audit-signature" is "v1," and the base64 HMAC-SHA256 of
//
//	<timestamp>.<method> <path>\n<raw body>
//
// so a signature covers what is asked as well as the body, and a sink
// refuses one more than five minutes from its clock. Several signatures may
// be given, space separated, one per secret, so a secret can be rotated
// without a gap.

// SignatureTolerance is how far a request's timestamp may be from the
// sink's clock.
const SignatureTolerance = 5 * time.Minute

// Header names of signed sink requests.
const (
	HeaderShipTimestamp = "Audit-Timestamp"
	HeaderShipSignature = "Audit-Signature"
)

// MinShipSecret is the shortest secret a shipper or a sink accepts.
const MinShipSecret = 32

func shipMAC(secret []byte, ts, method, path string, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	io.WriteString(m, ts)
	io.WriteString(m, ".")
	io.WriteString(m, method)
	io.WriteString(m, " ")
	io.WriteString(m, path)
	io.WriteString(m, "\n")
	m.Write(body)
	return m.Sum(nil)
}

// SignShip sets the signature headers of a request to a sink.
func SignShip(h http.Header, secrets [][]byte, now time.Time, method, path string, body []byte) {
	ts := strconv.FormatInt(now.Unix(), 10)
	sigs := make([]string, len(secrets))
	for i, s := range secrets {
		sigs[i] = "v1," + base64.StdEncoding.EncodeToString(shipMAC(s, ts, method, path, body))
	}
	h.Set(HeaderShipTimestamp, ts)
	h.Set(HeaderShipSignature, strings.Join(sigs, " "))
}

// ErrShipSignature means a sink request's signature is missing, stale or
// wrong.
var ErrShipSignature = errors.New("audit: bad request signature")

// VerifyShip checks a request's signature headers against any of secrets.
func VerifyShip(h http.Header, secrets [][]byte, now time.Time, method, path string, body []byte) error {
	ts := h.Get(HeaderShipTimestamp)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || ts != strconv.FormatInt(sec, 10) {
		return fmt.Errorf("%w: no timestamp", ErrShipSignature)
	}
	if d := now.Sub(time.Unix(sec, 0)); d > SignatureTolerance || d < -SignatureTolerance {
		return fmt.Errorf("%w: the timestamp is %s from now", ErrShipSignature, d.Round(time.Second))
	}
	for _, s := range secrets {
		want := shipMAC(s, ts, method, path, body)
		for _, sig := range strings.Fields(h.Get(HeaderShipSignature)) {
			v, ok := strings.CutPrefix(sig, "v1,")
			if !ok {
				continue
			}
			got, err := base64.StdEncoding.DecodeString(v)
			if err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: no signature matches", ErrShipSignature)
}

// HTTPSink is a Sink reached over HTTP, as cmd/authz-sink serves one:
//
//	GET  <base>/v1/logs/<log>/head      the position, as JSON
//	POST <base>/v1/logs/<log>/batches   an encoded batch; 200 with the new
//	                                    position, 409 with the sink's own
//	                                    when the batch does not continue it
//
// Every request is signed (SignShip). Redirects are not followed: a signed
// batch goes only where it was configured to.
type HTTPSink struct {
	base    *url.URL
	log     string
	secrets [][]byte
	client  *http.Client
	now     func() time.Time
}

// NewHTTPSink returns a sink at base (an http or https URL) for the log
// named log. client should dial through the egress guard; its redirect
// policy is replaced by one that refuses every redirect. nil uses a client
// with a 30 s timeout and no guard.
func NewHTTPSink(base, log string, secrets [][]byte, client *http.Client) (*HTTPSink, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("audit: sink URL %q must be an http or https URL with a host and no query, fragment or user", base)
	}
	if !validLogName(log) {
		return nil, fmt.Errorf("audit: log name %q must be 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", log)
	}
	if len(secrets) == 0 {
		return nil, errors.New("audit: a sink needs a secret")
	}
	for _, s := range secrets {
		if len(s) < MinShipSecret {
			return nil, fmt.Errorf("audit: a sink secret must be at least %d bytes", MinShipSecret)
		}
	}
	var c http.Client
	if client != nil {
		c = *client
	} else {
		c.Timeout = 30 * time.Second
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u.Path = strings.TrimSuffix(u.Path, "/")
	return &HTTPSink{base: u, log: log, secrets: secrets, client: &c, now: time.Now}, nil
}

func (s *HTTPSink) do(ctx context.Context, method, suffix string, body []byte) (Position, error) {
	u := *s.base
	u.Path += "/v1/logs/" + s.log + suffix
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return Position{}, fmt.Errorf("audit: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-ndjson")
	}
	SignShip(req.Header, s.secrets, s.now(), method, u.EscapedPath(), body)
	resp, err := s.client.Do(req)
	if err != nil {
		return Position{}, fmt.Errorf("audit: sink: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Position{}, fmt.Errorf("audit: sink: %w", err)
	}
	var ans struct {
		Position
		Error string `json:"error"`
	}
	jerr := json.Unmarshal(raw, &ans)
	okPos := jerr == nil && isHash(ans.Head) && (ans.Size == 0) == (ans.Head == Genesis)
	switch {
	case resp.StatusCode == http.StatusOK && okPos:
		return ans.Position, nil
	case resp.StatusCode == http.StatusConflict && okPos:
		return Position{}, &ConflictError{Pos: ans.Position, Msg: ans.Error}
	case ans.Error != "":
		return Position{}, fmt.Errorf("audit: sink answered %s: %s", resp.Status, ans.Error)
	default:
		return Position{}, fmt.Errorf("audit: sink answered %s", resp.Status)
	}
}

// Head implements Sink.
func (s *HTTPSink) Head(ctx context.Context) (Position, error) {
	return s.do(ctx, http.MethodGet, "/head", nil)
}

// Ship implements Sink.
func (s *HTTPSink) Ship(ctx context.Context, b Batch) (Position, error) {
	if b.Log != s.log {
		return Position{}, fmt.Errorf("audit: a batch of log %q sent to the sink of %q", b.Log, s.log)
	}
	body, err := b.Encode()
	if err != nil {
		return Position{}, err
	}
	return s.do(ctx, http.MethodPost, "/batches", body)
}
