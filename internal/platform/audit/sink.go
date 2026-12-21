package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The reference sink
//
// SinkStore keeps shipped logs as cmd/authz-sink does: the log named L in
// the directory DIR/L, under the file name the shipping log has (the one its
// batches' segment names are made of, such as audit.jsonl) and, once records
// of a later segment arrive, its earlier segments beside it named for their
// first records, as a rotated log's are (DIR/L/audit.jsonl.00000000000000000001
// and so on). The files hold the records exactly as they were in the
// shipping log, and segment start records name the segment before by its
// file name, so "authz audit verify DIR/L/audit.jsonl" checks a log shipped
// from record 1 across its segments as it checks the original.
//
// The store accepts a batch only where it continues the log: its first
// record is the one after the last held and links to its hash, and the batch
// checks out (DecodeBatch). A batch of the segment being written, or of the
// one the newest file started in, is appended to the newest file; a batch of
// a later segment must start with that segment's first record, and the
// newest file is then renamed to its segment name and a new one started. A
// batch it already holds, whole or in part, is refused like any other that
// does not continue the log, with the position held, so a shipper that lost
// an answer learns where to go on from. A batch is written and fsynced
// before it is acknowledged, so an acknowledged record survives a crash; a
// torn last line, a write that was never acknowledged, is cut off when the
// log is opened. Opening reads the newest file holding records, and the
// segment before it when it starts one, checking that the chain runs on;
// checking all of it is authz audit verify's work.
//
// An empty log accepts only a batch starting at record 1, from the genesis
// hash, unless the store is opened with AllowStart, for logs whose oldest
// records were removed before shipping began; the log then starts at the
// first record shipped, and its first file is named for it.

// SinkOptions configures a SinkStore.
type SinkOptions struct {
	// AllowStart lets an empty log begin with any record.
	AllowStart bool
	// MaxBytes bounds the records of one batch (DefaultShipBytes*4 if zero).
	MaxBytes int
}

// SinkStore is a directory of shipped logs. It is safe for concurrent use.
type SinkStore struct {
	dir  string
	opt  SinkOptions
	mu   sync.Mutex
	logs map[string]*sinkLog
}

type sinkLog struct {
	mu    sync.Mutex
	dir   string // DIR/<log>
	path  string // its newest file, named as the shipping log's; "" until the first batch
	f     *os.File
	first uint64 // the newest file's first record; 0 while it is empty
	pos   Position
	bad   error // a failed write: the files' state is unknown
}

// OpenSinkStore opens the directory, which must exist.
func OpenSinkStore(dir string, o SinkOptions) (*SinkStore, error) {
	if o.MaxBytes == 0 {
		o.MaxBytes = 4 * DefaultShipBytes
	}
	if o.MaxBytes < 1 || o.MaxBytes > MaxShipBytes {
		return nil, fmt.Errorf("audit: a sink's batch limit is 1 to %d bytes", MaxShipBytes)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("audit: %s is not a directory", dir)
	}
	return &SinkStore{dir: dir, opt: o, logs: map[string]*sinkLog{}}, nil
}

// Path returns the newest file of the log named log, "" before its first
// batch.
func (s *SinkStore) Path(log string) (string, error) {
	l, err := s.open(log)
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.path, nil
}

// findActive returns the newest file of the log kept in dir: the one file
// that is not a segment, or, when a crash left none, the name the
// segments are named after; "" for a log with no files.
func findActive(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var active []string
	segBase := ""
	for _, e := range ents {
		name := e.Name()
		switch {
		case e.IsDir() || strings.HasSuffix(name, ".tmp"):
		case validSegmentFile(name):
			segBase = name[:strings.LastIndexByte(name, '.')]
		default:
			active = append(active, name)
		}
	}
	switch {
	case len(active) > 1:
		return "", fmt.Errorf("%s holds more than one log file: %s", dir, strings.Join(active, ", "))
	case len(active) == 1:
		return filepath.Join(dir, active[0]), nil
	case segBase != "":
		return filepath.Join(dir, segBase), nil
	}
	return "", nil
}

// Close closes every open log.
func (s *SinkStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for name, l := range s.logs {
		l.mu.Lock()
		if l.f != nil {
			errs = append(errs, l.f.Close())
			l.f = nil
		}
		l.mu.Unlock()
		delete(s.logs, name)
	}
	return errors.Join(errs...)
}

func (s *SinkStore) open(log string) (*sinkLog, error) {
	if !validLogName(log) {
		return nil, fmt.Errorf("audit: log name %q is not 1 to 64 of a-z, 0-9, '.', '_' and '-'", log)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if l, ok := s.logs[log]; ok {
		return l, nil
	}
	l := &sinkLog{dir: filepath.Join(s.dir, log), pos: Position{Head: Genesis}}
	if err := os.Mkdir(l.dir, 0o700); err == nil {
		if err := syncDir(s.dir); err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("audit: %w", err)
	}
	path, err := findActive(l.dir)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if path != "" {
		l.path = path
		if err := l.load(); err != nil {
			if l.f != nil {
				l.f.Close()
			}
			return nil, fmt.Errorf("audit: %s: %w", l.path, err)
		}
	}
	s.logs[log] = l
	return l, nil
}

// load finds the log's position: it opens the newest file (creating it if
// a crash left none), cuts a torn last line, and reads the records of the
// newest file that has any, linking them to the segment before.
func (l *sinkLog) load() error {
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	l.f = f
	if err := syncDir(l.dir); err != nil {
		return err
	}
	segs, err := Segments(l.path)
	if err != nil {
		return err
	}
	end, first, pos, err := scanSink(f, Position{}, true)
	if err != nil {
		return err
	}
	if _, err := f.Seek(end, io.SeekStart); err != nil {
		return err
	}
	if len(segs) == 0 {
		l.first, l.pos = first, pos
		if first == 0 {
			l.pos = Position{Head: Genesis}
		}
		return nil
	}
	last := segs[len(segs)-1]
	sf, err := os.Open(last)
	if err != nil {
		return err
	}
	defer sf.Close()
	_, lfirst, lpos, err := scanSink(sf, Position{}, false)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(last), err)
	}
	if n, _ := segmentFirst(filepath.Base(l.path), filepath.Base(last)); lfirst != n {
		return fmt.Errorf("%s starts at record %d", filepath.Base(last), lfirst)
	}
	if first == 0 {
		l.pos = lpos
		return nil
	}
	if _, _, _, err := scanSink(f, lpos, false); err != nil {
		return err
	}
	l.first, l.pos = first, pos
	return nil
}

// scanSink reads the records of f from the start, checking that they are
// consecutive and linked, the first to after when after.Size is not zero.
// It returns the end of the last whole record, the first record and the
// position after the last. With cut, a torn last line is cut off;
// otherwise it is an error.
func scanSink(f *os.File, after Position, cut bool) (int64, uint64, Position, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, 0, Position{}, err
	}
	br := bufio.NewReaderSize(f, 64<<10)
	var off int64
	var first uint64
	pos := after
	for n := 1; ; n++ {
		line, err := readLine(br)
		if err == io.EOF {
			break
		}
		if err == errTorn && cut {
			if err := f.Truncate(off); err != nil {
				return 0, 0, Position{}, err
			}
			if err := f.Sync(); err != nil {
				return 0, 0, Position{}, err
			}
			break
		}
		if err != nil {
			return 0, 0, Position{}, fmt.Errorf("line %d: %v", n, err)
		}
		var r struct {
			Seq  uint64 `json:"seq"`
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return 0, 0, Position{}, fmt.Errorf("line %d: %v", n, err)
		}
		if first == 0 {
			first = r.Seq
			if pos.Size == 0 {
				if r.Seq == 0 || (r.Seq == 1 && r.Prev != Genesis) {
					return 0, 0, Position{}, errors.New("line 1: not a first record")
				}
				pos = Position{Size: r.Seq - 1, Head: r.Prev}
			}
		}
		if r.Seq != pos.Size+1 || r.Prev != pos.Head {
			return 0, 0, Position{}, fmt.Errorf("line %d: record %d does not continue record %d", n, r.Seq, pos.Size)
		}
		sum := sha256.Sum256(line)
		pos = Position{Size: r.Seq, Head: hex.EncodeToString(sum[:])}
		off += int64(len(line)) + 1
	}
	return off, first, pos, nil
}

// Head returns the position of the log named log; an unknown log is empty.
func (s *SinkStore) Head(log string) (Position, error) {
	l, err := s.open(log)
	if err != nil {
		return Position{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bad != nil {
		return Position{}, l.bad
	}
	return l.pos, nil
}

// Append stores b if it continues its log, and returns the new position. A
// batch that does not is refused with a *ConflictError.
func (s *SinkStore) Append(b Batch) (Position, error) {
	l, err := s.open(b.Log)
	if err != nil {
		return Position{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bad != nil {
		return Position{}, l.bad
	}
	switch {
	case l.pos.Size == 0 && !s.opt.AllowStart && (b.First != 1 || b.Prev != Genesis):
		return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("the log is empty and must start at record 1, not %d", b.First)}
	case l.pos.Size == 0:
		// An empty log starts where the batch does.
	case b.First <= l.pos.Size:
		return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("records %d to %d are already held", b.First, min(b.Last, l.pos.Size))}
	case b.First > l.pos.Size+1:
		return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("records %d to %d are missing", l.pos.Size+1, b.First-1)}
	case b.Prev != l.pos.Head:
		return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("record %d does not link to the record %d held", b.First, l.pos.Size)}
	}
	base := b.Segment[:strings.LastIndexByte(b.Segment, '.')]
	if l.path == "" {
		l.path = filepath.Join(l.dir, base)
		if err := l.load(); err != nil {
			l.bad = fmt.Errorf("audit: sink: %w", err)
			return Position{}, l.bad
		}
	} else if base != filepath.Base(l.path) {
		return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("the log's files are named %s, not %s", filepath.Base(l.path), base)}
	}
	seg, _ := segmentNumber(b.Segment)
	if l.first != 0 && seg > l.first {
		// A later segment: it must start here, and the newest file
		// becomes the segment it holds.
		if seg != b.First {
			return Position{}, &ConflictError{Pos: l.pos, Msg: fmt.Sprintf("records %d to %d are of segment %s, which starts at record %d", b.First, b.Last, b.Segment, seg)}
		}
		if err := l.rotate(); err != nil {
			l.bad = fmt.Errorf("audit: sink rotation failed, restart after checking the files: %w", err)
			return Position{}, l.bad
		}
	}
	buf := make([]byte, 0, b.Bytes)
	for _, r := range b.Records {
		buf = append(append(buf, r...), '\n')
	}
	if _, err := l.f.Write(buf); err != nil {
		l.bad = fmt.Errorf("audit: sink write failed, restart after checking the file: %w", err)
		return Position{}, l.bad
	}
	if err := l.f.Sync(); err != nil {
		l.bad = fmt.Errorf("audit: sink fsync failed, restart after checking the file: %w", err)
		return Position{}, l.bad
	}
	if l.first == 0 {
		l.first = b.First
	}
	l.pos = Position{Size: b.Last, Head: b.Head}
	return l.pos, nil
}

// rotate renames the newest file to its segment name and starts a new one.
func (l *sinkLog) rotate() error {
	seg := SegmentPath(l.path, l.first)
	if _, err := os.Lstat(seg); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s exists", filepath.Base(seg))
	}
	if err := os.Rename(l.path, seg); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(l.path)); err != nil {
		return err
	}
	l.f.Close()
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		l.f = nil
		return err
	}
	l.f, l.first = f, 0
	return syncDir(filepath.Dir(l.path))
}

// SinkHandler serves a SinkStore over HTTP as HTTPSink expects, checking
// every request's signature against secrets.
type SinkHandler struct {
	Store   *SinkStore
	Secrets [][]byte
	// Now reads the clock for signatures; nil means time.Now.
	Now func() time.Time
	// OnBatch, if set, is told about every batch stored.
	OnBatch func(BatchHeader)
}

func writeSinkJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

type sinkAnswer struct {
	Position
	Error string `json:"error,omitempty"`
}

func (h *SinkHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/logs/")
	log, op, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || !validLogName(log) || r.URL.RawPath != "" {
		writeSinkJSON(w, http.StatusNotFound, sinkAnswer{Error: "not found"})
		return
	}
	var method string
	switch op {
	case "head":
		method = http.MethodGet
	case "batches":
		method = http.MethodPost
	default:
		writeSinkJSON(w, http.StatusNotFound, sinkAnswer{Error: "not found"})
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeSinkJSON(w, http.StatusMethodNotAllowed, sinkAnswer{Error: "use " + method})
		return
	}
	limit := int64(h.Store.opt.MaxBytes) + 64<<10
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		writeSinkJSON(w, http.StatusRequestEntityTooLarge, sinkAnswer{Error: fmt.Sprintf("a batch is at most %d bytes", h.Store.opt.MaxBytes)})
		return
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	if err := VerifyShip(r.Header, h.Secrets, now(), r.Method, r.URL.EscapedPath(), body); err != nil {
		writeSinkJSON(w, http.StatusUnauthorized, sinkAnswer{Error: strings.TrimPrefix(err.Error(), "audit: ")})
		return
	}
	if op == "head" {
		p, err := h.Store.Head(log)
		if err != nil {
			writeSinkJSON(w, http.StatusInternalServerError, sinkAnswer{Error: strings.TrimPrefix(err.Error(), "audit: ")})
			return
		}
		writeSinkJSON(w, http.StatusOK, sinkAnswer{Position: p})
		return
	}
	b, err := DecodeBatch(body, h.Store.opt.MaxBytes)
	if err == nil && b.Log != log {
		err = fmt.Errorf("the batch is of log %q", b.Log)
	}
	if err != nil {
		writeSinkJSON(w, http.StatusBadRequest, sinkAnswer{Error: "bad batch: " + err.Error()})
		return
	}
	p, err := h.Store.Append(b)
	var ce *ConflictError
	switch {
	case errors.As(err, &ce):
		writeSinkJSON(w, http.StatusConflict, sinkAnswer{Position: ce.Pos, Error: ce.Msg})
	case err != nil:
		writeSinkJSON(w, http.StatusInternalServerError, sinkAnswer{Error: strings.TrimPrefix(err.Error(), "audit: ")})
	default:
		if h.OnBatch != nil {
			h.OnBatch(b.BatchHeader)
		}
		writeSinkJSON(w, http.StatusOK, sinkAnswer{Position: p})
	}
}
