package store

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// The write-ahead log is a stream of the platform's shared log
// (internal/platform/storage/wal) in <dir>/grantd.wal, one JSON record per
// line:
//
//	<crc32c of payload, 8 hex digits> <JSON payload>\n
//
// A record is durable once append returns (the stream fsyncs every append).
// A crash can leave a torn final line; recovery drops it, because its write
// was never acknowledged. A bad record anywhere else means the file is
// damaged and recovery stops instead of guessing.

const (
	walName       = "grantd.wal"
	recWrite      = "write"
	recSchema     = "schema"
	recCheckpoint = "checkpoint"
	maxRecordSize = 512 << 20
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// ErrCorrupt means the log is damaged somewhere other than its last record.
var ErrCorrupt = wal.ErrCorrupt

type walRecord struct {
	Rev Revision `json:"rev"`
	// Time is the revision's commit time in Unix nanoseconds. A
	// checkpoint carries its head's. Logs written before commit times were
	// recorded have none, which recovery reads as 0.
	Time    int64          `json:"time,omitempty"`
	Type    string         `json:"type"`
	Changes []Change       `json:"changes,omitempty"`
	Schema  string         `json:"schema,omitempty"`
	Rels    []Relationship `json:"rels,omitempty"`
	// Expiring holds a checkpoint's relationships that have an expiry;
	// Rels holds the rest, so a checkpoint without any reads as before.
	Expiring []expiringRel `json:"expiring,omitempty"`
	// Caveated holds a checkpoint's relationships that carry a caveat,
	// with their expiry if they have one.
	Caveated []caveatedRel `json:"caveated,omitempty"`
	// Idem is the idempotency record of a keyed write (idempotency.go);
	// Idems holds a checkpoint's live records, oldest first.
	Idem  *walIdem  `json:"idem,omitempty"`
	Idems []walIdem `json:"idems,omitempty"`
}

// caveatedRel is a relationship, its caveat and its expiry in Unix
// nanoseconds (0: none).
type caveatedRel struct {
	Relationship Relationship `json:"relationship"`
	ExpiresAt    int64        `json:"expires_at,omitempty"`
	Caveat       *Caveat      `json:"caveat"`
}

// expiringRel is a relationship and its expiry in Unix nanoseconds.
type expiringRel struct {
	Relationship Relationship `json:"relationship"`
	ExpiresAt    int64        `json:"expires_at"`
}

// HasLog reports whether dir holds the write-ahead log that Open without
// Options.Storage keeps there, or the temporary file a checkpoint leaves
// while it replaces it. A directory that does not exist holds none.
func HasLog(dir string) (bool, error) {
	for _, name := range []string{walName, walName + ".tmp"} {
		_, err := os.Lstat(filepath.Join(dir, name))
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, fs.ErrNotExist):
			return false, err
		}
	}
	return false, nil
}

// The stream is Ordered: relationship writes number their records under
// the store's lock and wait for the disk outside it (see commit.go).
var walOptions = wal.Options[walRecord]{Sync: wal.SyncAlways, MaxRecord: maxRecordSize, Ordered: true}

// walLog is the store's stream; f is the open stream.
type walLog struct {
	f *wal.Stream[walRecord]
}

func encodeRecord(rec walRecord) ([]byte, error) {
	return wal.Encode[walRecord](wal.JSON[walRecord]{}, maxRecordSize, rec)
}

func decodeRecord(line []byte) (walRecord, error) {
	return wal.Decode[walRecord](wal.JSON[walRecord]{}, line)
}

// openWAL replays the log in dir through apply, drops a torn tail, and opens
// it for appending. // logFile, when not nil, opens its files (Options.LogFile).
func openWAL(dir string, logFile func(string, int) (wal.File, error), apply func(walRecord) error) (*walLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	opts := walOptions
	if logFile != nil {
		opts.OpenFile = logFile
	}
	f, err := wal.Open(filepath.Join(dir, walName), opts, apply)
	if err != nil {
		return nil, err
	}
	return &walLog{f: f}, nil
}

// append writes rec and waits for it, with nothing else in flight: a
// failure stops the ordered stream, which takes appends again at once.
func (w *walLog) append(rec walRecord) error {
	if err := w.f.Append(rec); err != nil {
		w.f.Resume()
		return fmt.Errorf("%w: write-ahead log: %v", ErrUnavailable, err)
	}
	return nil
}

// checkpoint atomically replaces the log with a single record holding the
// full current state.
func (w *walLog) checkpoint(head Revision, t int64, schemaSrc string, live []Stored, idems []walIdem) error {
	rec := checkpointRecord(head, t, schemaSrc, live)
	rec.Idems = idems
	return w.f.Replace([]walRecord{rec})
}

// checkpointRecord is the record holding the state at head: its commit
// time, the schema and the relationships open at it.
func checkpointRecord(head Revision, t int64, schemaSrc string, live []Stored) walRecord {
	rec := walRecord{Rev: head, Time: t, Type: recCheckpoint, Schema: schemaSrc}
	for _, st := range live {
		if st.Caveat != nil {
			rec.Caveated = append(rec.Caveated, caveatedRel{Relationship: st.Relationship, ExpiresAt: expiryNano(st.ExpiresAt), Caveat: st.Caveat})
		} else if st.ExpiresAt.IsZero() {
			rec.Rels = append(rec.Rels, st.Relationship)
		} else {
			rec.Expiring = append(rec.Expiring, expiringRel{Relationship: st.Relationship, ExpiresAt: st.ExpiresAt.UnixNano()})
		}
	}
	return rec
}

func (w *walLog) close() error { return w.f.Close() }
