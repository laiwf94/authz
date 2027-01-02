package audit

// Preallocation. An append that grows the file makes its fsync commit more
// than the record: the file's new size and, whenever the record crosses
// into a new block, that block's allocation, which on a journalling file
// system is a journal commit of its own. With Options.Preallocate the log
// grows the active segment's file ahead of its records, a step at a time,
// so most appends write into space the file already has and their fsync
// commits the data alone.
//
// The space after the last record is zeros. Every reader of a log's files
// takes the first NUL byte as the end of the records (readLine): JSON
// escapes a NUL, so no record holds one, and a NUL after part of a line
// makes that part an incomplete line, as the end of the file did before.
// Verify and VerifyWith read streams and keep their exact rules; VerifyFile
// and VerifyChain read files.
//
// What holds the layout together:
//
//   - Open checks, under the lock, that everything after the last record
//     (and after a torn final line, which it cuts off) is zeros. Bytes
//     after the zeros mean records were hidden behind them or the file was
//     damaged, and the open fails with the line, as for any other damage.
//   - A rotation cuts the old segment to its records before it gets its
//     segment name, so rotated-out segments never hold preallocated space.
//   - Close cuts the active file to its records, after reading the records
//     other writers of a shared file appended, so a log that was closed
//     ends with its last record as before.
//   - A crash leaves the zeros in place; the next Open takes them up again.
//
// Writers of a shared file need not agree on the setting: each grows the
// file only when the next record would not fit in what it already is, and
// a writer without it writes into another's preallocated space all the
// same.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// Limits on Options.Preallocate. A step under the minimum grows the file
// nearly as often as appending would; one over the maximum makes every
// open scan that much for stray bytes.
const (
	MinPreallocate = 64 << 10
	MaxPreallocate = 64 << 20
	// DefaultPreallocate is the step callers use when they enable it
	// without choosing one: about two thousand tool call records.
	DefaultPreallocate = 1 << 20
)

// checkPreallocate validates Options.Preallocate.
func checkPreallocate(n int64) error {
	if n != 0 && (n < MinPreallocate || n > MaxPreallocate) {
		return fmt.Errorf("audit: preallocation step %d is outside %d to %d bytes", n, MinPreallocate, MaxPreallocate)
	}
	return nil
}

// grow makes room for n more bytes after the active segment's records, a
// whole step past them, unless the file already has it. The caller holds
// l.mu (and, for a shared file, its lock). Preallocation only saves time:
// if it fails, the append writes past the end as it would without it, and
// this Log stops preallocating.
func (l *Log) grow(n int64) {
	need := l.size + n
	if need <= l.alloc {
		return
	}
	// Another writer of the file, or this one before a catch-up cut it,
	// may have grown it already.
	if of, ok := l.f.(*os.File); ok {
		if size, err := statSize(of); err == nil && size >= need {
			l.alloc = size
			return
		}
	}
	end := need + l.prealloc
	if err := l.allocate(l.f, l.size, end-l.size); err != nil {
		l.prealloc, l.alloc = 0, 0
		l.preallocErr = err
		return
	}
	l.alloc = end
}

// allocateFile gives f the bytes from off to off+n, as zeros where it had
// none, growing its size to off+n if it was smaller: fallocate where the
// system and file system have it (allocate_linux.go), zeros written
// otherwise.
func allocateFile(f file, off, n int64) error {
	of, ok := f.(*os.File)
	if !ok {
		return errors.New("audit: preallocation needs an *os.File")
	}
	if err := fallocate(of, off, n); !errors.Is(err, errNoFallocate) {
		return err
	}
	return zeroFill(of, off, n)
}

// errNoFallocate means the system or file system cannot fallocate.
var errNoFallocate = errors.New("audit: fallocate is not supported")

// zeroFill writes zeros from off to off+n, skipping what the file already
// holds: only the part past its end is written, so no record is touched.
func zeroFill(f *os.File, off, n int64) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if end := fi.Size(); end > off {
		n -= end - off
		off = end
	}
	zeros := make([]byte, min(n, 64<<10))
	for n > 0 {
		k := min(n, int64(len(zeros)))
		if _, err := f.WriteAt(zeros[:k], off); err != nil {
			return err
		}
		off += k
		n -= k
	}
	return nil
}

// checkTail checks that f holds only zeros from off to size: the space a
// log preallocated after its records. line numbers the first line after
// the records, for the error.
func checkTail(f io.ReaderAt, off, size int64, line int) error {
	if size <= off {
		return nil
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, off, size-off), 64<<10)
	for pos := off; ; {
		b, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if b != 0 {
			return &LineError{line, fmt.Sprintf("byte %d holds data after the unused space at the end of the log; records were hidden behind it or the file was damaged", pos)}
		}
		pos++
	}
}

// trimTail cuts the active file to its records at Close, after reading what
// other writers appended. The caller holds l.mu. Nothing is fsynced: if the
// cut is lost in a crash, the zeros it removed are taken up by the next
// Open as before.
func (l *Log) trimTail() {
	if l.broken {
		return
	}
	if l.osf != nil {
		if lockFile(l.osf) != nil {
			return
		}
		defer func() { unlockFile(l.osf) }()
		if l.refresh() != nil {
			return
		}
	}
	of, ok := l.f.(*os.File)
	if !ok {
		return
	}
	if size, err := statSize(of); err == nil && size > l.size {
		if l.f.Truncate(l.size) == nil {
			l.alloc = l.size
		}
	}
}

// cutToRecords cuts the file of a segment about to be rotated out to its
// records, so that no segment name ever holds preallocated space. The
// caller holds l.mu and the lock on l.osf.
func (l *Log) cutToRecords() error {
	size, err := statSize(l.osf)
	if err != nil {
		return err
	}
	if size > l.size {
		return l.f.Truncate(l.size)
	}
	return nil
}
