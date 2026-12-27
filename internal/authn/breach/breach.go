// Package breach refuses passwords that are known to have leaked, as NIST
// SP 800-63B (5.1.1.2) asks of a verifier when a password is chosen.
//
// It uses the k-anonymity range model of the Pwned Passwords corpus: a
// password is hashed with SHA-1, and only the first five hex digits of the
// hash (the prefix) are used to find the range of leaked hashes that share
// them; the remaining 35 digits (the suffix) are compared locally. Three
// sources hold the ranges:
//
//   - File: one file of every leaked hash in order, a line "HASH:COUNT"
//     each (40 hex digits, then how many times it was seen), as the corpus
//     is published "ordered by hash". It is searched where it lies, with a
//     binary search of a few dozen small reads, so a 40 GB file costs no
//     memory.
//   - Dir: a directory of range files, PREFIX.txt for each of the
//     1,048,576 prefixes, a line "SUFFIX:COUNT" each, as the corpus
//     downloader writes them.
//   - API: an HTTPS range API, GET <base><PREFIX> answering "SUFFIX:COUNT"
//     lines. The request asks for padding (Add-Padding: true), so the size
//     of the answer does not tell an observer which suffixes it holds;
//     padding lines, with a count of 0, are ignored. The password and the
//     suffix never leave the process.
//
// A Checker is off unless it is given a source: the nil *Checker allows
// every password. When the source cannot be read (a missing range file, a
// timeout, an API error) the Checker allows the password and says so in
// the Result, unless it was built with FailClosed, when it refuses it with
// ErrUnavailable.
package breach

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

// Errors returned by the package, wrapped with detail.
var (
	// ErrBreached is a password found in the corpus at least MinCount
	// times.
	ErrBreached = errors.New("breach: password found in breached password data")
	// ErrUnavailable is a source that could not be read. Check returns
	// it only from a FailClosed Checker; otherwise it is in Result.Err.
	ErrUnavailable = errors.New("breach: breached password data unavailable")
	// ErrCorrupt is range data that is not "SUFFIX:COUNT" lines, or a
	// file that is not "HASH:COUNT" lines in order. It is wrapped in
	// ErrUnavailable.
	ErrCorrupt = errors.New("breach: malformed breached password data")
	// ErrInvalid is a malformed option.
	ErrInvalid = errors.New("breach: invalid option")
)

const (
	// PrefixLen and SuffixLen are the hex digits of a SHA-1 hash used to
	// pick a range and compared within it.
	PrefixLen = 5
	SuffixLen = 2*sha1.Size - PrefixLen
	// DefaultTimeout bounds one lookup when Options.Timeout is zero.
	DefaultTimeout = 2 * time.Second
	// MaxTimeout is the longest Options.Timeout accepted.
	MaxTimeout = 30 * time.Second
	// maxRangeBytes bounds one range read from a file or the API. A
	// padded range of the full corpus is under 40 KB.
	maxRangeBytes = 1 << 20
	// maxCountDigits bounds a count, well inside int64.
	maxCountDigits = 18
)

// Source finds how often a hash is in a breach corpus. prefix is the hash's
// first PrefixLen and suffix its last SuffixLen hex digits, upper case.
// Lookup returns 0 for a hash that is not there, and an error when the
// data cannot be read or is malformed.
type Source interface {
	Lookup(ctx context.Context, prefix, suffix string) (int64, error)
}

// Options configures a Checker.
type Options struct {
	// Source holds the ranges. Required.
	Source Source
	// MinCount is how many times a password must have been seen to be
	// refused. Zero is 1: any appearance.
	MinCount int64
	// Timeout bounds one lookup. Zero is DefaultTimeout.
	Timeout time.Duration
	// FailClosed refuses a password, with ErrUnavailable, when the
	// source cannot be read. By default it is allowed.
	FailClosed bool
}

// Checker checks passwords against a Source. It is safe for concurrent
// use. The nil *Checker is off and allows every password.
type Checker struct {
	src        Source
	minCount   int64
	timeout    time.Duration
	failClosed bool
}

// New returns a Checker over o.Source.
func New(o Options) (*Checker, error) {
	if o.Source == nil {
		return nil, fmt.Errorf("%w: no source", ErrInvalid)
	}
	if o.MinCount < 0 {
		return nil, fmt.Errorf("%w: negative minimum count", ErrInvalid)
	}
	if o.Timeout < 0 || o.Timeout > MaxTimeout {
		return nil, fmt.Errorf("%w: timeout must be between 0 and %s", ErrInvalid, MaxTimeout)
	}
	c := &Checker{src: o.Source, minCount: o.MinCount, timeout: o.Timeout, failClosed: o.FailClosed}
	if c.minCount == 0 {
		c.minCount = 1
	}
	if c.timeout == 0 {
		c.timeout = DefaultTimeout
	}
	return c, nil
}

// Enabled reports whether c checks anything.
func (c *Checker) Enabled() bool { return c != nil }

// Result is what Check found.
type Result struct {
	// Checked is set when the source answered.
	Checked bool
	// Count is how many times the password was seen; 0 when it was not,
	// or was not checked.
	Count int64
	// Err is why the source did not answer, wrapping ErrUnavailable,
	// when the password was allowed regardless. Callers should log it.
	Err error
}

// Check looks password up. It returns ErrBreached when the password was
// seen at least MinCount times, ErrUnavailable when the source could not
// be read and c fails closed, and nil otherwise. The nil *Checker returns
// a zero Result and nil.
func (c *Checker) Check(ctx context.Context, password string) (Result, error) {
	if c == nil {
		return Result{}, nil
	}
	n, err := c.Count(ctx, password)
	if err != nil {
		if c.failClosed {
			return Result{}, err
		}
		return Result{Err: err}, nil
	}
	r := Result{Checked: true, Count: n}
	if n >= c.minCount {
		return r, fmt.Errorf("%w (seen %d times)", ErrBreached, n)
	}
	return r, nil
}

// Count returns how many times password is in the source, or an error
// wrapping ErrUnavailable. The nil *Checker returns 0.
func (c *Checker) Count(ctx context.Context, password string) (int64, error) {
	if c == nil {
		return 0, nil
	}
	prefix, suffix := Hash(password)
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	n, err := c.src.Lookup(ctx, prefix, suffix)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return 0, err
		}
		return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return n, nil
}

// Hash returns the prefix and suffix of password's SHA-1 hash in upper-case
// hex, the form the corpus uses.
func Hash(password string) (prefix, suffix string) {
	sum := sha1.Sum([]byte(password))
	var b [2 * sha1.Size]byte
	hex.Encode(b[:], sum[:])
	upper(b[:])
	return string(b[:PrefixLen]), string(b[PrefixLen:])
}

// upper turns the lower-case hex digits of b into upper case.
func upper(b []byte) {
	for i, c := range b {
		if 'a' <= c && c <= 'f' {
			b[i] = c - 'a' + 'A'
		}
	}
}

// validHash reports whether prefix and suffix are PrefixLen and SuffixLen
// upper-case hex digits.
func validHash(prefix, suffix string) bool {
	return len(prefix) == PrefixLen && len(suffix) == SuffixLen &&
		isHex([]byte(prefix), false) && isHex([]byte(suffix), false)
}

// isHex reports whether b is all hex digits; lower-case ones only when
// lower is set.
func isHex(b []byte, lower bool) bool {
	for _, c := range b {
		switch {
		case '0' <= c && c <= '9', 'A' <= c && c <= 'F':
		case lower && 'a' <= c && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// parseLine splits a "HEX:COUNT" line, with an optional trailing "\r",
// whose hex part is n digits long. The hex digits are returned as they
// are; upper case is not required, as some mirrors write lower case.
func parseLine(line []byte, n int) (hash []byte, count int64, ok bool) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) < n+2 || line[n] != ':' || !isHex(line[:n], true) {
		return nil, 0, false
	}
	digits := line[n+1:]
	if len(digits) > maxCountDigits {
		return nil, 0, false
	}
	for _, d := range digits {
		if d < '0' || d > '9' {
			return nil, 0, false
		}
		count = count*10 + int64(d-'0')
	}
	return line[:n], count, true
}

// scanRange reads "SUFFIX:COUNT" lines from r, at most maxRangeBytes of
// them, and returns the count of suffix, or 0. Every line must be well
// formed, so a truncated or foreign answer is an error rather than a
// silent "not breached".
func scanRange(r io.Reader, suffix string) (int64, error) {
	lr := &io.LimitedReader{R: r, N: maxRangeBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 256), 256)
	var found int64
	lines := 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		h, n, ok := parseLine(line, SuffixLen)
		if !ok {
			return 0, fmt.Errorf("%w: range line %d is not SUFFIX:COUNT", ErrCorrupt, lines+1)
		}
		lines++
		if found == 0 && bytes.EqualFold(h, []byte(suffix)) {
			found = n
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return 0, fmt.Errorf("%w: range line %d too long", ErrCorrupt, lines+1)
		}
		return 0, err
	}
	if lr.N <= 0 {
		return 0, fmt.Errorf("%w: range larger than %d bytes", ErrCorrupt, maxRangeBytes)
	}
	if lines == 0 {
		return 0, fmt.Errorf("%w: empty range", ErrCorrupt)
	}
	return found, nil
}
