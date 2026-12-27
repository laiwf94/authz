package breach

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// hashLen is the hex digits of a whole SHA-1 hash in a File.
const hashLen = PrefixLen + SuffixLen

// maxLine is the longest "HASH:COUNT\r" line of a File, without its "\n".
const maxLine = hashLen + 1 + maxCountDigits + 1

// File is a Source over one file of "HASH:COUNT" lines in ascending order of
// HASH, searched in place. Open it with OpenFile; it holds the file open
// until Close. It is safe for concurrent use.
type File struct {
	f    *os.File
	size int64
}

// OpenFile opens a hash file and checks that its first and last lines are
// "HASH:COUNT". That the lines are in order is the file's promise: a file
// out of order gives wrong answers, not errors.
func OpenFile(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, path)
	}
	h := &File{f: f, size: st.Size()}
	if err := h.checkEnds(); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return h, nil
}

// Close closes the file.
func (h *File) Close() error { return h.f.Close() }

func (h *File) checkEnds() error {
	if h.size == 0 {
		return fmt.Errorf("%w: empty file", ErrCorrupt)
	}
	first, err := h.lineFrom(make([]byte, maxLine+1), 0)
	if err != nil {
		return err
	}
	if _, _, ok := parseLine(first, hashLen); !ok {
		return fmt.Errorf("%w: first line is not HASH:COUNT", ErrCorrupt)
	}
	// The last line starts after the last "\n" that is not the file's
	// final byte.
	end := h.size
	var tail [maxLine + 2]byte
	off := max(0, end-int64(len(tail)))
	n, err := h.f.ReadAt(tail[:end-off], off)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	b := bytes.TrimSuffix(tail[:n], []byte("\n"))
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 && off > 0 {
		return fmt.Errorf("%w: last line longer than %d bytes", ErrCorrupt, maxLine)
	}
	if _, _, ok := parseLine(b[i+1:], hashLen); !ok {
		return fmt.Errorf("%w: last line is not HASH:COUNT", ErrCorrupt)
	}
	return nil
}

// lineFrom returns the line that starts at off, without its "\n", read
// into buf, which holds maxLine+1 bytes.
func (h *File) lineFrom(buf []byte, off int64) ([]byte, error) {
	n, err := h.f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	b := buf[:n]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return b[:i], nil
	}
	if off+int64(n) < h.size {
		return nil, fmt.Errorf("%w: line at byte %d longer than %d bytes", ErrCorrupt, off, maxLine)
	}
	return b, nil
}

// lineAt returns the first line that starts at or after pos, and where it
// starts; start is h.size when there is none. buf holds maxLine+1 bytes,
// and the line is read into it.
func (h *File) lineAt(buf []byte, pos int64) (start int64, line []byte, err error) {
	if pos == 0 {
		line, err = h.lineFrom(buf, 0)
		return 0, line, err
	}
	// The byte before pos ends a line, or the next "\n" is within one
	// line's length of it.
	n, err := h.f.ReadAt(buf, pos-1)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, nil, err
	}
	i := bytes.IndexByte(buf[:n], '\n')
	if i < 0 {
		if pos-1+int64(n) >= h.size {
			return h.size, nil, nil
		}
		return 0, nil, fmt.Errorf("%w: line near byte %d longer than %d bytes", ErrCorrupt, pos, maxLine)
	}
	start = pos + int64(i)
	if start >= h.size {
		return h.size, nil, nil
	}
	line, err = h.lineFrom(buf, start)
	return start, line, err
}

// Lookup finds prefix+suffix with a binary search over byte offsets: the
// first line at or after an offset is a monotonic function of it, so the
// first offset whose line is not below the hash leads to the hash's line,
// if it is there.
func (h *File) Lookup(ctx context.Context, prefix, suffix string) (int64, error) {
	if !validHash(prefix, suffix) {
		return 0, fmt.Errorf("%w: hash %q", ErrInvalid, prefix+suffix)
	}
	var target [hashLen]byte
	copy(target[:], prefix)
	copy(target[PrefixLen:], suffix)
	upper(target[:])
	var key [hashLen]byte
	buf := make([]byte, maxLine+1)
	below := func(line []byte) (bool, error) {
		hash, _, ok := parseLine(line, hashLen)
		if !ok {
			return false, fmt.Errorf("%w: a line is not HASH:COUNT", ErrCorrupt)
		}
		copy(key[:], hash)
		upper(key[:])
		return bytes.Compare(key[:], target[:]) < 0, nil
	}
	notBelow := func(p int64) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		start, line, err := h.lineAt(buf, p)
		if err != nil || start >= h.size {
			return true, err
		}
		b, err := below(line)
		return !b, err
	}
	lo, hi := int64(0), h.size
	for lo < hi {
		mid := lo + (hi-lo)/2
		ok, err := notBelow(mid)
		if err != nil {
			return 0, err
		}
		if ok {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	start, line, err := h.lineAt(buf, lo)
	if err != nil || start >= h.size {
		return 0, err
	}
	hash, n, ok := parseLine(line, hashLen)
	if !ok {
		return 0, fmt.Errorf("%w: a line is not HASH:COUNT", ErrCorrupt)
	}
	copy(key[:], hash)
	upper(key[:])
	if key != target {
		return 0, nil
	}
	return n, nil
}

// Dir is a Source over a directory of range files, PREFIX.txt for each
// prefix in upper-case hex, holding "SUFFIX:COUNT" lines. A range file that
// is missing is an error, not an empty range: the corpus has every prefix,
// and a gap means an incomplete copy.
type Dir struct {
	root *os.Root
}

// OpenDir opens a directory of range files. Range files are opened inside
// it only.
func OpenDir(path string) (*Dir, error) {
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &Dir{root: r}, nil
}

// Close closes the directory.
func (d *Dir) Close() error { return d.root.Close() }

// Lookup reads prefix's range file and finds suffix in it.
func (d *Dir) Lookup(ctx context.Context, prefix, suffix string) (int64, error) {
	if !validHash(prefix, suffix) {
		return 0, fmt.Errorf("%w: hash %q", ErrInvalid, prefix+suffix)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f, err := d.root.Open(prefix + ".txt")
	if errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("%w: no range file for %s", ErrUnavailable, prefix)
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, err := scanRange(f, suffix)
	if err != nil {
		return 0, fmt.Errorf("range file %s.txt: %w", prefix, err)
	}
	return n, nil
}

// APIOptions configures an API source.
type APIOptions struct {
	// URL is the range endpoint's base: an absolute https URL whose path
	// ends in "/", to which the prefix is appended, such as
	// https://api.pwnedpasswords.com/range/.
	URL string
	// Client sends the requests; nil is a client over
	// http.DefaultTransport. Its redirects are refused, whatever its
	// CheckRedirect, and its Timeout is kept.
	Client *http.Client
	// UserAgent is sent with each request; empty is "authz".
	UserAgent string
}

// API is a Source over an HTTPS range API. It is safe for concurrent use.
type API struct {
	base   string
	client *http.Client
	ua     string
}

// NewAPI returns an API source.
func NewAPI(o APIOptions) (*API, error) {
	if err := CheckURL(o.URL); err != nil {
		return nil, err
	}
	c := &http.Client{}
	if o.Client != nil {
		cp := *o.Client
		c = &cp
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirect refused")
	}
	a := &API{base: o.URL, client: c, ua: o.UserAgent}
	if a.ua == "" {
		a.ua = "authz"
	}
	return a, nil
}

// CheckURL reports whether u can be an API's base URL.
func CheckURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.ForceQuery ||
		p.Fragment != "" || !strings.HasSuffix(p.Path, "/") {
		return fmt.Errorf("%w: range API URL %q must be an absolute https URL whose path ends in \"/\", without user info, query or fragment", ErrInvalid, u)
	}
	return nil
}

// Lookup asks for prefix's padded range and finds suffix in it.
func (a *API) Lookup(ctx context.Context, prefix, suffix string) (int64, error) {
	if !validHash(prefix, suffix) {
		return 0, fmt.Errorf("%w: hash %q", ErrInvalid, prefix+suffix)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+prefix, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", a.ua)
	req.Header.Set("Accept", "text/plain")
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Drain a little so the connection can be reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return 0, fmt.Errorf("%w: range API answered %s", ErrUnavailable, resp.Status)
	}
	n, err := scanRange(resp.Body, suffix)
	if err != nil {
		return 0, fmt.Errorf("range API: %w", err)
	}
	return n, nil
}
