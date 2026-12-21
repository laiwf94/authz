package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// batchesOf reads the log at path as a shipper would, MaxRecords n.
func batchesOf(t *testing.T, path string, n int) []Batch {
	t.Helper()
	sink := &recSink{memSink: memSink{pos: Position{Head: Genesis}}}
	s := newShipper(t, path, sink, func(c *ShipConfig) { c.MaxRecords = n; c.Name = "batches" })
	shipAll(t, s)
	return sink.batches
}

type recSink struct {
	memSink
	batches []Batch
}

func (r *recSink) Ship(ctx context.Context, b Batch) (Position, error) {
	p, err := r.memSink.Ship(ctx, b)
	if err == nil {
		r.batches = append(r.batches, b)
	}
	return p, err
}

func encode(t *testing.T, b Batch) []byte {
	t.Helper()
	body, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A log of three segments, in batches of 4 records.
func shippedLog(t *testing.T) (string, []Batch) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	appendCalls(t, l, 0, 10)
	must(t, l.Rotate())
	appendCalls(t, l, 10, 10)
	must(t, l.Rotate())
	appendCalls(t, l, 20, 3)
	l.Close()
	return path, batchesOf(t, path, 4)
}

// The store refuses what does not continue a log, with the position it
// holds, and writes nothing for it.
func TestSinkStoreRefuses(t *testing.T) {
	_, bs := shippedLog(t)
	st, err := OpenSinkStore(t.TempDir(), SinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	conflict := func(b Batch, want string) {
		t.Helper()
		before, _ := st.Head("node-1")
		_, err := st.Append(b)
		var ce *ConflictError
		if !errors.As(err, &ce) || !strings.Contains(ce.Msg, want) || ce.Pos != before {
			t.Fatalf("batch %d-%d: %v, want a conflict at %+v saying %q", b.First, b.Last, err, before, want)
		}
	}
	conflict(bs[1], "must start at record 1")
	if _, err := st.Append(bs[0]); err != nil {
		t.Fatal(err)
	}
	conflict(bs[0], "already held")
	conflict(bs[2], "missing")
	wrong := bs[1]
	wrong.Prev = lineHash([]byte("x"))
	conflict(wrong, "does not link")
	renamed := bs[1]
	renamed.Segment = "other.jsonl" + strings.TrimPrefix(renamed.Segment, "audit.jsonl")
	conflict(renamed, "files are named audit.jsonl")
	for _, b := range bs[1:] {
		if _, err := st.Append(b); err != nil {
			t.Fatalf("batch %d-%d: %v", b.First, b.Last, err)
		}
	}
	p, _ := st.Path("node-1")
	cr, err := VerifyChain(p, nil)
	if err != nil || cr.Records != 25 || len(cr.Segments) != 3 {
		t.Fatalf("the stored log: %d records in %d segments, %v", cr.Records, len(cr.Segments), err)
	}

	// A batch of a later segment must start with that segment's first
	// record.
	st2, _ := OpenSinkStore(t.TempDir(), SinkOptions{})
	defer st2.Close()
	for _, b := range bs[:2] { // records 1 to 8, segment 1
		if _, err := st2.Append(b); err != nil {
			t.Fatal(err)
		}
	}
	// Records 9 and 10 claiming a segment that starts at record 5.
	moved := bs[2]
	moved.Segment = filepath.Base(SegmentPath("audit.jsonl", 5))
	if _, err := st2.Append(moved); err == nil || !strings.Contains(err.Error(), "starts at record 5") {
		t.Fatalf("a batch of a segment starting before it: %v", err)
	}
}

// Decoding checks a batch against itself: header and records agree, the
// records form a chain from prev to head, and segment start records only
// begin their segment.
func TestDecodeBatch(t *testing.T) {
	_, bs := shippedLog(t)
	b := bs[0]
	body := encode(t, b)
	got, err := DecodeBatch(body, DefaultShipBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got.First != 1 || got.Last != 4 || len(got.Records) != 4 || !bytes.Equal(got.Records[3], b.Records[3]) {
		t.Fatalf("decoded %+v", got.BatchHeader)
	}
	seg2 := bs[3] // records 11 to 14: 11 starts segment 11
	if _, err := DecodeBatch(encode(t, seg2), DefaultShipBytes); err != nil {
		t.Fatalf("a batch starting a segment: %v", err)
	}
	split := func(body []byte) (string, string) {
		i := bytes.IndexByte(body, '\n')
		return string(body[:i]), string(body[i+1:])
	}
	hdr, recs := split(body)
	for name, c := range map[string]struct {
		body string
		want string
	}{
		"no header":      {"{}", "no header"},
		"bad json":       {"{\n", "header"},
		"unknown field":  {strings.Replace(hdr, `"log"`, `"x":1,"log"`, 1) + "\n" + recs, "header"},
		"bad log":        {strings.Replace(hdr, `"node-1"`, `"Node"`, 1) + "\n" + recs, "log name"},
		"bad segment":    {strings.Replace(hdr, `audit.jsonl.`, `audit.jsonl.x`, 1) + "\n" + recs, "segment"},
		"bad file name":  {strings.Replace(hdr, `audit.jsonl.`, `.audit.`, 1) + "\n" + recs, "segment"},
		"later segment":  {strings.Replace(hdr, `00000000000000000001"`, `00000000000000000002"`, 1) + "\n" + recs, "segment"},
		"count":          {strings.Replace(hdr, `"count":4`, `"count":3`, 1) + "\n" + recs, "are not 3 records"},
		"zero":           {strings.Replace(hdr, `"count":4`, `"count":0`, 1) + "\n" + recs, "1 to"},
		"bytes":          {strings.Replace(hdr, `"bytes":`, `"bytes":1`, 1) + "\n" + recs, "bytes"},
		"bad prev":       {strings.Replace(hdr, `"prev":"0`, `"prev":"x`, 1) + "\n" + recs, "hex"},
		"wrong prev":     {strings.Replace(hdr, `"prev":"0`, `"prev":"1`, 1) + "\n" + recs, "does not link"},
		"wrong head":     {strings.Replace(hdr, `"head":"`, `"head":"0`, 1)[:len(hdr)] + "\n" + recs, "head"},
		"edited record":  {hdr + "\n" + strings.Replace(recs, `"t1"`, `"t9"`, 1), "does not link"},
		"seq":            {strings.Replace(strings.Replace(hdr, `"first":1`, `"first":2`, 1), `"last":4`, `"last":5`, 1) + "\n" + recs, "sequence number"},
		"not json":       {strings.Replace(hdr, `"bytes":`+strconv.Itoa(len(recs)), `"bytes":`+strconv.Itoa(len(recs)+4), 1) + "\n" + "xyz\n" + recs, "record 1"},
		"trailing bytes": {strings.Replace(hdr, `"bytes":`+strconv.Itoa(len(recs)), `"bytes":`+strconv.Itoa(len(recs)+2), 1) + "\n" + recs + "x\n", "after the last"},
		"no newline":     {strings.Replace(hdr, `"bytes":`+strconv.Itoa(len(recs)), `"bytes":`+strconv.Itoa(len(recs)-1), 1) + "\n" + recs[:len(recs)-1], "newline"},
	} {
		if _, err := DecodeBatch([]byte(c.body), DefaultShipBytes); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := DecodeBatch(body, 10); err == nil {
		t.Error("a batch over the byte limit decoded")
	}
	// A segment start record that is not its segment's first.
	moved := seg2
	moved.Segment = filepath.Base(SegmentPath("audit.jsonl", 1))
	if _, err := DecodeBatch(encode(t, moved), DefaultShipBytes); err == nil || !strings.Contains(err.Error(), "starts a segment") {
		t.Errorf("a moved segment start: %v", err)
	}
}

// A sink restarted after a torn write, or after a crash between renaming
// its newest file and starting the next, opens at the last acknowledged
// record; damage it cannot explain stops the open.
func TestSinkStoreReopen(t *testing.T) {
	_, bs := shippedLog(t)
	dir := t.TempDir()
	st, _ := OpenSinkStore(dir, SinkOptions{})
	// Segments start at records 1, 11 and 22; batches end at 4, 8, 10,
	// 14, 18, 21 and 25.
	for _, b := range bs[:4] { // up to record 14, past the first rotation
		if _, err := st.Append(b); err != nil {
			t.Fatal(err)
		}
	}
	want, _ := st.Head("node-1")
	path, _ := st.Path("node-1")
	st.Close()

	// A torn write after the last record is cut off.
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"seq":13,"ti`)
	f.Close()
	st2, _ := OpenSinkStore(dir, SinkOptions{})
	if p, err := st2.Head("node-1"); err != nil || p != want {
		t.Fatalf("after a torn write: %+v, %v; want %+v", p, err, want)
	}
	for _, b := range bs[4:6] {
		if _, err := st2.Append(b); err != nil {
			t.Fatalf("after a torn write: %v", err)
		}
	}
	want, _ = st2.Head("node-1")
	st2.Close()

	// The newest file renamed to its segment and no new one started: the
	// next batch starts one.
	must(t, os.Rename(path, SegmentPath(path, 11)))
	st3, _ := OpenSinkStore(dir, SinkOptions{})
	if p, err := st3.Head("node-1"); err != nil || p != want {
		t.Fatalf("with no newest file: %+v, %v; want %+v", p, err, want)
	}
	if p, _ := st3.Path("node-1"); p != path {
		t.Fatalf("newest file %q, want %q", p, path)
	}
	for _, b := range bs[6:] {
		if _, err := st3.Append(b); err != nil {
			t.Fatalf("with no newest file: %v", err)
		}
	}
	st3.Close()
	cr, err := VerifyChain(path, nil)
	if err != nil || cr.Records != 25 {
		t.Fatalf("after the reopens: %d records, %v", cr.Records, err)
	}

	// Damage stops the open.
	for name, damage := range map[string]func(dir string){
		"edited":    func(d string) { replaceIn(t, filepath.Join(d, "node-1", "audit.jsonl"), `"t21"`, `"t22"`) },
		"not json":  func(d string) { replaceIn(t, filepath.Join(d, "node-1", "audit.jsonl"), `{"seq":22`, `[{"seq":22`) },
		"two files": func(d string) { os.WriteFile(filepath.Join(d, "node-1", "other.jsonl"), nil, 0o600) },
		"segment": func(d string) {
			replaceIn(t, SegmentPath(filepath.Join(d, "node-1", "audit.jsonl"), 11), `"t11"`, `"t12"`)
		},
		"first": func(d string) {
			os.Rename(SegmentPath(filepath.Join(d, "node-1", "audit.jsonl"), 11), SegmentPath(filepath.Join(d, "node-1", "audit.jsonl"), 12))
		},
		"not linked": func(d string) { os.Remove(SegmentPath(filepath.Join(d, "node-1", "audit.jsonl"), 11)) },
	} {
		d := t.TempDir()
		copyDir(t, dir, d)
		damage(d)
		s, _ := OpenSinkStore(d, SinkOptions{})
		if _, err := s.Head("node-1"); err == nil {
			t.Errorf("%s: opened", name)
		}
		s.Close()
	}
	// A first record that is not record 1's.
	d := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(d, "node-1"), 0o700))
	must(t, os.WriteFile(filepath.Join(d, "node-1", "audit.jsonl"), []byte(`{"seq":1,"prev":"x"}`+"\n"), 0o600))
	s, _ := OpenSinkStore(d, SinkOptions{})
	if _, err := s.Head("node-1"); err == nil {
		t.Error("a first record without the genesis hash opened")
	}
	s.Close()
}

func replaceIn(t *testing.T, path, old, new string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%s holds no %s: %v", path, old, err)
	}
	must(t, os.WriteFile(path, bytes.Replace(b, []byte(old), []byte(new), 1), 0o600))
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOpenSinkStoreChecks(t *testing.T) {
	if _, err := OpenSinkStore(filepath.Join(t.TempDir(), "none"), SinkOptions{}); err == nil {
		t.Error("a missing directory opened")
	}
	f := filepath.Join(t.TempDir(), "file")
	must(t, os.WriteFile(f, nil, 0o600))
	if _, err := OpenSinkStore(f, SinkOptions{}); err == nil {
		t.Error("a file opened as a directory")
	}
	if _, err := OpenSinkStore(t.TempDir(), SinkOptions{MaxBytes: MaxShipBytes + 1}); err == nil {
		t.Error("an over-large batch limit accepted")
	}
	st, _ := OpenSinkStore(t.TempDir(), SinkOptions{})
	defer st.Close()
	if _, err := st.Head("../x"); err == nil {
		t.Error("a bad log name opened")
	}
	if p, err := st.Head("fresh"); err != nil || p != (Position{Head: Genesis}) {
		t.Errorf("an unknown log: %+v, %v", p, err)
	}
	if p, err := st.Path("fresh"); err != nil || p != "" {
		t.Errorf("an unknown log's file: %q, %v", p, err)
	}
	if _, err := st.Append(Batch{BatchHeader: BatchHeader{Log: "Bad"}}); err == nil {
		t.Error("a batch of a bad log name stored")
	}
	// A log directory that cannot be made.
	ro := t.TempDir()
	must(t, os.WriteFile(filepath.Join(ro, "taken"), nil, 0o600))
	st2, _ := OpenSinkStore(ro, SinkOptions{})
	defer st2.Close()
	if _, err := st2.Head("taken"); err == nil {
		t.Error("a log whose directory is a file opened")
	}
}

// The HTTP side: signatures, methods, paths, limits and answers.
func TestSinkHandler(t *testing.T) {
	_, bs := shippedLog(t)
	st, _ := OpenSinkStore(t.TempDir(), SinkOptions{MaxBytes: 4096})
	defer st.Close()
	now := time.Unix(1_800_000_000, 0)
	h := &SinkHandler{Store: st, Secrets: [][]byte{shipSecret2, shipSecret}, Now: func() time.Time { return now }}
	do := func(method, path string, body []byte, sign func(http.Header, []byte)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if sign != nil {
			sign(req.Header, body)
		} else {
			SignShip(req.Header, [][]byte{shipSecret}, now, method, req.URL.EscapedPath(), body)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	body := encode(t, bs[0])
	for name, c := range map[string]struct {
		method, path string
		body         []byte
		sign         func(http.Header, []byte)
		code         int
	}{
		"head":         {"GET", "/v1/logs/node-1/head", nil, nil, 200},
		"other log":    {"POST", "/v1/logs/node-2/batches", body, nil, 400},
		"bad batch":    {"POST", "/v1/logs/node-1/batches", []byte("x"), nil, 400},
		"too large":    {"POST", "/v1/logs/node-1/batches", bytes.Repeat([]byte("x"), 4096+64<<10+1), nil, 413},
		"no signature": {"GET", "/v1/logs/node-1/head", nil, func(http.Header, []byte) {}, 401},
		"other secret": {"GET", "/v1/logs/node-1/head", nil, func(h http.Header, b []byte) {
			SignShip(h, [][]byte{[]byte("another-secret-0123456789abcdefghijk")}, now, "GET", "/v1/logs/node-1/head", b)
		}, 401},
		"stale": {"GET", "/v1/logs/node-1/head", nil, func(h http.Header, b []byte) {
			SignShip(h, [][]byte{shipSecret}, now.Add(-6*time.Minute), "GET", "/v1/logs/node-1/head", b)
		}, 401},
		"other path": {"GET", "/v1/logs/node-1/head", nil, func(h http.Header, b []byte) {
			SignShip(h, [][]byte{shipSecret}, now, "GET", "/v1/logs/node-2/head", b)
		}, 401},
		"rotated secret": {"GET", "/v1/logs/node-1/head", nil, func(h http.Header, b []byte) {
			SignShip(h, [][]byte{[]byte("retired-secret-0123456789abcdefghijk"), shipSecret2}, now, "GET", "/v1/logs/node-1/head", b)
		}, 200},
		"method":     {"POST", "/v1/logs/node-1/head", nil, nil, 405},
		"method 2":   {"GET", "/v1/logs/node-1/batches", nil, nil, 405},
		"unknown op": {"GET", "/v1/logs/node-1/tail", nil, nil, 404},
		"no op":      {"GET", "/v1/logs/node-1", nil, nil, 404},
		"bad name":   {"GET", "/v1/logs/Node/head", nil, nil, 404},
		"root":       {"GET", "/", nil, nil, 404},
		"escaped":    {"GET", "/v1/logs/node%2D1/head", nil, nil, 404},
	} {
		if w := do(c.method, c.path, c.body, c.sign); w.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, c.code)
		}
	}
	st2, _ := OpenSinkStore(t.TempDir(), SinkOptions{})
	defer st2.Close()
	h.Store = st2
	if w := do("POST", "/v1/logs/node-1/batches", body, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"size":4`) {
		t.Fatalf("store: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/v1/logs/node-1/batches", body, nil); w.Code != 409 || !strings.Contains(w.Body.String(), "already held") {
		t.Fatalf("again: %d %s", w.Code, w.Body)
	}
	// A store that failed answers 500.
	path, _ := st2.Path("node-1")
	st2.mu.Lock()
	l := st2.logs["node-1"]
	st2.mu.Unlock()
	l.f.Close()
	if w := do("POST", "/v1/logs/node-1/batches", encode(t, bs[1]), nil); w.Code != 500 {
		t.Fatalf("a failed write: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/logs/node-1/head", nil, nil); w.Code != 500 {
		t.Fatalf("head after a failed write: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	h.Store = st
	h.Now = nil
	if w := do("GET", "/v1/logs/node-1/head", nil, func(h http.Header, b []byte) {
		SignShip(h, [][]byte{shipSecret}, time.Now(), "GET", "/v1/logs/node-1/head", b)
	}); w.Code != 200 {
		t.Fatalf("with the wall clock: %d %s", w.Code, w.Body)
	}
}

func TestVerifyShip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := http.Header{}
	SignShip(h, [][]byte{shipSecret, shipSecret2}, now, "POST", "/p", []byte("body"))
	if err := VerifyShip(h, [][]byte{shipSecret2}, now.Add(4*time.Minute), "POST", "/p", []byte("body")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]func(http.Header){
		"no timestamp":  func(h http.Header) { h.Del(HeaderShipTimestamp) },
		"bad timestamp": func(h http.Header) { h.Set(HeaderShipTimestamp, "+"+h.Get(HeaderShipTimestamp)) },
		"future":        func(h http.Header) { h.Set(HeaderShipTimestamp, strconv.FormatInt(now.Add(6*time.Minute).Unix(), 10)) },
		"no v1": func(h http.Header) {
			h.Set(HeaderShipSignature, strings.ReplaceAll(h.Get(HeaderShipSignature), "v1,", "v2,"))
		},
		"bad base64":     func(h http.Header) { h.Set(HeaderShipSignature, "v1,!!!") },
		"none":           func(h http.Header) { h.Del(HeaderShipSignature) },
		"truncated":      func(h http.Header) { h.Set(HeaderShipSignature, h.Get(HeaderShipSignature)[:20]) },
		"other body set": nil,
	} {
		hh := h.Clone()
		body := []byte("body")
		if c != nil {
			c(hh)
		} else {
			body = []byte("Body")
		}
		if err := VerifyShip(hh, [][]byte{shipSecret}, now, "POST", "/p", body); !errors.Is(err, ErrShipSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A rotation that cannot happen (a file already holds the segment's name)
// stops the log until the sink is restarted, rather than guessing.
func TestSinkRotationFails(t *testing.T) {
	_, bs := shippedLog(t)
	st, _ := OpenSinkStore(t.TempDir(), SinkOptions{})
	defer st.Close()
	for _, b := range bs[:3] {
		if _, err := st.Append(b); err != nil {
			t.Fatal(err)
		}
	}
	path, _ := st.Path("node-1")
	must(t, os.WriteFile(SegmentPath(path, 1), nil, 0o600))
	if _, err := st.Append(bs[3]); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("a rotation onto an existing segment: %v", err)
	}
	if _, err := st.Head("node-1"); err == nil {
		t.Fatal("the log answered after a failed rotation")
	}
}

// Any batch that decodes is a chain from its prev to its head with
// consecutive records, and encodes to a batch that decodes to the same.
func FuzzDecodeBatch(f *testing.F) {
	path := filepath.Join(f.TempDir(), "audit.jsonl")
	l, err := Open(path, fixedNow)
	if err != nil {
		f.Fatal(err)
	}
	for i := range 3 {
		if err := l.Append("tool_call", map[string]any{"agent": "<b>", "tool": "t" + strconv.Itoa(i)}); err != nil {
			f.Fatal(err)
		}
	}
	l.Close()
	recs, _ := os.ReadFile(path)
	lines := bytes.Split(bytes.TrimSuffix(recs, []byte("\n")), []byte("\n"))
	b := Batch{BatchHeader: BatchHeader{Log: "node-1", Segment: filepath.Base(SegmentPath("audit.jsonl", 1)), First: 1, Last: 3,
		Prev: Genesis, Head: lineHash(lines[2])}, Records: lines}
	body, err := b.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(body)
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		b, err := DecodeBatch(body, DefaultShipBytes)
		if err != nil {
			return
		}
		prev := b.Prev
		for i, r := range b.Records {
			var rec Record
			if err := json.Unmarshal(r, &rec); err != nil || rec.Seq != b.First+uint64(i) || rec.Prev != prev {
				t.Fatalf("record %d of a decoded batch: %+v, %v", i, rec, err)
			}
			prev = lineHash(r)
		}
		if prev != b.Head || len(b.Records) != b.Count {
			t.Fatal("a decoded batch does not end at its head")
		}
		again, err := b.Encode()
		if err != nil {
			t.Fatal(err)
		}
		b2, err := DecodeBatch(again, DefaultShipBytes)
		if err != nil || b2.BatchHeader != b.BatchHeader || len(b2.Records) != len(b.Records) {
			t.Fatalf("re-encoded: %+v, %v", b2.BatchHeader, err)
		}
	})
}
