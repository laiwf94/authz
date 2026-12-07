package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// MaxStdioInFlight bounds the requests ServeStdio runs at once; the next
// line is not read until one of them is answered.
const MaxStdioInFlight = 16

// ServeStdio serves one client over the stdio transport: newline-delimited
// JSON-RPC messages read from in and written to out, one per line. It is
// the counterpart of a Client with ClientConfig.Stdio.
//
// Every message goes through the same dispatch as ServeHTTP, so a stdio
// client meets the same checks, errors and handshake: it sends initialize
// first and the reply opens a session (with the version negotiated there)
// that every later message on in belongs to. Requests run concurrently, up
// to MaxStdioInFlight (beyond that, lines wait to be read), and
// notifications/cancelled cancels the context of the request it names, as
// soon as it is read. A line longer than ServerConfig.MaxBodyBytes is
// answered with a parse error and skipped. With ServerConfig.ListChanged,
// NotifyListChanged writes the list change notifications to out.
//
// ServeStdio returns nil at the end of in, once the requests in flight are
// answered, or ctx's error when ctx ends first; their contexts are then
// cancelled. A failed write to out ends it with that error.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ss := &stdioSession{srv: s, out: out, inflight: map[string]context.CancelFunc{}, failed: make(chan struct{})}

	if s.cfg.ListChanged {
		st, ok := s.hub.add()
		if ok {
			defer s.hub.drop(st)
			go ss.notify(ctx, st)
		}
	}
	go ss.keepAlive(ctx)

	lines := make(chan []byte)
	readErr := make(chan error, 1)
	go func() { readErr <- ss.read(ctx, in, lines) }()

	sem := make(chan struct{}, MaxStdioInFlight)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		ss.mu.Lock()
		sid, key := ss.sid, ss.key
		ss.mu.Unlock()
		if sid != "" {
			s.sessions.remove(sid, key)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ss.failed:
			return ss.writeErr()
		case err := <-readErr:
			// The reader stops only after handing over every line.
			wg.Wait()
			if werr := ss.writeErr(); werr != nil {
				return werr
			}
			return err
		case line := <-lines:
			if line == nil { // a line over the limit
				ss.write(jsonrpc.ErrorResponse(nil, jsonrpc.NewError(jsonrpc.CodeParseError,
					"message is larger than %d bytes", s.cfg.MaxBodyBytes)))
				continue
			}
			// Decoded here, in order, so a message read after initialize
			// waits for the session it opens.
			msg, _, derr := jsonrpc.Decode(line)
			if derr == nil && msg.Kind == jsonrpc.KindResponse {
				continue // this server sends no requests; answers to none are dropped
			}
			isInit := derr == nil && msg.Method == MethodInitialize && msg.Kind == jsonrpc.KindRequest
			wait := ss.initDone
			var done chan struct{}
			if isInit {
				done = make(chan struct{})
				ss.initDone, wait = done, nil
			}
			// A request is cancellable from the moment it is read, even
			// while it waits for a slot, so a notifications/cancelled right
			// behind it finds it.
			rctx, rcancel := ctx, context.CancelFunc(func() {})
			var idKey string
			if derr == nil && msg.Kind == jsonrpc.KindRequest {
				rctx, rcancel = context.WithCancel(ctx)
				idKey = compactID(msg.ID)
				ss.mu.Lock()
				ss.inflight[idKey] = rcancel
				ss.mu.Unlock()
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				rcancel()
				return ctx.Err()
			}
			wg.Add(1)
			go func() {
				defer func() {
					if idKey != "" {
						ss.mu.Lock()
						delete(ss.inflight, idKey)
						ss.mu.Unlock()
					}
					rcancel()
					<-sem
					wg.Done()
				}()
				if done != nil {
					defer close(done)
				}
				if wait != nil {
					select {
					case <-wait:
					case <-ctx.Done():
						return
					}
				}
				ss.handle(rctx, line, msg, derr == nil, isInit)
			}()
		}
	}
}

type stdioKey struct{}

// FromStdio reports whether r carries a message ServeStdio read, for a
// Handler's Authenticate: such a request has no HTTP headers of its own,
// and its client is whoever started the process.
func FromStdio(r *http.Request) bool {
	v, _ := r.Context().Value(stdioKey{}).(bool)
	return v
}

// stdioSession is the state of one ServeStdio call.
type stdioSession struct {
	srv *Server
	out io.Writer

	wmu    sync.Mutex
	werr   error
	failed chan struct{} // closed on the first failed write

	mu       sync.Mutex
	sid      string // the session opened by initialize
	key      string // its principal key
	inflight map[string]context.CancelFunc
	// initDone is the latest initialize's, closed when it is answered;
	// read and written by ServeStdio's loop only.
	initDone chan struct{}
}

func (ss *stdioSession) writeErr() error {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	return ss.werr
}

// write sends one message as a line. Messages are marshalled whole, so
// concurrent answers never interleave.
func (ss *stdioSession) write(v any) {
	b, err := jsonrpc.Marshal(v)
	if err != nil {
		return
	}
	ss.writeLine(b)
}

func (ss *stdioSession) writeLine(b []byte) {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	if ss.werr != nil {
		return
	}
	if _, err := ss.out.Write(append(b, '\n')); err != nil {
		ss.werr = err
		close(ss.failed)
	}
}

// read splits in into lines and hands them over; a line longer than the
// body limit is handed over as nil, after the rest of it is discarded.
func (ss *stdioSession) read(ctx context.Context, in io.Reader, lines chan<- []byte) error {
	limit := int(ss.srv.cfg.MaxBodyBytes)
	br := bufio.NewReaderSize(in, min(limit+1, stdioReadBuffer))
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			if len(buf)+len(chunk) > limit+1 { // the newline is not counted
				tooLong, buf = true, buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil || (errors.Is(err, io.EOF) && (len(buf) > 0 || tooLong)) {
			var line []byte
			if !tooLong {
				line = bytes.TrimRight(buf, "\r\n")
				if len(bytes.TrimSpace(line)) == 0 {
					buf = buf[:0]
					if err != nil {
						return nil
					}
					continue
				}
				line = bytes.Clone(line)
				if len(line) > limit {
					line = nil
				}
				// Cancellations are acted on as they are read: the loop
				// may be waiting for a slot that only a cancellation frees.
				if line != nil && bytes.Contains(line, []byte(MethodCancelled)) {
					if msg, _, err := jsonrpc.Decode(line); err == nil && msg.Kind == jsonrpc.KindNotification && msg.Method == MethodCancelled {
						ss.cancel(msg.Params)
					}
				}
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return ctx.Err()
			}
			buf, tooLong = buf[:0], false
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// handle runs one message through the server's dispatch, under rctx; ok
// is whether it decoded, as msg.
func (ss *stdioSession) handle(rctx context.Context, line []byte, msg *jsonrpc.Message, ok, isInit bool) {
	r, _ := http.NewRequestWithContext(context.WithValue(rctx, stdioKey{}, true), http.MethodPost, "/", bytes.NewReader(line))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	ss.mu.Lock()
	if ss.sid != "" && !isInit {
		r.Header.Set(HeaderSessionID, ss.sid)
	}
	ss.mu.Unlock()
	rec := &stdioRecorder{header: http.Header{}}
	ss.srv.ServeHTTP(rec, r)

	if isInit {
		if sid := rec.header.Get(HeaderSessionID); sid != "" {
			key := ""
			if _, k, err := ss.srv.cfg.Handler.Authenticate(r); err == nil {
				key = k
			}
			ss.mu.Lock()
			old, oldKey := ss.sid, ss.key
			ss.sid, ss.key = sid, key
			ss.mu.Unlock()
			if old != "" {
				ss.srv.sessions.remove(old, oldKey)
			}
		}
	}
	body := bytes.TrimSpace(rec.body.Bytes())
	answer := !ok || msg.Kind == jsonrpc.KindRequest // notifications get none
	switch {
	case !answer:
	case len(body) > 0 && body[0] == '{':
		ss.writeLine(body)
	case ok:
		// Every request gets an answer, even when the dispatch wrote no
		// JSON-RPC body.
		ss.write(jsonrpc.ErrorResponse(msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError,
			"no answer (HTTP %d)", rec.status())))
	}
}

// cancel ends the request named by a notifications/cancelled.
func (ss *stdioSession) cancel(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil || len(p.RequestID) == 0 {
		return
	}
	ss.mu.Lock()
	cancel := ss.inflight[compactID(p.RequestID)]
	ss.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// compactID is a request id as a map key: its JSON without whitespace.
func compactID(id json.RawMessage) string {
	var b bytes.Buffer
	if json.Compact(&b, id) != nil {
		return string(id)
	}
	return b.String()
}

// keepAlive keeps the session from idling out while the client is
// connected: a stdio client holds one session for the life of the
// process, however long it stays quiet.
func (ss *stdioSession) keepAlive(ctx context.Context) {
	t := time.NewTicker(max(ss.srv.cfg.SessionIdle/3, time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ss.mu.Lock()
			sid, key := ss.sid, ss.key
			ss.mu.Unlock()
			if sid != "" {
				ss.srv.sessions.get(sid, key)
			}
		}
	}
}

// notify writes the list change notifications NotifyListChanged posts.
func (ss *stdioSession) notify(ctx context.Context, st *stream) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-st.done:
			return
		case <-st.wake:
			st.mu.Lock()
			due := st.pending
			st.pending = [3]bool{}
			st.mu.Unlock()
			for i, ok := range due {
				if ok {
					ss.write(jsonrpc.Request{JSONRPC: jsonrpc.Version, Method: ListChangedMethods[i]})
				}
			}
		}
	}
}

// add registers a stream that is not a session's GET stream (a stdio
// client's), under a key no session id can take.
func (h *streamHub) add() (*stream, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, false
	}
	if h.streams == nil {
		h.streams = map[string]*stream{}
	}
	h.nextID++
	st := &stream{wake: make(chan struct{}, 1), done: make(chan struct{}), key: "stdio " + strconv.FormatUint(h.nextID, 10)}
	h.streams[st.key] = st
	return st, true
}

func (h *streamHub) drop(st *stream) {
	h.mu.Lock()
	if h.streams[st.key] == st {
		delete(h.streams, st.key)
	}
	h.mu.Unlock()
	st.end()
}

// stdioRecorder is the http.ResponseWriter a stdio message is dispatched
// with.
type stdioRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *stdioRecorder) Header() http.Header { return r.header }
func (r *stdioRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}
func (r *stdioRecorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.body.Write(b)
}
func (r *stdioRecorder) status() int {
	if r.code == 0 {
		return http.StatusOK
	}
	return r.code
}
