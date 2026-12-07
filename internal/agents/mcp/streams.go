package mcp

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// DefaultStreamKeepAlive is how often an open notification stream gets a
// comment line when there is nothing to send, so that proxies and the
// client's idle timeout see it alive.
const DefaultStreamKeepAlive = 15 * time.Second

// streamHub holds the open notification streams of a Server
// (ServerConfig.ListChanged): one per legacy session, at most.
type streamHub struct {
	mu      sync.Mutex
	streams map[string]*stream // by session id
	closed  bool
	nextID  uint64 // event ids, across streams
}

// stream is one open GET stream. Pending notifications are kept as a set,
// so a burst of changes to a list is sent once and a slow reader never
// makes the server buffer more than one notification per list.
type stream struct {
	key     string // its key in streamHub.streams, for stdio streams
	mu      sync.Mutex
	pending [3]bool // by index in ListChangedMethods
	wake    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (st *stream) end() { st.once.Do(func() { close(st.done) }) }

// NotifyListChanged sends method, one of ListChangedMethods, to every
// open notification stream. It does nothing unless ServerConfig.ListChanged
// is set.
func (s *Server) NotifyListChanged(method string) {
	i := -1
	for j, m := range ListChangedMethods {
		if m == method {
			i = j
		}
	}
	if i < 0 || !s.cfg.ListChanged {
		return
	}
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	for _, st := range s.hub.streams {
		st.mu.Lock()
		st.pending[i] = true
		st.mu.Unlock()
		select {
		case st.wake <- struct{}{}:
		default:
		}
	}
}

// StreamCount returns the number of open notification streams.
func (s *Server) StreamCount() int {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return len(s.hub.streams)
}

// CloseStreams ends every open notification stream and refuses new ones;
// call it before http.Server.Shutdown, which waits for open requests.
func (s *Server) CloseStreams() {
	s.hub.mu.Lock()
	s.hub.closed = true
	streams := s.hub.streams
	s.hub.streams = nil
	s.hub.mu.Unlock()
	for _, st := range streams {
		st.end()
	}
}

// openStream serves GET on the endpoint of a server with ListChanged: a
// legacy session's stream of list change notifications, as Server-Sent
// Events. The session must belong to the caller; a second stream for one
// session is refused with 409. The stream ends when the client goes away,
// the session ends or idles out, or CloseStreams is called. Event ids are
// sent, but a Last-Event-ID is not replayed: the client fetches its lists
// again when it reconnects.
func (s *Server) openStream(w http.ResponseWriter, r *http.Request, c *Caller) {
	if a := r.Header.Values("Accept"); len(a) == 0 || !accepts(a, "text/event-stream", "text/*") {
		s.writeError(w, http.StatusNotAcceptable, nil, jsonrpc.NewError(jsonrpc.CodeInvalidRequest, "Accept must allow text/event-stream"))
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	if sid == "" {
		s.writeError(w, http.StatusBadRequest, nil, jsonrpc.NewError(jsonrpc.CodeInvalidRequest,
			"GET opens a session's notification stream and needs the %s header", HeaderSessionID))
		return
	}
	sess, ok := s.sessions.get(sid, c.PrincipalKey)
	if !ok {
		s.writeError(w, http.StatusNotFound, nil, jsonrpc.NewError(jsonrpc.CodeInvalidRequest,
			"session not found or expired; send initialize to start a new one"))
		return
	}
	if pv := r.Header.Get(HeaderProtocolVersion); pv != "" && pv != sess.version {
		s.writeError(w, http.StatusBadRequest, nil, jsonrpc.NewError(jsonrpc.CodeInvalidRequest,
			"%s %q does not match the session's version %s", HeaderProtocolVersion, pv, sess.version))
		return
	}
	st := &stream{wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.hub.mu.Lock()
	switch {
	case s.hub.closed:
		s.hub.mu.Unlock()
		s.writeError(w, http.StatusServiceUnavailable, nil, jsonrpc.NewError(jsonrpc.CodeInternalError, "the server is stopping"))
		return
	case s.hub.streams[sid] != nil:
		s.hub.mu.Unlock()
		s.writeError(w, http.StatusConflict, nil, jsonrpc.NewError(jsonrpc.CodeInvalidRequest, "the session already has a notification stream"))
		return
	}
	if s.hub.streams == nil {
		s.hub.streams = map[string]*stream{}
	}
	s.hub.streams[sid] = st
	s.hub.mu.Unlock()
	defer func() {
		s.hub.mu.Lock()
		if s.hub.streams[sid] == st {
			delete(s.hub.streams, sid)
		}
		s.hub.mu.Unlock()
	}()

	rc := http.NewResponseController(w)
	write := func(b []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(s.cfg.StreamKeepAlive))
		if _, err := w.Write(b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if !write([]byte(": stream open\n\n")) {
		return
	}
	tick := time.NewTicker(s.cfg.StreamKeepAlive)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-st.done:
			return
		case <-tick.C:
			// Holding the stream keeps the session alive; a session
			// deleted or expired ends it.
			if _, ok := s.sessions.get(sid, c.PrincipalKey); !ok {
				return
			}
			if !write([]byte(": keep-alive\n\n")) {
				return
			}
		case <-st.wake:
			st.mu.Lock()
			due := st.pending
			st.pending = [3]bool{}
			st.mu.Unlock()
			for i, ok := range due {
				if !ok {
					continue
				}
				body, _ := jsonrpc.Marshal(jsonrpc.Request{JSONRPC: jsonrpc.Version, Method: ListChangedMethods[i]})
				s.hub.mu.Lock()
				s.hub.nextID++
				id := s.hub.nextID
				s.hub.mu.Unlock()
				if !write(fmt.Appendf(nil, "id: %s\nevent: message\ndata: %s\n\n", strconv.FormatUint(id, 10), body)) {
					return
				}
			}
		}
	}
}
