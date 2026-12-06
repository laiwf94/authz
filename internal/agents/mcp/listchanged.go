package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/platform/logging"
)

// List change notifications: the server's tools, prompts or resources
// changed, and a client that caches the list should fetch it again.
const (
	MethodToolsListChanged     = "notifications/tools/list_changed"
	MethodPromptsListChanged   = "notifications/prompts/list_changed"
	MethodResourcesListChanged = "notifications/resources/list_changed"
)

// ListChangedMethods are the list change notifications, in a fixed order.
var ListChangedMethods = []string{MethodToolsListChanged, MethodPromptsListChanged, MethodResourcesListChanged}

// IsListChanged reports whether method is a list change notification.
func IsListChanged(method string) bool {
	switch method {
	case MethodToolsListChanged, MethodPromptsListChanged, MethodResourcesListChanged:
		return true
	}
	return false
}

// Defaults of the legacy notification stream.
const (
	DefaultListenMinBackoff = time.Second
	DefaultListenMaxBackoff = 30 * time.Second
	// DefaultListenIdle is how long a notification stream may stay silent
	// (not even a comment) before it is taken as dead and opened again.
	DefaultListenIdle = 5 * time.Minute
	// maxEventID bounds the event id remembered for Last-Event-ID.
	maxEventID = 256
)

// Errors that end listening on a session.
var (
	errNoStream    = errors.New("mcp: the server offers no notification stream (HTTP 405)")
	errSessionGone = errors.New("mcp: the session is gone (HTTP 404)")
)

// listChanged hands a list change notification to OnListChanged.
func (c *Client) listChanged(method string) {
	if c.cfg.OnListChanged != nil && IsListChanged(method) {
		c.cfg.OnListChanged(method)
	}
}

// resync tells OnListChanged that every list may have changed unseen:
// notifications sent while no stream was open, or by a new process or
// session, were not received.
func (c *Client) resync(methods []string) {
	for _, m := range methods {
		c.listChanged(m)
	}
}

// listener is the notification stream of one legacy session.
type listener struct {
	sess   string
	cancel context.CancelFunc
	done   chan struct{}
}

// advertisedLists returns the list change notifications an initialize
// result's capabilities promise.
func advertisedLists(res json.RawMessage) []string {
	var ir struct {
		Capabilities struct {
			Tools     *struct{ ListChanged bool } `json:"tools"`
			Prompts   *struct{ ListChanged bool } `json:"prompts"`
			Resources *struct{ ListChanged bool } `json:"resources"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(res, &ir) != nil {
		return nil
	}
	var out []string
	if t := ir.Capabilities.Tools; t != nil && t.ListChanged {
		out = append(out, MethodToolsListChanged)
	}
	if p := ir.Capabilities.Prompts; p != nil && p.ListChanged {
		out = append(out, MethodPromptsListChanged)
	}
	if r := ir.Capabilities.Resources; r != nil && r.ListChanged {
		out = append(out, MethodResourcesListChanged)
	}
	return out
}

// startListener opens the notification stream of a new legacy session
// whose server promised list change notifications, replacing the stream
// of the session before it. c.mu is held.
func (c *Client) startListener(sess, version string, lists []string) {
	c.lmu.Lock()
	defer c.lmu.Unlock()
	if c.closed {
		return
	}
	if old := c.listen; old != nil {
		old.cancel()
	}
	c.listen = nil
	if c.cfg.OnListChanged == nil || len(lists) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{sess: sess, cancel: cancel, done: make(chan struct{})}
	c.listen = l
	go c.runListener(ctx, l, version, lists)
}

// stopListener ends the notification stream, if any, and waits for it.
func (c *Client) stopListener() {
	c.lmu.Lock()
	c.closed = true
	l := c.listen
	c.listen = nil
	c.lmu.Unlock()
	if l != nil {
		l.cancel()
		<-l.done
	}
}

// Listening reports whether a legacy notification stream is being kept
// open (connected or between attempts).
func (c *Client) Listening() bool {
	c.lmu.Lock()
	defer c.lmu.Unlock()
	return c.listen != nil
}

// runListener keeps a session's notification stream open: after a stream
// ends or fails it is opened again, the wait doubling from
// ListenMinBackoff to ListenMaxBackoff while attempts fail, and after
// every reconnection each list is taken as changed, since notifications
// sent in between were lost. It ends when the session does: the server
// answers 404 (the session is forgotten so the next call starts a new
// one, with its own stream) or 405 (no stream is offered).
func (c *Client) runListener(ctx context.Context, l *listener, version string, lists []string) {
	defer close(l.done)
	defer func() {
		l.cancel()
		c.lmu.Lock()
		if c.listen == l {
			c.listen = nil
		}
		c.lmu.Unlock()
	}()
	log := c.cfg.Log
	failures := 0
	connected := false // a stream was open before
	lastID := ""
	for ctx.Err() == nil {
		opened := time.Time{}
		err := c.stream(ctx, l.sess, version, &lastID, func() {
			opened = time.Now()
			if connected {
				c.resync(lists)
			}
			connected = true
		})
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, errSessionGone) && connected:
			// The session expired, perhaps with a server restart: the
			// next call starts a new one (with its own stream), and the
			// lists are fetched again.
			c.resetSession(l.sess)
			c.resync(ListChangedMethods)
			log.Info("upstream session gone; its notification stream ends", "error", err.Error())
			return
		case errors.Is(err, errSessionGone), errors.Is(err, errNoStream):
			// Refused at once: the server keeps no stream for the
			// session. Lists are then refreshed by their TTL alone.
			log.Info("upstream offers no notification stream", "error", err.Error())
			return
		}
		if !opened.IsZero() && time.Since(opened) >= c.cfg.ListenMaxBackoff {
			failures = 0 // it stayed up: a drop, not a failing server
		}
		failures++
		wait := c.cfg.ListenMinBackoff
		for i := 1; i < failures && wait < c.cfg.ListenMaxBackoff; i++ {
			wait *= 2
		}
		wait = min(wait, c.cfg.ListenMaxBackoff)
		log.Warn("upstream notification stream dropped; opening it again", "error", err.Error(), "retry_in", wait.String())
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// stream opens the session's notification stream with a GET and reads it
// until it ends, fails or stays silent for ListenIdle. connected is called
// once the server has accepted the stream.
func (c *Client) stream(ctx context.Context, sess, version string, lastID *string, connected func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", c.cfg.Info.Name+"/"+c.cfg.Info.Version)
	for k, vs := range c.cfg.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set(HeaderProtocolVersion, version)
	if sess != "" {
		req.Header.Set(HeaderSessionID, sess)
	}
	if *lastID != "" {
		req.Header.Set("Last-Event-ID", *lastID)
	}
	logging.Propagate(ctx, req.Header)
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case resp.StatusCode == http.StatusMethodNotAllowed:
		return errNoStream
	case resp.StatusCode == http.StatusNotFound:
		return errSessionGone
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("upstream answered HTTP %d", resp.StatusCode)
	case ct != "text/event-stream":
		return fmt.Errorf("%w: the notification stream has Content-Type %q", ErrProtocol, ct)
	}
	connected()

	var idled atomic.Bool
	idle := time.AfterFunc(c.cfg.ListenIdle, func() { idled.Store(true); cancel() })
	defer idle.Stop()
	br := bufio.NewReaderSize(resp.Body, 4<<10)
	var data, buf []byte
	id := ""
	for {
		line, err := readLine(br, c.cfg.MaxResponseBytes, buf[:0])
		if err != nil {
			switch {
			case idled.Load():
				return fmt.Errorf("nothing received for %s", c.cfg.ListenIdle)
			case errors.Is(err, io.EOF):
				return errors.New("the stream ended")
			}
			return err
		}
		buf = line
		idle.Reset(c.cfg.ListenIdle)
		line = bytes.TrimRight(line, "\r\n")
		switch {
		case len(line) == 0:
			if id != "" {
				*lastID = id
			}
			if len(data) > 0 {
				c.streamMessage(ctx, sess, version, data)
			}
			data, id = data[:0], ""
		case line[0] == ':':
		case bytes.HasPrefix(line, []byte("data:")):
			v := bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" "))
			if int64(len(data)+len(v)+1) > c.cfg.MaxResponseBytes {
				return ErrResponseTooLarge
			}
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, v...)
		case bytes.HasPrefix(line, []byte("id:")):
			v := strings.TrimPrefix(strings.TrimPrefix(string(line), "id:"), " ")
			if len(v) <= maxEventID && plainHeaderSafe(v) {
				id = v
			}
		}
	}
}

// streamMessage handles one message of a notification stream: list
// change notifications go to OnListChanged, a ping is answered, and other
// server requests are refused, as on stdio.
func (c *Client) streamMessage(ctx context.Context, sess, version string, data []byte) {
	msg, _, derr := jsonrpc.Decode(data)
	if derr != nil {
		c.cfg.Log.Warn("upstream notification stream carried something that is not JSON-RPC", "error", derr.Message)
		return
	}
	switch msg.Kind {
	case jsonrpc.KindNotification:
		c.listChanged(msg.Method)
	case jsonrpc.KindRequest:
		resp := jsonrpc.ErrorResponse(msg.ID, jsonrpc.NewError(jsonrpc.CodeMethodNotFound, "method %q is not offered by this client", msg.Method))
		if msg.Method == MethodPing {
			resp = jsonrpc.ResultResponse(msg.ID, map[string]any{})
		}
		body, err := jsonrpc.Marshal(resp)
		if err != nil {
			return
		}
		h := http.Header{}
		h.Set(HeaderProtocolVersion, version)
		if sess != "" {
			h.Set(HeaderSessionID, sess)
		}
		rctx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
		defer cancel()
		if err := c.send(rctx, body, h); err != nil {
			c.cfg.Log.Warn("answering an upstream request failed", "method", msg.Method, "error", err.Error())
		}
	}
}

// send posts a notification or a response, which the server acknowledges
// with 202 (or 200 or 204) and no message.
func (c *Client) send(ctx context.Context, body []byte, h http.Header) error {
	req, err := c.newRequest(ctx, body, h)
	if err != nil {
		return err
	}
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("upstream answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// listenerState holds the notification stream of a Client.
type listenerState struct {
	lmu    sync.Mutex // guards the fields below; never held with Client.mu awaited
	listen *listener
	closed bool
}
