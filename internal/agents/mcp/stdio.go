package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// Errors of stdio upstreams.
var (
	// ErrUpstreamRestarting is returned while a stdio upstream that
	// exited waits out its restart backoff.
	ErrUpstreamRestarting = errors.New("mcp: stdio upstream is restarting")
	// ErrUpstreamExited is returned to the calls a stdio upstream had not
	// answered when its process ended.
	ErrUpstreamExited = errors.New("mcp: stdio upstream exited")
	// ErrUpstreamHung is returned when a stdio upstream was killed because
	// it wrote nothing for a whole call timeout with a request waiting.
	ErrUpstreamHung = errors.New("mcp: stdio upstream did not answer and was killed")
	// ErrClientClosed is returned after Close.
	ErrClientClosed = errors.New("mcp: client is closed")
)

// Stdio defaults.
const (
	DefaultStdioMinBackoff  = 250 * time.Millisecond
	DefaultStdioMaxBackoff  = 30 * time.Second
	DefaultStdioStableAfter = time.Minute
	DefaultStdioStopTimeout = 2 * time.Second
	// stdioReadBuffer is the read buffer per process; a longer message is
	// assembled in pieces, up to the message limit.
	stdioReadBuffer = 64 << 10
	// stderr lines are logged up to stderrLineBytes each, at most
	// stderrBurst per stderrWindow; the rest are counted.
	stderrLineBytes = 1 << 10
	stderrBurst     = 50
	stderrWindow    = 10 * time.Second
	// exitGrace is how long, after the process exits, its output is still
	// read before the pipe is closed under a child that kept it open.
	exitGrace = time.Second
)

// StdioConfig describes an upstream that is a local command speaking MCP
// over its standard input and output: one JSON-RPC message per line, in
// UTF-8, with no newline inside a message (the stdio transport of every
// MCP revision). Standard error is logged.
//
// The process is started on the first request and supervised: when it
// exits, or breaks the protocol, the requests it had not answered fail and
// the next request starts it again, no sooner than the restart backoff,
// which doubles from MinBackoff to MaxBackoff with each process that did
// not stay up for StableAfter. A process that writes nothing for a whole
// call timeout while a request waits is taken as hung and killed, with its
// process group.
type StdioConfig struct {
	Command string   // absolute path of the executable
	Args    []string // its arguments
	// Env is the whole environment of the process, as NAME=value. Nothing
	// of the gateway's own environment is passed unless it is listed.
	Env []string
	Dir string // working directory; empty is the gateway's

	MinBackoff  time.Duration
	MaxBackoff  time.Duration
	StableAfter time.Duration
	// StopTimeout is how long Close waits for the process to exit after
	// its input is closed, and again after SIGTERM, before killing it.
	StopTimeout time.Duration

	Log *slog.Logger
	// OnExit is called each time a process ends other than through Close,
	// with the reason; for metrics.
	OnExit func(reason error)
}

// stdioTransport owns the current process of one stdio upstream.
type stdioTransport struct {
	cfg      StdioConfig
	info     Implementation
	limit    int64 // largest message read, in bytes
	nextID   *atomic.Int64
	log      *slog.Logger
	now      func() time.Time
	afterFn  func(time.Duration) <-chan time.Time
	startCmd func(*exec.Cmd) error // exec.Cmd.Start; replaced in tests
	// onListChanged gets the list change notifications the process
	// writes, and every list when a process starts after another.
	onListChanged func(method string)

	mu        sync.Mutex
	proc      *stdioProc    // the running, initialized process, or nil
	starting  chan struct{} // closed when the start in progress ends
	failures  int           // processes in a row that ended early
	starts    int           // processes started
	nextStart time.Time     // no start before this
	closed    bool
}

func newStdioTransport(cfg StdioConfig, info Implementation, limit int64, nextID *atomic.Int64) *stdioTransport {
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = DefaultStdioMinBackoff
	}
	if cfg.MaxBackoff < cfg.MinBackoff {
		cfg.MaxBackoff = max(DefaultStdioMaxBackoff, cfg.MinBackoff)
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = DefaultStdioStableAfter
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = DefaultStdioStopTimeout
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &stdioTransport{cfg: cfg, info: info, limit: limit, nextID: nextID, log: log,
		now: time.Now, afterFn: time.After, startCmd: (*exec.Cmd).Start}
}

// backoff is the wait before start number n+1 after n early ends.
func (t *stdioTransport) backoff(n int) time.Duration {
	d := t.cfg.MinBackoff
	for i := 1; i < n && d < t.cfg.MaxBackoff; i++ {
		d *= 2
	}
	return min(d, t.cfg.MaxBackoff)
}

// call sends one request to the process, starting it when none runs.
func (t *stdioTransport) call(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	p, err := t.get(ctx)
	if err != nil {
		return nil, err
	}
	return p.request(ctx, method, params)
}

// get returns the running process, or starts one. While the restart
// backoff runs it waits for it if the call's deadline allows, and fails
// with ErrUpstreamRestarting otherwise.
func (t *stdioTransport) get(ctx context.Context) (*stdioProc, error) {
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, ErrClientClosed
		}
		if p := t.proc; p != nil {
			if !p.ended() {
				t.mu.Unlock()
				return p, nil
			}
			t.reap(p)
		}
		if ch := t.starting; ch != nil {
			t.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, fmt.Errorf("mcp: waiting for the stdio upstream to start: %w", ctx.Err())
			}
		}
		if wait := t.nextStart.Sub(t.now()); wait > 0 {
			t.mu.Unlock()
			if dl, ok := ctx.Deadline(); ok && t.now().Add(wait).After(dl) {
				return nil, fmt.Errorf("%w: next start in %s", ErrUpstreamRestarting, wait.Round(time.Millisecond))
			}
			select {
			case <-t.afterFn(wait):
				continue
			case <-ctx.Done():
				return nil, fmt.Errorf("%w: %w", ErrUpstreamRestarting, ctx.Err())
			}
		}
		ch := make(chan struct{})
		t.starting = ch
		t.mu.Unlock()

		p, err := t.start(ctx)

		t.mu.Lock()
		t.starting = nil
		close(ch)
		switch {
		case err != nil:
			t.failures++
			t.nextStart = t.now().Add(t.backoff(t.failures))
			t.mu.Unlock()
			t.log.Warn("stdio upstream did not start", "error", err.Error(), "failures", t.failures)
			return nil, err
		case t.closed:
			t.mu.Unlock()
			p.stop(t.cfg.StopTimeout)
			return nil, ErrClientClosed
		}
		t.proc = p
		t.starts++
		restarted := t.starts > 1
		t.mu.Unlock()
		if restarted && t.onListChanged != nil {
			// A new process may offer other lists, and what the old one
			// announced before it ended may be lost.
			for _, m := range ListChangedMethods {
				t.onListChanged(m)
			}
		}
		return p, nil
	}
}

// reap forgets an ended process and sets the backoff for the next start.
// t.mu is held.
func (t *stdioTransport) reap(p *stdioProc) {
	t.proc = nil
	if p.diedAt.Sub(p.started) >= t.cfg.StableAfter {
		t.failures = 0
	}
	t.failures++
	t.nextStart = p.diedAt.Add(t.backoff(t.failures))
}

// start runs the command and the initialize handshake.
func (t *stdioTransport) start(ctx context.Context) (*stdioProc, error) {
	cmd := exec.Command(t.cfg.Command, t.cfg.Args...)
	cmd.Env = append([]string{}, t.cfg.Env...) // never nil: nil would pass the gateway's environment
	cmd.Dir = t.cfg.Dir
	startGroup(cmd)
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	err = t.startCmd(cmd)
	// The child holds its own copies now; the reader sees EOF only once
	// every process holding the write end has let go of it.
	inR.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		errR.Close()
		return nil, fmt.Errorf("mcp: starting %s: %w", t.cfg.Command, err)
	}
	p := &stdioProc{t: t, cmd: cmd, stdin: inW, stdout: outR, stderr: errR, started: t.now(),
		pending: map[string]chan *jsonrpc.Message{}, done: make(chan struct{}), exited: make(chan struct{}),
		readDone: make(chan struct{}), errDone: make(chan struct{}), log: t.log.With("pid", cmd.Process.Pid)}
	go p.wait()
	go p.readStdout()
	go p.readStderr()

	params := map[string]any{"protocolVersion": Version251125, "capabilities": map[string]any{}, "clientInfo": t.info}
	raw, err := p.request(ctx, MethodInitialize, params)
	if err == nil {
		var ir struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if jerr := json.Unmarshal(raw, &ir); jerr != nil || !IsLegacy(ir.ProtocolVersion) {
			err = fmt.Errorf("%w: initialize answered with unsupported version %q", ErrProtocol, ir.ProtocolVersion)
		} else {
			p.version = ir.ProtocolVersion
			err = p.send(ctx, jsonrpc.Request{JSONRPC: jsonrpc.Version, Method: MethodInitialized})
		}
	}
	if err != nil {
		p.kill(err)
		<-p.done
		return nil, fmt.Errorf("mcp: initializing %s: %w", t.cfg.Command, err)
	}
	p.log.Info("stdio upstream started", "command", t.cfg.Command, "protocol_version", p.version)
	return p, nil
}

// close stops the process: its input is closed, then it gets SIGTERM, then
// SIGKILL, each after StopTimeout.
func (t *stdioTransport) close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	p := t.proc
	t.proc = nil
	t.mu.Unlock()
	if p != nil {
		p.stop(t.cfg.StopTimeout)
	}
	return nil
}

// running reports the pid of the running process, or 0.
func (t *stdioTransport) running() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.proc == nil || t.proc.ended() {
		return 0
	}
	return t.proc.cmd.Process.Pid
}

// stdioProc is one process of a stdio upstream.
type stdioProc struct {
	t       *stdioTransport
	cmd     *exec.Cmd
	stdin   *os.File
	stdout  *os.File
	stderr  *os.File
	started time.Time
	version string
	log     *slog.Logger

	wmu sync.Mutex // one message written at a time

	mu       sync.Mutex
	pending  map[string]chan *jsonrpc.Message
	err      error     // why it ended
	diedAt   time.Time // when it ended
	stopping bool      // ended through Close: not reported to OnExit

	lastRead atomic.Int64  // UnixNano of the last line read
	done     chan struct{} // closed when no more answers can come
	exited   chan struct{} // closed when the process has been waited for
	readDone chan struct{} // closed when standard output is drained
	errDone  chan struct{} // closed when standard error is drained and its last line logged
	once     sync.Once
}

func (p *stdioProc) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// fail ends the process's session: every waiting request gets reason.
func (p *stdioProc) fail(reason error) {
	p.once.Do(func() {
		p.mu.Lock()
		p.err = reason
		p.diedAt = p.t.now()
		pending := p.pending
		p.pending = nil
		stopping := p.stopping
		p.mu.Unlock()
		// Reported before the waiting calls learn of it, so that their
		// errors never come before the log line and the metric.
		if !stopping {
			p.log.Warn("stdio upstream ended", "reason", reason.Error(), "uptime", p.diedAt.Sub(p.started).Round(time.Millisecond).String())
			if p.t.cfg.OnExit != nil {
				p.t.cfg.OnExit(reason)
			}
		}
		for _, ch := range pending {
			close(ch)
		}
		close(p.done)
	})
}

// kill ends the process at once.
func (p *stdioProc) kill(reason error) {
	p.fail(reason)
	signalGroup(p.cmd, false)
	p.stdin.Close()
}

// stop asks the process to exit and waits until it has.
func (p *stdioProc) stop(timeout time.Duration) {
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	p.wmu.Lock()
	p.stdin.Close()
	p.wmu.Unlock()
	select {
	case <-p.exited:
	case <-p.t.afterFn(timeout):
		signalGroup(p.cmd, true)
		select {
		case <-p.exited:
		case <-p.t.afterFn(timeout):
			signalGroup(p.cmd, false)
			<-p.exited
		}
	}
	p.fail(ErrClientClosed)
	<-p.readDone
	<-p.errDone
}

// wait reaps the process. Once it has exited, the rest of its group is
// killed, and output still in the pipe is read for up to exitGrace before
// the pipe is closed under any child that kept it open.
func (p *stdioProc) wait() {
	werr := p.cmd.Wait()
	signalGroup(p.cmd, false)
	close(p.exited)
	select {
	case <-p.readDone:
	case <-p.t.afterFn(exitGrace):
		p.stdout.Close()
		<-p.readDone
	}
	// The same for standard error, so that everything the process wrote,
	// and the count of lines dropped, is logged before Close returns.
	select {
	case <-p.errDone:
	case <-p.t.afterFn(exitGrace):
		p.stderr.Close()
		<-p.errDone
	}
	reason := ErrUpstreamExited
	if werr != nil {
		reason = fmt.Errorf("%w: %v", ErrUpstreamExited, werr)
	}
	p.fail(reason)
	p.stdin.Close()
}

// readStdout reads messages until the output ends or breaks the
// protocol; then the process is killed, since it can answer nothing more.
func (p *stdioProc) readStdout() {
	defer close(p.readDone)
	defer p.stdout.Close()
	br := bufio.NewReaderSize(p.stdout, stdioReadBuffer)
	var buf []byte
	for {
		line, err := readLine(br, p.t.limit, buf[:0])
		if err != nil {
			if errors.Is(err, ErrResponseTooLarge) || (errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0) {
				if errors.Is(err, io.EOF) {
					err = fmt.Errorf("%w: output ended inside a message", ErrProtocol)
				}
				p.kill(err)
				return
			}
			// EOF or a closed pipe: the process is gone, and wait reports
			// why; or it closed its output while it runs, and can answer
			// nothing more.
			select {
			case <-p.exited:
			case <-p.t.afterFn(exitGrace):
				p.kill(fmt.Errorf("%w: it closed its output", ErrUpstreamExited))
			}
			return
		}
		buf = line
		p.lastRead.Store(p.t.now().UnixNano())
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if err := p.dispatch(line); err != nil {
			p.kill(err)
			return
		}
	}
}

// readLine reads one line of at most limit bytes (not counting the
// newline) into buf.
func readLine(br *bufio.Reader, limit int64, buf []byte) ([]byte, error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if int64(len(buf)+len(chunk)) > limit+1 || (err != nil && int64(len(buf)+len(chunk)) > limit) {
			return nil, ErrResponseTooLarge
		}
		buf = append(buf, chunk...)
		if err != bufio.ErrBufferFull {
			return buf, err
		}
	}
}

// dispatch handles one message from the process.
func (p *stdioProc) dispatch(line []byte) error {
	msg, _, derr := jsonrpc.Decode(line)
	if derr != nil {
		return fmt.Errorf("%w: it wrote something that is not a JSON-RPC message (%s)", ErrProtocol, derr.Message)
	}
	switch msg.Kind {
	case jsonrpc.KindResponse:
		if msg.ID == nil {
			// An error it could not tie to a request: nothing waits for it.
			p.log.Warn("stdio upstream sent an error without an id", "message", truncateLog(msgText(msg)))
			return nil
		}
		p.mu.Lock()
		ch, ok := p.pending[string(msg.ID)]
		delete(p.pending, string(msg.ID))
		p.mu.Unlock()
		if ok {
			ch <- msg // buffered
		}
		// Otherwise a late answer to a request that gave up: dropped.
	case jsonrpc.KindRequest:
		// The gateway offers the upstream no client capabilities, so
		// sampling, elicitation and roots are refused; ping is answered.
		resp := jsonrpc.ErrorResponse(msg.ID, jsonrpc.NewError(jsonrpc.CodeMethodNotFound, "method %q is not offered by this client", msg.Method))
		if msg.Method == MethodPing {
			resp = jsonrpc.ResultResponse(msg.ID, map[string]any{})
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), p.t.cfg.StopTimeout)
			defer cancel()
			_ = p.send(ctx, resp)
		}()
	case jsonrpc.KindNotification:
		p.log.Debug("stdio upstream notification", "method", msg.Method)
		if p.t.onListChanged != nil && IsListChanged(msg.Method) {
			p.t.onListChanged(msg.Method)
		}
	}
	return nil
}

func msgText(m *jsonrpc.Message) string {
	if m.Error != nil {
		return m.Error.Message
	}
	return ""
}

func truncateLog(s string) string {
	if len(s) > stderrLineBytes {
		return s[:stderrLineBytes] + "…"
	}
	return s
}

// readStderr logs the process's standard error, line by line, within a
// rate so that a flooding process cannot flood the gateway's log.
func (p *stdioProc) readStderr() {
	defer close(p.errDone)
	defer p.stderr.Close()
	br := bufio.NewReaderSize(p.stderr, 4<<10)
	var windowStart time.Time
	logged, dropped := 0, 0
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line) < stderrLineBytes {
			line = append(line, chunk[:min(len(chunk), stderrLineBytes-len(line))]...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if text := bytes.TrimRight(line, "\r\n"); len(text) > 0 {
			now := p.t.now()
			if now.Sub(windowStart) >= stderrWindow {
				windowStart, logged = now, 0
			}
			if logged < stderrBurst {
				logged++
				if dropped > 0 {
					p.log.Warn("stdio upstream stderr lines dropped", "lines", dropped)
					dropped = 0
				}
				p.log.Info("stdio upstream stderr", "line", string(bytes.ToValidUTF8(text, []byte("?"))))
			} else {
				dropped++
			}
		}
		line = line[:0]
		if err != nil {
			if dropped > 0 {
				p.log.Warn("stdio upstream stderr lines dropped", "lines", dropped)
			}
			return
		}
	}
}

// send writes one message as a line. A write that cannot finish by the
// context's deadline means the process stopped reading: it is killed.
func (p *stdioProc) send(ctx context.Context, v any) error {
	body, err := jsonrpc.Marshal(v)
	if err != nil {
		return err
	}
	if bytes.IndexByte(body, '\n') >= 0 {
		return fmt.Errorf("mcp: message would hold a newline") // json.Marshal escapes them; never happens
	}
	body = append(body, '\n')
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if p.ended() {
		return p.endErr()
	}
	dl, _ := ctx.Deadline()
	_ = p.stdin.SetWriteDeadline(dl)
	if _, err := p.stdin.Write(body); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			p.kill(fmt.Errorf("%w: it stopped reading its input", ErrUpstreamHung))
			return fmt.Errorf("mcp: writing to the stdio upstream: %w", context.DeadlineExceeded)
		}
		if p.ended() {
			return p.endErr()
		}
		p.kill(fmt.Errorf("%w: writing its input: %v", ErrUpstreamExited, err))
		return p.endErr()
	}
	return nil
}

func (p *stdioProc) endErr() error {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// request sends a request and waits for its answer. When ctx ends first,
// the request is cancelled; and if the process wrote nothing at all since
// the request was sent, it is taken as hung and killed.
func (p *stdioProc) request(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	id := json.RawMessage(strconv.FormatInt(p.t.nextID.Add(1), 10))
	ch := make(chan *jsonrpc.Message, 1)
	p.mu.Lock()
	if p.pending == nil {
		p.mu.Unlock()
		return nil, p.endErr()
	}
	p.pending[string(id)] = ch
	p.mu.Unlock()
	sent := p.t.now().UnixNano()
	if err := p.send(ctx, jsonrpc.Request{JSONRPC: jsonrpc.Version, ID: id, Method: method, Params: params}); err != nil {
		p.forget(id)
		return nil, err
	}
	select {
	case msg, ok := <-ch:
		if !ok {
			return nil, p.endErr()
		}
		if msg.Error != nil {
			return nil, &RPCError{Err: msg.Error}
		}
		if msg.Result == nil {
			return nil, fmt.Errorf("%w: response without a result", ErrProtocol)
		}
		return msg.Result, nil
	case <-ctx.Done():
		p.forget(id)
		if p.lastRead.Load() < sent {
			p.kill(fmt.Errorf("%w: nothing written for %s with a request waiting", ErrUpstreamHung,
				time.Duration(p.t.now().UnixNano()-sent).Round(time.Millisecond)))
		} else {
			cctx, cancel := context.WithTimeout(context.Background(), p.t.cfg.StopTimeout)
			_ = p.send(cctx, jsonrpc.Request{JSONRPC: jsonrpc.Version, Method: MethodCancelled,
				Params: map[string]any{"requestId": id, "reason": "timeout"}})
			cancel()
		}
		return nil, fmt.Errorf("mcp: stdio upstream: %w", ctx.Err())
	}
}

func (p *stdioProc) forget(id json.RawMessage) {
	p.mu.Lock()
	delete(p.pending, string(id))
	p.mu.Unlock()
}
