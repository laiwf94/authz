package trace

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/laiwf94/authz/internal/platform/logging"
)

// Extract returns the trace context a request carries: its traceparent and,
// when that is valid, its tracestate. A malformed traceparent gives a zero
// SpanContext, and a malformed tracestate is dropped with the traceparent
// kept (W3C Trace Context, section 3.3.1.1).
func Extract(h http.Header) SpanContext {
	sc, ok := ParseTraceparent(h.Get(HeaderTraceparent))
	if !ok {
		return SpanContext{}
	}
	if fields := h[HeaderTracestate]; len(fields) > 0 {
		sc.State, _ = ParseTracestate(fields)
	}
	return sc
}

// Inject sets h's traceparent and tracestate to carry ctx's trace to the
// next hop, replacing any values h had, and reports whether it did. The
// parent ID is ctx's current span's. Under no span, a correlation ID that
// is a trace ID is carried with a new random parent ID and the sampled flag
// clear (see logging.Propagate); without either h is left alone.
func Inject(ctx context.Context, h http.Header) bool {
	s := SpanFromContext(ctx)
	if s == nil {
		tp := logging.Traceparent(logging.CorrelationID(ctx))
		if tp == "" {
			return false
		}
		h[HeaderTraceparent] = []string{tp}
		delete(h, HeaderTracestate)
		return true
	}
	h[HeaderTraceparent] = []string{s.sc.Traceparent()}
	if s.sc.State != "" {
		h[HeaderTracestate] = []string{s.sc.State}
	} else {
		delete(h, HeaderTracestate)
	}
	return true
}

// Middleware starts a server span for every request next answers: a child
// of the request's trace context (Extract), or a new trace. The span ends
// when next returns and is named after the route the request's ServeMux
// matched ("POST /mcp"), so its name has as few values as the routes. The
// request's context carries the span and its trace ID as the correlation
// ID, so the server's own wrappers (logging.Correlate) keep that ID.
func Middleware(t *Tracer, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, s := t.StartRoot(r.Context(), r.Method, KindServer, Extract(r.Header))
		r = r.WithContext(ctx)
		if !s.recording {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			code := sw.code
			if code == 0 {
				code = http.StatusOK
			}
			s.SetName(spanName(r))
			s.SetAttr(String("http.request.method", r.Method), Int("http.response.status_code", int64(code)))
			if r.Pattern != "" {
				s.SetAttr(String("http.route", route(r.Pattern)))
			}
			if code >= 500 {
				s.Fail(http.StatusText(code))
			}
			s.End()
		}()
		next.ServeHTTP(sw, r)
	})
}

// spanName is "METHOD route" for a routed request, otherwise the method.
func spanName(r *http.Request) string {
	if r.Pattern == "" {
		return r.Method
	}
	return r.Method + " " + route(r.Pattern)
}

// route is the path part of a ServeMux pattern ("POST /x/{id}" is "/x/{id}").
func route(pattern string) string {
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		return strings.TrimLeft(pattern[i+1:], " \t")
	}
	return pattern
}

// statusWriter remembers the status code. It passes Flush on and unwraps
// for http.ResponseController, so streamed responses work through it.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Transport returns a RoundTripper that carries each request's trace
// context to the server it calls. Under a recorded span every request gets
// a client span ("HTTP POST", with the server's address and the status
// code), and the server sees that span as its parent; it ends when base
// returns the response headers. Otherwise a request that has no
// traceparent yet gets Inject's. A request is cloned before its headers
// change, as RoundTripper requires. A nil base is http.DefaultTransport.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{base: base}
}

type transport struct{ base http.RoundTripper }

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if !SpanFromContext(ctx).Recording() {
		if req.Header.Get(HeaderTraceparent) != "" {
			return t.base.RoundTrip(req)
		}
		h := make(http.Header, 1)
		if !Inject(ctx, h) {
			return t.base.RoundTrip(req)
		}
		req = req.Clone(ctx)
		for k, v := range h {
			req.Header[k] = v
		}
		return t.base.RoundTrip(req)
	}
	ctx, s := start(ctx, "HTTP "+req.Method, KindClient)
	s.SetAttr(String("http.request.method", req.Method), String("server.address", req.URL.Hostname()))
	if p := req.URL.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			s.SetAttr(Int("server.port", int64(n)))
		}
	}
	req = req.Clone(ctx)
	Inject(ctx, req.Header)
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		s.Fail(err.Error())
	} else {
		s.SetAttr(Int("http.response.status_code", int64(resp.StatusCode)))
		if resp.StatusCode >= 500 {
			s.Fail(http.StatusText(resp.StatusCode))
		}
	}
	s.End()
	return resp, err
}

// Unwrap returns the transport t wraps, so code that configures an
// *http.Transport can still find it.
func (t *transport) Unwrap() http.RoundTripper { return t.base }
