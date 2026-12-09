package httpserver

import (
	"net/http"
	"testing"

	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

// Every listener's handler runs under a server span that continues the
// caller's trace; the readiness probe is not traced.
func TestTracer(t *testing.T) {
	var rec tracetest.Recorder
	var corr string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/things/{id}", func(w http.ResponseWriter, r *http.Request) {
		corr = logging.CorrelationID(r.Context())
		ok(w, r)
	})
	g, err := Listen(Options{Tracer: rec.Tracer()},
		Spec{Name: "public", Addr: "127.0.0.1:0", Handler: mux, ReadyPath: "/readyz"},
		Spec{Name: "admin", Addr: "127.0.0.1:0", Handler: mux})
	if err != nil {
		t.Fatal(err)
	}
	stop := serveGroup(t, g)
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	for _, addr := range g.Addrs() {
		req, _ := http.NewRequest("GET", "http://"+addr+"/v1/things/7", nil)
		req.Header.Set("Traceparent", tp)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if corr != tp[3:35] {
			t.Fatalf("%s: correlation ID %q", addr, corr)
		}
	}
	if code, _ := get(t, "http://"+g.Addrs()[0]+"/readyz"); code != http.StatusOK {
		t.Fatalf("readyz %d", code)
	}
	spans := rec.Spans()
	if len(spans) != 2 {
		t.Fatalf("%d spans, want one per handled request and none for the probe: %+v", len(spans), spans)
	}
	for _, s := range spans {
		if s.Name != "GET /v1/things/{id}" || s.Kind != trace.KindServer || s.TraceID.String() != tp[3:35] ||
			s.Parent.String() != tp[36:52] {
			t.Fatalf("span %+v", s)
		}
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// Without a Tracer, requests still get the caller's trace as their
// correlation ID and a span context to propagate.
func TestNoTracerPropagates(t *testing.T) {
	var out http.Header
	g, err := Listen(Options{}, Spec{Name: "public", Addr: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out = http.Header{}
		trace.Inject(r.Context(), out)
	})})
	if err != nil {
		t.Fatal(err)
	}
	serveGroup(t, g)
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	req, _ := http.NewRequest("GET", "http://"+g.Addrs()[0]+"/", nil)
	req.Header.Set("Traceparent", tp)
	req.Header.Set("Tracestate", "rojo=1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := out.Get("Traceparent")
	if got[:36] != tp[:36] || got == tp || got[53:] != "01" || out.Get("Tracestate") != "rojo=1" {
		t.Fatalf("outbound %v", out)
	}
}
