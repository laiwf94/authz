package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

// A forward-auth decision under a recorded trace has a span with the
// session lookup and the rule's decision as children, and the engine's
// check under the decision; the decision is on the span. The traceparent
// the proxy is told to send upstream has the forward-auth span as its
// parent and keeps the proxy's tracestate.
func TestForwardAuthSpans(t *testing.T) {
	h := newHarness(t, harnessOpts{cfgMutate: checkRules})
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tok, err := token.NewIssuer(bytes.Repeat([]byte{5}, token.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Options{Store: st, Tokens: tok, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteSchema(docsSchema); err != nil {
		t.Fatal(err)
	}
	r, _ := store.ParseRelationship("doc:plan#viewer@user:alice")
	if _, err := eng.Write(context.Background(), engine.WriteRequest{Updates: []store.Update{{Op: store.OpTouch, Relationship: r}}}); err != nil {
		t.Fatal(err)
	}
	h.srv.opts.Engine = func(context.Context) (engine.Engine, error) { return eng, nil }
	alice := h.browser()
	alice.loginOIDC("alice", "alice-pass", "")

	var rec tracetest.Recorder
	handler := trace.Middleware(rec.Tracer(), h.srv.Handler())
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	auth := func(path string, cookies bool) *httptest.ResponseRecorder {
		rec.Reset()
		req := httptest.NewRequest(http.MethodGet, "/auth", nil)
		req.Header.Set("X-Forwarded-Host", h.host)
		req.Header.Set("X-Forwarded-Uri", path)
		req.Header.Set("Traceparent", tp)
		req.Header.Set("Tracestate", "proxy=1")
		if cookies {
			for _, c := range alice.jar.Cookies(mustURL(h.public)) {
				req.AddCookie(c)
			}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	w := auth("/docs/plan", true)
	if w.Code != http.StatusOK {
		t.Fatalf("alice GET plan: %d", w.Code)
	}
	tree, err := tracetest.Tree(rec.Spans())
	if err != nil {
		t.Fatal(err)
	}
	if want := "GET /auth\n  authn.forward_auth\n    authn.session\n    authn.decide\n      authz.check\n"; tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	fa := rec.Named("authn.forward_auth")[0]
	if tracetest.Attr(fa, "authn.decision") != "allowed" || tracetest.Attr(fa, "authn.app") != "whoami" ||
		tracetest.Attr(fa, "authn.host") != h.host {
		t.Fatalf("forward-auth span %+v", fa.Attrs)
	}
	d := rec.Named("authn.decide")[0]
	if tracetest.Attr(d, "authn.allowed") != true || tracetest.Attr(d, "authn.rule") != "paths[0]" {
		t.Fatalf("decide span %+v", d.Attrs)
	}
	if tracetest.Attr(rec.Named("authn.session")[0], "authn.signed_in") != true {
		t.Fatal("session span")
	}
	if got := w.Header().Get("Traceparent"); got != fa.Traceparent() || w.Header().Get("Tracestate") != "proxy=1" {
		t.Fatalf("traceparent for the upstream %q, want the forward-auth span's %q; tracestate %q", got, fa.Traceparent(), w.Header().Get("Tracestate"))
	}

	// Denied by the check, and signed out.
	if w := auth("/docs/spec", true); w.Code != http.StatusForbidden {
		t.Fatalf("alice GET spec: %d", w.Code)
	}
	if fa := rec.Named("authn.forward_auth")[0]; tracetest.Attr(fa, "authn.decision") != "forbidden" ||
		tracetest.Attr(rec.Named("authn.decide")[0], "authn.reason") == nil {
		t.Fatalf("denied span %+v", fa.Attrs)
	}
	if w := auth("/docs/plan", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", w.Code)
	}
	tree, _ = tracetest.Tree(rec.Spans())
	if tree != "GET /auth\n  authn.forward_auth\n    authn.session\n" ||
		tracetest.Attr(rec.Named("authn.forward_auth")[0], "authn.decision") != "unauthenticated" ||
		tracetest.Attr(rec.Named("authn.session")[0], "authn.signed_in") != false {
		t.Fatalf("signed-out trace\n%s", tree)
	}
}
