package server

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/laiwf94/authz/internal/authz/engine"
)

// Every forward-auth decision is timed into authz_stage_duration_seconds,
// with no trace recorded: the whole decision, the session lookup and the
// rule's decision, which is an error when the engine could not answer.
// /admin/explain decides without counting, so it is not timed.
func TestForwardAuthStages(t *testing.T) {
	h, eng := explainHarness(t)
	alice := h.browser()
	alice.loginOIDC("alice", "alice-pass", "")
	st := h.srv.stages
	count := func() [6]uint64 {
		return [6]uint64{st.forwardAuth.Count(false), st.forwardAuth.Count(true), st.session.Count(false),
			st.session.Count(true), st.decide.Count(false), st.decide.Count(true)}
	}
	before := count()
	if resp := alice.auth("/docs/plan", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("alice GET plan: %d", resp.StatusCode)
	}
	if resp := alice.auth("/docs/spec", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("alice GET spec: %d", resp.StatusCode)
	}
	if resp := h.browser().auth("/docs/plan", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", resp.StatusCode)
	}
	h.srv.opts.Engine = func(context.Context) (engine.Engine, error) { return nil, errors.New("engine stopped") }
	if resp := alice.auth("/docs/plan", nil); resp.StatusCode < 500 {
		t.Fatalf("engine down: %d", resp.StatusCode)
	}
	h.srv.opts.Engine = func(context.Context) (engine.Engine, error) { return eng, nil }
	h.explainFor("GET", "/docs/plan", `,"identity":{"provider":"corp","sub":"alice"}`)

	after := count()
	// Four decisions, four session lookups; three rule decisions (the
	// signed-out request has none), one of them failed.
	want := [6]uint64{4, 0, 4, 0, 2, 1}
	for i := range want {
		if after[i]-before[i] != want[i] {
			t.Fatalf("stage counts moved by %v, want %v", sub(after, before), want)
		}
	}
}

func sub(a, b [6]uint64) [6]uint64 {
	for i := range a {
		a[i] -= b[i]
	}
	return a
}
