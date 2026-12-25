package server

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// routingTenants is how many tenants BenchmarkTenantRouting serves: the
// roadmap's 10,000 on one node (#91).
const routingTenants = 10_000

// warmTenantRouting registers n tenants besides the harness's, t00000 on,
// and serves one request to each through the tenancy middleware, so each
// has its session store open and its runtime built: the state of a node
// whose tenants have all been served and are now idle. It returns the
// middleware in front of next and one request per tenant, at
// /t/<tenant>/auth.
func warmTenantRouting(tb testing.TB, n int, next http.Handler) (http.Handler, []*http.Request) {
	tb.Helper()
	return warmTenantRoutingOn(tb, newTenantHarness(tb, harnessOpts{}), n, next)
}

func warmTenantRoutingOn(tb testing.TB, th *tenantHarness, n int, next http.Handler) (http.Handler, []*http.Request) {
	h := th.srv.tenantHandler(next)
	reqs := make([]*http.Request, n)
	for i := range reqs {
		id := fmt.Sprintf("t%05d", i)
		if _, err := th.tenants.CreateTenant(tenant.Tenant{ID: id}); err != nil {
			tb.Fatal(err)
		}
		reqs[i] = httptest.NewRequest(http.MethodGet, th.public+"/t/"+id+"/auth", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, reqs[i])
		if rec.Code != http.StatusNoContent {
			tb.Fatalf("%s: status %d: %s", id, rec.Code, rec.Body)
		}
	}
	if got := len(th.opened); got != n {
		tb.Fatalf("%d session stores opened for %d tenants", got, n)
	}
	return h, reqs
}

// routed is the handler behind the middleware in the routing benchmark
// and its test: it checks the request arrived in its tenant, with the
// prefix taken off its path, and answers 204.
var routed = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	res, ok := tenant.ResolutionFrom(r.Context())
	ss, _ := r.Context().Value(siteKey{}).(*scopeSite)
	if !ok || ss == nil || ss.res.Scope != res.Scope || r.URL.Path != "/auth" {
		http.Error(w, "not routed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
})

// TestTenantRouting (#91) checks what BenchmarkTenantRouting measures on
// fewer tenants: every tenant's request reaches the handler in its own
// scope, its session store opened once, and the registry's slot for each
// scope holds that scope's store, so the next request finds it there.
func TestTenantRouting(t *testing.T) {
	th := newTenantHarness(t, harnessOpts{})
	h, reqs := warmTenantRoutingOn(t, th, 200, routed)
	for round := range 2 {
		for i, req := range reqs {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("%s: status %d", req.URL.Path, rec.Code)
			}
			sc := tenant.In(fmt.Sprintf("t%05d", i))
			sl, err := th.tenants.Check(sc)
			if err != nil {
				t.Fatal(err)
			}
			th.srv.tenants.mu.RLock()
			want := th.srv.tenants.m[sc]
			th.srv.tenants.mu.RUnlock()
			if got, _ := sl.Value.Load().(*scopeStore); got == nil || got != want || got.sessions != th.openedStore(sc) {
				t.Fatalf("round %d: %s's slot holds %p, its store is %p", round, sc, got, want)
			}
		}
		// A registry change empties every slot; the stores are found
		// again and put back.
		if _, err := th.tenants.CreateTenant(tenant.Tenant{ID: fmt.Sprintf("extra%d", round)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(th.opened); got != len(reqs) {
		t.Fatalf("%d session stores opened for %d tenants", got, len(reqs))
	}
}

// BenchmarkTenantRouting is what tenancy adds to every public request
// on a node serving 10,000 tenants (#91): resolving the request's tenant
// from its path, checking the tenant is registered and enabled, finding
// its session store and runtime, and handing the handler a request with
// them in its context and the prefix taken off its path. The handler
// behind it only answers 204. The roadmap's limit is 1 us (CI's benchmark
// limits).
//
// The requests go round every tenant in a shuffled order, so a tenant's
// state is not in the CPU's cache from its last request and the order
// does not follow the order the state was allocated in. Each request is
// built from one template, its path written afresh, before it is served,
// as a server parses a request just before serving it: the request is in
// the cache, the tenant's state is not. Building the path, one small
// allocation, is counted with the middleware.
func BenchmarkTenantRouting(b *testing.B) {
	h, reqs := warmTenantRouting(b, routingTenants, routed)
	order := rand.New(rand.NewPCG(91, 10_000)).Perm(len(reqs))
	w := &discardWriter{h: http.Header{}}
	// The middleware changes neither the request nor its URL, so one of
	// each serves every iteration with its path written afresh.
	req, u := *reqs[0], *reqs[0].URL
	req.URL = &u
	var buf []byte
	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		buf = append(buf[:0], "/t/t"...)
		buf = appendPadded(buf, order[i])
		u.Path = string(append(buf, "/auth"...))
		w.code = 0
		h.ServeHTTP(w, &req)
		if w.code != http.StatusNoContent {
			b.Fatalf("%s: status %d", u.Path, w.code)
		}
		if i++; i == len(order) {
			i = 0
		}
	}
}

// appendPadded appends n in five digits, as warmTenantRouting names the
// tenants.
func appendPadded(b []byte, n int) []byte {
	for d := 10_000; d > 0; d /= 10 {
		b = append(b, byte('0'+n/d%10))
	}
	return b
}

// discardWriter is a ResponseWriter that keeps only the status, so the
// benchmark measures the middleware rather than a recorder.
type discardWriter struct {
	h    http.Header
	code int
}

func (w *discardWriter) Header() http.Header         { return w.h }
func (w *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardWriter) WriteHeader(code int)        { w.code = code }
