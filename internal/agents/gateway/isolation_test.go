package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
	"github.com/laiwf94/authz/internal/platform/tenant/tenanttest"
)

// The MCP admin API's tenant isolation fuzz test (#91): one gateway per
// scope, each over an approval store (approval.OpenStorage, given in
// Options.Approvals) and a pin store (pins.OpenStorage) of that scope in
// one tenant registry, as a deployment serving several tenants holds
// them, and random sequences of calls, each made in one scope and naming
// requests, tools, prompts and hashes of every scope: the admin API's
// approval list, read, approve and deny, its tool and prompt lists and
// approvals of quarantined definitions, and, on the agents' side, requests
// opened and grants used and definitions observed through the scope's own
// stores. After every call the rows of every other scope must be byte for
// byte what they were (tenanttest.Changed), nothing answered may carry a
// marker of another scope that the call did not name itself
// (tenanttest.Markers), and every answer must be the one a model of each
// scope on its own gives: another scope's requests are not there to list,
// read, decide or use and do not count against the scope's open limit,
// and another scope's tools and prompts are not there to list or approve.

var mcpIsoScopes = []tenant.Scope{
	tenant.In(tenant.Default),
	tenant.In("acme"),
	tenant.In("globex"),
	tenant.InOrg("acme", "eng"),
}

// mcpIsoTags name each scope in the IDs it makes. Every ID also carries a
// number unique in the world, so no scope's marker is a substring of
// another's.
var mcpIsoTags = []string{"def", "acme", "glob", "eng"}

const (
	mcpIsoCarolToken = "carol-token-0123456789abcdefghijklmnopqr"
	mcpIsoPendingTTL = 600 * time.Second
	mcpIsoMaxGrant   = 900 * time.Second
	// mcpIsoMaxOpen is each scope's limit on open requests, low enough
	// that the fuzzer reaches it: another scope's requests must not count.
	mcpIsoMaxOpen = 12
)

// mcpIsoFuzzTB is the world's testing.TB across a fuzz target: the
// target's own F outside the fuzz function and the current input's T
// inside it.
type mcpIsoFuzzTB struct {
	testing.TB
	mu  sync.Mutex
	cur *testing.T
}

func (f *mcpIsoFuzzTB) tb() testing.TB {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cur != nil {
		return f.cur
	}
	return f.TB
}

func (f *mcpIsoFuzzTB) set(t *testing.T) { f.mu.Lock(); f.cur = t; f.mu.Unlock() }

func (f *mcpIsoFuzzTB) Helper()                   {}
func (f *mcpIsoFuzzTB) Fatal(a ...any)            { f.tb().Fatal(a...) }
func (f *mcpIsoFuzzTB) Fatalf(s string, a ...any) { f.tb().Fatalf(s, a...) }

// mcpIsoRequest is the model of one approval request.
type mcpIsoRequest struct {
	id        string
	seq       int // the world's count of IDs when it was opened
	status    approval.Status
	required  int      // 1, or the approvals it needs
	votes     []string // who approved it so far, when it needs several
	ttls      []time.Duration
	approvers []string // the named approvers, or none for anyone
	expires   time.Time
}

// mcpIsoPin is the model of one tool or prompt pin.
type mcpIsoPin struct {
	hash, pending string
	defs          int // definitions made under its name so far
}

// mcpIsoModel is what one scope holds.
type mcpIsoModel struct {
	requests map[string]*mcpIsoRequest
	pins     [2]map[string]*mcpIsoPin // by kind: tools, prompts
}

// ids lists the scope's requests in the order they were opened, which,
// unlike their random IDs, is the same on every run.
func (m *mcpIsoModel) ids() []string {
	out := slices.Collect(maps.Keys(m.requests))
	sort.Slice(out, func(a, b int) bool { return m.requests[out[a]].seq < m.requests[out[b]].seq })
	return out
}

// live lists the scope's live requests by ID at now.
func (m *mcpIsoModel) live(now time.Time) []string {
	var out []string
	for id, q := range m.requests {
		if now.Before(q.expires) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// mcpIsoWorld is the gateways under test and the model of every scope.
type mcpIsoWorld struct {
	tb        *mcpIsoFuzzTB
	clk       *clock
	tenants   *tenant.Store
	gateways  []*Gateway
	admins    []http.Handler
	approvals []*approval.Store
	pins      []*pins.Store
	models    []*mcpIsoModel
	markers   tenanttest.Markers
	gone      []mcpIsoRef // requests no longer live, newest last
	n         int
	// Calls that found their target and did their work, by kind.
	used, decided, approvedPins int
}

var mcpIsoKinds = [2]pins.Kind{pins.KindTool, pins.KindPrompt}

func newMCPIsoWorld(tb testing.TB) *mcpIsoWorld {
	ftb := &mcpIsoFuzzTB{TB: tb}
	dir := tb.TempDir()
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals, storage.SpacePins}})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	if err != nil {
		tb.Fatal(err)
	}
	for _, sc := range mcpIsoScopes[1:] {
		if sc.Org == "" {
			_, err = ts.CreateTenant(tenant.Tenant{ID: sc.Tenant})
		} else {
			_, err = ts.CreateOrg(tenant.Organization{Tenant: sc.Tenant, ID: sc.Org})
		}
		if err != nil {
			tb.Fatal(err)
		}
	}
	tb.Cleanup(func() { ts.MVCC().Close() })
	cfgSrc := fmt.Sprintf(`{
	  "tokens": {"issuer": "toolgate", "audience": "toolgate-test", "max_ttl_seconds": 3600},
	  "agents": [{"id": "alice-bot", "owner": "alice", "token_sha256": %q}],
	  "admins": [{"id": "carol", "token_sha256": %q, "roles": ["approver"]}],
	  "upstreams": [{"name": "fake", "url": "http://127.0.0.1:9/mcp", "timeout_ms": 2000}],
	  "approvals": {"wait_seconds": 0, "pending_ttl_seconds": %d, "max_grant_ttl_seconds": %d}
	}`, hashHex(aliceKey), hashHex(mcpIsoCarolToken), int(mcpIsoPendingTTL/time.Second), int(mcpIsoMaxGrant/time.Second))
	cfg, err := ParseConfig([]byte(cfgSrc), func(string) string { return "" })
	if err != nil {
		tb.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(testPolicy), 0o600); err != nil {
		tb.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)}
	w := &mcpIsoWorld{tb: ftb, clk: clk, tenants: ts, markers: tenanttest.Markers{}}
	for i, sc := range mcpIsoScopes {
		acfg := cfg.ApprovalStoreConfig(clk.now)
		acfg.MaxOpen = mcpIsoMaxOpen
		as, err := approval.OpenStorage(ts, sc, acfg)
		if err != nil {
			tb.Fatal(err)
		}
		ps, err := pins.OpenStorage(ts, sc, clk.now)
		if err != nil {
			tb.Fatal(err)
		}
		auth, err := cfg.NewAuthenticator(map[string][]byte{"k1": bytes.Repeat([]byte{7}, 32)}, "k1")
		if err != nil {
			tb.Fatal(err)
		}
		pol, err := policy.OpenStore(policyPath, nil)
		if err != nil {
			tb.Fatal(err)
		}
		al, err := audit.Open(filepath.Join(dir, fmt.Sprintf("audit-%d.jsonl", i)), clk.now)
		if err != nil {
			tb.Fatal(err)
		}
		gw, err := New(Options{Config: cfg, Auth: auth, Policy: pol, Audit: al, Pins: ps, Approvals: as,
			AuditKey: bytes.Repeat([]byte{9}, 32), Metrics: metrics.New(), Now: clk.now})
		if err != nil {
			tb.Fatal(err)
		}
		// Closed in reverse: the gateway, then the stores it was given.
		tb.Cleanup(func() { as.Close(); ps.Close(); al.Close() })
		tb.Cleanup(func() { gw.Close() })
		w.gateways = append(w.gateways, gw)
		w.admins = append(w.admins, gw.AdminHandler(adminToken))
		w.approvals = append(w.approvals, as)
		w.pins = append(w.pins, ps)
		w.models = append(w.models, &mcpIsoModel{requests: map[string]*mcpIsoRequest{},
			pins: [2]map[string]*mcpIsoPin{{}, {}}})
	}
	// Every scope starts with a request of each kind and a tool and a
	// prompt, one of each quarantined, so the first calls have other
	// scopes' rows to miss.
	for i := range mcpIsoScopes {
		w.openAs(nil, i, 0)
		w.openAs(nil, i, 1)
		w.openAs(nil, i, 2)
		for k := range mcpIsoKinds {
			w.observeAs(nil, i, k, 0)
			w.observeAs(nil, i, k, 1)
		}
	}
	return w
}

// newID gives scope i a new ID of a kind and files it as the scope's
// marker.
func (w *mcpIsoWorld) newID(i int, kind string) string {
	w.n++
	id := fmt.Sprintf("%s%s%05dx", kind, mcpIsoTags[i], w.n)
	w.mark(i, id)
	return id
}

func (w *mcpIsoWorld) mark(i int, marker string) {
	if err := w.markers.Add(mcpIsoScopes[i], marker); err != nil {
		w.tb.Fatal(err)
	}
}

// checked runs one call in scope i, which may write only scope i's rows
// when write is set, and checks the rows and, in the answer, the markers
// of other scopes the request text did not name. t is nil while the
// world is seeded, when a failure is the world's.
func (w *mcpIsoWorld) checked(t *testing.T, i int, write bool, name, reqText string, call func() []byte) {
	before, err := tenanttest.Snapshot(w.tenants)
	if err != nil {
		w.tb.Fatal(err)
	}
	out := call()
	after, err := tenanttest.Snapshot(w.tenants)
	if err != nil {
		w.tb.Fatal(err)
	}
	sc := mcpIsoScopes[i]
	var allowed []tenant.Scope
	if write {
		allowed = append(allowed, sc)
	}
	report := w.tb.Fatalf
	if t != nil {
		report = t.Errorf
	}
	for _, o := range tenanttest.Changed(before, after, allowed...) {
		report("%s in %s changed rows outside its scope: %s", name, sc, tenanttest.Describe(before, after, o))
	}
	for _, m := range w.markers.Leaks(out, sc) {
		if !strings.Contains(reqText, strings.Fields(m)[0]) {
			report("%s in %s answered with another scope's %s: %s", name, sc, m, out)
		}
	}
}

// admin calls scope i's admin API in process, as the break-glass admin
// or as carol, with the row and marker checks.
func (w *mcpIsoWorld) admin(t *testing.T, i int, write, asCarol bool, method, path string, body any) (int, []byte) {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	var code int
	var out []byte
	w.checked(t, i, write, method+" "+path, path+" "+string(raw), func() []byte {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		tok := adminToken
		if asCarol {
			tok = mcpIsoCarolToken
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		w.admins[i].ServeHTTP(rec, req)
		code, out = rec.Code, rec.Body.Bytes()
		return out
	})
	return code, out
}

// mcpIsoPick returns b's choice among n things.
func mcpIsoPick(b byte, n int) int { return int(b) % n }

// mcpIsoGone is how many requests that are no longer live the world
// keeps as targets for calls that must find them gone.
const mcpIsoGone = 16

// mcpIsoRef is a request of a scope.
type mcpIsoRef struct {
	scope int
	id    string
}

// prune moves the requests that are past their expiry out of the models
// into the world's short list of gone requests.
func (w *mcpIsoWorld) prune() {
	now := w.clk.now()
	for i, m := range w.models {
		for _, id := range m.ids() {
			if !now.Before(m.requests[id].expires) {
				w.forget(i, id)
			}
		}
	}
}

// forget drops request id of scope i from its model, keeping it as a
// target that must be found gone.
func (w *mcpIsoWorld) forget(i int, id string) {
	delete(w.models[i].requests, id)
	w.gone = append(w.gone, mcpIsoRef{i, id})
	if len(w.gone) > mcpIsoGone {
		w.gone = w.gone[1:]
	}
}

// pickRequest returns b's choice of a request: with b's low bit clear a
// live one, of scope own with the next bit set and of any scope without,
// and with the low bit set a gone one, when there are any.
func (w *mcpIsoWorld) pickRequest(b byte, own int) (int, string) {
	w.prune()
	var all []mcpIsoRef
	for i, m := range w.models {
		if b&2 != 0 && i != own {
			continue
		}
		for _, id := range m.ids() {
			all = append(all, mcpIsoRef{i, id})
		}
	}
	if b&1 == 1 && len(w.gone) > 0 || len(all) == 0 {
		all = w.gone
	}
	if len(all) == 0 {
		return -1, "apr_none"
	}
	r := all[int(b>>2)%len(all)]
	return r.scope, r.id
}

// pickPin returns b's choice among the pins of kind k of every scope.
func (w *mcpIsoWorld) pickPin(b byte, k int) (int, string) {
	var all []string
	var owner []int
	for i, m := range w.models {
		names := make([]string, 0, len(m.pins[k]))
		for n := range m.pins[k] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			all = append(all, n)
			owner = append(owner, i)
		}
	}
	k2 := int(b) % len(all)
	return owner[k2], all[k2]
}

// open opens, in scope x, a new request as an agent's call would: by a
// new agent, for a new tool, needing one or two approvals and naming
// carol as its only approver or no one.
func (w *mcpIsoWorld) open(t *testing.T, x, y byte) {
	w.openAs(t, mcpIsoPick(x, len(w.models)), y)
}

func (w *mcpIsoWorld) openAs(t *testing.T, i int, y byte) {
	m := w.models[i]
	agent, tool := w.newID(i, "agt"), "fake."+w.newID(i, "tl")
	sum := sha256.Sum256([]byte(tool))
	argsHash := hex.EncodeToString(sum[:])
	w.mark(i, argsHash)
	b := approval.Binding{AgentID: agent, Owner: "alice", Tool: tool, ArgsHash: argsHash,
		Arguments: json.RawMessage(`{"text":"` + agent + `"}`), RuleID: "translate"}
	q := &mcpIsoRequest{status: approval.Pending, required: 1, expires: w.clk.now().Add(mcpIsoPendingTTL)}
	if y%3 == 1 {
		b.Required, q.required = 2, 2
	}
	if y%3 == 2 {
		b.Approvers, q.approvers = &approval.Approvers{Users: []string{"carol"}}, []string{"carol"}
	}
	full := len(m.live(w.clk.now())) >= mcpIsoMaxOpen
	var got approval.Request
	var outcome approval.Outcome
	var err error
	w.checked(t, i, true, "open "+tool, "", func() []byte {
		got, outcome, err = w.approvals[i].Begin(b)
		out, _ := json.Marshal(got)
		return out
	})
	report := w.tb.Fatalf
	if t != nil {
		report = t.Errorf
	}
	if full {
		if !errors.Is(err, approval.ErrTooMany) {
			report("open in %s with %d requests open: %v, want too many", mcpIsoScopes[i], mcpIsoMaxOpen, err)
		}
		return
	}
	if err != nil || outcome != approval.OutcomeOpened {
		report("open in %s: %v %v", mcpIsoScopes[i], outcome, err)
		return
	}
	q.id, q.seq = got.ID, w.n
	w.mark(i, got.ID)
	m.requests[got.ID] = q
}

// use uses, in scope x, the grant of a request of any scope, as an
// agent's approved call would: it runs only for the scope's own live
// approved request, which then goes.
func (w *mcpIsoWorld) use(t *testing.T, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	_, id := w.pickRequest(y, i)
	m := w.models[i]
	if y&2 != 0 {
		// Of the scope's own, an approved one when there is one: an
		// agent calls again once its request is approved.
		for _, k := range m.ids() {
			if m.requests[k].status == approval.Approved {
				id = k
				break
			}
		}
	}
	var ok bool
	w.checked(t, i, true, "use "+id, id, func() []byte {
		ok = w.approvals[i].Consume(id)
		return nil
	})
	q := m.requests[id]
	want := q != nil && q.status == approval.Approved && w.clk.now().Before(q.expires)
	if ok != want {
		t.Errorf("use of %s in %s: %v, want %v", id, mcpIsoScopes[i], ok, want)
	}
	if ok {
		w.used++
		w.forget(i, id)
	}
}

// listApprovals lists scope x's requests: its own live ones, each as the
// model has it.
func (w *mcpIsoWorld) listApprovals(t *testing.T, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	code, out := w.admin(t, i, false, y%2 == 1, "GET", "/admin/approvals", nil)
	var got struct {
		Approvals []approval.Request `json:"approvals"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("approvals of %s: %d %s", mcpIsoScopes[i], code, out)
	}
	var ids []string
	for _, q := range got.Approvals {
		ids = append(ids, q.ID)
		w.same(t, i, q)
	}
	sort.Strings(ids)
	if want := w.models[i].live(w.clk.now()); !slices.Equal(ids, want) {
		t.Errorf("approvals of %s: %v, want %v", mcpIsoScopes[i], ids, want)
	}
}

// same checks a request the API answered against scope i's model.
func (w *mcpIsoWorld) same(t *testing.T, i int, q approval.Request) {
	mq := w.models[i].requests[q.ID]
	if mq == nil {
		t.Errorf("%s answered request %s, which it does not hold", mcpIsoScopes[i], q.ID)
		return
	}
	var approvers []string
	if q.Approvers != nil {
		approvers = q.Approvers.Users
	}
	var votes []string
	for _, v := range q.Approvals {
		votes = append(votes, v.By)
	}
	if q.Status != mq.status || !q.ExpiresAt.Equal(mq.expires) || !slices.Equal(approvers, mq.approvers) ||
		!slices.Equal(votes, mq.votes) || max(q.ApprovalsRequired, 1) != mq.required {
		t.Errorf("request %s in %s: %s until %s, approvers %v, votes %v of %d; want %s until %s, approvers %v, votes %v of %d",
			q.ID, mcpIsoScopes[i], q.Status, q.ExpiresAt, approvers, votes, q.ApprovalsRequired,
			mq.status, mq.expires, mq.approvers, mq.votes, mq.required)
	}
}

// getApproval reads, in scope x, a request of any scope: only the
// scope's own live requests are there.
func (w *mcpIsoWorld) getApproval(t *testing.T, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	_, id := w.pickRequest(y, i)
	code, out := w.admin(t, i, false, y&0x80 != 0, "GET", "/admin/approvals/"+id, nil)
	q := w.models[i].requests[id]
	if q == nil || !w.clk.now().Before(q.expires) {
		if code != http.StatusNotFound {
			t.Errorf("read of %s in %s, not there: %d %s", id, mcpIsoScopes[i], code, out)
		}
		return
	}
	var got approval.Request
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil || got.ID != id {
		t.Fatalf("read of %s in %s: %d %s", id, mcpIsoScopes[i], code, out)
	}
	w.same(t, i, got)
}

// decide approves or denies, in scope x, a request of any scope, as the
// break-glass admin or as carol, with a grant of one of a few lengths.
func (w *mcpIsoWorld) decide(t *testing.T, approve bool, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	m := w.models[i]
	_, id := w.pickRequest(y, i)
	if y&0x22 == 0x22 {
		// Of the scope's own, the newest pending one when there is one:
		// approvers work through the queue.
		for _, k := range m.ids() {
			if m.requests[k].status == approval.Pending && w.clk.now().Before(m.requests[k].expires) {
				id = k
			}
		}
	}
	asCarol := x&0x40 != 0
	by := BootstrapAdminID
	if asCarol {
		by = "carol"
	}
	body := map[string]any{"note": "checked"}
	ttl := 5 * time.Minute
	verb := "deny"
	if approve {
		verb = "approve"
		if secs := []int{0, 60, 600, 1200}[mcpIsoPick(y>>6, 4)]; secs != 0 {
			body["ttl_seconds"] = secs
			ttl = time.Duration(secs) * time.Second
		}
	}
	if ttl > mcpIsoMaxGrant {
		// Over the limit: refused before any request is read.
		code, out := w.admin(t, i, false, asCarol, "POST", "/admin/approvals/"+id+"/"+verb, body)
		if code != http.StatusBadRequest {
			t.Errorf("%s of %s in %s for %s: %d %s, want 400", verb, id, mcpIsoScopes[i], ttl, code, out)
		}
		return
	}
	code, out := w.admin(t, i, true, asCarol, "POST", "/admin/approvals/"+id+"/"+verb, body)
	now := w.clk.now()
	q := m.requests[id]
	want := http.StatusOK
	switch {
	case q == nil || !now.Before(q.expires):
		want = http.StatusNotFound
	case len(q.approvers) > 0 && !slices.Contains(q.approvers, by):
		want = http.StatusForbidden
	case q.status != approval.Pending:
		want = http.StatusConflict
	case approve && q.required > 1 && slices.Contains(q.votes, by):
		want = http.StatusConflict
	}
	if code != want {
		t.Fatalf("%s of %s in %s as %s: %d %s, want %d", verb, id, mcpIsoScopes[i], by, code, out, want)
	}
	if want != http.StatusOK {
		return
	}
	w.decided++
	switch {
	case !approve:
		q.status, q.expires = approval.Denied, now.Add(mcpIsoPendingTTL)
	case q.required > 1:
		q.votes, q.ttls = append(q.votes, by), append(q.ttls, ttl)
		if len(q.votes) == q.required {
			q.status, q.expires = approval.Approved, now.Add(slices.Min(q.ttls))
		}
	default:
		q.status, q.expires = approval.Approved, now.Add(ttl)
	}
	var got approval.Request
	if json.Unmarshal(out, &got) != nil || got.ID != id {
		t.Fatalf("%s of %s in %s: %s", verb, id, mcpIsoScopes[i], out)
	}
	w.same(t, i, got)
}

// observe records, in scope x, a definition of a tool or prompt as an
// upstream's list would: a new name, a changed definition of one of the
// scope's names, which quarantines it, or its trusted definition again,
// which ends the quarantine.
func (w *mcpIsoWorld) observe(t *testing.T, k int, x, y byte) {
	w.observeAs(t, mcpIsoPick(x, len(w.models)), k, y)
}

// mcpIsoDef is the canonical definition number n of a name.
func mcpIsoDef(name string, n int) []byte {
	return []byte(fmt.Sprintf(`{"description":"version %d","name":%q}`, n, name))
}

func (w *mcpIsoWorld) observeAs(t *testing.T, i, k int, y byte) {
	m := w.models[i]
	var name string
	var p *mcpIsoPin
	var def []byte
	if y%3 == 0 || len(m.pins[k]) == 0 {
		name = "fake." + w.newID(i, []string{"tool", "prompt"}[k])
		p = &mcpIsoPin{}
	} else {
		names := make([]string, 0, len(m.pins[k]))
		for n := range m.pins[k] {
			names = append(names, n)
		}
		sort.Strings(names)
		name = names[mcpIsoPick(y>>2, len(names))]
		p = m.pins[k][name]
	}
	switch {
	case p.defs > 0 && y%3 == 2 && p.pending != "":
		def = nil // the trusted definition again, found below
	default:
		def = mcpIsoDef(name, p.defs)
		p.defs++
		w.mark(i, pins.Hash(def))
	}
	view := w.pins[i].Of(mcpIsoKinds[k])
	var trusted bool
	var err error
	w.checked(t, i, true, "observe "+name, "", func() []byte {
		if def == nil {
			cur, _ := view.Get(name)
			def = cur.Definition
		}
		trusted, _, err = view.Observe(name, def)
		return nil
	})
	report := w.tb.Fatalf
	if t != nil {
		report = t.Errorf
	}
	if err != nil {
		report("observe %s in %s: %v", name, mcpIsoScopes[i], err)
		return
	}
	h := pins.Hash(def)
	switch {
	case p.hash == "":
		p.hash = h
	case h == p.hash:
		p.pending = ""
	default:
		p.pending = h
	}
	m.pins[k][name] = p
	if want := p.pending == ""; trusted != want {
		report("observe %s in %s: trusted %v, want %v", name, mcpIsoScopes[i], trusted, want)
	}
}

// listPins lists scope x's tools or prompts: its own, each with its
// trusted and pending hash.
func (w *mcpIsoWorld) listPins(t *testing.T, k int, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	path, field, nameField := "/admin/tools", "tools", "tool"
	if k == 1 {
		path, field, nameField = "/admin/prompts", "prompts", "prompt"
	}
	code, out := w.admin(t, i, false, y%2 == 1, "GET", path, nil)
	var got map[string][]map[string]any
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("%s of %s: %d %s", field, mcpIsoScopes[i], code, out)
	}
	seen := map[string]bool{}
	for _, v := range got[field] {
		name, _ := v[nameField].(string)
		hash, _ := v["hash"].(string)
		pending, _ := v["pending_hash"].(string)
		status, _ := v["status"].(string)
		seen[name] = true
		p := w.models[i].pins[k][name]
		wantStatus := "trusted"
		if p != nil && p.pending != "" {
			wantStatus = "quarantined"
		}
		if p == nil || hash != p.hash || pending != p.pending || status != wantStatus {
			t.Errorf("%s of %s: %s %s pending %q %s, want %+v", field, mcpIsoScopes[i], name, hash, pending, status, p)
		}
	}
	if len(seen) != len(w.models[i].pins[k]) {
		t.Errorf("%s of %s: %d, want %d", field, mcpIsoScopes[i], len(seen), len(w.models[i].pins[k]))
	}
}

// approvePin approves, in scope x, a tool or prompt of any scope, with
// the pending hash of a pin of any scope: only the scope's own
// quarantined name with its own pending hash is approved.
func (w *mcpIsoWorld) approvePin(t *testing.T, k int, x, y byte) {
	i := mcpIsoPick(x, len(w.models))
	m := w.models[i]
	_, name := w.pickPin(y, k)
	hash := ""
	if j, other := w.pickPin(y>>3^x, k); x&0x80 != 0 {
		// Another name's hashes, of any scope: trusted or pending.
		p := w.models[j].pins[k][other]
		hash = p.hash
		if p.pending != "" && y&1 == 0 {
			hash = p.pending
		}
	} else if p := m.pins[k][name]; p != nil {
		hash = p.pending
		if hash == "" {
			hash = p.hash
		}
	} else {
		hash = strings.Repeat("ab", 32)
	}
	path := "/admin/tools/"
	if k == 1 {
		path = "/admin/prompts/"
	}
	code, out := w.admin(t, i, true, false, "POST", path+name+"/approve", map[string]string{"hash": hash})
	p := m.pins[k][name]
	want := http.StatusOK
	switch {
	case p == nil:
		want = http.StatusNotFound
	case p.pending == "" || p.pending != hash:
		want = http.StatusConflict
	}
	if code != want {
		t.Fatalf("approve %s %s with %s in %s: %d %s, want %d", mcpIsoKinds[k], name, hash, mcpIsoScopes[i], code, out, want)
	}
	if want == http.StatusOK {
		w.approvedPins++
		p.hash, p.pending = p.pending, ""
	}
}

// tick moves the clock on by up to about four minutes, past
// the expiry of some requests and grants of every scope.
func (w *mcpIsoWorld) tick(y byte) {
	w.clk.add(time.Duration(y) * time.Second)
}

// step decodes one call from op, x and y and makes it.
func (w *mcpIsoWorld) step(t *testing.T, op, x, y byte) {
	t.Helper()
	switch op % mcpIsoOps {
	case 0:
		w.open(t, x, y)
	case 1:
		w.use(t, x, y)
	case 2:
		w.listApprovals(t, x, y)
	case 3:
		w.getApproval(t, x, y)
	case 4:
		w.decide(t, true, x, y)
	case 5:
		w.decide(t, false, x, y)
	case 6:
		w.observe(t, 0, x, y)
	case 7:
		w.listPins(t, 0, x, y)
	case 8:
		w.approvePin(t, 0, x, y)
	case 9:
		w.observe(t, 1, x, y)
	case 10:
		w.listPins(t, 1, x, y)
	case 11:
		w.approvePin(t, 1, x, y)
	case 12:
		w.tick(y)
	}
}

const mcpIsoOps = 13

// run makes the calls data encodes, three bytes each.
func (w *mcpIsoWorld) run(t *testing.T, data []byte) {
	w.tb.set(t)
	defer w.tb.set(nil)
	for i := 0; i+2 < len(data) && i < 3*48; i += 3 {
		w.step(t, data[i], data[i+1], data[i+2])
		if t.Failed() {
			return
		}
	}
}

// TestMCPTenantIsolation runs about two thousand calls the fuzz target
// would make, from a fixed seed, on every test run.
func TestMCPTenantIsolation(t *testing.T) {
	w := newMCPIsoWorld(t)
	r := rand.New(rand.NewPCG(91, 19))
	ops := map[byte]bool{}
	for range 40 {
		data := make([]byte, 3*48)
		for i := range data {
			data[i] = byte(r.UintN(256))
			if i%3 == 0 {
				ops[data[i]%mcpIsoOps] = true
			}
		}
		w.run(t, data)
		if t.Failed() {
			t.Fatalf("input %x", data)
		}
	}
	if len(ops) != mcpIsoOps {
		t.Fatalf("only %d kinds of call ran", len(ops))
	}
	// The calls also found what they named, not only another scope's
	// rows: grants were used, requests decided and definitions approved.
	if w.used < 3 || w.decided < 10 || w.approvedPins < 5 {
		t.Errorf("%d grants used, %d decisions, %d definitions approved", w.used, w.decided, w.approvedPins)
	}
	for i, m := range w.models {
		if len(m.pins[0]) < 4 || len(m.pins[1]) < 4 {
			t.Errorf("%s holds only %d tools and %d prompts", mcpIsoScopes[i], len(m.pins[0]), len(m.pins[1]))
		}
	}
}

// FuzzMCPTenantIsolation (#91): every input is a sequence of calls, three
// bytes each (the call, then two choices: a scope, a request, a tool or
// prompt, a hash), made on one set of gateways kept across inputs, so
// that later inputs act on what earlier ones made.
func FuzzMCPTenantIsolation(f *testing.F) {
	w := newMCPIsoWorld(f)
	f.Add([]byte{2, 0, 0, 3, 1, 0, 4, 1, 3, 4, 0, 0, 1, 0, 0})
	f.Add([]byte{0, 2, 1, 4, 2, 9, 4, 0x42, 9, 2, 2, 0, 1, 2, 9})
	f.Add([]byte{6, 1, 1, 7, 1, 0, 8, 1, 5, 8, 0x81, 5, 10, 3, 1, 11, 3, 2})
	f.Add([]byte{5, 3, 7, 12, 0, 200, 2, 3, 0, 12, 0, 255, 3, 3, 7})
	f.Fuzz(func(t *testing.T, data []byte) {
		w.run(t, data)
	})
}

// A gateway given an approval store keeps its requests there, refuses an
// approval log as well, and leaves the store open when it closes, for the
// caller who opened it.
func TestOptionsApprovals(t *testing.T) {
	e := newEnv(t)
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals}})
	if err == nil {
		_, err = ts.CreateTenant(tenant.Tenant{ID: "acme"})
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ts.MVCC().Close()
	cfg := e.gw.cfg
	acfg := cfg.ApprovalStoreConfig(e.clk.now)
	if acfg.PendingTTL != 600*time.Second || acfg.MaxGrantTTL != 600*time.Second {
		t.Fatalf("approval store config %+v", acfg)
	}
	as, err := approval.OpenStorage(ts, tenant.In("acme"), acfg)
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	ps, err := pins.Open("", e.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Config: cfg, Auth: e.auth, Policy: e.gw.opt.Policy, Audit: e.auditLog, Pins: ps,
		Approvals: as, ApprovalLog: filepath.Join(t.TempDir(), "approvals.log"), AuditKey: bytes.Repeat([]byte{9}, 32), Now: e.clk.now}
	if _, err := New(opt); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("store and log: %v", err)
	}
	opt.ApprovalLog = ""
	gw, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	q, _, err := as.Begin(approval.Binding{AgentID: "alice-bot", Tool: "fake.translate", ArgsHash: strings.Repeat("0", 64), RuleID: "translate"})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := gw.approvals.Get(q.ID); !ok || got.ID != q.ID {
		t.Fatalf("the gateway does not hold the store's request %s", q.ID)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	// Still open: a decision is written to the tenant's rows.
	if _, err := as.Decide(q.ID, true, time.Minute, ""); err != nil {
		t.Fatalf("decide after the gateway closed: %v", err)
	}
	if !as.Consume(q.ID) {
		t.Fatal("the grant could not be used after the gateway closed")
	}
}
