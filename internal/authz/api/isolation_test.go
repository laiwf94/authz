package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
	"github.com/laiwf94/authz/internal/platform/tenant/tenanttest"
)

// The authorization API's tenant isolation fuzz test (#91): one server
// per scope, each over a store of that scope in one tenant registry, as a
// deployment serving several tenants holds them, and random sequences of
// calls to every relationship, check, lookup, expand and schema endpoint,
// each made in one scope and naming objects, subjects, relationships and
// consistency tokens of every scope. After every call the rows of every
// other scope must be byte for byte what they were (tenanttest.Changed),
// nothing answered may carry a marker of another scope's rows that the
// call did not name itself (tenanttest.Markers), and every answer must be
// the one a model of each scope on its own gives: another scope's
// relationships are not there to read, check, look up, expand, delete or
// meet a precondition, and its consistency tokens are refused.

var authzIsoScopes = []tenant.Scope{
	tenant.In(tenant.Default),
	tenant.In("acme"),
	tenant.In("globex"),
	tenant.InOrg("acme", "eng"),
}

// authzIsoTags name each scope in the IDs it makes. No tag is a prefix of
// another's ID shape, and every ID carries a number unique in the world,
// so no scope's marker is a substring of another's.
var authzIsoTags = []string{"def", "acme", "glob", "eng"}

const authzIsoBase = `definition user {}
definition group { relation member: user }
definition doc {
  relation owner: user
  relation viewer: user | group#member
  permission view = viewer + owner
}
`

// authzIsoFuzzTB is the world's testing.TB across a fuzz target: the
// target's own F outside the fuzz function and the current input's T
// inside it.
type authzIsoFuzzTB struct {
	testing.TB
	mu  sync.Mutex
	cur *testing.T
}

func (f *authzIsoFuzzTB) tb() testing.TB {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cur != nil {
		return f.cur
	}
	return f.TB
}

func (f *authzIsoFuzzTB) set(t *testing.T) { f.mu.Lock(); f.cur = t; f.mu.Unlock() }

func (f *authzIsoFuzzTB) Helper()                   {}
func (f *authzIsoFuzzTB) Fatal(a ...any)            { f.tb().Fatal(a...) }
func (f *authzIsoFuzzTB) Fatalf(s string, a ...any) { f.tb().Fatalf(s, a...) }

// authzIsoModel is what one scope holds.
type authzIsoModel struct {
	rels   []string // "doc:id#relation@subject"
	docs   []string
	users  []string
	groups []string
	tag    string // the extra definition of its current schema
	token  string // the last consistency token it wrote at
}

// authzIsoWorld is the servers under test and the model of every scope.
type authzIsoWorld struct {
	tb      *authzIsoFuzzTB
	tenants *tenant.Store
	servers []*Server
	models  []*authzIsoModel
	markers tenanttest.Markers
	n       int
}

func newAuthzIsoWorld(tb testing.TB) *authzIsoWorld {
	ftb := &authzIsoFuzzTB{TB: tb}
	ts, err := store.NewTenants(memstore.New())
	if err != nil {
		tb.Fatal(err)
	}
	for _, sc := range authzIsoScopes[1:] {
		if sc.Org == "" {
			_, err = ts.CreateTenant(tenant.Tenant{ID: sc.Tenant})
		} else {
			_, err = ts.CreateOrg(tenant.Organization{Tenant: sc.Tenant, ID: sc.Org})
		}
		if err != nil {
			tb.Fatal(err)
		}
	}
	w := &authzIsoWorld{tb: ftb, tenants: ts, markers: tenanttest.Markers{}}
	for i, sc := range authzIsoScopes {
		st, err := store.Open(store.Options{Storage: ts, Scope: sc})
		if err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(func() { st.Close() })
		// Each scope signs its consistency tokens with its own key, as a
		// tenant served on its own would; the API key is the operator's,
		// the same everywhere, so only the store keeps scopes apart.
		tok, err := token.NewIssuer(bytes.Repeat([]byte{byte(i + 1)}, token.KeySize))
		if err != nil {
			tb.Fatal(err)
		}
		srv, err := New(Config{Store: st, Tokens: tok, APIKeys: []string{apiKey}, Metrics: metrics.New(), CacheSize: 100})
		if err != nil {
			tb.Fatal(err)
		}
		w.servers = append(w.servers, srv)
		w.models = append(w.models, &authzIsoModel{})
	}
	for i := range authzIsoScopes {
		w.seed(i)
	}
	return w
}

// seed gives scope i a schema and a few relationships, without the
// checks every fuzzed call gets.
func (w *authzIsoWorld) seed(i int) {
	m := w.models[i]
	m.tag = w.newID(i, "tag")
	code, out := w.serve(i, "PUT", "/v1/schema", map[string]any{"schema": authzIsoBase + "definition " + m.tag + " { relation holder: user }\n"})
	if code != http.StatusOK {
		w.tb.Fatalf("schema of %s: %d %s", authzIsoScopes[i], code, out)
	}
	d, u, g := w.newID(i, "d"), w.newID(i, "u"), w.newID(i, "g")
	m.docs, m.users, m.groups = append(m.docs, d), append(m.users, u), append(m.groups, g)
	rels := []string{"doc:" + d + "#owner@user:" + u, "group:" + g + "#member@user:" + u, "doc:" + d + "#viewer@group:" + g + "#member"}
	var ups []map[string]string
	for _, r := range rels {
		ups = append(ups, map[string]string{"op": "touch", "relationship": r})
	}
	code, out = w.serve(i, "POST", "/v1/relationships/write", map[string]any{"updates": ups})
	var got struct {
		WrittenAt string `json:"written_at"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		w.tb.Fatalf("seed of %s: %d %s", authzIsoScopes[i], code, out)
	}
	m.rels, m.token = append(m.rels, rels...), got.WrittenAt
}

// newID gives scope i a new ID of a kind and files it as the scope's
// marker.
func (w *authzIsoWorld) newID(i int, kind string) string {
	w.n++
	id := fmt.Sprintf("%s%s%05dx", kind, authzIsoTags[i], w.n)
	if err := w.markers.Add(authzIsoScopes[i], id); err != nil {
		w.tb.Fatal(err)
	}
	return id
}

// serve calls scope i's server in process.
func (w *authzIsoWorld) serve(i int, method, path string, body any) (int, []byte) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	rec := httptest.NewRecorder()
	w.servers[i].ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// do makes one call in scope i, which may write only scope i's rows when
// write is set, and checks the rows and the markers; it returns the
// status and the body.
func (w *authzIsoWorld) do(t *testing.T, i int, write bool, method, path string, body any) (int, []byte) {
	t.Helper()
	before, err := tenanttest.Snapshot(w.tenants)
	if err != nil {
		t.Fatal(err)
	}
	code, out := w.serve(i, method, path, body)
	after, err := tenanttest.Snapshot(w.tenants)
	if err != nil {
		t.Fatal(err)
	}
	sc := authzIsoScopes[i]
	name := fmt.Sprintf("%s %s in %s", method, path, sc)
	var allowed []tenant.Scope
	if write {
		allowed = append(allowed, sc)
	}
	for _, o := range tenanttest.Changed(before, after, allowed...) {
		t.Errorf("%s changed rows outside its scope: %s", name, tenanttest.Describe(before, after, o))
	}
	reqText, _ := json.Marshal(body)
	for _, m := range w.markers.Leaks(out, sc) {
		if !bytes.Contains(reqText, []byte(strings.Fields(m)[0])) {
			t.Errorf("%s answered with another scope's %s: %d %s", name, m, code, out)
		}
	}
	return code, out
}

// pick returns b's choice among n things.
func pick(b byte, n int) int { return int(b) % n }

// pickIn returns b's choice of an element of the lists, taken together:
// a scope and an index into it.
func (w *authzIsoWorld) pickIn(b byte, list func(*authzIsoModel) []string) (int, string) {
	var all []string
	var owner []int
	for i, m := range w.models {
		for _, x := range list(m) {
			all = append(all, x)
			owner = append(owner, i)
		}
	}
	if len(all) == 0 {
		return -1, ""
	}
	k := int(b) % len(all)
	return owner[k], all[k]
}

func docsOf(m *authzIsoModel) []string  { return m.docs }
func usersOf(m *authzIsoModel) []string { return m.users }
func relsOf(m *authzIsoModel) []string  { return m.rels }

// views reports whether user can view doc in m.
func (m *authzIsoModel) views(doc, user string) bool {
	for _, r := range m.rels {
		if r == "doc:"+doc+"#owner@user:"+user || r == "doc:"+doc+"#viewer@user:"+user {
			return true
		}
		if g, ok := strings.CutPrefix(r, "doc:"+doc+"#viewer@group:"); ok {
			if slices.Contains(m.rels, "group:"+strings.TrimSuffix(g, "#member")+"#member@user:"+user) {
				return true
			}
		}
	}
	return false
}

func (m *authzIsoModel) has(rel string) bool { return slices.Contains(m.rels, rel) }

func (m *authzIsoModel) add(rel string) {
	if !m.has(rel) {
		m.rels = append(m.rels, rel)
	}
}

func (m *authzIsoModel) remove(rel string) {
	m.rels = slices.DeleteFunc(m.rels, func(r string) bool { return r == rel })
}

var fullyConsistent = map[string]string{"mode": "fully_consistent"}

// written reads the token of a successful write.
func written(t *testing.T, code int, out []byte, field string) string {
	t.Helper()
	var got map[string]any
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("write: %d %s", code, out)
	}
	tok, _ := got[field].(string)
	if tok == "" {
		t.Fatalf("write without %s: %s", field, out)
	}
	return tok
}

// touch writes a new relationship in scope x: a new document viewed by
// one of the scope's users, a new member of one of its groups, one of its
// groups made viewer of one of its documents, or a new owner.
func (w *authzIsoWorld) touch(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	var rel string
	switch y % 4 {
	case 0:
		d := w.newID(i, "d")
		m.docs = append(m.docs, d)
		rel = "doc:" + d + "#viewer@user:" + m.users[pick(y>>2, len(m.users))]
	case 1:
		u := w.newID(i, "u")
		m.users = append(m.users, u)
		rel = "group:" + m.groups[pick(y>>2, len(m.groups))] + "#member@user:" + u
	case 2:
		if y&4 != 0 {
			g := w.newID(i, "g")
			m.groups = append(m.groups, g)
		}
		rel = "doc:" + m.docs[pick(y>>3, len(m.docs))] + "#viewer@group:" + m.groups[len(m.groups)-1] + "#member"
	case 3:
		rel = "doc:" + m.docs[pick(y>>2, len(m.docs))] + "#owner@user:" + m.users[pick(y>>5, len(m.users))]
	}
	code, out := w.do(t, i, true, "POST", "/v1/relationships/write",
		map[string]any{"updates": []map[string]string{{"op": "touch", "relationship": rel}}})
	m.token = written(t, code, out, "written_at")
	m.add(rel)
}

// deleteRel deletes, in scope x, a relationship of any scope: only the
// scope's own goes.
func (w *authzIsoWorld) deleteRel(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	_, rel := w.pickIn(y, relsOf)
	if rel == "" {
		return
	}
	code, out := w.do(t, i, true, "POST", "/v1/relationships/write",
		map[string]any{"updates": []map[string]string{{"op": "delete", "relationship": rel}}})
	w.models[i].token = written(t, code, out, "written_at")
	w.models[i].remove(rel)
}

// deleteFilter deletes, in scope x, every relationship of a document of
// any scope: the count is the scope's own.
func (w *authzIsoWorld) deleteFilter(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	_, doc := w.pickIn(y, docsOf)
	code, out := w.do(t, i, true, "POST", "/v1/relationships/delete",
		map[string]any{"filter": map[string]string{"resource_type": "doc", "resource_id": doc}})
	var got struct {
		Deleted   int    `json:"deleted"`
		DeletedAt string `json:"deleted_at"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("delete doc:%s in %s: %d %s", doc, authzIsoScopes[i], code, out)
	}
	want := 0
	for _, r := range slices.Clone(m.rels) {
		if strings.HasPrefix(r, "doc:"+doc+"#") {
			want++
			m.remove(r)
		}
	}
	if got.Deleted != want {
		t.Errorf("delete doc:%s in %s deleted %d, want %d", doc, authzIsoScopes[i], got.Deleted, want)
	}
	if got.DeletedAt != "" {
		m.token = got.DeletedAt
	}
}

// precondition writes, in scope x, a new relationship on condition that
// a relationship of any scope exists: it holds only for the scope's own.
func (w *authzIsoWorld) precondition(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	_, rel := w.pickIn(y, relsOf)
	if rel == "" {
		return
	}
	res, sub, _ := strings.Cut(rel, "@")
	obj, relation, _ := strings.Cut(res, "#")
	rt, rid, _ := strings.Cut(obj, ":")
	st, sid, _ := strings.Cut(sub, ":")
	sid, _, _ = strings.Cut(sid, "#")
	newRel := "doc:" + m.docs[pick(y>>3, len(m.docs))] + "#viewer@user:" + m.users[pick(y>>5, len(m.users))]
	code, out := w.do(t, i, true, "POST", "/v1/relationships/write", map[string]any{
		"updates": []map[string]string{{"op": "touch", "relationship": newRel}},
		"preconditions": []map[string]any{{"must_exist": true, "filter": map[string]string{
			"resource_type": rt, "resource_id": rid, "relation": relation, "subject_type": st, "subject_id": sid}}},
	})
	if !m.has(rel) {
		if code != http.StatusPreconditionFailed {
			t.Errorf("write in %s on condition of %s, not there: %d %s", authzIsoScopes[i], rel, code, out)
		}
		return
	}
	m.token = written(t, code, out, "written_at")
	m.add(newRel)
}

// check asks, in scope x, whether a user of any scope views a document
// of any scope.
func (w *authzIsoWorld) check(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	_, doc := w.pickIn(y, docsOf)
	_, user := w.pickIn(y>>3^x, usersOf)
	code, out := w.do(t, i, false, "POST", "/v1/check", map[string]any{"resource": "doc:" + doc, "permission": "view",
		"subject": "user:" + user, "consistency": fullyConsistent})
	var got struct {
		Allowed bool `json:"allowed"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil {
		t.Fatalf("check in %s: %d %s", authzIsoScopes[i], code, out)
	}
	if want := w.models[i].views(doc, user); got.Allowed != want {
		t.Errorf("check user:%s views doc:%s in %s: %v, want %v", user, doc, authzIsoScopes[i], got.Allowed, want)
	}
}

// bulkCheck asks, in scope x, three checks at once, one of them always
// the scope's own seeded owner.
func (w *authzIsoWorld) bulkCheck(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	type item struct{ doc, user string }
	items := []item{{m.docs[0], m.users[0]}}
	for k := range 2 {
		_, d := w.pickIn(y+byte(k)*37, docsOf)
		_, u := w.pickIn(y>>2+byte(k)*11, usersOf)
		items = append(items, item{d, u})
	}
	var req []map[string]string
	for _, it := range items {
		req = append(req, map[string]string{"resource": "doc:" + it.doc, "permission": "view", "subject": "user:" + it.user})
	}
	code, out := w.do(t, i, false, "POST", "/v1/check/bulk", map[string]any{"items": req, "consistency": fullyConsistent})
	var got struct {
		Results []struct {
			Allowed bool   `json:"allowed"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil || len(got.Results) != len(items) {
		t.Fatalf("bulk check in %s: %d %s", authzIsoScopes[i], code, out)
	}
	for k, it := range items {
		if want := m.views(it.doc, it.user); got.Results[k].Allowed != want || got.Results[k].Error != "" {
			t.Errorf("bulk check user:%s views doc:%s in %s: %+v, want %v", it.user, it.doc, authzIsoScopes[i], got.Results[k], want)
		}
	}
}

// lookupResources lists, in scope x, the documents a user of any scope
// views: the scope's own documents only.
func (w *authzIsoWorld) lookupResources(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	_, user := w.pickIn(y, usersOf)
	var got struct {
		IDs []string `json:"resource_ids"`
	}
	w.pages(t, i, "/v1/lookup/resources", map[string]any{"resource_type": "doc", "permission": "view",
		"subject": "user:" + user, "consistency": fullyConsistent, "limit": 1000}, func(code int, out []byte) {
		var page struct {
			IDs []string `json:"resource_ids"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &page) != nil {
			t.Fatalf("lookup for user:%s in %s: %d %s", user, authzIsoScopes[i], code, out)
		}
		got.IDs = append(got.IDs, page.IDs...)
	})
	var want []string
	for _, d := range m.docs {
		if m.views(d, user) {
			want = append(want, d)
		}
	}
	sort.Strings(got.IDs)
	sort.Strings(want)
	if !slices.Equal(got.IDs, want) {
		t.Errorf("lookup for user:%s in %s: %v, want %v", user, authzIsoScopes[i], got.IDs, want)
	}
}

// lookupSubjects lists, in scope x, the users who view a document of any
// scope.
func (w *authzIsoWorld) lookupSubjects(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	_, doc := w.pickIn(y, docsOf)
	type subjects struct {
		Subjects []struct {
			Subject string `json:"subject"`
		} `json:"subjects"`
	}
	var got subjects
	w.pages(t, i, "/v1/lookup/subjects", map[string]any{"resource": "doc:" + doc, "permission": "view",
		"subject_type": "user", "consistency": fullyConsistent, "limit": 1000}, func(code int, out []byte) {
		var page subjects
		if code != http.StatusOK || json.Unmarshal(out, &page) != nil {
			t.Fatalf("subjects of doc:%s in %s: %d %s", doc, authzIsoScopes[i], code, out)
		}
		got.Subjects = append(got.Subjects, page.Subjects...)
	})
	var subs, want []string
	for _, s := range got.Subjects {
		subs = append(subs, s.Subject)
	}
	for _, u := range m.users {
		if m.views(doc, u) {
			want = append(want, "user:"+u)
		}
	}
	sort.Strings(subs)
	sort.Strings(want)
	if !slices.Equal(subs, want) {
		t.Errorf("subjects of doc:%s in %s: %v, want %v", doc, authzIsoScopes[i], subs, want)
	}
}

// expand expands, in scope x, who views a document of any scope: the
// leaves are the document's direct viewers and owners in the scope.
func (w *authzIsoWorld) expand(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	_, doc := w.pickIn(y, docsOf)
	code, out := w.do(t, i, false, "POST", "/v1/expand", map[string]any{"resource": "doc:" + doc, "permission": "view",
		"consistency": fullyConsistent})
	var got struct {
		Tree *expandNode `json:"tree"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil || got.Tree == nil {
		t.Fatalf("expand doc:%s in %s: %d %s", doc, authzIsoScopes[i], code, out)
	}
	var subs []string
	var walk func(n *expandNode)
	walk = func(n *expandNode) {
		if n.Subject != "" && !slices.Contains(subs, n.Subject) {
			subs = append(subs, n.Subject)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(got.Tree)
	var want []string
	for _, r := range m.rels {
		if rest, ok := strings.CutPrefix(r, "doc:"+doc+"#"); ok {
			if _, sub, _ := strings.Cut(rest, "@"); !slices.Contains(want, sub) {
				want = append(want, sub)
			}
		}
	}
	sort.Strings(subs)
	sort.Strings(want)
	if !slices.Equal(subs, want) {
		t.Errorf("expand doc:%s in %s: %v, want %v", doc, authzIsoScopes[i], subs, want)
	}
}

// read reads, in scope x, every document or group relationship, or those
// of one document of any scope.
func (w *authzIsoWorld) read(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	filter := map[string]string{"resource_type": "doc"}
	prefix := "doc:"
	switch y % 3 {
	case 1:
		filter["resource_type"], prefix = "group", "group:"
	case 2:
		_, doc := w.pickIn(y>>2, docsOf)
		filter["resource_id"], prefix = doc, "doc:"+doc+"#"
	}
	var got struct {
		Relationships []string `json:"relationships"`
	}
	w.pages(t, i, "/v1/relationships/read", map[string]any{"filter": filter,
		"consistency": fullyConsistent, "limit": 1000}, func(code int, out []byte) {
		var page struct {
			Relationships []string `json:"relationships"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &page) != nil {
			t.Fatalf("read %v in %s: %d %s", filter, authzIsoScopes[i], code, out)
		}
		got.Relationships = append(got.Relationships, page.Relationships...)
	})
	var want []string
	for _, r := range m.rels {
		if strings.HasPrefix(r, prefix) {
			want = append(want, r)
		}
	}
	sort.Strings(got.Relationships)
	sort.Strings(want)
	if !slices.Equal(got.Relationships, want) {
		t.Errorf("read %v in %s: %v, want %v", filter, authzIsoScopes[i], got.Relationships, want)
	}
}

// getSchema reads scope x's schema: its own definition, no other's.
func (w *authzIsoWorld) getSchema(t *testing.T, x byte) {
	i := pick(x, len(w.models))
	code, out := w.do(t, i, false, "GET", "/v1/schema", nil)
	var got struct {
		Schema string `json:"schema"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &got) != nil || !strings.Contains(got.Schema, "definition "+w.models[i].tag+" ") {
		t.Errorf("schema of %s, want definition %s: %d %s", authzIsoScopes[i], w.models[i].tag, code, out)
	}
}

// putSchema replaces scope x's extra definition with a new one, by a
// dry run first and then for real.
func (w *authzIsoWorld) putSchema(t *testing.T, x, y byte) {
	i := pick(x, len(w.models))
	m := w.models[i]
	tag := w.newID(i, "tag")
	src := authzIsoBase + "definition " + tag + " { relation holder: user }\n"
	code, out := w.do(t, i, false, "PUT", "/v1/schema?dry_run=true", map[string]any{"schema": src})
	if code != http.StatusOK {
		t.Fatalf("dry run of a schema in %s: %d %s", authzIsoScopes[i], code, out)
	}
	if y%2 == 0 {
		return
	}
	code, out = w.do(t, i, true, "PUT", "/v1/schema", map[string]any{"schema": src})
	m.token = written(t, code, out, "written_at")
	m.tag = tag
}

// token checks, in scope x, at least as fresh as the last write of any
// scope: only the scope's own token is good there.
func (w *authzIsoWorld) token(t *testing.T, x, y byte) {
	i, j := pick(x, len(w.models)), pick(y, len(w.models))
	m := w.models[i]
	code, out := w.do(t, i, false, "POST", "/v1/check", map[string]any{"resource": "doc:" + m.docs[0], "permission": "view",
		"subject": "user:" + m.users[0], "consistency": map[string]string{"mode": "at_least_as_fresh", "token": w.models[j].token}})
	want := http.StatusOK
	if i != j {
		want = http.StatusBadRequest
	}
	if code != want {
		t.Errorf("check in %s with a token of %s: %d, want %d: %s", authzIsoScopes[i], authzIsoScopes[j], code, want, out)
	}
}

// step decodes one call from op, x and y and makes it.
func (w *authzIsoWorld) step(t *testing.T, op, x, y byte) {
	t.Helper()
	switch op % authzIsoOps {
	case 0:
		w.touch(t, x, y)
	case 1:
		w.deleteRel(t, x, y)
	case 2:
		w.deleteFilter(t, x, y)
	case 3:
		w.precondition(t, x, y)
	case 4:
		w.check(t, x, y)
	case 5:
		w.bulkCheck(t, x, y)
	case 6:
		w.lookupResources(t, x, y)
	case 7:
		w.lookupSubjects(t, x, y)
	case 8:
		w.expand(t, x, y)
	case 9:
		w.read(t, x, y)
	case 10:
		w.getSchema(t, x)
	case 11:
		w.putSchema(t, x, y)
	case 12:
		w.token(t, x, y)
	}
}

const authzIsoOps = 13

// run makes the calls data encodes, three bytes each.
// pages posts body to path in scope i and hands each page of the answer
// to page, following the cursor until the last page: the world grows
// across a fuzz worker's inputs, so a scope can hold more than one page.
func (w *authzIsoWorld) pages(t *testing.T, i int, path string, body map[string]any, page func(code int, out []byte)) {
	for n := 0; ; n++ {
		if n == 1000 {
			t.Fatalf("%s in %s: more than %d pages", path, authzIsoScopes[i], n)
		}
		code, out := w.do(t, i, false, "POST", path, body)
		page(code, out)
		var c struct {
			Cursor string `json:"cursor"`
		}
		if json.Unmarshal(out, &c) != nil || c.Cursor == "" {
			return
		}
		body["cursor"] = c.Cursor
	}
}

func (w *authzIsoWorld) run(t *testing.T, data []byte) {
	w.tb.set(t)
	defer w.tb.set(nil)
	for i := 0; i+2 < len(data) && i < 3*48; i += 3 {
		w.step(t, data[i], data[i+1], data[i+2])
		if t.Failed() {
			return
		}
	}
}

// TestAuthzTenantIsolation runs about two thousand calls the fuzz target
// would make, from a fixed seed, on every test run.
func TestAuthzTenantIsolation(t *testing.T) {
	w := newAuthzIsoWorld(t)
	r := rand.New(rand.NewPCG(91, 18))
	ops := map[byte]bool{}
	for range 40 {
		data := make([]byte, 3*48)
		for i := range data {
			data[i] = byte(r.UintN(256))
			if i%3 == 0 {
				ops[data[i]%authzIsoOps] = true
			}
		}
		w.run(t, data)
		if t.Failed() {
			t.Fatalf("input %x", data)
		}
	}
	if len(ops) != authzIsoOps {
		t.Fatalf("only %d kinds of call ran", len(ops))
	}
	// The world grew in every scope, so the calls had other scopes' rows
	// to miss.
	for i, m := range w.models {
		if len(m.rels) < 5 || len(m.docs) < 3 {
			t.Errorf("%s holds only %d relationships on %d documents", authzIsoScopes[i], len(m.rels), len(m.docs))
		}
	}
}

// FuzzAuthzTenantIsolation (#91): every input is a sequence of calls,
// three bytes each (the call, then two choices: a scope, an object, a
// relationship), made on one set of servers kept across inputs, so that
// later inputs act on what earlier ones made.
func FuzzAuthzTenantIsolation(f *testing.F) {
	w := newAuthzIsoWorld(f)
	f.Add([]byte{0, 1, 0, 4, 1, 0, 4, 2, 0, 6, 0, 1, 7, 3, 2})
	f.Add([]byte{1, 2, 3, 2, 1, 0, 9, 1, 2, 9, 2, 1, 8, 0, 3})
	f.Add([]byte{3, 1, 1, 3, 1, 2, 5, 3, 7, 11, 2, 1, 10, 2, 0, 10, 1, 0})
	f.Add([]byte{12, 0, 0, 12, 0, 1, 0, 3, 6, 12, 3, 3, 12, 3, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		w.run(t, data)
	})
}
