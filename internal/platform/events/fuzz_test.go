package events

import (
	"strings"
	"testing"
)

// FuzzEvent decodes any bytes as a stored event and, when they decode,
// checks that encoding and decoding again gives the same bytes; then it
// routes the event through subscriptions built from the fuzzed selectors
// and checks that a match agrees with each selector the subscription sets.
func FuzzEvent(f *testing.F) {
	f.Add([]byte(`{"id":"evt_1","track":"authz","tenant":"acme","org":"sales","type":"relationship.written","time":"2026-12-28T09:00:00Z","subject":"doc:readme","data":{"relation":"owner","n":2}}`),
		"acme/sales", "relationship.*", `has(data.n) && data.n > 1`)
	f.Add([]byte(`{"id":"x","track":"platform","type":"audit.checkpoint","time":"2026-12-28T09:00:00.5Z"}`), "", "*", `subject == ""`)
	f.Add([]byte(`{"id":"x","track":"agents","tenant":"beta","type":"approval.requested","time":"2026-12-28T09:00:00Z","data":{"tool":"deploy"}}`),
		"beta", "approval.requested", `data.tool == "deploy"`)
	f.Fuzz(func(t *testing.T, b []byte, tenant, typ, filter string) {
		e, err := decode(b)
		if err != nil {
			return
		}
		enc, err := encode(&e)
		if err != nil {
			t.Fatal(err)
		}
		e2, err := decode(enc)
		if err != nil {
			t.Fatalf("re-decode of %s: %v", enc, err)
		}
		enc2, _ := encode(&e2)
		if string(enc) != string(enc2) {
			t.Fatalf("encodings differ:\n%s\n%s", enc, enc2)
		}
		s := Subscription{ID: "f", Endpoint: "https://x.example.com/", Filter: filter}
		if tenant != "" {
			s.Tenants = []string{tenant}
		}
		if typ != "" {
			s.Types = []string{typ}
		}
		m, err := Compile(s)
		if err != nil {
			return
		}
		ok, err := m.Match(&e)
		if err != nil && ok {
			t.Fatal("matched with a filter error")
		}
		if !ok {
			return
		}
		if tenant != "" && tenant != e.Tenant && tenant != e.Tenant+"/"+e.Org {
			t.Fatalf("tenant %q matched an event of %q/%q", tenant, e.Tenant, e.Org)
		}
		if typ != "" && typ != "*" && typ != e.Type && !(strings.HasSuffix(typ, ".*") && strings.HasPrefix(e.Type, strings.TrimSuffix(typ, "*"))) {
			t.Fatalf("type %q matched %q", typ, e.Type)
		}
		if filter != "" {
			vars, _ := (&input{}).get(&e)
			r, err := m.filter.Eval(vars)
			if err != nil || r.Value != true {
				t.Fatalf("filter %q matched but evaluates to %v, %v", filter, r.Value, err)
			}
		}
	})
}
