package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"testing"
)

func TestCheckDuplicateKeys(t *testing.T) {
	dup := []string{
		`{"a":1,"a":2}`,
		`{"a":1,"b":2,"a":3}`,
		`{"x":{"a":1,"a":2}}`,
		`{"x":[{"a":1},{"b":1,"b":2}]}`,
		`{"a":1,"\u0061":2}`,
		`{"a\"b":1,"a\"b":2}`,
		`{"a":{"b":1},"a":{"b":2}}`,
		`{"é":1,"\u00e9":2}`,
		`{"a":"a","b":"b","a":"c"}`,
		`[{"k":1,"k":1}]`,
		`{"k0":0,"k1":0,"k2":0,"k3":0,"k4":0,"k5":0,"k6":0,"k7":0,"k8":0,"k9":0,"k10":0,"k11":0,"k12":0,"k13":0,"k14":0,"k15":0,"k16":0,"k17":0,"k3":1}`,
	}
	for _, in := range dup {
		if err := checkDuplicateKeys([]byte(in)); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
	ok := []string{
		``, `{}`, `[]`, `null`, `"a"`,
		`{"a":1,"b":2}`,
		`{"a":{"a":1},"b":{"a":2}}`,
		`{"a":[{"a":1},{"a":2}]}`,
		`{"a":"a","b":"a"}`,
		`{"a":"b","b":"a"}`,
		`{"a":{"b":1},"c":{"b":2}}`,
		`{"a":"x\"y,\"a\":","b":1}`,
		`{"a":1,"A":2}`,
		`{"a":1,"a\u0000":2}`,
		// Not JSON: the decoder reports these.
		`{"a":1,"b"`, `{"a":1,"b":`, `}`, `]]`, `{"a`, `{"\q":1,"\q":2}`,
	}
	for _, in := range ok {
		if err := checkDuplicateKeys([]byte(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	err := checkDuplicateKeys([]byte(`{"subject":"user:olga","subject":"user:alice"}`))
	if err == nil || !strings.Contains(err.Error(), `"subject"`) {
		t.Errorf("error should name the key, got %v", err)
	}
}

// oracleDuplicate reads data with encoding/json's token stream and reports
// whether any object repeats a key.
func oracleDuplicate(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		obj  bool
		next bool
		seen map[string]bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return false
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].next {
			if tok == json.Delim('}') {
				stack = stack[:n-1]
				if m := len(stack); m > 0 && stack[m-1].obj {
					stack[m-1].next = true
				}
				continue
			}
			k := tok.(string)
			if stack[n-1].seen[k] {
				return true
			}
			stack[n-1].seen[k] = true
			stack[n-1].next = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, frame{obj: true, next: true, seen: map[string]bool{}})
			continue
		case json.Delim('['):
			stack = append(stack, frame{})
			continue
		case json.Delim(']'), json.Delim('}'):
			stack = stack[:len(stack)-1]
		}
		if m := len(stack); m > 0 && stack[m-1].obj {
			stack[m-1].next = true
		}
	}
}

func randomJSON(rng *rand.Rand, depth int, b *strings.Builder) {
	names := []string{"a", "b", "c", `\u0061`, `a\"`, `\\`, "é", `\u00e9`, "k,", `\"`}
	switch n := rng.Intn(6); {
	case depth > 3 || n < 2:
		b.WriteString([]string{`1`, `"a"`, `"x,\"a\":"`, `null`, `true`}[rng.Intn(5)])
	case n < 4:
		b.WriteByte('[')
		for i := rng.Intn(4); i > 0; i-- {
			randomJSON(rng, depth+1, b)
			if i > 1 {
				b.WriteByte(',')
			}
		}
		b.WriteByte(']')
	default:
		b.WriteByte('{')
		count := rng.Intn(5)
		if rng.Intn(10) == 0 {
			count = 20 + rng.Intn(20)
		}
		for i := 0; i < count; i++ {
			name := names[rng.Intn(len(names))]
			if count > 10 {
				name = fmt.Sprintf("k%d", rng.Intn(60))
			}
			b.WriteString(`"` + name + `":`)
			randomJSON(rng, depth+1, b)
			if i < count-1 {
				b.WriteByte(',')
			}
		}
		b.WriteByte('}')
	}
}

func TestCheckDuplicateKeysAgainstTokenStream(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	dups := 0
	for i := 0; i < 5000; i++ {
		var b strings.Builder
		randomJSON(rng, 0, &b)
		in := []byte(b.String())
		if !json.Valid(in) {
			t.Fatalf("generator made invalid JSON: %s", in)
		}
		want := oracleDuplicate(in)
		if got := checkDuplicateKeys(in) != nil; got != want {
			t.Fatalf("%s: got duplicate=%v, token stream says %v", in, got, want)
		}
		if want {
			dups++
		}
	}
	if dups < 200 || dups > 4800 {
		t.Fatalf("%d of 5000 documents had a duplicate; the generator no longer exercises both outcomes", dups)
	}
}

func TestCheckDuplicateKeysAllocations(t *testing.T) {
	body := []byte(`{"resource":"doc:plan","permission":"view","subject":"user:alice",` +
		`"consistency":{"mode":"minimize_latency"},"context":{"ip":"10.0.0.1","hour":9}}`)
	allocs := testing.AllocsPerRun(100, func() {
		if err := checkDuplicateKeys(body); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("%v allocations for a body without escapes or large objects", allocs)
	}
}

func TestDuplicateKeysRefusedAtEveryBodyReader(t *testing.T) {
	h := newHarness(t, 0)
	cases := []struct{ method, path, body string }{
		{"POST", "/v1/check", `{"resource":"doc:plan","permission":"view","subject":"user:olga","subject":"user:alice"}`},
		{"PUT", "/v1/schema", `{"schema":"definition user {}","schema":"definition doc {}"}`},
		{"POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:plan#owner@user:olga","relationship":"doc:plan#owner@user:alice"}]}`},
		{"POST", "/v1/lookup/resources", `{"resource_type":"doc","permission":"view","subject":"user:olga","subject":"user:alice"}`},
	}
	for _, c := range cases {
		code, out, _ := h.do(c.method, c.path, c.body, apiKey)
		msg, _ := json.Marshal(out)
		if code != http.StatusBadRequest || !strings.Contains(string(msg), "duplicate object key") {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, msg)
		}
	}
}
