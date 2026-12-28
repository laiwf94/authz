package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/argmac"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// recordStrings are values that encode differently from their Go form.
var recordStrings = []string{
	"", "plain", "fake.echo", `{"text":"hello"}`, "quote\" back\\slash", "<html> & co", "line\nbreak\ttab\r\b\f",
	"\x00\x01\x1f\x7f", "é😀", "\u2028\u2029", "\xff\xfe", "a\xc3", "…", "hello…",
}

// randomRecord sets random fields on rec and on the map it stands for, with
// the setters the gateway uses.
func randomRecord(r *rand.Rand, rec *callRecord, m map[string]any) {
	keys := []string{"agent", "owner", "auth", "upstream", "tool", "args_hmac", "args_preview", "policy", "protocol",
		"args_key", "key_id", "stage", "outcome", "decision", "rule_id", "constraint_rule_id", "reason", "checks",
		"latency_ms", "response_bytes", "redactions", "truncated", "result", "result_pattern", "upstream_code",
		"error", "approval_id", "request_id", "withheld", "é", "\xff", "A", "a b"}
	for range 1 + r.IntN(30) {
		k := keys[r.IntN(len(keys))]
		switch r.IntN(7) {
		case 0, 1:
			v := recordStrings[r.IntN(len(recordStrings))]
			rec.str(k, v)
			m[k] = v
		case 2:
			n := r.Int64() - r.Int64()
			rec.set(intField(k, n))
			m[k] = n
		case 3:
			b := r.IntN(2) == 0
			rec.set(boolField(k, b))
			m[k] = b
		case 4:
			ss := make([]string, r.IntN(4))
			old := make([]any, len(ss))
			for i := range ss {
				ss[i] = recordStrings[r.IntN(len(recordStrings))]
				old[i] = ss[i]
			}
			rec.set(anyField(k, ss))
			m[k] = old
		case 5:
			v := []any{map[string]any{"z": json.Number("1.50"), "a": nil}, 2.5, "x\u2028"}
			rec.set(anyField(k, v))
			m[k] = v
		default:
			v := r.IntN(1000)
			rec.set(anyField(k, v))
			m[k] = v
		}
	}
}

// TestCallRecordMatchesMap holds the typed record to the map[string]any it
// replaced: the same JSON, and the same audit lines, chain and all.
func TestCallRecordMatchesMap(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2027, 1, 11, 9, 30, 0, 123456789, time.UTC)
	clk := func() time.Time { return at }
	open := func(name string) (*audit.Log, string) {
		path := filepath.Join(dir, name)
		l, err := audit.Open(path, clk)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l, path
	}
	mapLog, mapPath := open("map.jsonl")
	recLog, recPath := open("record.jsonl")
	r := rand.New(rand.NewPCG(1, 2))
	env := audit.Envelope{CorrelationID: "c-1"}
	for i := range 3000 {
		rec := newRecord()
		m := map[string]any{}
		randomRecord(r, rec, m)
		got, err := rec.encode()
		if err != nil {
			t.Fatal(err)
		}
		want, err := jsonrpc.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("record %d:\n got %s\nwant %s", i, got, want)
		}
		if err := mapLog.AppendWith("tool_call", env, m); err != nil {
			t.Fatal(err)
		}
		if err := recLog.AppendWith("tool_call", env, got); err != nil {
			t.Fatal(err)
		}
		rec.release()
	}
	a, _ := os.ReadFile(mapPath)
	b, _ := os.ReadFile(recPath)
	if !bytes.Equal(a, b) {
		t.Fatal("the audit logs differ")
	}
	if _, err := audit.Verify(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}

func TestCallRecordFields(t *testing.T) {
	rec := newRecord(strField("b", "1"), strField("a", "2"))
	rec.str("b", "3") // replaces
	if v, ok := rec.getStr("b"); !ok || v != "3" || !rec.has("a") || rec.has("c") {
		t.Fatalf("fields %+v", rec.fields)
	}
	rec.set(intField("n", 5))
	if _, ok := rec.getStr("n"); ok {
		t.Fatal("an int field read as a string")
	}
	rec.set(anyField("bad", make(chan int)))
	if _, err := rec.encode(); err == nil {
		t.Fatal("a channel encoded")
	}
	rec.release()
	// A released record comes back empty.
	for range 10 {
		r := newRecord()
		if len(r.fields) != 0 || len(r.buf) != 0 {
			t.Fatalf("a pooled record kept %+v", r.fields)
		}
		r.str("x", "y")
		r.release()
	}
	// One grown past the pool's bounds is dropped.
	big := newRecord()
	big.buf = make([]byte, 0, 128<<10)
	big.release()
	for _, f := range []field{anyField("s", "x"), anyField("i", 3), anyField("j", int64(4)), anyField("b", true),
		anyField("ss", []string(nil)), anyField("v", 1.5)} {
		rec := newRecord(f)
		got, err := rec.encode()
		want, _ := jsonrpc.Marshal(map[string]any{f.key: map[string]any{"s": "x", "i": 3, "j": int64(4), "b": true,
			"ss": []string(nil), "v": 1.5}[f.key]})
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %s, want %s (%v)", f.key, got, want, err)
		}
		rec.release()
	}
}

func TestArgsHMACMatchesArgmac(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	g := &Gateway{macs: newMACPool(key)}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				canon := []byte(fmt.Sprintf(`{"i":%d,"j":%d}`, i, j))
				if got, want := g.argsHMAC(canon), argmac.Sum(key, canon); got != want {
					t.Errorf("argsHMAC %s, want %s", got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
	// The pool keeps its own copy of the key.
	key[0] = 0
	if g.argsHMAC([]byte("x")) != argmac.Sum(bytes.Repeat([]byte{9}, 32), []byte("x")) {
		t.Fatal("the pool follows a change to the caller's key")
	}
}
