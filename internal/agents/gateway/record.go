package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// A callRecord is the audit record of one tool call, prompt get or resource
// read, built up as the request goes through the gateway and written at
// each stage. Its fields are typed, so building it boxes nothing, and it is
// encoded into its own buffer with the keys sorted: the bytes the audit log
// receives are exactly the ones encoding/json gave for the map[string]any
// it replaces (TestCallRecordMatchesMap holds it to that), so records,
// their hashes and the chain read as they always did. Records and their
// buffers are pooled.
type callRecord struct {
	fields []field
	buf    []byte
}

type fieldKind uint8

const (
	kindString fieldKind = iota
	kindInt
	kindBool
	kindStrings
	kindAny
)

// A field is one member of a record. Only the value its kind names is set.
type field struct {
	key  string
	kind fieldKind
	s    string
	n    int64
	b    bool
	ss   []string
	v    any
}

func strField(k, v string) field       { return field{key: k, kind: kindString, s: v} }
func intField(k string, n int64) field { return field{key: k, kind: kindInt, n: n} }
func boolField(k string, b bool) field { return field{key: k, kind: kindBool, b: b} }

// anyField holds v typed when it is a string, an integer or a bool, and as
// a value to encode otherwise.
func anyField(k string, v any) field {
	switch t := v.(type) {
	case string:
		return strField(k, t)
	case int:
		return intField(k, int64(t))
	case int64:
		return intField(k, t)
	case bool:
		return boolField(k, t)
	case []string:
		return field{key: k, kind: kindStrings, ss: t}
	}
	return field{key: k, kind: kindAny, v: v}
}

var records = sync.Pool{New: func() any {
	return &callRecord{fields: make([]field, 0, 24), buf: make([]byte, 0, 1024)}
}}

func newRecord(fs ...field) *callRecord {
	r := records.Get().(*callRecord)
	for _, f := range fs {
		r.set(f)
	}
	return r
}

// release returns r to the pool; r must not be used afterwards.
func (r *callRecord) release() {
	if cap(r.fields) > 64 || cap(r.buf) > 64<<10 {
		return
	}
	clear(r.fields[:cap(r.fields)])
	r.fields, r.buf = r.fields[:0], r.buf[:0]
	records.Put(r)
}

func (r *callRecord) index(k string) int {
	for i := range r.fields {
		if r.fields[i].key == k {
			return i
		}
	}
	return -1
}

// set adds f, or replaces the field with its key.
func (r *callRecord) set(f field) {
	if i := r.index(f.key); i >= 0 {
		r.fields[i] = f
		return
	}
	r.fields = append(r.fields, f)
}

func (r *callRecord) str(k, v string) { r.set(strField(k, v)) }

func (r *callRecord) has(k string) bool { return r.index(k) >= 0 }

// getStr is the string field k, if r has one.
func (r *callRecord) getStr(k string) (string, bool) {
	if i := r.index(k); i >= 0 && r.fields[i].kind == kindString {
		return r.fields[i].s, true
	}
	return "", false
}

// encode writes r as a JSON object with its keys sorted, into r's buffer:
// the result is valid until r changes.
func (r *callRecord) encode() (json.RawMessage, error) {
	slices.SortFunc(r.fields, func(a, b field) int { return strings.Compare(a.key, b.key) })
	b := append(r.buf[:0], '{')
	var err error
	for i, f := range r.fields {
		if i > 0 {
			b = append(b, ',')
		}
		b = jsonrpc.AppendString(b, f.key)
		b = append(b, ':')
		switch f.kind {
		case kindString:
			b = jsonrpc.AppendString(b, f.s)
		case kindInt:
			b = strconv.AppendInt(b, f.n, 10)
		case kindBool:
			b = strconv.AppendBool(b, f.b)
		case kindStrings:
			if f.ss == nil {
				b = append(b, "null"...)
				break
			}
			b = append(b, '[')
			for j, s := range f.ss {
				if j > 0 {
					b = append(b, ',')
				}
				b = jsonrpc.AppendString(b, s)
			}
			b = append(b, ']')
		default:
			if b, err = jsonrpc.AppendCanonical(b, f.v); err != nil {
				r.buf = b
				return nil, err
			}
		}
	}
	b = append(b, '}')
	r.buf = b
	return b, nil
}

// auditRecord writes rec as event, with the request's ID, as audit does.
func (g *Gateway) auditRecord(ctx context.Context, event string, rec *callRecord) error {
	return g.auditRecordEnds(ctx, event, rec, false)
}

// auditRecordEnds is auditRecord for a record that may end a call (ends),
// which Options.DeferResultSync leaves to the log's flusher to fsync.
func (g *Gateway) auditRecordEnds(ctx context.Context, event string, rec *callRecord, ends bool) error {
	if rid := httpx.RequestID(ctx); rid != "" {
		rec.str("request_id", rid)
	}
	data, err := rec.encode()
	if err == nil {
		err = g.appendAudit(ctx, event, data, ends)
	}
	if err != nil {
		g.count("toolgate_audit_failures_total", "", "Audit records that could not be written.")
		g.log.ErrorContext(ctx, "audit append failed", "event", event, "error", err.Error())
	} else {
		g.count("toolgate_audit_records_total", auditRecordLabels(event), "Audit records written.")
	}
	return err
}

// auditRecordLabels are the labels of toolgate_audit_records_total for the
// events callRecords are written as, made once.
var auditRecordLabelSet = map[string]string{
	"tool_call":     metrics.Labels("event", "tool_call"),
	"prompt_get":    metrics.Labels("event", "prompt_get"),
	"resource_read": metrics.Labels("event", "resource_read"),
}

func auditRecordLabels(event string) string {
	if l, ok := auditRecordLabelSet[event]; ok {
		return l
	}
	return metrics.Labels("event", event)
}

// argsHMAC is argmac.Sum under the gateway's audit key, with the keyed
// hash taken from a pool instead of set up for every call.
func (g *Gateway) argsHMAC(canon []byte) string {
	m := g.macs.Get().(hash.Hash)
	m.Reset()
	m.Write(canon)
	var sum [sha256.Size]byte
	var out [2 * sha256.Size]byte
	hex.Encode(out[:], m.Sum(sum[:0]))
	g.macs.Put(m)
	return string(out[:])
}

func newMACPool(key []byte) *sync.Pool {
	key = slices.Clone(key)
	return &sync.Pool{New: func() any { return hmac.New(sha256.New, key) }}
}

// canonBuffers hold the canonical arguments of calls in flight.
var canonBuffers = sync.Pool{New: func() any { b := make([]byte, 0, 512); return &b }}

func putCanonBuffer(bp *[]byte) {
	if cap(*bp) <= 64<<10 {
		*bp = (*bp)[:0]
		canonBuffers.Put(bp)
	}
}
