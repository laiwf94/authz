package diskstore

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// record is one line of a write-ahead log file: a committed batch, or the
// store's minimum revision. Every log file starts with the minimum
// revision when it is created, and Compact appends one, so the newest
// value survives the deletion of older files.
type record struct {
	Rev  storage.Revision   // the batch's revision; 0 for a minimum-revision record
	Min  storage.Revision   // the minimum revision, when Rev is 0
	Muts []storage.Mutation // the batch's effective mutations, in key order
}

const (
	kindBatch = 1
	kindMin   = 2

	flagDelete = 1
)

// codec writes records as base64 of a compact binary form, which never
// holds a newline:
//
//	kindBatch | rev uvarint | n uvarint | (flags | klen uvarint | key | vlen uvarint | value)*
//	kindMin   | min uvarint
type codec struct{}

var enc = base64.RawStdEncoding

func (codec) Marshal(r record) ([]byte, error) {
	var raw []byte
	if r.Rev == 0 {
		raw = binary.AppendUvarint(append(raw, kindMin), uint64(r.Min))
	} else {
		n := 1 + 3*binary.MaxVarintLen64
		for _, m := range r.Muts {
			n += 1 + 2*binary.MaxVarintLen64 + len(m.Key) + len(m.Value)
		}
		raw = make([]byte, 0, n)
		raw = append(raw, kindBatch)
		raw = binary.AppendUvarint(raw, uint64(r.Rev))
		raw = binary.AppendUvarint(raw, uint64(len(r.Muts)))
		for _, m := range r.Muts {
			var f byte
			if m.Delete {
				f = flagDelete
			}
			raw = append(raw, f)
			raw = binary.AppendUvarint(raw, uint64(len(m.Key)))
			raw = append(raw, m.Key...)
			raw = binary.AppendUvarint(raw, uint64(len(m.Value)))
			raw = append(raw, m.Value...)
		}
	}
	out := make([]byte, enc.EncodedLen(len(raw)))
	enc.Encode(out, raw)
	return out, nil
}

var errRecord = errors.New("malformed record")

func (codec) Unmarshal(b []byte) (record, error) {
	raw := make([]byte, enc.DecodedLen(len(b)))
	n, err := enc.Decode(raw, b)
	if err != nil {
		return record{}, err
	}
	d := decoder{b: raw[:n]}
	var r record
	switch d.byte() {
	case kindMin:
		r.Min = storage.Revision(d.uvarint())
	case kindBatch:
		r.Rev = storage.Revision(d.uvarint())
		count := d.uvarint()
		if r.Rev == 0 || count == 0 || count > uint64(len(d.b)) {
			return record{}, errRecord
		}
		r.Muts = make([]storage.Mutation, 0, count)
		for i := uint64(0); i < count && d.err == nil; i++ {
			f := d.byte()
			m := storage.Mutation{Key: d.bytes(), Delete: f == flagDelete}
			m.Value = d.bytes()
			if f > flagDelete || (m.Delete && len(m.Value) > 0) {
				return record{}, errRecord
			}
			if m.Delete {
				m.Value = nil
			}
			r.Muts = append(r.Muts, m)
		}
	default:
		return record{}, errRecord
	}
	if d.err != nil || len(d.b) != 0 {
		return record{}, errRecord
	}
	return r, nil
}

// validate checks a decoded batch the way Commit checks a new one: valid
// keys and values, in strictly increasing key order.
func (r record) validate() error {
	for i, m := range r.Muts {
		if err := storage.ValidateKey(m.Key); err != nil {
			return err
		}
		if len(m.Value) > storage.MaxValueSize {
			return fmt.Errorf("%w: value of %d bytes", storage.ErrInvalid, len(m.Value))
		}
		if i > 0 && string(r.Muts[i-1].Key) >= string(m.Key) {
			return fmt.Errorf("%w: keys out of order", errRecord)
		}
	}
	return nil
}

type decoder struct {
	b   []byte
	err error
}

func (d *decoder) byte() byte {
	if len(d.b) == 0 {
		d.err = errRecord
		return 0
	}
	c := d.b[0]
	d.b = d.b[1:]
	return c
}

func (d *decoder) uvarint() uint64 {
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.err = errRecord
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) bytes() []byte {
	n := d.uvarint()
	if d.err != nil {
		return nil
	}
	if n > uint64(len(d.b)) {
		d.err = errRecord
		return nil
	}
	p := d.b[:n:n]
	d.b = d.b[n:]
	return p
}
