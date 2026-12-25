package api

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// mapKeysAfter is how many members an object may have before its duplicate
// check switches from comparing against each earlier key to a set.
const mapKeysAfter = 16

// checkDuplicateKeys returns an error naming the first object member that
// appears twice in the same object anywhere in data. Parsers disagree on which
// copy of a repeated member wins, so a proxy, SDK or audit tap in front of the
// API could read a different question from the one decode answers.
//
// It makes one pass over the bytes and allocates only for keys written with
// escapes, for objects with more than mapKeysAfter members and for documents
// nested more than 16 deep or holding more than 32 open keys. It does not
// validate the document: input that is not JSON returns nil and the decoder
// reports it with its own message.
func checkDuplicateKeys(data []byte) error {
	type frame struct {
		obj       bool
		expectKey bool
		first     int // index into keys of this object's first key
		set       map[string]struct{}
	}
	var (
		stackBuf [16]frame
		keysBuf  [32][]byte
		stack    = stackBuf[:0]
		keys     = keysBuf[:0]
	)
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '{':
			stack = append(stack, frame{obj: true, expectKey: true, first: len(keys)})
		case '[':
			stack = append(stack, frame{first: len(keys)})
		case '}', ']':
			if len(stack) == 0 {
				return nil
			}
			keys = keys[:stack[len(stack)-1].first]
			stack = stack[:len(stack)-1]
		case ',':
			if n := len(stack); n > 0 && stack[n-1].obj {
				stack[n-1].expectKey = true
			}
		case ':':
			if n := len(stack); n > 0 && stack[n-1].obj {
				stack[n-1].expectKey = false
			}
		case '"':
			end, escaped := endOfString(data, i)
			if end < 0 {
				return nil
			}
			n := len(stack)
			if n == 0 || !stack[n-1].obj || !stack[n-1].expectKey {
				i = end
				continue
			}
			key := data[i+1 : end]
			if escaped {
				var s string
				if json.Unmarshal(data[i:end+1], &s) != nil {
					return nil
				}
				key = []byte(s)
			}
			f := &stack[n-1]
			if f.set == nil && len(keys)-f.first >= mapKeysAfter {
				f.set = make(map[string]struct{}, 2*mapKeysAfter)
				for _, k := range keys[f.first:] {
					f.set[string(k)] = struct{}{}
				}
			}
			if f.set != nil {
				if _, dup := f.set[string(key)]; dup {
					return fmt.Errorf("duplicate object key %q", key)
				}
				f.set[string(key)] = struct{}{}
			} else {
				for _, k := range keys[f.first:] {
					if bytes.Equal(k, key) {
						return fmt.Errorf("duplicate object key %q", key)
					}
				}
			}
			keys = append(keys, key)
			f.expectKey = false
			i = end
		}
	}
	return nil
}

// endOfString returns the index of the quote that closes the string opening at
// data[start], and whether the string contains a backslash. It returns -1 when
// the string is not closed.
func endOfString(data []byte, start int) (int, bool) {
	escaped := false
	for i := start + 1; i < len(data); i++ {
		switch data[i] {
		case '\\':
			escaped = true
			i++
		case '"':
			return i, escaped
		}
	}
	return -1, escaped
}
