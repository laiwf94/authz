package directory

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Attribute types.
const (
	TypeString  = "string"
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeBoolean = "boolean"
	// TypeStrings is a list of strings; MaxLength, Pattern and Enum apply
	// to each item.
	TypeStrings = "strings"
)

// MaxPatternLen is the longest attribute pattern.
const MaxPatternLen = 1024

// maxExact is the largest integer a float64 holds exactly, 2^53.
const maxExact = 1 << 53

// Schema declares the custom attributes a kind of record may carry. A
// record whose kind has a schema may carry only the attributes it
// declares.
type Schema struct {
	Attributes map[string]Attribute `json:"attributes"`
}

// Attribute declares one custom attribute.
type Attribute struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	// Required attributes must be present on every record.
	Required bool `json:"required,omitempty"`
	// MaxLength, when positive, is the most characters of a string or of
	// each item of a list.
	MaxLength int `json:"max_length,omitempty"`
	// Pattern, when set, is a regular expression (RE2 syntax) a string,
	// or each item of a list, must match in full.
	Pattern string `json:"pattern,omitempty"`
	// Enum, when set, is the values a string, or each item of a list,
	// may take.
	Enum []string `json:"enum,omitempty"`
	// Min and Max, when set, bound a number or an integer.
	Min *float64 `json:"min,omitempty"`
	Max *float64 `json:"max,omitempty"`
	// MaxItems, when positive, is the most items of a list; it is never
	// more than MaxListItems.
	MaxItems int `json:"max_items,omitempty"`
}

// schemaRecord is a kind's stored schema: the one in force, and one being
// checked against the existing records, which holds writes as well until
// its check ends or PendingUntil passes.
type schemaRecord struct {
	Active       *Schema   `json:"active,omitempty"`
	Pending      *Schema   `json:"pending,omitempty"`
	PendingID    string    `json:"pending_id,omitempty"`
	PendingUntil time.Time `json:"pending_until,omitzero"`
}

// compiled is a checked schema with its patterns compiled.
type compiled struct {
	attrs map[string]compiledAttr
}

type compiledAttr struct {
	Attribute
	re   *regexp.Regexp
	enum map[string]bool
}

// compiledCache holds the compiled schemas of a Directory by the JSON
// they were compiled from, so a write compiles nothing a previous write
// already did.
type compiledCache struct {
	mu sync.Mutex
	m  map[string]*compiled
}

const maxCompiled = 1024

func (c *compiledCache) get(raw []byte, s *Schema) (*compiled, error) {
	c.mu.Lock()
	cs, ok := c.m[string(raw)]
	c.mu.Unlock()
	if ok {
		return cs, nil
	}
	cs, err := compile(*s)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.m == nil || len(c.m) >= maxCompiled {
		c.m = map[string]*compiled{}
	}
	c.m[string(raw)] = cs
	c.mu.Unlock()
	return cs, nil
}

func validKind(kind string) error {
	if kind != KindUser && kind != KindGroup {
		return fmt.Errorf("%w: schema kind %q", ErrInvalid, kind)
	}
	return nil
}

// ValidAttributeName checks an attribute name: 1 to MaxAttributeNameLen
// letters, digits and '_', starting with a letter.
func ValidAttributeName(n string) error {
	if n == "" || len(n) > MaxAttributeNameLen {
		return fmt.Errorf("%w: attribute name %q: use 1 to %d characters", ErrInvalid, n, MaxAttributeNameLen)
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !alnum(c) && c != '_' || i == 0 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return fmt.Errorf("%w: attribute name %q: use letters, digits and '_', starting with a letter", ErrInvalid, n)
		}
	}
	return nil
}

// compile checks s and compiles its patterns.
func compile(s Schema) (*compiled, error) {
	if len(s.Attributes) > MaxAttributes {
		return nil, fmt.Errorf("%w: %d attributes exceed %d", ErrInvalid, len(s.Attributes), MaxAttributes)
	}
	cs := &compiled{attrs: make(map[string]compiledAttr, len(s.Attributes))}
	for _, name := range slices.Sorted(maps.Keys(s.Attributes)) {
		a := s.Attributes[name]
		if err := ValidAttributeName(name); err != nil {
			return nil, err
		}
		bad := func(format string, args ...any) error {
			return fmt.Errorf("%w: attribute %s: %s", ErrInvalid, name, fmt.Sprintf(format, args...))
		}
		if err := validText("description", a.Description, MaxNameLen); err != nil {
			return nil, bad("%v", err)
		}
		textual := a.Type == TypeString || a.Type == TypeStrings
		numeric := a.Type == TypeInteger || a.Type == TypeNumber
		switch {
		case textual, numeric, a.Type == TypeBoolean:
		default:
			return nil, bad("type %q: use string, integer, number, boolean or strings", a.Type)
		}
		if !textual && (a.MaxLength != 0 || a.Pattern != "" || a.Enum != nil) {
			return nil, bad("max_length, pattern and enum apply to strings")
		}
		if !numeric && (a.Min != nil || a.Max != nil) {
			return nil, bad("min and max apply to numbers")
		}
		if a.Type != TypeStrings && a.MaxItems != 0 {
			return nil, bad("max_items applies to lists")
		}
		if a.MaxLength < 0 || a.MaxItems < 0 || a.MaxItems > MaxListItems {
			return nil, bad("max_length must not be negative, and max_items must be 0 to %d", MaxListItems)
		}
		for _, b := range []*float64{a.Min, a.Max} {
			if b != nil && (math.IsNaN(*b) || math.IsInf(*b, 0)) {
				return nil, bad("bounds must be finite")
			}
		}
		if a.Min != nil && a.Max != nil && *a.Min > *a.Max {
			return nil, bad("min %v exceeds max %v", *a.Min, *a.Max)
		}
		ca := compiledAttr{Attribute: a}
		if a.Pattern != "" {
			if len(a.Pattern) > MaxPatternLen {
				return nil, bad("pattern of %d bytes exceeds %d", len(a.Pattern), MaxPatternLen)
			}
			re, err := regexp.Compile(`\A(?:` + a.Pattern + `)\z`)
			if err != nil {
				return nil, bad("pattern: %v", err)
			}
			ca.re = re
		}
		if a.Enum != nil {
			if len(a.Enum) == 0 || len(a.Enum) > MaxListItems {
				return nil, bad("enum needs 1 to %d values", MaxListItems)
			}
			ca.enum = make(map[string]bool, len(a.Enum))
			for _, v := range a.Enum {
				if ca.enum[v] {
					return nil, bad("enum repeats %q", v)
				}
				ca.enum[v] = true
			}
			// Each value must itself fit the other constraints, or the
			// attribute could take none of them.
			for _, v := range a.Enum {
				if err := ca.checkString(v); err != nil {
					return nil, bad("enum value %q: %v", v, err)
				}
			}
		}
		cs.attrs[name] = ca
	}
	return cs, nil
}

func (a compiledAttr) checkString(s string) error {
	if a.MaxLength > 0 && utf8Len(s) > a.MaxLength {
		return fmt.Errorf("longer than %d characters", a.MaxLength)
	}
	if a.re != nil && !a.re.MatchString(s) {
		return fmt.Errorf("does not match %s", a.Pattern)
	}
	if a.enum != nil && !a.enum[s] {
		return errors.New("not one of the allowed values")
	}
	return nil
}

func utf8Len(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

// AttributeError is an attribute a schema refuses, in an error wrapping
// ErrSchema: Name is the attribute and Problem says what is wrong with
// it ("is required", "is not in the schema", "longer than 20
// characters"), so a form can show the refusal next to its field.
type AttributeError struct {
	Name    string
	Problem string
}

func (e *AttributeError) Error() string {
	if strings.HasPrefix(e.Problem, "is ") {
		return "attribute " + e.Name + " " + e.Problem
	}
	return "attribute " + e.Name + ": " + e.Problem
}

// check checks a record's normalized attributes against the schema.
func (cs *compiled) check(attrs map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(cs.attrs)) {
		if _, ok := attrs[name]; !ok && cs.attrs[name].Required {
			return &AttributeError{Name: name, Problem: "is required"}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(attrs)) {
		a, ok := cs.attrs[name]
		if !ok {
			return &AttributeError{Name: name, Problem: "is not in the schema"}
		}
		if err := a.check(attrs[name]); err != nil {
			return &AttributeError{Name: name, Problem: err.Error()}
		}
	}
	return nil
}

func (a compiledAttr) check(v any) error {
	switch a.Type {
	case TypeString:
		s, ok := v.(string)
		if !ok {
			return errors.New("not a string")
		}
		return a.checkString(s)
	case TypeBoolean:
		if _, ok := v.(bool); !ok {
			return errors.New("not a boolean")
		}
		return nil
	case TypeInteger, TypeNumber:
		f, ok := v.(float64)
		if !ok {
			return errors.New("not a number")
		}
		if a.Type == TypeInteger && (f != math.Trunc(f) || math.Abs(f) > maxExact) {
			return errors.New("not an integer")
		}
		if a.Min != nil && f < *a.Min {
			return fmt.Errorf("less than %v", *a.Min)
		}
		if a.Max != nil && f > *a.Max {
			return fmt.Errorf("more than %v", *a.Max)
		}
		return nil
	}
	l, ok := v.([]any)
	if !ok {
		return errors.New("not a list")
	}
	if a.MaxItems > 0 && len(l) > a.MaxItems {
		return fmt.Errorf("%d items exceed %d", len(l), a.MaxItems)
	}
	for i, it := range l {
		s, ok := it.(string)
		if !ok {
			return fmt.Errorf("item %d is not a string", i)
		}
		if err := a.checkString(s); err != nil {
			return fmt.Errorf("item %d: %w", i, err)
		}
	}
	return nil
}

// normalAttributes checks a record's attributes against the limits that
// hold with or without a schema, and returns them in the form they are
// stored and read back in: numbers as float64, lists as []any, null
// values dropped, and nil for none.
func normalAttributes(in map[string]any) (map[string]any, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxAttributes {
		return nil, fmt.Errorf("%w: %d attributes exceed %d", ErrInvalid, len(in), MaxAttributes)
	}
	for n := range in {
		if err := ValidAttributeName(n); err != nil {
			return nil, err
		}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("%w: attributes: %v", ErrInvalid, err)
	}
	if len(b) > MaxAttributesSize {
		return nil, fmt.Errorf("%w: attributes of %d bytes exceed %d", ErrInvalid, len(b), MaxAttributesSize)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: attributes: %v", ErrInvalid, err)
	}
	for n, v := range out {
		switch v := v.(type) {
		case nil:
			delete(out, n)
		case string:
			if err := validText("attribute "+n, v, MaxAttributesSize); err != nil {
				return nil, err
			}
		case bool, float64:
		case []any:
			if len(v) > MaxListItems {
				return nil, fmt.Errorf("%w: attribute %s: %d items exceed %d", ErrInvalid, n, len(v), MaxListItems)
			}
			for i, it := range v {
				s, ok := it.(string)
				if !ok {
					return nil, fmt.Errorf("%w: attribute %s: item %d: lists hold strings", ErrInvalid, n, i)
				}
				if err := validText("attribute "+n, s, MaxAttributesSize); err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("%w: attribute %s: use a string, number, boolean or list of strings", ErrInvalid, n)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func cloneAttributes(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if l, ok := v.([]any); ok {
			v = slices.Clone(l)
		}
		out[k] = v
	}
	return out
}

// checkSchema checks the attributes of record id of kind against the
// schema in force and any being checked. Reading the schema row makes the
// commit conditional on it, so a write that read one schema cannot commit
// after another was set.
func (d *Directory) checkSchema(tx *tenant.Tx, kind, id string, attrs map[string]any) error {
	rec, _, err := getSchema(tx, kind)
	if err != nil {
		return err
	}
	for _, s := range []*Schema{rec.Active, rec.pending(d.clk.Now())} {
		if s == nil {
			continue
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		cs, err := d.compiled.get(raw, s)
		if err != nil {
			return fmt.Errorf("directory: stored %s schema: %w", kind, err)
		}
		if err := cs.check(attrs); err != nil {
			return fmt.Errorf("%w: %s %s: %w", ErrSchema, kind, id, err)
		}
	}
	return nil
}

// pending is the schema being checked, while it holds writes.
func (r schemaRecord) pending(now time.Time) *Schema {
	if r.Pending != nil && now.Before(r.PendingUntil) {
		return r.Pending
	}
	return nil
}

func getSchema(tx *tenant.Tx, kind string) (schemaRecord, bool, error) {
	var rec schemaRecord
	ok, err := getJSON(tx, &rec, rowSchema, kind)
	return rec, ok, err
}

// Schema returns tenantID's attribute schema for kind (KindUser or
// KindGroup), and false when it has none and attributes are free-form.
func (d *Directory) Schema(tenantID, kind string) (Schema, bool, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Schema{}, false, err
	}
	if err := validKind(kind); err != nil {
		return Schema{}, false, err
	}
	var out Schema
	var ok bool
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		rec, _, err := getSchema(tx, kind)
		if err == nil && rec.Active != nil {
			out, ok = *rec.Active, true
		}
		return err
	})
	return out, ok, err
}

// SetSchema puts s in force for tenantID's records of kind, once every
// existing record fits it; if one does not, the schema in force stays and
// the error wraps ErrSchema and names the record. While the records are
// checked, writes must fit both schemas. A schema change that another
// one is checking for is ErrBusy.
func (d *Directory) SetSchema(tenantID, kind string, s Schema) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validKind(kind); err != nil {
		return err
	}
	if s.Attributes == nil {
		s.Attributes = map[string]Attribute{}
	}
	cs, err := compile(s)
	if err != nil {
		return err
	}
	var raw [idSize]byte
	if _, err := io.ReadFull(d.rand, raw[:]); err != nil {
		return fmt.Errorf("directory: random: %w", err)
	}
	id := hex.EncodeToString(raw[:])

	// Hold writes to the new schema as well as the old.
	if _, err := d.ts.Update(sc, func(tx *tenant.Tx) error {
		rec, _, err := getSchema(tx, kind)
		if err != nil {
			return err
		}
		now := d.clk.Now()
		if rec.pending(now) != nil {
			return fmt.Errorf("%w: %s schema of %s", ErrBusy, kind, tenantID)
		}
		rec.Pending, rec.PendingID, rec.PendingUntil = &s, id, now.Add(SchemaCheckTTL).UTC()
		return putJSON(tx, rec, rowSchema, kind)
	}); err != nil {
		return err
	}

	if d.afterHold != nil {
		d.afterHold()
	}

	// Every write that committed before the hold is in the head now, and
	// every one after it was checked against s.
	row := rowUser
	if kind == KindGroup {
		row = rowGroup
	}
	misfit := d.ts.View(sc, func(tx *tenant.Tx) error {
		var ferr error
		err := tx.Scan(storage.SpaceDirectory, []string{row}, func(parts []string, v []byte) bool {
			var r struct {
				Attributes map[string]any `json:"attributes"`
			}
			if err := json.Unmarshal(v, &r); err != nil {
				ferr = fmt.Errorf("directory record %q: %w", parts, err)
				return false
			}
			if err := cs.check(r.Attributes); err != nil {
				ferr = fmt.Errorf("%w: %s %s: %v", ErrSchema, kind, parts[0], err)
				return false
			}
			return true
		})
		if err != nil {
			return err
		}
		return ferr
	})

	// Put s in force, or drop the hold.
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		rec, _, err := getSchema(tx, kind)
		if err != nil {
			return err
		}
		if rec.PendingID != id || rec.pending(d.clk.Now()) == nil {
			return fmt.Errorf("%w: %s schema of %s changed while its records were checked", ErrBusy, kind, tenantID)
		}
		if misfit == nil {
			rec.Active = &s
		}
		rec.Pending, rec.PendingID, rec.PendingUntil = nil, "", time.Time{}
		return putJSON(tx, rec, rowSchema, kind)
	})
	if misfit != nil {
		return misfit
	}
	return err
}

// DeleteSchema takes tenantID's schema for kind out of force, so records
// of kind carry free-form attributes again. A schema change being checked
// is dropped with it: it ends in ErrBusy and is not put in force.
func (d *Directory) DeleteSchema(tenantID, kind string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validKind(kind); err != nil {
		return err
	}
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceDirectory, rowSchema, kind)
	})
	return err
}
