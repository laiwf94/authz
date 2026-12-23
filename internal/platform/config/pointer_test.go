package config

import (
	"strings"
	"testing"
)

// TestPointerMembers: a pointer to a struct is a member whose presence
// counts. {} sets it, null and absence leave it nil, its members are
// checked like any struct's, and a pointer to anything else, or to a
// struct that holds a secret, is refused when the schema is built.
func TestPointerMembers(t *testing.T) {
	type cond struct {
		Roles []string `json:"roles"`
	}
	type rule struct {
		Name string `json:"name"`
		Org  *cond  `json:"org"`
	}
	type sec struct {
		Rules []rule `json:"rules"`
	}
	sc, err := NewSchema(NewSection[sec]("a", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	r := sc.Check([]byte(`{"version": 1, "a": {"rules": [
	  {"name": "empty", "org": {}},
	  {"name": "roles", "org": {"roles": ["x", "y"]}},
	  {"name": "null", "org": null},
	  {"name": "absent"}]}}`), nil)
	if r.Problems != nil {
		t.Fatalf("problems: %v", r.Problems)
	}
	rules := Get[sec](r.Config, "a").Rules
	if len(rules) != 4 || rules[0].Org == nil || rules[0].Org.Roles != nil ||
		rules[1].Org == nil || strings.Join(rules[1].Org.Roles, ",") != "x,y" || rules[2].Org != nil || rules[3].Org != nil {
		t.Fatalf("rules: %+v", rules)
	}
	r = sc.Check([]byte(`{"version": 1, "a": {"rules": [{"name": "bad", "org": {"role": ["x"]}}, {"name": "type", "org": "x"}]}}`), nil)
	if len(r.Problems) != 2 || r.Problems[0].Path != "$.a.rules[0].org.role" || r.Problems[1].Path != "$.a.rules[1].org" {
		t.Fatalf("problems: %v", r.Problems)
	}

	type secretInside struct {
		P *struct {
			K Secret `json:"k"`
		} `json:"p"`
	}
	if _, err := NewSchema(NewSection[secretInside]("a", nil, nil)); err == nil || !strings.Contains(err.Error(), "a pointer section may not hold secrets") {
		t.Fatalf("secret behind a pointer: %v", err)
	}
	type ptrSlice struct {
		P *[]string `json:"p"`
	}
	if _, err := NewSchema(NewSection[ptrSlice]("a", nil, nil)); err == nil || !strings.Contains(err.Error(), "no rule for *[]string") {
		t.Fatalf("pointer to a slice: %v", err)
	}
}
