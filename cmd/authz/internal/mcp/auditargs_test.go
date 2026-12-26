package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

var (
	auditKey2 = strings.Repeat("cd", 32) // the key auditKey is rotated to
	auditKey0 = strings.Repeat("12", 32) // a key that was replaced before auditKey
)

func loadWith(t *testing.T, s *setup, kv ...string) (config, error) {
	t.Helper()
	env := maps.Clone(s.env)
	for i := 0; i < len(kv); i += 2 {
		env[kv[i]] = kv[i+1]
	}
	getenv, err := compatEnv(func(k string) string { return env[k] }, gatewayEnv)
	if err != nil {
		return config{}, err
	}
	return loadConfig(getenv)
}

func TestAuditKeyVariables(t *testing.T) {
	s := newSetup(t)
	c, err := loadWith(t, s, "TOOLGATE_AUDIT_KEY_ID", "k1", "AUTHZ_MCP_AUDIT_PREVIOUS_KEYS", "k0:"+auditKey0+", old:"+auditKey2)
	if err != nil {
		t.Fatal(err)
	}
	if c.auditKeyID != "k1" || len(c.auditPrevious) != 2 || c.auditPrevious[0].ID != "k0" || c.auditPrevious[1].ID != "old" {
		t.Fatalf("config: %q %+v", c.auditKeyID, c.auditPrevious)
	}
	if c, err := loadWith(t, s); err != nil || c.auditKeyID != "" || c.auditPrevious != nil {
		t.Fatalf("without the variables: %q %v %v", c.auditKeyID, c.auditPrevious, err)
	}
	if c, err := loadWith(t, s, "AUTHZ_MCP_AUDIT_KEY_ID", "2027-01"); err != nil || c.auditKeyID != "2027-01" {
		t.Fatalf("AUTHZ_MCP_ name: %q %v", c.auditKeyID, err)
	}
	for _, tc := range []struct {
		kv   []string
		want string
	}{
		{[]string{"TOOLGATE_AUDIT_KEY_ID", "k 1"}, "TOOLGATE_AUDIT_KEY_ID: key id \"k 1\" may hold only"},
		{[]string{"TOOLGATE_AUDIT_PREVIOUS_KEYS", auditKey0}, `TOOLGATE_AUDIT_PREVIOUS_KEYS: each entry must be "id:key"`},
		{[]string{"TOOLGATE_AUDIT_PREVIOUS_KEYS", "k0:" + auditKey0[:60]}, `TOOLGATE_AUDIT_PREVIOUS_KEYS: key "k0" must be 64 hex characters`},
		{[]string{"TOOLGATE_AUDIT_PREVIOUS_KEYS", "k0:" + auditKey}, `TOOLGATE_AUDIT_PREVIOUS_KEYS: previous key "k0" is the current key`},
		{[]string{"TOOLGATE_AUDIT_KEY_ID", "k1", "TOOLGATE_AUDIT_PREVIOUS_KEYS", "k1:" + auditKey0}, `previous key "k1" has the current key's id`},
		{[]string{"TOOLGATE_AUDIT_PREVIOUS_KEYS", "k0:" + auditKey0 + ",k0:" + auditKey2}, `key id "k0" is given twice`},
		{[]string{"TOOLGATE_AUDIT_KEY_ID", "a", "AUTHZ_MCP_AUDIT_KEY_ID", "b"}, "set to different values"},
	} {
		if _, err := loadWith(t, s, tc.kv...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.kv, err, tc.want)
		}
	}

	// The previous keys are a secret: they may come from a file, which
	// must pass the mode check.
	for _, prefix := range []string{legacyPrefix, newPrefix} {
		p := writeSecret(t, s.dir, "previous-"+prefix, "k0:"+auditKey0+"\nold:"+auditKey2+"\n", 0o600)
		c, err := loadWith(t, s, prefix+"AUDIT_PREVIOUS_KEYS_FILE", p)
		if err != nil || len(c.auditPrevious) != 2 {
			t.Fatalf("%s file: %+v %v", prefix, c.auditPrevious, err)
		}
	}
	if checkModes() {
		p := writeSecret(t, s.dir, "loose", "k0:"+auditKey0, 0o644)
		if _, err := loadWith(t, s, "TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE", p); err == nil || !strings.Contains(err.Error(), "TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE") {
			t.Fatalf("a file others can read: %v", err)
		}
	}
}

func TestAuditKeySection(t *testing.T) {
	extra := map[string]any{"audit_key_id": "k1", "audit_previous_keys": map[string]string{"env": "PK"}}
	environ := append(goodEnviron, "PK=k0:"+auditKey0)
	r := mcpSchema(t, upstreamEnv).Check(goodSection(t, extra), environ)
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	c, err := sectionConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	if c.auditKeyID != "k1" || len(c.auditPrevious) != 1 || c.auditPrevious[0].ID != "k0" {
		t.Fatalf("section config: %q %+v", c.auditKeyID, c.auditPrevious)
	}
	for name, tc := range map[string]struct {
		extra   map[string]any
		environ []string
		path    string
		msg     string
	}{
		"bad id":       {map[string]any{"audit_key_id": "k/1"}, goodEnviron, "$.mcp.audit_key_id", "may hold only"},
		"env id":       {nil, append(goodEnviron, "AUTHZ_MCP_AUDIT_KEY_ID=-x"), "$.mcp.audit_key_id", "must start with a letter or digit"},
		"malformed":    {map[string]any{"audit_previous_keys": map[string]string{"env": "PK"}}, append(goodEnviron, "PK=k0"), "$.mcp.audit_previous_keys", `each entry must be "id:key"`},
		"current key":  {map[string]any{"audit_previous_keys": map[string]string{"env": "PK"}}, append(goodEnviron, "PK=old:"+auditKeyHex), "$.mcp.audit_previous_keys", "is the current key"},
		"current id":   {extra, append(goodEnviron, "PK=k1:"+auditKey0), "$.mcp.audit_previous_keys", "has the current key's id"},
		"env previous": {nil, append(goodEnviron, "AUTHZ_MCP_AUDIT_PREVIOUS_KEYS=x:y"), "$.mcp.audit_previous_keys", `key "x" must be 64 hex characters`},
	} {
		r := mcpSchema(t, upstreamEnv).Check(goodSection(t, tc.extra), tc.environ)
		if r.Problems.Count(pcfg.SeverityError) != 1 || r.Problems[0].Path != tc.path || !strings.Contains(r.Problems[0].Message, tc.msg) {
			t.Errorf("%s: %v, want %s: %s", name, r.Problems, tc.path, tc.msg)
		}
	}

	// The members match the variables, and a new id is for a restart.
	f := newFileSetup(t)
	f.writeDoc(t, extra)
	f.env["TOOLGATE_AUDIT_KEY_ID"], f.env["TOOLGATE_AUDIT_PREVIOUS_KEYS"] = "k1", "k0:"+auditKey0
	want, err := loadConfig(f.getenv)
	if err != nil {
		t.Fatal(err)
	}
	sc := Schema(f.getenv)
	loaded, err := sc.Load(f.path, append(sc.Environ(f.getenv), "PK=k0:"+auditKey0))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sectionConfig(pcfg.Get[Settings](loaded, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	if got.auditKeyID != want.auditKeyID || !reflect.DeepEqual(got.auditPrevious, want.auditPrevious) {
		t.Fatalf("section %q %+v, environment %q %+v", got.auditKeyID, got.auditPrevious, want.auditKeyID, want.auditPrevious)
	}
	later := got
	later.auditKeyID = "k2"
	later.auditPrevious = nil // only "audit args" reads them
	gc := &gateway.Config{}
	if ch := restartOnly(got, later, gc, gc); !reflect.DeepEqual(ch, []string{"audit_key_id"}) {
		t.Fatalf("restart-only changes: %v", ch)
	}
}

// auditArgsRun runs "authz mcp audit args" as the binary does, with the
// variables in env.
func auditArgsRun(env map[string]string, stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), append([]string{"audit", "args"}, args...), func(k string) string { return env[k] },
		strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

// previewCount counts the records of the log whose args_preview is p, and
// those among them that carry args_key id.
func previewCount(t *testing.T, path, p string) map[string]int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var rec audit.Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		var d struct {
			Preview string `json:"args_preview"`
			Key     string `json:"args_key"`
		}
		_ = json.Unmarshal(rec.Data, &d)
		if d.Preview == p {
			out[d.Key]++
		}
	}
	return out
}

// TestAuditArgsAcrossRotation runs the gateway three times on one audit
// log: with an unnamed audit key, with the same key named k1, and with a
// new key k2 that replaced k1. "audit args" then finds every call made
// with given arguments across all three, and says which digests it cannot
// check when a key is not given.
func TestAuditArgsAcrossRotation(t *testing.T) {
	s := newSetup(t)
	logPath := s.env["TOOLGATE_AUDIT_LOG"]
	echo := func(text string) {
		t.Helper()
		r := s.start(t)
		if out := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": text}}); out["result"] == nil {
			t.Fatalf("call: %v", out)
		}
		if out := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": "other"}}); out["result"] == nil {
			t.Fatalf("call: %v", out)
		}
		r.stop(t)
	}
	echo("hi")
	s.env["TOOLGATE_AUDIT_KEY_ID"] = "k1"
	echo("hi")
	s.env["TOOLGATE_AUDIT_KEY"], s.env["TOOLGATE_AUDIT_KEY_ID"] = auditKey2, "k2"
	s.env["TOOLGATE_AUDIT_PREVIOUS_KEYS"] = "k1:" + auditKey
	echo("hi")

	byKey := previewCount(t, logPath, `{"text":"hi"}`)
	if byKey[""] == 0 || byKey["k1"] != byKey[""] || byKey["k2"] != byKey[""] {
		t.Fatalf("records of the hi call by args_key: %v", byKey)
	}
	all := byKey[""] + byKey["k1"] + byKey["k2"]
	others := previewCount(t, logPath, `{"text":"other"}`)
	digests := all + others[""] + others["k1"] + others["k2"]

	code, out, errb := auditArgsRun(s.env, "", `{ "text" : "hi" }`, logPath)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != all {
		t.Fatalf("%d records printed, want %d:\n%s", len(lines), all, out)
	}
	for _, l := range lines {
		if !strings.Contains(l, `"args_preview":"{\"text\":\"hi\"}"`) {
			t.Fatalf("a record of other arguments matched: %s", l)
		}
	}
	// The unnamed key's records are under k1's secret.
	if want := " " + itoa(all) + " of " + itoa(digests) + " argument digests matched (k1 " + itoa(2*byKey[""]) + ", k2 " + itoa(byKey["k2"]) + "); chain checked over "; !strings.Contains(errb, want) {
		t.Fatalf("summary %q, want %q", errb, want)
	}
	if strings.Contains(errb, "not given") {
		t.Fatalf("every key was given: %s", errb)
	}

	// The same arguments from a file, from standard input and counted.
	argsFile := filepath.Join(s.dir, "args.json")
	if err := os.WriteFile(argsFile, []byte(`{"text":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-count", "@" + argsFile, logPath}, {"-count", "-read-only", "-", logPath}} {
		code, out, errb := auditArgsRun(s.env, `{"text":"hi"}`, args...)
		if code != 0 || strings.TrimSpace(out) != itoa(all) {
			t.Fatalf("%v: exit %d, %q, %s", args, code, out, errb)
		}
	}

	// The AUTHZ_MCP_ names and a secret file give the same keys.
	env := map[string]string{"AUTHZ_MCP_AUDIT_KEY": auditKey2, "AUTHZ_MCP_AUDIT_KEY_ID": "k2",
		"AUTHZ_MCP_AUDIT_PREVIOUS_KEYS_FILE": writeSecret(t, s.dir, "previous", "k1:"+auditKey+"\n", 0o600)}
	if code, out, errb := auditArgsRun(env, "", "-count", `{"text":"hi"}`, logPath); code != 0 || strings.TrimSpace(out) != itoa(all) {
		t.Fatalf("AUTHZ_MCP_ names: exit %d, %q, %s", code, out, errb)
	}

	// Without k1, k2's records are still found; k1's named records are
	// counted as unchecked, and the unnamed ones simply do not match.
	short := map[string]string{"TOOLGATE_AUDIT_KEY": auditKey2, "TOOLGATE_AUDIT_KEY_ID": "k2"}
	code, out, errb = auditArgsRun(short, "", "-count", `{"text":"hi"}`, logPath)
	if code != 0 || strings.TrimSpace(out) != itoa(byKey["k2"]) {
		t.Fatalf("without k1: exit %d, %q, %s", code, out, errb)
	}
	if want := itoa(byKey["k1"]+others["k1"]) + " digests are under keys not given, so they were not checked: k1 " + itoa(byKey["k1"]+others["k1"]); !strings.Contains(errb, want) {
		t.Fatalf("without k1: %q, want %q", errb, want)
	}
	// Under the old key alone, unnamed, only the first run's records match.
	old := map[string]string{"TOOLGATE_AUDIT_KEY": auditKey}
	if code, out, errb := auditArgsRun(old, "", "-count", `{"text":"hi"}`, logPath); code != 0 || strings.TrimSpace(out) != itoa(byKey[""]) ||
		!strings.Contains(errb, "matched (unnamed key "+itoa(byKey[""])+")") || !strings.Contains(errb, "k1 ") || !strings.Contains(errb, "k2 ") {
		t.Fatalf("unnamed old key: exit %d, %q, %s", code, out, errb)
	}

	// Arguments nobody sent match nothing.
	code, out, errb = auditArgsRun(s.env, "", `{"text":"nobody"}`, logPath)
	if code != 1 || out != "" || !strings.Contains(errb, " 0 of "+itoa(digests)+" argument digests matched; chain checked") {
		t.Fatalf("no match: exit %d, %q, %s", code, out, errb)
	}

	// A changed record fails the chain check, as audit verify does.
	whole, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(s.dir, "tampered.jsonl")
	if err := os.WriteFile(tampered, bytes.Replace(whole, []byte(`"outcome":"ok"`), []byte(`"outcome":"no"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errb := auditArgsRun(s.env, "", `{"text":"hi"}`, tampered); code != 1 || !strings.HasPrefix(errb, "FAIL "+tampered+": ") {
		t.Fatalf("tampered log: exit %d, %s", code, errb)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestAuditArgsRefusals(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"TOOLGATE_AUDIT_KEY": auditKey}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte(`{"a":"`+strings.Repeat("x", maxArgsBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		env   map[string]string
		stdin string
		args  []string
		want  string
	}{
		{"no arguments", env, "", nil, "usage: authz mcp audit args [-count] [-read-only] ARGUMENTS FILE"},
		{"one argument", env, "", []string{"{}"}, "usage: authz mcp audit args"},
		{"bad flag", env, "", []string{"-x", "{}", logPath}, "usage: authz mcp audit args"},
		{"no key", map[string]string{}, "", []string{"{}", logPath}, "TOOLGATE_AUDIT_KEY"},
		{"short key", map[string]string{"TOOLGATE_AUDIT_KEY": "ab"}, "", []string{"{}", logPath}, "TOOLGATE_AUDIT_KEY must be 64 hex characters"},
		{"bad id", map[string]string{"TOOLGATE_AUDIT_KEY": auditKey, "TOOLGATE_AUDIT_KEY_ID": "a b"}, "", []string{"{}", logPath}, "TOOLGATE_AUDIT_KEY_ID: key id"},
		{"bad previous", map[string]string{"TOOLGATE_AUDIT_KEY": auditKey, "TOOLGATE_AUDIT_PREVIOUS_KEYS": "k:" + auditKey}, "", []string{"{}", logPath}, "TOOLGATE_AUDIT_PREVIOUS_KEYS: previous key \"k\" is the current key"},
		{"missing secret file", map[string]string{"TOOLGATE_AUDIT_KEY_FILE": filepath.Join(dir, "nope")}, "", []string{"{}", logPath}, "TOOLGATE_AUDIT_KEY_FILE"},
		{"not JSON", env, "", []string{"{", logPath}, "the arguments are not one JSON value"},
		{"an array", env, "", []string{"[1]", logPath}, "the arguments must be a JSON object"},
		{"a string", env, "", []string{`"x"`, logPath}, "the arguments must be a JSON object"},
		{"missing file", env, "", []string{"@" + filepath.Join(dir, "nope.json"), logPath}, "nope.json"},
		{"too big file", env, "", []string{"@" + big, logPath}, "larger than"},
		{"too big stdin", env, `{"a":"` + strings.Repeat("x", maxArgsBytes) + `"}`, []string{"-", logPath}, "larger than"},
		{"missing log", env, "", []string{"{}", filepath.Join(dir, "none.jsonl")}, "no such file"},
	} {
		code, out, errb := auditArgsRun(tc.env, tc.stdin, tc.args...)
		if code != 2 || out != "" || !strings.Contains(errb, tc.want) {
			t.Errorf("%s: exit %d, %q, %q, want %q", tc.name, code, out, errb, tc.want)
		}
	}

	// An empty log has nothing to match; null is a call without arguments.
	for _, args := range []string{"{}", "null"} {
		if code, _, errb := auditArgsRun(env, "", args, logPath); code != 1 || !strings.Contains(errb, "0 of 0 argument digests matched") {
			t.Errorf("%s on an empty log: exit %d, %s", args, code, errb)
		}
	}
	// Under the old name, messages say toolgate.
	var errb bytes.Buffer
	if code := Toolgate(context.Background(), []string{"audit", "args", "{}"}, func(string) string { return "" }, nil, io.Discard, &errb); code != 2 ||
		!strings.Contains(errb.String(), "usage: toolgate audit args") {
		t.Fatalf("toolgate: exit %d, %s", code, errb.String())
	}
}

// A call sent without arguments, or with null, is digested as {}, and the
// command finds it from either spelling.
func TestAuditArgsEmptyArguments(t *testing.T) {
	s := newSetup(t)
	r := s.start(t)
	for _, params := range []map[string]any{{"name": "fake.echo"}, {"name": "fake.echo", "arguments": nil}, {"name": "fake.echo", "arguments": map[string]any{}}} {
		mcpCall(t, r.gw, agentKey, "tools/call", params)
	}
	r.stop(t)
	want := previewCount(t, s.env["TOOLGATE_AUDIT_LOG"], "{}")[""]
	if want == 0 {
		t.Fatal("no records of the calls")
	}
	for _, args := range []string{"{}", "null", " { } "} {
		if code, out, errb := auditArgsRun(s.env, "", "-count", args, s.env["TOOLGATE_AUDIT_LOG"]); code != 0 || strings.TrimSpace(out) != itoa(want) {
			t.Errorf("%q: exit %d, %q, %s", args, code, out, errb)
		}
	}
}
