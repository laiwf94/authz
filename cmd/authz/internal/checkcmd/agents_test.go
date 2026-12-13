package checkcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const agentsDoc = `{
  "agents": [{"id": "alice-bot", "owner": "alice", "token_sha256": "` + hash64 + `"}],
  "upstreams": [
    {"name": "files", "url": "http://127.0.0.1:19100/mcp", "credential_env": "FILES_TOKEN"},
    {"name": "build", "command": "/usr/bin/build-mcp", "env_allow": ["BUILD_HOME"]}
  ]
}`

const hash64 = "0c1e625940600a1a7d95cc5eb7384b9eb7b31dddb25353de0a3a0606093bc385"

const policyDoc = `{"version": 1, "rules": [
  {"id": "files", "effect": "allow", "agents": ["*"], "upstreams": ["files"], "tools": ["read_file"]},
  {"id": "old", "effect": "allow", "agents": ["*"], "upstreams": ["wiki", "files"], "tools": ["*"]},
  {"id": "all", "effect": "deny", "agents": ["*"], "upstreams": ["*"], "tools": ["delete_*"]}
]}`

func TestAgentsConfig(t *testing.T) {
	agents := write(t, "agents.json", agentsDoc)
	withToken := map[string]string{"FILES_TOKEN": "s3cret"}

	code, out, _ := run(t, withToken, "", "-agents", agents)
	if code != OK || out != agents+": agents config is valid: 1 agent, 0 admins, 2 upstreams (build, files)\n" {
		t.Fatalf("valid: code %d, out %q", code, out)
	}
	// Read from standard input too.
	code, out, _ = run(t, withToken, agentsDoc, "-agents", "-")
	if code != OK || !strings.HasPrefix(out, "-: agents config is valid") {
		t.Fatalf("stdin: code %d, out %q", code, out)
	}

	// The check resolves what serve would: an unset credential is a problem.
	code, out, _ = run(t, nil, "", "-agents", agents)
	if code != Problems || out != agents+`: error: upstream "files": environment variable FILES_TOKEN is empty`+"\n1 problem\n" {
		t.Fatalf("unset credential: code %d, out %q", code, out)
	}

	for doc, want := range map[string]string{
		`{"agents": [`:                                            "unexpected EOF",
		`{"agents": [], "upstreams": []}`:                         "at least one upstream is required",
		`{"upstreams": [{"name": "x"}], "z": 1}`:                  `unknown field "z"`,
		`{"upstreams": [{"name": "Bad", "url": "http://h/mcp"}]}`: "name must be 1 to 32",
		`{"upstreams": [{"name": "a", "url": "http://h/mcp"}, {"name": "a", "url": "http://h/mcp"}]}`: `upstream "a" is configured twice`,
		`{"upstreams": [{"name": "a", "url": "http://h/mcp", "timeout_ms": 50}]}`:                     "timeout_ms must be from 100 to 120000",
	} {
		p := write(t, "bad.json", doc)
		code, out, _ := run(t, withToken, "", "-agents", p)
		if code != Problems || !strings.Contains(out, p+": error: ") || !strings.Contains(out, want) || strings.Contains(out, "config: ") {
			t.Errorf("%s: code %d, out %q, want %q", doc, code, out, want)
		}
	}
	code, out, _ = run(t, nil, "", "-agents", filepath.Join(t.TempDir(), "missing.json"))
	if code != Problems || !strings.Contains(out, "no such file") {
		t.Fatalf("missing file: code %d, out %q", code, out)
	}
	big := write(t, "big.json", `{"agents": [`+strings.Repeat(" ", 1<<20)+`]}`)
	code, out, _ = run(t, nil, "", "-agents", big)
	if code != Problems || !strings.Contains(out, "larger than") {
		t.Fatalf("big file: code %d, out %q", code, out)
	}
}

func TestToolPolicy(t *testing.T) {
	agents := write(t, "agents.json", agentsDoc)
	pol := write(t, "policy.json", policyDoc)
	env := map[string]string{"FILES_TOKEN": "s3cret"}

	code, out, _ := run(t, env, "", "-policy", pol)
	if code != OK || out != pol+": policy is valid: 3 rules\n" {
		t.Fatalf("policy alone: code %d, out %q", code, out)
	}
	// Beside the agents config, a rule for an upstream it lacks is a
	// warning, not a problem; "*" is not one.
	code, out, _ = run(t, env, "", "-agents", agents, "-policy", pol)
	want := agents + ": agents config is valid: 1 agent, 0 admins, 2 upstreams (build, files)\n" +
		pol + ": policy is valid: 3 rules\n" +
		pol + `: warning: rules name upstream "wiki", which the agents config does not configure; they never apply` + "\n"
	if code != OK || out != want {
		t.Fatalf("with agents: code %d, out:\n%s\nwant:\n%s", code, out, want)
	}
	// An invalid agents config leaves the policy checked on its own.
	code, out, _ = run(t, nil, "", "-agents", agents, "-policy", pol)
	if code != Problems || strings.Contains(out, "warning") || !strings.Contains(out, pol+": policy is valid") {
		t.Fatalf("invalid agents: code %d, out %q", code, out)
	}

	bad := write(t, "bad.json", `{"version": 2, "rules": []}`)
	code, out, _ = run(t, nil, "", "-policy", bad)
	if code != Problems || out != bad+": error: version must be 1\n1 problem\n" {
		t.Fatalf("bad policy: code %d, out %q", code, out)
	}
	code, out, _ = run(t, nil, `{"version": 1, "rules": []}`, "-policy", "-")
	if code != OK || out != "-: policy is valid: 0 rules\n" {
		t.Fatalf("stdin: code %d, out %q", code, out)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(t, nil, "", "-policy", filepath.Join(dir, "d"))
	if code != Problems || !strings.Contains(out, "is a directory") {
		t.Fatalf("directory: code %d, out %q", code, out)
	}
}
