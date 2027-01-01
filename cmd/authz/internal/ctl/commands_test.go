package ctl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
)

// ctlEnv is ctl with extra environment variables on top of the server's
// address and key; an empty value unsets one.
func ctlEnv(t *testing.T, addr string, extra map[string]string, stdin string, args ...string) result {
	t.Helper()
	e := map[string]string{"AUTHZ_URL": addr, "AUTHZ_API_KEY": apiKey}
	for k, v := range extra {
		e[k] = v
	}
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, func(k string) string { return e[k] }, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

func writeSchema(t *testing.T, addr string) {
	t.Helper()
	must(t, ctl(t, addr, docsSchema, "schema", "write", "-"), OK)
}

// "write" applies lines that each name their operation as one revision.
func TestWriteMixedOperations(t *testing.T) {
	hs, rec := newServer(t)
	writeSchema(t, hs.URL)
	must(t, ctl(t, hs.URL, "", "write", "doc:a#owner@user:olga", "doc:b#owner@user:olga"), OK)
	stdin := "# a change set\n" +
		"delete doc:a#owner@user:olga\n" +
		"create doc:c#owner@user:olga\n" +
		"doc:c#viewer@user:bob\n" +
		"\n// done\n"
	must(t, ctl(t, hs.URL, stdin, "write", "-"), OK)
	if !strings.Contains(rec.seen(), `{"updates":[{"op":"delete","relationship":"doc:a#owner@user:olga"},{"op":"create","relationship":"doc:c#owner@user:olga"},{"op":"touch","relationship":"doc:c#viewer@user:bob"}]}`) {
		t.Fatalf("write body:\n%s", rec.seen())
	}
	if got := must(t, ctl(t, hs.URL, "", "read", "-full", "doc"), OK); got != "doc:b#owner@user:olga\ndoc:c#owner@user:olga\ndoc:c#viewer@user:bob" {
		t.Fatalf("read after the change set:\n%s", got)
	}
	// -op is the default for lines that name none; the write is atomic, so
	// the create that conflicts leaves the delete before it undone.
	r := ctl(t, hs.URL, "doc:b#owner@user:olga\ncreate doc:c#owner@user:olga\n", "write", "-op", "delete", "-")
	if r.code != Failed || !strings.Contains(r.errout, "already_exists") {
		t.Fatalf("conflicting write: %+v", r)
	}
	if got := must(t, ctl(t, hs.URL, "", "read", "-full", "doc:b"), OK); got != "doc:b#owner@user:olga" {
		t.Fatalf("the failed write applied in part: %q", got)
	}
	must(t, ctl(t, hs.URL, "", "write", "-op", "delete", "doc:b#owner@user:olga"), OK)
	if got := must(t, ctl(t, hs.URL, "", "read", "-full", "doc:b"), OK); got != "" {
		t.Fatalf("after -op delete: %q", got)
	}
}

// With a token file every write keeps its token and every read without a
// consistency flag reads at least as fresh as it.
func TestTokenFile(t *testing.T) {
	hs, rec := newServer(t)
	file := filepath.Join(t.TempDir(), "token")
	env := map[string]string{"AUTHZ_TOKEN_FILE": file}

	// No file yet: reads go out with the server's default consistency.
	if r := ctlEnv(t, hs.URL, env, "", "token", "show"); r.code != Failed || !strings.Contains(r.errout, "holds no token yet") {
		t.Fatalf("show before any write: %+v", r)
	}
	tok := must(t, ctlEnv(t, hs.URL, env, docsSchema, "schema", "write", "-"), OK)
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "show"), OK); got != tok {
		t.Fatalf("token file after schema write = %q, want %q", got, tok)
	}
	fi, err := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode: %v %v", fi, err)
	}
	tok = must(t, ctlEnv(t, hs.URL, env, "", "write", "doc:plan#viewer@user:alice"), OK)
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "show"), OK); got != tok {
		t.Fatalf("token file after write = %q, want %q", got, tok)
	}
	if r := must(t, ctlEnv(t, hs.URL, env, "", "check", "doc:plan", "view", "user:alice"), OK); r != "allowed" {
		t.Fatalf("check = %q", r)
	}
	for _, args := range [][]string{
		{"read", "doc"}, {"lookup", "doc", "view", "user:alice"}, {"subjects", "doc:plan", "view", "user"}, {"expand", "doc:plan", "view"},
	} {
		must(t, ctlEnv(t, hs.URL, env, "", args...), OK)
	}
	if n := strings.Count(rec.seen(), `"consistency":{"mode":"at_least_as_fresh","token":"`+tok+`"}`); n != 5 {
		t.Fatalf("reads at the token file's token: %d, want 5\n%s", n, rec.seen())
	}
	// A flag still wins over the file.
	must(t, ctlEnv(t, hs.URL, env, "", "check", "-full", "doc:plan", "view", "user:alice"), OK)
	if !strings.Contains(rec.seen(), `"consistency":{"mode":"fully_consistent"}`) {
		t.Fatal("-full did not win over the token file")
	}
	// -token-file wins over AUTHZ_TOKEN_FILE.
	other := filepath.Join(t.TempDir(), "other")
	must(t, ctlEnv(t, hs.URL, env, "", "-token-file", other, "write", "doc:x#owner@user:olga"), OK)
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "show"), OK); got != tok {
		t.Fatalf("-token-file wrote AUTHZ_TOKEN_FILE: %q", got)
	}

	head := must(t, ctl(t, hs.URL, "", "token", "head"), OK)
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "save"), OK); got != head {
		t.Fatalf("token save = %q, want the head %q", got, head)
	}
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "save", tok), OK); got != tok {
		t.Fatalf("token save t = %q", got)
	}
	if got := must(t, ctlEnv(t, hs.URL, env, "", "token", "show"), OK); got != tok {
		t.Fatalf("after token save t: %q", got)
	}
	// show and clear touch only the file: no key needed.
	noKey := map[string]string{"AUTHZ_TOKEN_FILE": file, "AUTHZ_API_KEY": ""}
	if got := must(t, ctlEnv(t, hs.URL, noKey, "", "token", "show"), OK); got != tok {
		t.Fatalf("show without a key: %q", got)
	}
	must(t, ctlEnv(t, hs.URL, noKey, "", "token", "clear"), OK)
	must(t, ctlEnv(t, hs.URL, noKey, "", "token", "clear"), OK) // already gone
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("token clear left the file: %v", err)
	}

	// A token file that cannot be a token is refused before any request.
	os.WriteFile(file, []byte("two words\n"), 0o600)
	if r := ctlEnv(t, hs.URL, env, "", "check", "doc:plan", "view", "user:alice"); r.code != Usage || !strings.Contains(r.errout, "is not a consistency token") {
		t.Fatalf("bad token file: %+v", r)
	}
	// A forged token is the server's to refuse.
	os.WriteFile(file, []byte("AAAAforged\n"), 0o600)
	if r := ctlEnv(t, hs.URL, env, "", "check", "doc:plan", "view", "user:alice"); r.code != Failed || !strings.Contains(r.errout, "invalid_argument") {
		t.Fatalf("forged token: %+v", r)
	}
}

// AUTHZ_API_KEY_FILE holds the key as a mounted secret does.
func TestAPIKeyFile(t *testing.T) {
	hs, _ := newServer(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	os.WriteFile(keyFile, []byte(apiKey+"\n"), 0o600)
	env := map[string]string{"AUTHZ_API_KEY": "", "AUTHZ_API_KEY_FILE": keyFile}
	must(t, ctlEnv(t, hs.URL, env, docsSchema, "schema", "write", "-"), OK)

	open := filepath.Join(dir, "open")
	os.WriteFile(open, []byte(apiKey), 0o644)
	os.Chmod(open, 0o644)
	if r := ctlEnv(t, hs.URL, map[string]string{"AUTHZ_API_KEY": "", "AUTHZ_API_KEY_FILE": open}, "", "schema", "read"); r.code != Usage ||
		!strings.Contains(r.errout, "lets every user read the secret") {
		t.Fatalf("world-readable key file: %+v", r)
	}
	if r := ctlEnv(t, hs.URL, map[string]string{"AUTHZ_API_KEY_FILE": keyFile}, "", "schema", "read"); r.code != Usage ||
		!strings.Contains(r.errout, "set by both AUTHZ_API_KEY and AUTHZ_API_KEY_FILE") {
		t.Fatalf("both set: %+v", r)
	}
	if r := ctlEnv(t, hs.URL, map[string]string{"AUTHZ_API_KEY": "", "AUTHZ_API_KEY_FILE": filepath.Join(dir, "missing")}, "", "schema", "read"); r.code != Usage ||
		!strings.Contains(r.errout, "AUTHZ_API_KEY_FILE") {
		t.Fatalf("missing key file: %+v", r)
	}
}

func TestExpandAndSubjects(t *testing.T) {
	hs, _ := newServer(t)
	writeSchema(t, hs.URL)
	tok := must(t, ctl(t, hs.URL, "", "write", "group:eng#member@user:alice", "doc:plan#viewer@group:eng#member",
		"doc:plan#viewer@user:bob", "doc:plan#owner@user:olga"), OK)

	got := must(t, ctl(t, hs.URL, "", "expand", "-token", tok, "doc:plan", "view"), OK)
	want := `doc:plan#view
  union viewer + owner
    doc:plan#viewer
      group:eng#member
      user:bob
    doc:plan#owner
      user:olga`
	if got != want {
		t.Fatalf("expand:\n%s\nwant\n%s", got, want)
	}
	got = must(t, ctl(t, hs.URL, "", "expand", "-full", "-recursive", "doc:plan", "viewer"), OK)
	want = `doc:plan#viewer
  group:eng#member
    user:alice
  user:bob`
	if got != want {
		t.Fatalf("recursive expand:\n%s\nwant\n%s", got, want)
	}
	r := ctl(t, hs.URL, "", "expand", "-full", "-max-nodes", "2", "doc:plan", "view")
	if r.code != OK || !strings.Contains(r.out, "... 2 more") || !strings.Contains(r.errout, "the tree stops at 2 nodes") {
		t.Fatalf("limited expand: %+v", r)
	}
	if got := must(t, ctl(t, hs.URL, "", "expand", "-full", "-json", "doc:plan", "owner"), OK); !strings.Contains(got, `"subject": "user:olga"`) ||
		!strings.Contains(got, `"expanded_at": "`) {
		t.Fatalf("expand -json:\n%s", got)
	}
	if r := ctl(t, hs.URL, "", "expand", "-full", "doc:plan", "nope"); r.code != Failed || !strings.Contains(r.errout, "invalid_argument") {
		t.Fatalf("unknown permission: %+v", r)
	}

	if got := must(t, ctl(t, hs.URL, "", "subjects", "-full", "-limit", "1", "doc:plan", "view", "user"), OK); got != "user:alice\nuser:bob\nuser:olga" {
		t.Fatalf("subjects:\n%s", got)
	}
	if got := must(t, ctl(t, hs.URL, "", "subjects", "-full", "doc:plan", "viewer", "group#member"), OK); got != "group:eng#member" {
		t.Fatalf("subjects of a userset type: %q", got)
	}
}

// watch prints changes as they commit and says where to resume.
func TestWatch(t *testing.T) {
	hs, rec := newServer(t)
	writeSchema(t, hs.URL)
	start := must(t, ctl(t, hs.URL, "", "token", "head"), OK)

	var wg sync.WaitGroup
	var live result
	wg.Add(1)
	go func() {
		defer wg.Done()
		live = ctl(t, hs.URL, "", "watch", "-wait", "5s", "-count", "3")
	}()
	// The watch starts from the head when it begins; wait for it to be
	// polling before writing, by writing until it has seen three changes.
	deadline := time.Now().Add(10 * time.Second)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for i := 0; ; i++ {
		select {
		case <-done:
		case <-time.After(50 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("watch saw nothing")
			}
			must(t, ctl(t, hs.URL, "", "write", "doc:w#viewer@user:u"+string(rune('a'+i%26))), OK)
			continue
		}
		break
	}
	if live.code != OK || strings.Count(live.out, "\n") != 3 || !strings.HasPrefix(live.out, "touch doc:w#viewer@user:") ||
		!strings.Contains(live.errout, "resume with -after ") {
		t.Fatalf("live watch: %+v", live)
	}

	// From a token, -once prints what is already committed and stops.
	must(t, ctl(t, hs.URL, "", "write", "-op", "delete", "doc:w#viewer@user:ua"), OK)
	r := ctl(t, hs.URL, "", "watch", "-once", "-after", start)
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if r.code != OK || len(lines) < 4 || lines[0] != "touch doc:w#viewer@user:ua" || lines[len(lines)-1] != "delete doc:w#viewer@user:ua" {
		t.Fatalf("watch -once: %+v", r)
	}
	resume := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(r.errout), "authz ctl: resume with -after"))
	if r := ctl(t, hs.URL, "", "watch", "-once", "-after", resume); r.code != OK || r.out != "" {
		t.Fatalf("watch from the resume token: %+v", r)
	}
	// Without -after, -once starts at the head: nothing yet.
	if r := ctl(t, hs.URL, "", "watch", "-once"); r.code != OK || r.out != "" || !strings.Contains(r.errout, "resume with -after") {
		t.Fatalf("watch -once from now: %+v", r)
	}

	// An interrupt is a clean stop.
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb bytes.Buffer
	exit := make(chan int)
	go func() {
		exit <- Run(ctx, []string{"watch"}, func(k string) string {
			return map[string]string{"AUTHZ_URL": hs.URL, "AUTHZ_API_KEY": apiKey}[k]
		}, nil, &out, &errb)
	}()
	// Interrupt it once it is in a long poll.
	for !strings.Contains(rec.seen(), `"wait_seconds":30`) {
		if time.Now().After(deadline.Add(10 * time.Second)) {
			t.Fatal("watch never started polling")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-exit:
		if code != OK || !strings.Contains(errb.String(), "resume with -after") {
			t.Fatalf("interrupted watch: %d %q", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watch did not stop on cancel")
	}
	if r := ctl(t, hs.URL, "", "watch", "-once", "-after", "forged"); r.code != Failed || !strings.Contains(r.errout, "invalid_argument") {
		t.Fatalf("forged token: %+v", r)
	}
}

func TestNewCommandUsageErrors(t *testing.T) {
	hs, rec := newServer(t)
	for _, c := range []struct {
		stdin string
		env   map[string]string
		args  []string
		want  string
	}{
		{"", nil, []string{"write"}, "usage: write"},
		{"", nil, []string{"write", "-op", "move", "doc:a#owner@user:b"}, `-op "move" must be touch, create or delete`},
		{"touch doc:a#owner@user:b\ndelete nope\n", nil, []string{"write", "-"}, `stdin:2: relationship "nope" has no '@'`},
		{"", nil, []string{"read"}, "usage: rel read"},
		{"", nil, []string{"subjects", "doc:a", "view"}, "usage: subjects"},
		{"", nil, []string{"subjects", "doc:a", "view", "#member"}, "subject type"},
		{"", nil, []string{"expand", "doc:a"}, "usage: expand"},
		{"", nil, []string{"expand", "-max-nodes", "-1", "doc:a", "view"}, "-max-nodes must not be negative"},
		{"", nil, []string{"watch", "x"}, "usage: watch"},
		{"", nil, []string{"watch", "-wait", "31s"}, "-wait must be whole seconds"},
		{"", nil, []string{"watch", "-wait", "1500ms"}, "-wait must be whole seconds"},
		{"", nil, []string{"watch", "-count", "-1"}, "-count must not be negative"},
		{"", nil, []string{"token"}, "token needs head, save, show or clear"},
		{"", nil, []string{"token", "mint"}, `unknown token command "mint"`},
		{"", nil, []string{"token", "head", "x"}, "usage: token head"},
		{"", nil, []string{"token", "show"}, "no token file"},
		{"", nil, []string{"token", "clear"}, "no token file"},
		{"", nil, []string{"token", "save"}, "no token file"},
		{"", map[string]string{"AUTHZ_TOKEN_FILE": filepath.Join(t.TempDir(), "t")}, []string{"token", "save", "a b"}, "is not a consistency token"},
		{"", nil, []string{"token", "save", "a", "b"}, "usage: token save"},
	} {
		r := ctlEnv(t, hs.URL, c.env, c.stdin, c.args...)
		if r.code != Usage || !strings.Contains(r.errout, c.want) {
			t.Errorf("%q: exit %d stderr %q, want 2 and %q", c.args, r.code, r.errout, c.want)
		}
	}
	if s := rec.seen(); s != "" {
		t.Fatalf("usage errors must not reach the server:\n%s", s)
	}
	for _, args := range [][]string{{"write", "-h"}, {"expand", "-h"}, {"watch", "-h"}, {"subjects", "-h"}} {
		if r := ctl(t, hs.URL, "", args...); r.code != OK || !strings.Contains(r.errout, "usage: authz ctl "+args[0]) {
			t.Errorf("%q: %+v", args, r)
		}
	}
}

// The tree printer's other node kinds and caveats, which the docs schema
// does not produce.
func TestPrintNode(t *testing.T) {
	var out bytes.Buffer
	c := &client{stdout: &out}
	printNode(c, &node{Kind: "permission", Object: "doc:a", Relation: "view", Children: []*node{
		{Kind: "arrow", Object: "doc:a", Expr: "parent->view", Caveat: &store.Caveat{Name: "office_hours"}, Children: []*node{
			{Kind: "permission", Object: "folder:f", Relation: "view", Memo: true},
			{Kind: "permission", Object: "doc:a", Relation: "view", Cut: true},
		}},
		{Kind: "self", Object: "group:eng", Relation: "member"},
		{Kind: "subject", Subject: "user:bob", Caveat: &store.Caveat{Name: "ip", Context: map[string]any{"cidr": "10.0.0.0/8", "a b": 1}}},
	}, Omitted: 3}, 0)
	want := `doc:a#view
  arrow parent->view [office_hours]
    folder:f#view (shown above)
    doc:a#view (cycle)
  group:eng#member (self)
  user:bob [ip {"a b":1,"cidr":"10.0.0.0/8"}]
  ... 3 more
`
	if out.String() != want {
		t.Fatalf("tree:\n%s\nwant\n%s", out.String(), want)
	}
}

// A write that commits but whose token cannot be kept says so and fails,
// so a script does not go on to read without its write.
func TestTokenFileNotWritable(t *testing.T) {
	hs, _ := newServer(t)
	file := filepath.Join(t.TempDir(), "missing-dir", "token")
	r := ctlEnv(t, hs.URL, map[string]string{"AUTHZ_TOKEN_FILE": file}, docsSchema, "schema", "write", "-")
	if r.code != Failed || strings.TrimSpace(r.out) == "" || !strings.Contains(r.errout, "the write committed, but its token could not be kept") {
		t.Fatalf("unwritable token file: %+v", r)
	}
	if r := ctlEnv(t, hs.URL, map[string]string{"AUTHZ_TOKEN_FILE": file}, "", "token", "save"); r.code != Failed || !strings.Contains(r.errout, "token file") {
		t.Fatalf("token save to an unwritable file: %+v", r)
	}
	if r := ctl(t, "http://127.0.0.1:1", "", "token", "head"); r.code != Failed || !strings.Contains(r.errout, "connection refused") {
		t.Fatalf("token head with the server down: %+v", r)
	}
}
