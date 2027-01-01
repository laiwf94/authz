package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
)

// maxWatchWait is the longest long poll the server accepts (api.MaxWatchWait).
const maxWatchWait = 30 * time.Second

// maxTokenBytes bounds a token file. A token is about 35 characters.
const maxTokenBytes = 4096

// writeOps are the operations of one relationship update.
var writeOps = map[string]bool{"touch": true, "create": true, "delete": true}

// writeMixed is "write": one atomic write whose lines may each name their
// own operation, so a file of changes applies as one revision.
func (c *client) writeMixed(ctx context.Context, args []string) int {
	op := "touch"
	fs, code, ok := c.subFlags("write", "write [-op touch|create|delete] <relationship...|->", args, func(fs *flag.FlagSet) {
		fs.StringVar(&op, "op", "touch", "the operation for relationships that do not name one: touch, create or delete")
	})
	if !ok {
		return code
	}
	if !writeOps[op] {
		return c.usageErr("-op %q must be touch, create or delete", op)
	}
	if fs.NArg() == 0 {
		return c.usageErr("usage: write [-op touch|create|delete] <relationship...|->")
	}
	var ups []update
	if fs.NArg() == 1 && fs.Arg(0) == "-" {
		sc := bufio.NewScanner(c.stdin)
		sc.Buffer(make([]byte, 4096), 64<<10)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
				continue
			}
			lineOp, rel := op, line
			if first, rest, ok := strings.Cut(line, " "); ok && writeOps[first] {
				lineOp, rel = first, strings.TrimSpace(rest)
			}
			ups = append(ups, update{src: fmt.Sprintf("stdin:%d", n), Op: lineOp, Relationship: rel})
		}
		if err := sc.Err(); err != nil {
			return c.fail(fmt.Errorf("reading stdin: %w", err))
		}
	} else {
		for i, a := range fs.Args() {
			ups = append(ups, update{src: fmt.Sprintf("argument %d", i+1), Op: op, Relationship: a})
		}
	}
	return c.send(ctx, op, ups)
}

// update is one relationship update of a write; src says where it came
// from for error messages.
type update struct {
	src          string
	Op           string `json:"op"`
	Relationship string `json:"relationship"`
}

// send validates ups locally, reporting every bad one, and writes them as
// one atomic write.
func (c *client) send(ctx context.Context, op string, ups []update) int {
	if len(ups) == 0 {
		return c.usageErr("no relationships to %s", op)
	}
	if len(ups) > store.MaxUpdatesPerWrite {
		// One write is atomic; splitting it would silently give that up.
		return c.usageErr("%d relationships is more than the %d one atomic write can hold", len(ups), store.MaxUpdatesPerWrite)
	}
	bad := 0
	for _, u := range ups {
		if _, err := store.ParseRelationship(u.Relationship); err != nil {
			fmt.Fprintf(c.stderr, "authz ctl: %s: %s\n", u.src, strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "))
			bad++
		}
	}
	if bad > 0 {
		return Usage
	}
	var out struct {
		WrittenAt string `json:"written_at"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/relationships/write", map[string]any{"updates": ups}, &out); err != nil {
		return c.fail(err)
	}
	return c.written(out.WrittenAt)
}

// written prints a write's token and keeps it in the token file.
func (c *client) written(tok string) int {
	fmt.Fprintln(c.stdout, tok)
	if c.tokenFile != "" {
		if err := writeTokenFile(c.tokenFile, tok); err != nil {
			// The write has committed; only remembering it failed.
			fmt.Fprintf(c.stderr, "authz ctl: the write committed, but its token could not be kept: %v\n", err)
			return Failed
		}
	}
	return OK
}

func (c *client) subjects(ctx context.Context, args []string) int {
	var cs consistency
	limit := 0
	fs, code, ok := c.subFlags("subjects", "subjects [-token t [-exact] | -full] [-limit n] <resource> <permission> <type[#relation]>", args, func(fs *flag.FlagSet) {
		cs.register(fs)
		fs.IntVar(&limit, "limit", 0, "subjects per page (0 uses the server's default)")
	})
	if !ok {
		return code
	}
	if fs.NArg() != 3 {
		return c.usageErr("usage: subjects [flags] <resource> <permission> <type[#relation]>")
	}
	cons, err := cs.body(c.tokenFile)
	if err != nil {
		return c.usageErr("%v", err)
	}
	st, rel, _ := strings.Cut(fs.Arg(2), "#")
	if st == "" {
		return c.usageErr("subject type %q is empty", fs.Arg(2))
	}
	cursor := ""
	for {
		var out struct {
			Subjects []struct {
				Subject     string   `json:"subject"`
				Excluded    []string `json:"excluded"`
				Conditional bool     `json:"conditional"`
				Missing     []string `json:"missing"`
			} `json:"subjects"`
			Cursor     string `json:"cursor"`
			LookedUpAt string `json:"looked_up_at"`
		}
		body := map[string]any{"resource": fs.Arg(0), "permission": fs.Arg(1), "subject_type": st, "subject_relation": rel,
			"consistency": cons, "cursor": cursor, "limit": limit}
		if err := c.call(ctx, http.MethodPost, "/v1/lookup/subjects", body, &out); err != nil {
			return c.fail(err)
		}
		for _, s := range out.Subjects {
			line := s.Subject
			if len(s.Excluded) > 0 {
				line += " except " + strings.Join(s.Excluded, ",")
			}
			if s.Conditional {
				line += " if " + strings.Join(s.Missing, ",")
			}
			fmt.Fprintln(c.stdout, line)
		}
		if out.Cursor == "" {
			return OK
		}
		cursor, cons = out.Cursor, map[string]string{"mode": "at_exact_snapshot", "token": out.LookedUpAt}
	}
}

// node is one node of an expand tree as the server sends it.
type node struct {
	Kind     string        `json:"kind"`
	Object   string        `json:"object"`
	Relation string        `json:"relation,omitempty"`
	Expr     string        `json:"expr,omitempty"`
	Subject  string        `json:"subject,omitempty"`
	Caveat   *store.Caveat `json:"caveat,omitempty"`
	Memo     bool          `json:"memo,omitempty"`
	Cut      bool          `json:"cut,omitempty"`
	Omitted  int           `json:"omitted,omitempty"`
	Children []*node       `json:"children,omitempty"`
}

func (c *client) expand(ctx context.Context, args []string) int {
	var cs consistency
	var recursive, asJSON bool
	maxNodes := 0
	fs, code, ok := c.subFlags("expand", "expand [-token t [-exact] | -full] [-recursive] [-max-nodes n] [-json] <resource> <permission>", args, func(fs *flag.FlagSet) {
		cs.register(fs)
		fs.BoolVar(&recursive, "recursive", false, "expand usersets and arrows down to subjects instead of stopping at them")
		fs.IntVar(&maxNodes, "max-nodes", 0, "the most nodes in the tree (0 uses the server's default)")
		fs.BoolVar(&asJSON, "json", false, "print the server's answer as JSON")
	})
	if !ok {
		return code
	}
	if fs.NArg() != 2 {
		return c.usageErr("usage: expand [flags] <resource> <permission>")
	}
	if maxNodes < 0 {
		return c.usageErr("-max-nodes must not be negative")
	}
	cons, err := cs.body(c.tokenFile)
	if err != nil {
		return c.usageErr("%v", err)
	}
	var out struct {
		Tree       *node  `json:"tree"`
		Nodes      int    `json:"nodes"`
		Truncated  bool   `json:"truncated"`
		ExpandedAt string `json:"expanded_at"`
	}
	body := map[string]any{"resource": fs.Arg(0), "permission": fs.Arg(1), "recursive": recursive, "max_nodes": maxNodes, "consistency": cons}
	if err := c.call(ctx, http.MethodPost, "/v1/expand", body, &out); err != nil {
		return c.fail(err)
	}
	if asJSON {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintf(c.stdout, "%s\n", b)
		return OK
	}
	if out.Tree != nil {
		printNode(c, out.Tree, 0)
	}
	if out.Truncated {
		fmt.Fprintf(c.stderr, "authz ctl: the tree stops at %d nodes; raise -max-nodes to see the rest\n", out.Nodes)
	}
	return OK
}

// printNode prints n and its children, two spaces deeper per level.
func printNode(c *client, n *node, depth int) {
	ind := strings.Repeat("  ", depth)
	var line string
	switch n.Kind {
	case "relation", "permission":
		line = n.Object + "#" + n.Relation
	case "self":
		line = n.Object + "#" + n.Relation + " (self)"
	case "subject":
		line = n.Subject
	default: // union, intersection, exclusion, arrow
		line = n.Kind + " " + n.Expr
	}
	if n.Caveat != nil {
		line += " " + caveatString(n.Caveat)
	}
	if n.Memo {
		line += " (shown above)"
	}
	if n.Cut {
		line += " (cycle)"
	}
	fmt.Fprintln(c.stdout, ind+line)
	for _, ch := range n.Children {
		printNode(c, ch, depth+1)
	}
	if n.Omitted > 0 {
		fmt.Fprintf(c.stdout, "%s  ... %d more\n", ind, n.Omitted)
	}
}

// caveatString is [name] or [name {"k":v}], the context keys sorted.
func caveatString(cv *store.Caveat) string {
	if len(cv.Context) == 0 {
		return "[" + cv.Name + "]"
	}
	keys := make([]string, 0, len(cv.Context))
	for k := range cv.Context {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		v, _ := json.Marshal(cv.Context[k])
		kb, _ := json.Marshal(k)
		parts[i] = string(kb) + ":" + string(v)
	}
	return "[" + cv.Name + " {" + strings.Join(parts, ",") + "}]"
}

func (c *client) watch(ctx context.Context, args []string) int {
	var after string
	var once bool
	wait := maxWatchWait
	count := 0
	fs, code, ok := c.subFlags("watch", "watch [-after t] [-wait 30s] [-count n] [-once]", args, func(fs *flag.FlagSet) {
		fs.StringVar(&after, "after", "", "print changes after this `token` (default: from now on)")
		fs.DurationVar(&wait, "wait", maxWatchWait, "how long each poll waits for a change, at most 30s")
		fs.IntVar(&count, "count", 0, "stop after this many changes (0: run until interrupted)")
		fs.BoolVar(&once, "once", false, "poll once and stop, printing the changes already committed")
	})
	if !ok {
		return code
	}
	if fs.NArg() != 0 {
		return c.usageErr("usage: watch [flags]")
	}
	if wait < 0 || wait > maxWatchWait || wait%time.Second != 0 {
		return c.usageErr("-wait must be whole seconds between 0s and %s", maxWatchWait)
	}
	if count < 0 {
		return c.usageErr("-count must not be negative")
	}
	if once {
		wait = 0
	}
	// A long poll takes up to wait on the server, plus the usual limit.
	hc := &http.Client{Timeout: c.timeout + wait}
	type change struct {
		Revision     string        `json:"revision"`
		Op           string        `json:"op"`
		Relationship string        `json:"relationship"`
		ExpiresAt    time.Time     `json:"expires_at"`
		Caveat       *store.Caveat `json:"caveat"`
	}
	var out struct {
		Changes []change `json:"changes"`
		Next    string   `json:"next"`
	}
	next, seen := after, 0
	done := func(code int) int {
		if next != "" {
			fmt.Fprintf(c.stderr, "authz ctl: resume with -after %s\n", next)
		}
		return code
	}
	if next == "" {
		if err := c.callWith(ctx, hc, http.MethodPost, "/v1/watch", map[string]any{}, &out); err != nil {
			if ctx.Err() != nil {
				return OK // interrupted before there was anything to resume from
			}
			return c.fail(err)
		}
		next = out.Next
		if once {
			return done(OK)
		}
	}
	for {
		out.Changes, out.Next = nil, ""
		err := c.callWith(ctx, hc, http.MethodPost, "/v1/watch", map[string]any{"after": next, "wait_seconds": int(wait / time.Second)}, &out)
		if err != nil {
			if ctx.Err() != nil {
				return done(OK) // interrupted: a clean stop
			}
			fmt.Fprintln(c.stderr, "authz ctl:", err)
			return done(Failed)
		}
		for _, ch := range out.Changes {
			line := ch.Op + " " + ch.Relationship
			if ch.Caveat != nil {
				line += " " + caveatString(ch.Caveat)
			}
			if !ch.ExpiresAt.IsZero() {
				line += " expires " + ch.ExpiresAt.UTC().Format(time.RFC3339Nano)
			}
			fmt.Fprintln(c.stdout, line)
			next = ch.Revision
			if seen++; count > 0 && seen == count {
				return done(OK)
			}
		}
		if out.Next != "" {
			next = out.Next
		}
		// With -once, keep polling only while pages come back with changes.
		if once && len(out.Changes) == 0 {
			return done(OK)
		}
		if ctx.Err() != nil {
			return done(OK)
		}
	}
}

func (c *client) token(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usageErr("token needs head, save, show or clear")
	}
	needFile := func() bool {
		if c.tokenFile == "" {
			fmt.Fprint(c.stderr, "authz ctl: no token file; set -token-file or AUTHZ_TOKEN_FILE\n")
			return false
		}
		return true
	}
	switch args[0] {
	case "head":
		if len(args) != 1 {
			return c.usageErr("usage: token head")
		}
		t, err := c.head(ctx)
		if err != nil {
			return c.fail(err)
		}
		fmt.Fprintln(c.stdout, t)
		return OK
	case "save":
		if len(args) > 2 {
			return c.usageErr("usage: token save [token]")
		}
		if !needFile() {
			return Usage
		}
		var t string
		if len(args) == 2 {
			t = args[1]
			if err := checkToken(t); err != nil {
				return c.usageErr("%v", err)
			}
		} else {
			var err error
			if t, err = c.head(ctx); err != nil {
				return c.fail(err)
			}
		}
		if err := writeTokenFile(c.tokenFile, t); err != nil {
			return c.fail(err)
		}
		fmt.Fprintln(c.stdout, t)
		return OK
	case "show":
		if len(args) != 1 {
			return c.usageErr("usage: token show")
		}
		if !needFile() {
			return Usage
		}
		t, err := readTokenFile(c.tokenFile)
		if err != nil {
			return c.fail(err)
		}
		if t == "" {
			fmt.Fprintf(c.stderr, "authz ctl: %s holds no token yet\n", c.tokenFile)
			return Failed
		}
		fmt.Fprintln(c.stdout, t)
		return OK
	case "clear":
		if len(args) != 1 {
			return c.usageErr("usage: token clear")
		}
		if !needFile() {
			return Usage
		}
		if err := os.Remove(c.tokenFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return c.fail(err)
		}
		return OK
	default:
		return c.usageErr("unknown token command %q; use head, save, show or clear", args[0])
	}
}

// head asks the server for a token naming its newest revision: a watch
// with no starting token answers with one at once.
func (c *client) head(ctx context.Context) (string, error) {
	var out struct {
		Next string `json:"next"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/watch", map[string]any{}, &out); err != nil {
		return "", err
	}
	if out.Next == "" {
		return "", errors.New("the server answered with no token")
	}
	return out.Next, nil
}

// checkToken refuses what cannot be a token, so a typo fails here rather
// than as every later read's error.
func checkToken(t string) error {
	if t == "" || len(t) > maxTokenBytes || strings.ContainsAny(t, " \t\r\n") {
		return fmt.Errorf("%q is not a consistency token", t)
	}
	return nil
}

// readTokenFile returns the token kept in path, or "" when there is no
// such file yet.
func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", nil
	}
	if err := checkToken(t); err != nil {
		return "", fmt.Errorf("token file %s: %w", path, err)
	}
	return t, nil
}

// writeTokenFile replaces path with tok by renaming a new file over it, so
// a reader never sees half a token and concurrent writers leave one whole
// token behind.
func writeTokenFile(path, tok string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".authz-token-*")
	if err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	tmp := f.Name()
	_, werr := f.WriteString(tok + "\n")
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
		return fmt.Errorf("token file: %w", werr)
	}
	return nil
}
