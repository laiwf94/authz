package fakeserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
)

// The ops tools, offered only when Config.Ops is set, so the default tool
// list (and everything pinned or recorded against it) stays as it was:
//
//	deploy  "deploys" a service to staging or prod; it changes nothing and
//	        answers what it would have done, for rules about when an agent
//	        may deploy
//	search  finds lines containing a word in the sandbox's files, for rules
//	        about how often an agent may search and what a result may hold
const (
	MaxQueryChars    = 200
	MaxSearchMatches = 20
	MaxSearchFiles   = 1000
)

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

var opsTools = []struct {
	name, desc, schema string
	required           []string
	annotations        string
}{
	{"deploy", "Deploy a service to an environment.",
		`"service":{"type":"string","pattern":"^[a-z][a-z0-9-]{0,62}$"},"env":{"type":"string","enum":["staging","prod"]}`,
		[]string{"service", "env"}, `{"idempotentHint":true}`},
	{"search", "Find lines containing a word or phrase in the workspace's files (case-insensitive).",
		`"query":{"type":"string","minLength":1,"maxLength":200}`,
		[]string{"query"}, `{"readOnlyHint":true}`},
}

func (s *Server) deploy(args map[string]any) map[string]any {
	svc, _ := args["service"].(string)
	env, _ := args["env"].(string)
	if !serviceName.MatchString(svc) || (env != "staging" && env != "prod") {
		return toolError("service must be a lower-case name and env one of staging or prod")
	}
	r := text(fmt.Sprintf("deployed %s to %s", svc, env))
	r["structuredContent"] = map[string]any{"service": svc, "env": env, "status": "deployed"}
	return r
}

// search walks the sandbox in lexical order through the os.Root, so it
// cannot leave it, skips names starting with "." (secrets/.env is not
// searched) and files over MaxFileBytes, and returns at most
// MaxSearchMatches lines, as text ("path:line: text") and as
// structuredContent.
func (s *Server) search(args map[string]any) map[string]any {
	q, _ := args["query"].(string)
	if q == "" || len([]rune(q)) > MaxQueryChars || strings.ContainsAny(q, "\r\n") {
		return toolError("query must be one line of 1 to %d characters", MaxQueryChars)
	}
	needle := strings.ToLower(q)
	type match struct {
		Path string `json:"path"`
		Line int    `json:"line"`
		Text string `json:"text"`
	}
	matches := []match{}
	truncated, files := false, 0
	fsys := s.root.FS()
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != "." && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if files++; files > MaxSearchFiles {
			truncated = true
			return fs.SkipAll
		}
		f, err := fsys.Open(p)
		if err != nil {
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
		f.Close()
		if err != nil || len(data) > MaxFileBytes {
			return nil
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 4096), MaxFileBytes)
		for n := 1; sc.Scan(); n++ {
			if line := sc.Text(); strings.Contains(strings.ToLower(line), needle) {
				if len(matches) == MaxSearchMatches {
					truncated = true
					return fs.SkipAll
				}
				matches = append(matches, match{Path: p, Line: n, Text: line})
			}
		}
		return nil
	})
	if err != nil {
		return toolError("search failed: %v", err)
	}
	var b strings.Builder
	for _, m := range matches {
		fmt.Fprintf(&b, "%s:%d: %s\n", m.Path, m.Line, m.Text)
	}
	if len(matches) == 0 {
		b.WriteString("no matches\n")
	}
	r := text(b.String())
	// Round-trip through JSON so the structured result is plain maps and
	// slices, as a client would see it.
	raw, _ := json.Marshal(map[string]any{"matches": matches, "truncated": truncated})
	var sc map[string]any
	_ = json.Unmarshal(raw, &sc)
	r["structuredContent"] = sc
	return r
}
