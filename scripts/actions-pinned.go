//go:build ignore

// actions-pinned checks that every action a workflow uses is pinned to a
// full commit SHA, with the release it was taken from in a comment:
//
//	uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
//
// A tag or branch can be moved to other code after review; a commit cannot.
// Local actions (./path) are allowed, and docker:// actions only by
// sha256 digest. ci.yml runs it on every change (#102).
//
//	go run scripts/actions-pinned.go [DIR]
//
// DIR defaults to .github/workflows. Exit status: 0 when every use is
// pinned, 1 when one is not (each is listed), 2 when DIR cannot be read.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	usesLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(.*)$`)
	pinned   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+\S*$`)
	docker   = regexp.MustCompile(`^docker://[^@\s]+@sha256:[0-9a-f]{64}(?:\s+#.*)?$`)
	local    = regexp.MustCompile(`^\./\S*(?:\s+#.*)?$`)
)

func main() {
	dir := ".github/workflows"
	if len(os.Args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: go run scripts/actions-pinned.go [DIR]")
		os.Exit(2)
	}
	if len(os.Args) == 2 {
		dir = os.Args[1]
	}
	var files []string
	for _, pat := range []string{"*.yml", "*.yaml"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		files = append(files, m...)
	}
	sort.Strings(files)
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "actions-pinned: no workflows in %s\n", dir)
		os.Exit(2)
	}
	uses, bad := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for i, line := range strings.Split(string(b), "\n") {
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			uses++
			v := strings.Trim(strings.TrimSpace(m[1]), `"'`)
			if pinned.MatchString(v) || docker.MatchString(v) || local.MatchString(v) {
				continue
			}
			bad++
			fmt.Printf("%s:%d: not pinned to a commit SHA with its release in a comment: %s\n", f, i+1, v)
		}
	}
	if bad > 0 {
		fmt.Printf("actions-pinned: %d of %d uses are not pinned\n", bad, uses)
		os.Exit(1)
	}
	fmt.Printf("actions-pinned: all %d uses in %d workflows are pinned\n", uses, len(files))
}
