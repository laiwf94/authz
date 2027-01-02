package ctl

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/laiwf94/authz/internal/authz/schematest"
)

// runTests is "authz ctl test [-v] FILE...": it runs schema test files in
// process, with no server. It exits 0 when every result of every file
// passes, 1 when any fails, and 2 when a file cannot be read or parsed
// (the files after it still run, so one run names every problem).
func runTests(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verbose := fs.Bool("v", false, "also list the results that pass")
	fs.Usage = func() { fmt.Fprint(stderr, "usage: authz ctl test [-v] <file.yaml...>\n") }
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		if err == nil {
			fs.Usage()
		}
		return Usage
	}
	code := OK
	for _, name := range fs.Args() {
		f, err := schematest.ReadFile(name)
		if err != nil {
			fmt.Fprintln(stderr, "authz ctl test:", err)
			code = Usage
			continue
		}
		rep := schematest.Run(ctx, f)
		rep.WriteText(stdout, *verbose)
		if rep.Failed > 0 && code == OK {
			code = Failed
		}
	}
	return code
}
