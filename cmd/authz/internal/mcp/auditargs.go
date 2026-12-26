package mcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/laiwf94/authz/internal/agents/argmac"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// maxArgsBytes bounds the arguments "audit args" reads, four times the
// gateway's default limit on a whole request body.
const maxArgsBytes = 4 << 20

const auditArgsUsage = "audit args [-count] [-read-only] ARGUMENTS FILE"

// auditArgs is "authz mcp audit args": the records of an audit log whose
// args_hmac is of the given arguments, under the audit key or one of the
// keys it replaced. It finds, for example, every call an agent made with
// the arguments an incident report names, in a log written across
// rotations of the key.
//
// ARGUMENTS is the JSON the agent sent as the call's arguments, @PATH for a
// file holding it, or - for standard input. The gateway digests a call
// sent without arguments, or with null, as {}, and so does this. The keys come from the gateway's own variables:
// TOOLGATE_AUDIT_KEY with TOOLGATE_AUDIT_KEY_ID, and
// TOOLGATE_AUDIT_PREVIOUS_KEYS, each also under its AUTHZ_MCP_ name or
// read from its _FILE.
//
// Each matching record is printed as its JSON line; a summary goes to
// standard error. A record that names a key the variables do not hold
// cannot be checked, and the summary names those keys. The whole chain is
// checked as the log is read. It exits 0 when a record matches, 1 when
// none does or the chain is broken, and 2 on bad arguments or keys.
func auditArgs(prog string, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit args", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Bool("count", false, "print the number of matching records instead of the records")
	readOnly := fs.Bool("read-only", false, "never write time index files")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: "+prog+" "+auditArgsUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s audit args: %v\n", prog, err)
		return 2
	}
	ring, err := auditRing(getenv)
	if err != nil {
		return fail(err)
	}
	canon, err := readArguments(fs.Arg(0), stdin)
	if err != nil {
		return fail(err)
	}
	path := fs.Arg(1)
	m := ring.Matcher(canon)
	var digests, matched uint64
	byKey := map[string]uint64{}
	unknown := map[string]uint64{}
	w := bufio.NewWriterSize(stdout, 64<<10)
	res, err := audit.Query(path, audit.QueryOptions{Schemas: audit.Default(), Full: true, ReadOnly: *readOnly},
		func(rec *audit.Record, line []byte) error {
			var d struct {
				HMAC string `json:"args_hmac"`
				Key  string `json:"args_key"`
			}
			if json.Unmarshal(rec.Data, &d) != nil || d.HMAC == "" {
				return nil
			}
			digests++
			switch c, id := m.Check(d.Key, d.HMAC); c {
			case argmac.Match:
				matched++
				byKey[id]++
				if !*count {
					w.Write(line)
					return w.WriteByte('\n')
				}
			case argmac.UnknownKey:
				unknown[d.Key]++
			}
			return nil
		})
	if *count && err == nil {
		fmt.Fprintln(w, matched)
	}
	if ferr := w.Flush(); err == nil && ferr != nil {
		return fail(ferr)
	}
	if err != nil {
		var se *audit.SegmentError
		if errors.As(err, &se) {
			if se.Path == path {
				err = se.Err
			}
			fmt.Fprintf(stderr, "FAIL %s: %v\n", path, err)
			return 1
		}
		return fail(errors.New(strings.TrimPrefix(err.Error(), "audit: ")))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s audit args: %d of %d argument digests matched", prog, matched, digests)
	if matched > 0 {
		fmt.Fprintf(&b, " (%s)", keyCounts(byKey))
	}
	fmt.Fprintf(&b, "; chain checked over %d records, head %s", res.Records, res.Head)
	fmt.Fprintln(stderr, b.String())
	if len(unknown) > 0 {
		var n uint64
		for _, c := range unknown {
			n += c
		}
		fmt.Fprintf(stderr, "%s audit args: %d digests are under keys not given, so they were not checked: %s; add them to TOOLGATE_AUDIT_PREVIOUS_KEYS\n",
			prog, n, keyCounts(unknown))
	}
	if matched == 0 {
		return 1
	}
	return 0
}

// keyCounts lists counts by key id, "k2 2, k1 1", in order of id; the
// unnamed key is "unnamed key".
func keyCounts(by map[string]uint64) string {
	ids := make([]string, 0, len(by))
	for id := range by {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		name := id
		if id == "" {
			name = "unnamed key"
		}
		parts[i] = fmt.Sprintf("%s %d", name, by[id])
	}
	return strings.Join(parts, ", ")
}

// auditRing reads the audit keys from the gateway's variables, as the
// gateway does at start.
func auditRing(getenv func(string) string) (*argmac.Ring, error) {
	getenv, err := withSecretFiles(getenv)
	if err != nil {
		return nil, err
	}
	ak, err := required(getenv, "TOOLGATE_AUDIT_KEY")
	if err != nil {
		return nil, err
	}
	key, err := argmac.ParseKey(ak)
	if err != nil {
		return nil, fmt.Errorf("TOOLGATE_AUDIT_KEY %v", err)
	}
	id := getenv("TOOLGATE_AUDIT_KEY_ID")
	prev, err := auditKeys(key, id, getenv("TOOLGATE_AUDIT_PREVIOUS_KEYS"))
	if err != nil {
		return nil, fmt.Errorf("TOOLGATE_AUDIT_%v", err)
	}
	return argmac.NewRing(argmac.Key{ID: id, Secret: key}, prev)
}

// readArguments reads ARGUMENTS and encodes it as the gateway does before
// it digests a call's arguments.
func readArguments(arg string, stdin io.Reader) ([]byte, error) {
	var src []byte
	var err error
	switch {
	case arg == "-":
		src, err = io.ReadAll(io.LimitReader(stdin, maxArgsBytes+1))
	case strings.HasPrefix(arg, "@"):
		src, err = readLimited(arg[1:], maxArgsBytes)
	default:
		src = []byte(arg)
	}
	if err != nil {
		return nil, err
	}
	if len(src) > maxArgsBytes {
		return nil, fmt.Errorf("the arguments are larger than %d bytes", maxArgsBytes)
	}
	v, err := jsonrpc.DecodeValue(src)
	if err != nil {
		return nil, fmt.Errorf("the arguments are not one JSON value: %v", err)
	}
	if v == nil {
		v = map[string]any{}
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, errors.New("the arguments must be a JSON object, as a tool call's are")
	}
	return jsonrpc.Canonical(v)
}
