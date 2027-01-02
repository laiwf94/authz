// Package auditcmd implements "authz audit": tools for the platform's one
// hash-chained audit log, which authz serve, authz gateway and authz mcp
// write, together or apart.
//
//	authz audit verify [-head HASH] [-key KEY [-checkpoint NOTE]] FILE
//	                                        check the chain across every segment of FILE,
//	                                        and against a signed checkpoint
//	authz audit prove -record N|-from M [-size S] FILE
//	                                        print an RFC 6962 inclusion or consistency proof
//	authz audit prove -check PROOF -key KEY [-checkpoint NOTE] [-old NOTE] [TERM...]
//	                                        check one with only the public key, and
//	                                        that the record it proves matches every TERM
//	authz audit query [-full] [-limit N] [-count] [-read-only] FILE [TERM...]
//	                                        print the records every TERM matches
//	authz audit export -key KEY [-checkpoint NOTE] [-out FILE] FILE
//	                                        hand out a checkpoint, letting retention remove what it covers
//	authz audit keygen -out FILE NAME      make a checkpoint signing key
package auditcmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
)

// Summary is the one-line description shown in "authz help".
const Summary = "verify the platform's audit log across its segments and against signed checkpoints, prove records are in it, query it, and export checkpoints for retention"

// Exit codes of "authz audit".
const (
	OK     = 0 // the chain verified
	Failed = 1 // the chain is broken, a segment is missing, or the head differs
	Usage  = 2 // bad flags or arguments, or a file that cannot be read
)

const usage = `usage: authz audit verify [-head HASH] [-key KEY [-checkpoint NOTE]] FILE
       authz audit prove -record N|-from M [-size S] FILE
       authz audit prove -check PROOF -key KEY [-checkpoint NOTE] [-old NOTE] [TERM...]
       authz audit query [-full] [-limit N] [-count] [-read-only] FILE [TERM...]
       authz audit export -key KEY [-checkpoint NOTE] [-out FILE] FILE
       authz audit keygen -out FILE NAME

verify checks the hash chain of the audit log that authz serve
(GRANTD_AUDIT_LOG), authz gateway (WICKET_AUDIT_LOG) and authz mcp
(AUTHZ_MCP_AUDIT_LOG) write, and every record against its event type's
schema. A log rotated by audit_rotate_bytes or audit_rotate_age is checked
across all its segments (FILE.<first record number> beside FILE) as one
chain, and a segment that was removed, renamed, reordered or replaced is
named.

  -head HASH        the hash the last record must have, from GET
                    /admin/audit/head or an earlier run; without it or
                    -key, records cut from the end of the newest segment
                    cannot be told from a log that ended there
  -key KEY          the public key of AUTHZ_AUDIT_SIGNING_KEY, as keygen
                    printed it (NAME+HASH+KEY), or a file holding it: the
                    checkpoint must be signed by it, and the log must still
                    hold every record the checkpoint covers, unchanged
  -checkpoint NOTE  the signed checkpoint to check against, such as one
                    saved from GET /admin/audit/checkpoint; default
                    FILE.checkpoint, the newest one the log wrote

Prints "OK FILE: N records[ in K segments], head HASH", then with -key
"OK FILE: checkpoint signed by NAME at TIME covers M of the N records",
or "FAIL FILE: reason". Exit codes: 0 verified, 1 failed, 2 usage error or
unreadable file. "authz mcp audit verify" is the MCP gateway's check, kept
as toolgate had it: the chain only, not the schemas.

prove prints, as JSON, an RFC 6962 proof over the records of FILE, checked
by verify first: with -record N that record N is in the log (the proof
carries the record), with -from M that the log extends its first M records,
the size of an earlier checkpoint. It is for the tree of the records the
newest checkpoint FILE.checkpoint covers, which it carries, or, with -size S,
for the first S records. GET /admin/audit/proof serves the same from a
running authz mcp.

prove -check PROOF checks a proof (a file, or - for standard input) with
only the public key, without the log:

  -key KEY          the public key, as for verify
  -checkpoint NOTE  the signed checkpoint to check against, of the proof's
                    size; default the one the proof carries
  -old NOTE         for a consistency proof, the earlier checkpoint the
                    auditor kept, of the size the proof starts from: needed

With TERMs, written as for query below, the record an inclusion proof
proves must also match every one of them, so an auditor's claim such as
"a denial of alice's sign-in was logged" is checked, not read by eye:
authz audit prove -check denial.proof -key KEY track=authn decision=deny
actor=alice. A record that is in the log but does not match fails.

Prints "OK PROOF: record N (EVENT at TIME) is in the M records signed by
NAME at TIME[ and matches TERMS]" and the record, or "OK PROOF: the M
records signed by NAME at TIME extend the K signed at TIME", or "FAIL
PROOF: reason", with the exit codes of verify.

query prints the records of FILE, across every segment and oldest first,
that every TERM matches, each as the JSON line it is in the log, while
checking the chain as verify does. A term is KEY=VALUE or KEY!=VALUE; a
value is a comma-separated list of alternatives, or one double-quoted
string, and a value ending in * matches by prefix:

  track             authz, authn, agents or audit
  event             the event type, such as tool_call or authn.login_failed
  tenant actor subject action decision correlation
                    the envelope's fields; an agent's tool call has actor
                    the agent, subject tool:NAME and action its event type
  agent tool rule   an agent's records: the payload's agent, tool, and
                    rule_id or constraint_rule_id
  data.NAME         any payload field
  since until       at or after since and before until: an RFC 3339 time,
                    a date (2006-01-02) or a duration before now (-24h)

For example: authz audit query audit.log track=agents decision=deny
since=-24h. A query with since or until skips the segments, and the parts
of a segment, whose records all fall outside its times, using the time
index FILE.<first record>.idx that the first query to read a rotated-out
segment writes beside it; those records are not read, and the summary
says how many. verify, or query -full, reads every record.

  -full             read every record, so the whole chain is checked
  -limit N          stop after N matching records
  -count            print the number of matching records instead
  -read-only        write no time index files, as on a copy of a log

A summary goes to standard error. A broken chain prints "FAIL FILE:
reason" there, after the records read before it, with the exit codes of
verify.

export hands out the checkpoint FILE.checkpoint (or -checkpoint NOTE)
once verify -key passes: to -out FILE, created and not replaced, or to
standard output. It then records it as FILE.exported, unless a checkpoint
of as many records was exported before. The writers of FILE remove
rotated-out segments past AUTHZ_AUDIT_RETAIN_BYTES or AUTHZ_AUDIT_RETAIN_AGE
only when this checkpoint covers them, so every removed record is covered
by a signed checkpoint someone keeps. POST /admin/audit/export does the
same from a running authz mcp. verify then prints "(records 1 to K removed
by retention)", and FILE.base describes them.

keygen makes an Ed25519 key named NAME for signing checkpoints. The
signing key goes to FILE, created with mode 0600 (an existing file is not
replaced): point AUTHZ_AUDIT_SIGNING_KEY_FILE at it, or put its contents in
AUTHZ_AUDIT_SIGNING_KEY. The public key, the one auditors verify with, is
printed.
`

// Run is the "authz audit" subcommand.
func Run(_ context.Context, args []string, _ func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Usage
	}
	switch fs.Arg(0) {
	case "verify":
		return verifyCmd(fs.Args()[1:], stdout, stderr)
	case "prove":
		return proveCmd(fs.Args()[1:], time.Now, stdin, stdout, stderr)
	case "query":
		return queryCmd(fs.Args()[1:], time.Now, stdout, stderr)
	case "export":
		return exportCmd(fs.Args()[1:], stdout, stderr)
	case "keygen":
		return keygenCmd(fs.Args()[1:], stdout, stderr)
	case "":
		fmt.Fprint(stderr, usage)
	default:
		fmt.Fprintf(stderr, "authz audit: unknown command %q\n%s", fs.Arg(0), usage)
	}
	return Usage
}

func verifyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	head := fs.String("head", "", "expected hash of the last record")
	key := fs.String("key", "", "public key the checkpoint is signed with, or a file holding it")
	cpPath := fs.String("checkpoint", "", "signed checkpoint (default FILE.checkpoint)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Usage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: authz audit verify [-head HASH] [-key KEY [-checkpoint NOTE]] FILE")
		return Usage
	}
	path := fs.Arg(0)
	if *key == "" {
		if *cpPath != "" {
			fmt.Fprintln(stderr, "authz audit verify: -checkpoint needs -key, the public key it is signed with")
			return Usage
		}
		return Verify("authz", path, *head, audit.Default(), stdout, stderr)
	}
	v, err := readVerifier(*key)
	if err != nil {
		fmt.Fprintln(stderr, "authz audit verify: -key:", err)
		return Usage
	}
	if *cpPath == "" {
		*cpPath = audit.CheckpointPath(path)
	}
	msg, err := os.ReadFile(*cpPath)
	if err != nil {
		fmt.Fprintln(stderr, "authz audit verify:", err)
		return Usage
	}
	cp, err := audit.OpenCheckpoint(msg, v)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL %s: checkpoint %s: %s\n", path, *cpPath, strings.TrimPrefix(err.Error(), "audit: "))
		return Failed
	}
	var out bytes.Buffer
	cr, code := check("authz", path, *head, audit.Default(), &out, stderr)
	if code == OK {
		if err := cr.Covers(cp); err != nil {
			fmt.Fprintf(stdout, "FAIL %s: checkpoint %s: %v\n", path, *cpPath, err)
			return Failed
		}
		fmt.Fprintf(&out, "OK %s: checkpoint signed by %s at %s covers %d of the %d records\n",
			path, cp.Origin, cp.Time.Format(time.RFC3339), cp.Size, cr.Records)
	}
	stdout.Write(out.Bytes())
	return code
}

// readVerifier reads a public key given as text or as a file holding it.
func readVerifier(s string) (*audit.Verifier, error) {
	v, err := audit.ParseVerifier(s)
	if err == nil || strings.HasPrefix(s, "PRIVATE+KEY+") {
		return v, err
	}
	b, ferr := os.ReadFile(s)
	if ferr != nil {
		if strings.Contains(s, "+") {
			return nil, err
		}
		return nil, ferr
	}
	return audit.ParseVerifier(string(b))
}

func keygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	out := fs.String("out", "", "file for the signing key")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Usage
	}
	if fs.NArg() != 1 || *out == "" {
		fmt.Fprintln(stderr, "usage: authz audit keygen -out FILE NAME")
		return Usage
	}
	skey, vkey, err := audit.GenerateKey(rand.Reader, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "authz audit keygen:", strings.TrimPrefix(err.Error(), "audit: "))
		return Usage
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "authz audit keygen:", err)
		return Usage
	}
	if _, err := f.WriteString(skey + "\n"); err != nil {
		f.Close()
		os.Remove(*out)
		fmt.Fprintln(stderr, "authz audit keygen:", err)
		return Usage
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		os.Remove(*out)
		fmt.Fprintln(stderr, "authz audit keygen:", err)
		return Usage
	}
	fmt.Fprintln(stdout, vkey)
	return OK
}

// Verify checks the log at path, across its segments when it was rotated,
// prints the outcome and returns the exit code: OK, Failed, or Usage when
// the file cannot be opened. s, if set, checks every record's envelope and
// payload too. head, if set, is the hash the last record must have. prog
// prefixes errors that are not about the chain.
func Verify(prog, path, head string, s *audit.Schemas, stdout, stderr io.Writer) int {
	_, code := check(prog, path, head, s, stdout, stderr)
	return code
}

// check is Verify, also returning the verified log.
func check(prog, path, head string, s *audit.Schemas, stdout, stderr io.Writer) (audit.ChainResult, int) {
	segs, _ := audit.Segments(path)
	_, baseErr := os.Stat(audit.BasePath(path))
	var cr audit.ChainResult
	var in string
	if len(segs) == 0 && errors.Is(baseErr, os.ErrNotExist) {
		// A log that was never rotated is the one file, checked and
		// printed as toolgate did. A running writer may have preallocated
		// space after its records, which VerifyFile takes as the end.
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, prog+":", err)
			return cr, Usage
		}
		f.Close()
		res, err := audit.VerifyFile(path, s)
		if err != nil {
			fmt.Fprintf(stdout, "FAIL %s: %v\n", path, err)
			return cr, Failed
		}
		if res.Records > 0 && res.Start != audit.Genesis {
			// A later segment without the ones before it.
			_, err = audit.VerifyChain(path, s)
			if err == nil {
				err = errors.New("the segments before this one are missing")
			}
			fmt.Fprintf(stdout, "FAIL %s: %v\n", path, chainError(path, err))
			return cr, Failed
		}
		cr = audit.ChainResult{Segments: []audit.SegmentResult{{Path: path, Result: res}}, Records: res.Records, Head: res.Head}
	} else {
		var err error
		if cr, err = audit.VerifyChain(path, s); err != nil {
			fmt.Fprintf(stdout, "FAIL %s: %v\n", path, chainError(path, err))
			return cr, Failed
		}
		in = fmt.Sprintf(" in %d segments", len(cr.Segments))
		if cr.Removed > 0 {
			in += fmt.Sprintf(" (records 1 to %d removed by retention)", cr.Removed)
		}
	}
	if head != "" && head != cr.Head {
		fmt.Fprintf(stdout, "FAIL %s: chain is intact but ends at %s, not the expected head %s (records were removed from the end or the last one was changed)\n",
			path, cr.Head, head)
		return cr, Failed
	}
	fmt.Fprintf(stdout, "OK %s: %d records%s, head %s\n", path, cr.Records, in, cr.Head)
	return cr, OK
}

// chainError drops the segment's path from an error about the file the
// user named, which the FAIL line already shows.
func chainError(path string, err error) error {
	var se *audit.SegmentError
	if errors.As(err, &se) && se.Path == path {
		return se.Err
	}
	return err
}
