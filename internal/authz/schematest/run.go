package schematest

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/authz/check"
	"github.com/laiwf94/authz/internal/authz/schema"
	"github.com/laiwf94/authz/internal/authz/store"
)

// Kind is what a result checked.
type Kind string

// Kinds of result.
const (
	KindSetup      Kind = "setup" // the schema or a relationship was refused
	KindAssertion  Kind = "assertion"
	KindValidation Kind = "validation"
	KindToolCase   Kind = "tool case"
)

// Result is the outcome of one assertion, validation or tool case.
type Result struct {
	Kind Kind
	// Name is what the file calls it: the assertion as written with its
	// list ("assertTrue doc:readme#view@user:alice"), the validation's
	// resource#permission, or the tool policy's name and the case's.
	Name string
	// Line is in the test file: the assertion's, the validation's, or for
	// a tool case the line of its toolPolicies entry (a case file has no
	// lines of its own). 0 only when there is no line to name.
	Line int
	// Problems is empty when the result passed; each names one difference
	// between what the file expects and what the engine or policy gave.
	Problems []string
	// Explains says how each wrong answer was reached, for a failed
	// result: the engine's trace of the check, or the policy's walk of
	// its rules. At most MaxExplains; Unexplained counts the rest.
	Explains    []Explain
	Unexplained int
}

// Explain limits. A report explains a few wrong answers of each result in
// full rather than every one of thousands, and bounds each trace, so a
// badly wrong file still gives a report a reader can scroll through.
const (
	MaxExplains = 3
	TraceNodes  = 200
)

// Explain is how one wrong answer was reached.
type Explain struct {
	// Line is the entry it explains: the assertion's, or the expected
	// subject's in a validation; 0 for a subject found but not listed,
	// and for a tool case.
	Line int
	// Check is what was asked: "type:id#permission@subject", or for a
	// tool case the case's name.
	Check string
	// Answer is the engine's: allowed, denied or conditional on its
	// missing parameters. Empty for a tool case.
	Answer string
	// Problem is the index in Problems of the difference it explains; the
	// report writes it under that line.
	Problem int
	Trace   *check.Trace        // a relationship check's evaluation
	Policy  *policy.Explanation // a tool case's decision
}

// explain adds e as the explanation of the last problem.
func (r *Result) explain(e Explain) {
	e.Problem = len(r.Problems) - 1
	if len(r.Explains) == MaxExplains {
		r.Unexplained++
		return
	}
	r.Explains = append(r.Explains, e)
}

// Passed reports whether the result passed.
func (r Result) Passed() bool { return len(r.Problems) == 0 }

// Report is the outcome of a file.
type Report struct {
	File           string
	Results        []Result
	Passed, Failed int
}

func (rep *Report) add(r Result) {
	if r.Passed() {
		rep.Passed++
	} else {
		rep.Failed++
	}
	rep.Results = append(rep.Results, r)
}

// Run checks everything f asserts: it writes the schema and relationships
// into an in-memory store, as one revision, and answers every assertion
// and validation at that revision with the engine authz serve uses, then
// runs each tool policy's cases as "authz mcp policy test" does. A schema
// or relationship the store refuses is reported as a failed setup result,
// and nothing that depends on it runs.
func Run(ctx context.Context, f *File) Report {
	rep := Report{File: f.Name}
	if f.Schema != "" {
		runSchema(ctx, f, &rep)
	}
	for _, tp := range f.ToolPolicies {
		cr := policy.RunCases(tp.Policy, tp.Cases)
		for i, c := range cr.Results {
			r := Result{Kind: KindToolCase, Name: tp.Name + ": " + c.Name, Line: tp.Line}
			for _, m := range c.Mismatches {
				r.Problems = append(r.Problems, fmt.Sprintf("%s: want %s, got %s", m.Field, m.Want, m.Got))
			}
			if !r.Passed() {
				r.Problems = append(r.Problems, "decided: "+c.Got)
				if tc := tp.Cases.Cases[i]; tc.Call != nil {
					_, ex := tp.Policy.ExplainCall(&policy.Call{Subject: tc.Subject, Tool: *tc.Call,
						Arguments: tc.Arguments, Now: tc.Now, Checks: tc.Checks, TraceNodes: TraceNodes})
					r.explain(Explain{Check: c.Name, Policy: ex})
				}
			}
			rep.add(r)
		}
	}
	return rep
}

func runSchema(ctx context.Context, f *File, rep *Report) {
	st, err := store.Open(store.Options{})
	if err != nil {
		rep.add(Result{Kind: KindSetup, Name: "store", Line: f.SchemaLine, Problems: []string{err.Error()}})
		return
	}
	defer st.Close()
	if _, err := st.WriteSchema(f.Schema); err != nil {
		rep.add(Result{Kind: KindSetup, Name: "schema", Line: f.SchemaLine, Problems: []string{err.Error()}})
		return
	}
	// One revision, unless there are more relationships than one write
	// takes; then in writes of the most one takes, and every check reads
	// the last.
	for i := 0; i < len(f.Relationships); i += store.MaxUpdatesPerWrite {
		batch := f.Relationships[i:min(i+store.MaxUpdatesPerWrite, len(f.Relationships))]
		ups := make([]store.Update, len(batch))
		for j, r := range batch {
			ups[j] = r.Update
		}
		if _, err := st.Write(ups, nil); err != nil {
			// Name the line: write each alone to find the one refused.
			r := Result{Kind: KindSetup, Name: "relationships", Line: batch[0].Line, Problems: []string{err.Error()}}
			for _, b := range batch {
				if _, err := st.Write([]store.Update{b.Update}, nil); err != nil {
					r.Name, r.Line, r.Problems = "relationship "+b.Update.Relationship.String(), b.Line, []string{err.Error()}
					break
				}
			}
			rep.add(r)
			return
		}
	}
	sc, _ := st.Schema()
	eng := check.New(st, nil)
	rev := st.Head()
	for _, a := range f.Assertions {
		rep.add(assert(ctx, eng, sc, rev, a))
	}
	for _, v := range f.Validations {
		rep.add(validate(ctx, eng, sc, rev, v))
	}
}

func (e Expect) permissionship() check.Permissionship {
	switch e {
	case ExpectDenied:
		return check.Denied
	case ExpectConditional:
		return check.Conditional
	}
	return check.Allowed
}

func showResult(r check.Result) string {
	if r.Permissionship == check.Conditional {
		return "conditional on " + strings.Join(r.Missing, ", ")
	}
	return r.Permissionship.String()
}

func assert(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, a Assertion) Result {
	r := Result{Kind: KindAssertion, Name: a.Expect.Key() + " " + a.Text, Line: a.Line}
	q := check.Request{ResourceType: a.Request.ResourceType, ResourceID: a.Request.ResourceID,
		Permission: a.Request.Permission, Subject: a.Request.Subject}
	got, _, err := eng.CheckResult(ctx, sc, rev, q, a.Context)
	if err != nil {
		r.Problems = []string{"the check failed: " + err.Error()}
		return r
	}
	if want := a.Expect.permissionship(); got.Permissionship != want {
		r.Problems = []string{fmt.Sprintf("want %s, got %s", want, showResult(got))}
		r.explain(explainCheck(ctx, eng, sc, rev, a.Line, q, a.Context))
	}
	return r
}

// explainCheck traces q as CheckResult answered it. An error is not
// expected, since the same check was just answered; it is reported in
// Answer if it comes.
func explainCheck(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, line int, q check.Request, caveatCtx map[string]any) Explain {
	e := Explain{Line: line, Check: q.ResourceType + ":" + q.ResourceID + "#" + q.Permission + "@" + q.Subject.String()}
	got, tr, _, err := eng.ExplainResult(ctx, sc, rev, q, caveatCtx, TraceNodes)
	if err != nil {
		e.Answer = "the check failed: " + err.Error()
		return e
	}
	e.Answer, e.Trace = showResult(got), tr
	return e
}

// explainSubject traces whether the object typ:id holds perm on the
// resource, for a validation. A wildcard is a lookup's answer, not a
// subject a check can ask about, so it has no trace.
func explainSubject(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, r *Result, line int, resType, resID, perm, typ, id string) {
	if id == check.Wildcard {
		return
	}
	q := check.Request{ResourceType: resType, ResourceID: resID, Permission: perm,
		Subject: store.Subject{Type: typ, ID: id}}
	r.explain(explainCheck(ctx, eng, sc, rev, line, q, nil))
}

// found is one subject a lookup found, in the validation's terms.
type foundSubject struct {
	typ string
	check.FoundSubject
}

func (f foundSubject) key() string { return f.typ + ":" + f.ID }

// String writes the subject as a validation entry would.
func (f foundSubject) String() string {
	s := f.key()
	if len(f.Excluded) > 0 {
		ex := make([]string, len(f.Excluded))
		for i, id := range f.Excluded {
			ex[i] = f.typ + ":" + id
		}
		s += " - {" + strings.Join(ex, ", ") + "}"
	}
	if f.Conditional {
		s += "[...]"
	}
	return "[" + s + "]"
}

// lookupAll finds every subject of every type the schema defines that
// holds typ:id#perm.
func lookupAll(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, typ, id, perm string) (map[string]foundSubject, error) {
	out := map[string]foundSubject{}
	types := make([]string, 0, len(sc.Defs))
	for t := range sc.Defs {
		types = append(types, t)
	}
	slices.Sort(types)
	for _, st := range types {
		q := check.LookupSubjectsRequest{ResourceType: typ, ResourceID: id, Permission: perm,
			SubjectType: st, Limit: check.MaxLookupLimit}
		for {
			page, _, err := eng.LookupSubjects(ctx, sc, rev, q)
			if err != nil {
				return nil, err
			}
			for _, s := range page.Subjects {
				f := foundSubject{typ: st, FoundSubject: s}
				out[f.key()] = f
			}
			if page.Next == "" {
				break
			}
			q.After = page.Next
		}
	}
	return out, nil
}

func validate(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, v Validation) Result {
	r := Result{Kind: KindValidation, Name: v.Target(), Line: v.Line}
	got, err := lookupAll(ctx, eng, sc, rev, v.ResourceType, v.ResourceID, v.Permission)
	if err != nil {
		r.Problems = []string{"the lookup failed: " + err.Error()}
		return r
	}
	listed := map[string]bool{}
	for _, want := range v.Subjects {
		listed[want.Key()] = true
		f, ok := got[want.Key()]
		if !ok {
			if w, ok := got[want.Type+":"+check.Wildcard]; ok && want.ID != check.Wildcard && !slices.Contains(w.Excluded, want.ID) {
				r.Problems = append(r.Problems, fmt.Sprintf("line %d: %s holds %s only as one of %s; list the wildcard alone", want.Line, want.Text, v.Permission, w))
			} else {
				r.Problems = append(r.Problems, fmt.Sprintf("line %d: %s is listed but does not hold %s", want.Line, want.Text, v.Permission))
				explainSubject(ctx, eng, sc, rev, &r, want.Line, v.ResourceType, v.ResourceID, v.Permission, want.Type, want.ID)
			}
			continue
		}
		if f.Conditional != want.Conditional || !slices.Equal(f.Excluded, want.Excluded) {
			r.Problems = append(r.Problems, fmt.Sprintf("line %d: want %s, found %s", want.Line, want.Text, f))
			explainSubject(ctx, eng, sc, rev, &r, want.Line, v.ResourceType, v.ResourceID, v.Permission, want.Type, want.ID)
		}
		for _, via := range want.Via {
			if p, ok := checkVia(ctx, eng, sc, rev, want, via); p != "" {
				r.Problems = append(r.Problems, fmt.Sprintf("line %d: %s", want.Line, p))
				if ok {
					explainSubject(ctx, eng, sc, rev, &r, want.Line, via.ResourceType, via.ResourceID, via.Relation, want.Type, want.ID)
				}
			}
		}
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !listed[k] {
			f := got[k]
			r.Problems = append(r.Problems, fmt.Sprintf("%s holds %s but is not listed", f, v.Permission))
			explainSubject(ctx, eng, sc, rev, &r, 0, v.ResourceType, v.ResourceID, v.Permission, f.typ, f.ID)
		}
	}
	return r
}

// checkVia reports, when it does not hold, that the relation via names
// does not find the expected subject: the subject itself, or for a
// wildcard the wildcard. ok is false when the lookup itself failed, so
// there is no answer to explain.
func checkVia(ctx context.Context, eng *check.Engine, sc *schema.Schema, rev store.Revision, want ExpectedSubject, via Via) (problem string, ok bool) {
	q := check.LookupSubjectsRequest{ResourceType: via.ResourceType, ResourceID: via.ResourceID, Permission: via.Relation,
		SubjectType: want.Type, Limit: check.MaxLookupLimit}
	for {
		page, _, err := eng.LookupSubjects(ctx, sc, rev, q)
		if err != nil {
			return fmt.Sprintf("<%s>: %v", via, err), false
		}
		for _, s := range page.Subjects {
			if s.ID == want.ID {
				return "", true
			}
		}
		if page.Next == "" {
			return fmt.Sprintf("<%s> does not give %s:%s", via, want.Type, want.ID), true
		}
		q.After = page.Next
	}
}

// WriteText writes a readable report: each failing result with its line,
// what differed and how each wrong answer was reached, the passing ones
// too when verbose, and a last line with the counts.
func (rep Report) WriteText(w io.Writer, verbose bool) {
	for _, r := range rep.Results {
		where := rep.File
		if r.Line > 0 {
			where = fmt.Sprintf("%s:%d", rep.File, r.Line)
		}
		if r.Passed() {
			if verbose {
				fmt.Fprintf(w, "ok   %s: %s %s\n", where, r.Kind, r.Name)
			}
			continue
		}
		fmt.Fprintf(w, "FAIL %s: %s %s\n", where, r.Kind, r.Name)
		next := 0
		for i, p := range r.Problems {
			fmt.Fprintf(w, "%s%s\n", problemIndent, p)
			for ; next < len(r.Explains) && r.Explains[next].Problem == i; next++ {
				r.Explains[next].writeText(w)
			}
		}
		switch r.Unexplained {
		case 0:
		case 1:
			fmt.Fprintf(w, "%s(1 more wrong answer not explained)\n", problemIndent)
		default:
			fmt.Fprintf(w, "%s(%d more wrong answers not explained)\n", problemIndent, r.Unexplained)
		}
	}
	fmt.Fprintf(w, "%s: %d passed, %d failed\n", rep.File, rep.Passed, rep.Failed)
}
