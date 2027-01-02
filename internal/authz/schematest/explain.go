package schematest

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/laiwf94/authz/internal/authz/check"
)

// The report's indents: a result's problems sit under its FAIL line, an
// explanation's body one step deeper, and each trace level two spaces
// deeper than its parent.
const (
	problemIndent = "       "
	bodyIndent    = problemIndent + "  "
)

// writeText writes the explanation under the problem it explains, whose
// line names the entry: a heading naming the check and the answer, then the trace, or the policy's
// walk of its rules for a tool case.
func (e Explain) writeText(w io.Writer) {
	if e.Policy != nil {
		fmt.Fprintf(w, "%swhy %s:\n", problemIndent, e.Check)
		var b bytes.Buffer
		e.Policy.WriteText(&b)
		for _, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			fmt.Fprintf(w, "%s%s\n", bodyIndent, l)
		}
		return
	}
	if e.Trace == nil || e.Trace.Root == nil {
		fmt.Fprintf(w, "%swhy %s: %s\n", problemIndent, e.Check, e.Answer)
		return
	}
	fmt.Fprintf(w, "%swhy %s: %s (* decided it)\n", problemIndent, e.Check, e.Answer)
	writeNode(w, e.Trace.Root, 0)
	if e.Trace.Truncated {
		fmt.Fprintf(w, "%sthe trace stops at %d nodes; the rest was evaluated but is not shown\n", bodyIndent, e.Trace.Nodes)
	}
}

// writeNode writes n and its children, one line each, two spaces deeper
// per level: a mark for the nodes that decided the answer, what the node
// evaluated, and what it found.
func writeNode(w io.Writer, n *check.TraceNode, depth int) {
	mark := " "
	if n.Role != "" {
		mark = "*"
	}
	fmt.Fprintf(w, "%s%s%s %s\n", bodyIndent, strings.Repeat("  ", depth), mark, nodeText(n))
	for _, c := range n.Children {
		writeNode(w, c, depth+1)
	}
	if n.Omitted > 0 {
		fmt.Fprintf(w, "%s%s  ... %d more not recorded\n", bodyIndent, strings.Repeat("  ", depth), n.Omitted)
	}
}

// nodeText is one trace node as a line: "doc:a#view: denied",
// "union owner + viewer on doc:a: allowed", "user:bob [on_vpn]: caveat
// false", with the reasons a node was not evaluated in full after it.
func nodeText(n *check.TraceNode) string {
	var what string
	switch n.Kind {
	case check.KindRelation, check.KindPermission:
		what = n.Object + "#" + n.Relation
	case check.KindSelf:
		what = n.Object + "#" + n.Relation + " is the subject itself"
	case check.KindSubject:
		what = "relationship to " + n.Subject
		if n.Caveat != "" {
			what += " [" + n.Caveat + "]"
		}
	default: // union, intersection, exclusion, arrow
		what = string(n.Kind) + " " + n.Expr + " on " + n.Object
	}
	var found string
	switch {
	case n.Conditional:
		found = "conditional on " + strings.Join(n.Missing, ", ")
	case n.Kind == check.KindSubject && n.Caveat != "" && !n.Result:
		found = "found, caveat false"
	case n.Kind == check.KindSubject && n.Result:
		found = "found"
	case n.Result:
		found = "allowed"
	default:
		found = "denied"
	}
	s := what + ": " + found
	if n.Memo {
		s += " (evaluated above)"
	}
	if n.Cut {
		s += " (a cycle: not reached this way)"
	}
	return s
}
