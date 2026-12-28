package attacks

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The corpus is published in two places, both written from the tables in
// this package so they cannot drift from what CI runs: docs/ATTACKS.md,
// the report of every case, and the threat model in docs/DESIGN.md
// (between the markers below), whose rows link to the cases that attack
// each threat. TestAttackDocs fails when either is out of date; rewrite
// them with
//
//	go test ./test/attacks -run TestAttackDocs -update

var update = flag.Bool("update", false, "rewrite docs/ATTACKS.md and the threat model in docs/DESIGN.md")

const (
	reportFile  = "docs/ATTACKS.md"
	designFile  = "docs/DESIGN.md"
	threatBegin = "<!-- threat model: generated from test/attacks by TestAttackDocs; do not edit -->"
	threatEnd   = "<!-- end of threat model -->"
)

// pair is a class aimed at a surface.
type pair struct {
	Class   Class
	Surface Surface
}

// Threat is one row of the threat model. Every case belongs to exactly
// one threat, by its class and surface; TestThreatsCoverCorpus holds that.
type Threat struct {
	ID     string // anchor in docs/DESIGN.md: threat-<ID>
	Threat string // what goes wrong
	Gain   string // what the attacker gets, in a sentence
	Pairs  []pair
}

// threats, in the order docs/DESIGN.md lists them.
var threats = []Threat{
	{"ssrf", "A hijacked agent reaches internal services through an allowed tool",
		"Cloud credentials from the metadata service, or requests to services only the gateway host can reach",
		[]pair{{SSRF, ToolCall}}},
	{"file-escape", "A hijacked agent reads or writes files outside the directory it was given",
		"`/etc/passwd`, SSH keys or a protected `.env` through a file tool that is allowed",
		[]pair{{PathTraversal, ToolCall}}},
	{"argument-differential", "The gateway checks one reading of a call and the upstream acts on another",
		"An argument, tool or host the policy refused, delivered because two parsers disagree about the same bytes",
		[]pair{{Encoding, ToolCall}}},
	{"look-alike", "Text that a person, a log reader or a model reads as something it is not",
		"A look-alike host, path, tool or object id that passes review while naming the attacker's target",
		[]pair{{Unicode, ToolCall}, {Unicode, Check}}},
	{"tool-poisoning", "A malicious or compromised MCP server steers the agent",
		"Calls meant for a trusted tool, instructions in names or results, and secrets the agent repeats",
		[]pair{{ToolPoisoning, ToolCall}}},
	{"rug-pull", "A server changes a tool after it was trusted",
		"A reviewed definition replaced by one that tells the agent to send secrets along",
		[]pair{{RugPull, ToolCall}}},
	{"agent-session", "Someone else's agent session, or a browser, drives the agent gateway",
		"Another agent's tools and approvals through a leaked session id, or a local gateway reached from a web page",
		[]pair{{SessionHijack, ToolCall}}},
	{"browser-session", "A stolen, forged or planted browser session at the sign-on gateway",
		"The victim's signed-in session in the attacker's browser, or the attacker's in the victim's",
		[]pair{{SessionHijack, SignIn}}},
	{"login-csrf", "A browser signed in or out by someone else's request",
		"The victim working in the attacker's account, or signed out on the attacker's schedule",
		[]pair{{LoginCSRF, SignIn}}},
	{"forward-auth-path", "A proxy and the gateway read a path differently",
		"A protected page reached under a public prefix, by dot segments or their encodings",
		[]pair{{PathTraversal, SignIn}, {Encoding, SignIn}}},
	{"open-redirect", "The sign-in flow sends a freshly signed-in user to the attacker",
		"A phishing page that the user reached from the real sign-in",
		[]pair{{OpenRedirect, SignIn}}},
	{"user-enumeration", "The password sign-in tells which names are accounts",
		"A list of real usernames to guess at, from the answers, their timing or the lockout",
		[]pair{{UserEnumeration, SignIn}}},
	{"password-guessing", "More password guesses than the lockout means to allow",
		"An account's password from guessing it many times, or a common password that one of many accounts uses",
		[]pair{{PasswordSpraying, SignIn}, {LockoutBypass, SignIn}}},
	{"token-confusion", "A credential accepted where it was never meant to be",
		"An ID token, another audience's or issuer's token, an unsigned one, or an agent's key, honoured by the wrong component",
		[]pair{{TokenConfusion, SignIn}, {TokenConfusion, ToolCall}, {TokenConfusion, Check}}},
	{"check-body", "The authorization API and a layer in front of it answer different questions",
		"A check about another subject, an ignored field acted on, or a snapshot of the attacker's choosing",
		[]pair{{Encoding, Check}}},
}

// classOrder is the order of the report's sections and summary rows.
var classOrder = []Class{SSRF, PathTraversal, Encoding, Unicode, ToolPoisoning, RugPull, SessionHijack, LoginCSRF, TokenConfusion, OpenRedirect,
	UserEnumeration, PasswordSpraying, LockoutBypass}

var surfaceOrder = []Surface{SignIn, Check, ToolCall}

func threatOf(c Case) (Threat, bool) {
	for _, th := range threats {
		if slices.Contains(th.Pairs, pair{c.Class, c.Surface}) {
			return th, true
		}
	}
	return Threat{}, false
}

// sortedCases is the corpus by class (in classOrder), then id.
func sortedCases() []Case {
	cs := slices.Clone(corpus)
	slices.SortFunc(cs, func(a, b Case) int {
		if d := slices.Index(classOrder, a.Class) - slices.Index(classOrder, b.Class); d != 0 {
			return d
		}
		return strings.Compare(a.ID, b.ID)
	})
	return cs
}

// anchor is the id of a case's row in docs/ATTACKS.md.
func anchor(id string) string { return strings.ReplaceAll(id, "/", "-") }

// cell escapes text for a Markdown table cell.
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

// renderReport writes docs/ATTACKS.md.
func renderReport() []byte {
	cs := sortedCases()
	var b bytes.Buffer
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	p("# Attack corpus\n\n")
	p("<!-- Generated from test/attacks by `go test ./test/attacks -run TestAttackDocs -update`; do not edit. -->\n\n")
	p("The product's attack corpus (#102): %d attacks against sign-in (the sign-on\n", len(cs))
	p("gateway), checks (the authorization API) and tool calls (the MCP gateway).\n")
	p("Each case runs against the real component over HTTP and passes only when\n")
	p("the control it names refused the attack with that control's answer and the\n")
	p("attack had no effect: no upstream call, no session, no grant. CI runs every\n")
	p("case under the race detector (the \"Attack corpus\" step of `ci.yml`), and\n")
	p("`TestControlsExist` fails if a control is no longer where this report says it\n")
	p("is. Run them yourself, with the control that stopped each case:\n\n")
	p("```console\n$ go test -v -run TestAttackCorpus ./test/attacks\n```\n\n")
	p("Each case belongs to one threat of the [threat model](DESIGN.md#threat-model).\n\n")

	p("## Summary\n\n")
	p("| Class | Sign-in | Check | Tool call | Total |\n|---|---:|---:|---:|---:|\n")
	totals := map[Surface]int{}
	for _, cl := range classOrder {
		n := map[Surface]int{}
		all := 0
		for _, c := range cs {
			if c.Class == cl {
				n[c.Surface]++
				totals[c.Surface]++
				all++
			}
		}
		if all == 0 {
			continue
		}
		p("| [%s](#%s) |", cl, cl)
		for _, s := range surfaceOrder {
			p(" %s |", count(n[s]))
		}
		p(" %d |\n", all)
	}
	p("| **Total** |")
	for _, s := range surfaceOrder {
		p(" **%d** |", totals[s])
	}
	p(" **%d** |\n\n", len(cs))

	p("## Controls\n\n")
	p("Where each control is implemented, and how many cases it stops.\n\n")
	p("| Control | Implemented in | Cases |\n|---|---|---:|\n")
	ids := make([]string, 0, len(controls))
	for id := range controls {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		ctl := controls[id]
		n := 0
		for _, c := range cs {
			if c.Control == id {
				n++
			}
		}
		p("| <a id=\"control-%s\"></a>%s (`%s`) | [`%s`](../%s) | %d |\n", strings.ReplaceAll(id, ".", "-"), cell(ctl.Name), id, ctl.File, ctl.File, n)
	}
	p("\n")

	p("## Cases\n")
	for _, cl := range classOrder {
		var in []Case
		for _, c := range cs {
			if c.Class == cl {
				in = append(in, c)
			}
		}
		if len(in) == 0 {
			continue
		}
		p("\n### %s\n\n", cl)
		p("| Case | Surface | Attack | Stopped by | Threat |\n|---|---|---|---|---|\n")
		for _, c := range in {
			th, _ := threatOf(c)
			p("| <a id=\"%s\"></a>`%s` | %s | %s | [%s](#control-%s) | [%s](DESIGN.md#threat-%s) |\n",
				anchor(c.ID), c.ID, c.Surface, cell(c.Attack), cell(controls[c.Control].Name), strings.ReplaceAll(c.Control, ".", "-"), th.ID, th.ID)
		}
	}
	return b.Bytes()
}

func count(n int) string {
	if n == 0 {
		return "·"
	}
	return fmt.Sprint(n)
}

// renderThreats writes the generated part of docs/DESIGN.md's threat
// model, markers included.
func renderThreats() []byte {
	cs := sortedCases()
	var b bytes.Buffer
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	p("%s\n\n", threatBegin)
	p("| Threat | The attacker gets | Stopped by | Corpus cases |\n|---|---|---|---|\n")
	for _, th := range threats {
		var ctls, links []string
		for _, c := range cs {
			if t, _ := threatOf(c); t.ID != th.ID {
				continue
			}
			if name := fmt.Sprintf("[%s](ATTACKS.md#control-%s)", cell(controls[c.Control].Name), strings.ReplaceAll(c.Control, ".", "-")); !slices.Contains(ctls, name) {
				ctls = append(ctls, name)
			}
			links = append(links, fmt.Sprintf("[`%s`](ATTACKS.md#%s)", c.ID, anchor(c.ID)))
		}
		p("| <a id=\"threat-%s\"></a>%s | %s | %s | %s |\n", th.ID, cell(th.Threat), cell(th.Gain), strings.Join(ctls, "; "), strings.Join(links, ", "))
	}
	p("\n%s", threatEnd)
	return b.Bytes()
}

// TestThreatsCoverCorpus holds the threat model to the corpus: every case
// belongs to exactly one threat, every threat has cases, and ids are
// unique.
func TestThreatsCoverCorpus(t *testing.T) {
	ids := map[string]bool{}
	owner := map[pair]string{}
	for _, th := range threats {
		if ids[th.ID] {
			t.Errorf("threat %q listed twice", th.ID)
		}
		ids[th.ID] = true
		for _, pr := range th.Pairs {
			if o, ok := owner[pr]; ok {
				t.Errorf("%s against %s belongs to threats %s and %s", pr.Class, pr.Surface, o, th.ID)
			}
			owner[pr] = th.ID
		}
	}
	used := map[string]int{}
	for _, c := range corpus {
		th, ok := threatOf(c)
		if !ok {
			t.Errorf("case %s (%s against %s) belongs to no threat", c.ID, c.Class, c.Surface)
			continue
		}
		used[th.ID]++
		if !slices.Contains(classOrder, c.Class) {
			t.Errorf("case %s: class %s is missing from classOrder", c.ID, c.Class)
		}
	}
	for _, th := range threats {
		if used[th.ID] == 0 {
			t.Errorf("threat %s has no case", th.ID)
		}
	}
}

// TestAttackDocs checks that docs/ATTACKS.md and the threat model in
// docs/DESIGN.md are what the corpus gives, and rewrites them with
// -update.
func TestAttackDocs(t *testing.T) {
	root := moduleRoot(t)
	report := renderReport()
	reportPath := filepath.Join(root, reportFile)

	designPath := filepath.Join(root, designFile)
	design, err := os.ReadFile(designPath)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(design, []byte(threatBegin))
	j := bytes.Index(design, []byte(threatEnd))
	if i < 0 || j < i || bytes.Count(design, []byte(threatBegin)) != 1 || bytes.Count(design, []byte(threatEnd)) != 1 {
		t.Fatalf("%s must hold the threat model's markers once each, in order:\n%s\n%s", designFile, threatBegin, threatEnd)
	}
	newDesign := slices.Concat(design[:i], renderThreats(), design[j+len(threatEnd):])

	if *update {
		if err := os.WriteFile(reportPath, report, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(designPath, newDesign, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	const how = "run go test ./test/attacks -run TestAttackDocs -update"
	got, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("%v (%s)", err, how)
	}
	if !bytes.Equal(got, report) {
		t.Errorf("%s is not what the corpus gives; %s\n%s", reportFile, how, firstDiff(got, report))
	}
	if !bytes.Equal(design, newDesign) {
		t.Errorf("the threat model in %s is not what the corpus gives; %s\n%s", designFile, how, firstDiff(design, newDesign))
	}
}

// TestAttackDocLinks checks every link the generated docs make: each case,
// control and threat anchor they point at exists in the file they name.
func TestAttackDocLinks(t *testing.T) {
	report, threatsMD := string(renderReport()), string(renderThreats())
	for _, c := range corpus {
		a := anchor(c.ID)
		if !strings.Contains(report, `<a id="`+a+`"></a>`) {
			t.Errorf("case %s has no anchor in %s", c.ID, reportFile)
		}
		if !strings.Contains(threatsMD, "(ATTACKS.md#"+a+")") {
			t.Errorf("case %s is not linked from the threat model", c.ID)
		}
		th, _ := threatOf(c)
		if !strings.Contains(threatsMD, `<a id="threat-`+th.ID+`"></a>`) {
			t.Errorf("threat %s has no anchor in the threat model", th.ID)
		}
	}
	for id := range controls {
		if !strings.Contains(report, `<a id="control-`+strings.ReplaceAll(id, ".", "-")+`"></a>`) {
			t.Errorf("control %s has no anchor in %s", id, reportFile)
		}
	}
	root := moduleRoot(t)
	for _, ctl := range controls {
		if _, err := os.Stat(filepath.Join(root, ctl.File)); err != nil {
			t.Errorf("%s links to %s: %v", reportFile, ctl.File, err)
		}
	}
}

// firstDiff names the first line where got and want differ.
func firstDiff(got, want []byte) string {
	g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for k := 0; k < len(g) || k < len(w); k++ {
		var gl, wl string
		if k < len(g) {
			gl = g[k]
		}
		if k < len(w) {
			wl = w[k]
		}
		if gl != wl {
			return fmt.Sprintf("line %d:\n  have %q\n  want %q", k+1, gl, wl)
		}
	}
	return ""
}
