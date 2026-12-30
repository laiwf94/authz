package policy

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/engine"
)

// parityEngine answers a check from the resource id alone: an id starting
// with "x" is an outage, an even-length one is allowed, and the rest are
// denied.
type parityEngine struct{}

func (parityEngine) Check(_ context.Context, req engine.CheckRequest) (engine.CheckResult, error) {
	if strings.HasPrefix(req.ResourceID, "x") {
		return engine.CheckResult{}, errors.New("engine down")
	}
	return engine.CheckResult{Allowed: len(req.ResourceID)%2 == 0}, nil
}

func parityGet(context.Context) (Checker, error) { return parityEngine{}, nil }

// visibleScan is Visible as it was before the index: every rule of the
// upstream, in order.
func visibleScan(p *Policy, s Subject, upstream, tool string) bool {
	visible := false
	for _, i := range p.candidates(upstream) {
		r := p.Rules[i]
		if !r.matchesSubject(s) || !r.matchesTool(tool) {
			continue
		}
		if r.Effect == Deny && r.args == nil && r.check == nil && !r.conditional() {
			return false
		}
		if r.Effect == Allow {
			visible = true
		}
	}
	return visible
}

// randomPolicy writes a policy over a small universe of names, so that
// rules overlap in every dimension: agents, scopes (up to 20 at once,
// past maxMergeLists), upstreams, exact tools and prefixes of many lengths,
// "*" in each, deny and allow, argument schemas, relationship checks, when
// expressions, and resource and prompt rules that must never decide a
// tool call.
func randomPolicy(rng *rand.Rand, n int) string {
	pick := func(pool []string, k int) []string {
		out := map[string]bool{}
		for range k {
			out[pool[rng.IntN(len(pool))]] = true
		}
		var l []string
		for v := range out {
			l = append(l, fmt.Sprintf("%q", v))
		}
		// Map order varies; sort so a seed gives one document.
		slicesSortStrings(l)
		return l
	}
	agents := []string{"a0", "a1", "a2", "a3", "a4"}
	scopes := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
		"s10", "s11", "s12", "s13", "s14", "s15", "s16", "s17", "s18", "s19"}
	ups := []string{"u0", "u1", "u2", "u3"}
	tools := []string{"t", "ta", "tab", "tabc", "tabcd", "tabcde", "tb", "tba", "x", "xy", "xyz",
		"t*", "ta*", "tab*", "tabc*", "tabcd*", "tabcde*", "tb*", "x*", "xy*", "a*", "b*", "c*", "d*",
		"e*", "f*", "g*", "h*", "i*", "j*", "k*", "l*", "m*", "n*", "o*", "p*", "q*", "r*", "s*", "u*", "v*"}
	var rules []string
	for i := range n {
		var b strings.Builder
		effect := "allow"
		if rng.IntN(3) == 0 {
			effect = "deny"
		}
		fmt.Fprintf(&b, `{"id":"r%d","effect":%q`, i, effect)
		switch rng.IntN(6) {
		case 0:
			b.WriteString(`,"agents":["*"]`)
		case 1, 2:
			fmt.Fprintf(&b, `,"agents":[%s]`, strings.Join(pick(agents, 1+rng.IntN(2)), ","))
		case 3, 4:
			fmt.Fprintf(&b, `,"scopes":[%s]`, strings.Join(pick(scopes, 1+rng.IntN(3)), ","))
		default:
			fmt.Fprintf(&b, `,"agents":[%s],"scopes":[%s]`, strings.Join(pick(agents, 1), ","), strings.Join(pick(scopes, 2), ","))
		}
		if rng.IntN(5) == 0 {
			b.WriteString(`,"upstreams":["*"]`)
		} else {
			fmt.Fprintf(&b, `,"upstreams":[%s]`, strings.Join(pick(ups, 1+rng.IntN(2)), ","))
		}
		switch k := rng.IntN(20); {
		case k == 0:
			b.WriteString(`,"resources":["file:///*"]}`)
			rules = append(rules, b.String())
			continue
		case k == 1:
			b.WriteString(`,"prompts":["t*"]}`)
			rules = append(rules, b.String())
			continue
		case k == 2:
			b.WriteString(`,"tools":["*"]`)
		default:
			fmt.Fprintf(&b, `,"tools":[%s]`, strings.Join(pick(tools, 1+rng.IntN(3)), ","))
		}
		switch rng.IntN(8) {
		case 0:
			b.WriteString(`,"arguments":{"type":"object","properties":{"n":{"type":"integer","maximum":5}}}`)
		case 1:
			b.WriteString(`,"check":{"resource":"doc:{args.d}","permission":"view"}`)
		case 2:
			b.WriteString(`,"when":"has(args.env) && args.env == 'prod'"`)
		}
		if effect == "allow" && rng.IntN(6) == 0 {
			fmt.Fprintf(&b, `,"requires_approval":true,"approvals_required":%d`, 1+rng.IntN(2))
		}
		b.WriteString("}")
		rules = append(rules, b.String())
	}
	return `{"version":1,"rules":[` + strings.Join(rules, ",") + `]}`
}

func slicesSortStrings(l []string) {
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && l[j] < l[j-1]; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
}

var (
	indexCallTools = []string{"t", "ta", "tab", "tabc", "tabcd", "tabcde", "tabcdef", "tb", "tba", "tbb",
		"x", "xy", "xyz", "xyzw", "a", "abc", "zzz", "s", "q1", "v"}
	indexCallArgs = []string{`{}`, `{"n":3}`, `{"n":9}`, `{"d":"ab"}`, `{"d":"abc"}`, `{"d":"xx"}`,
		`{"env":"prod"}`, `{"env":"prod","n":2,"d":"cd"}`}
)

// randomSubject is an agent, maybe with scopes; sometimes more than
// maxMergeLists of them.
func randomSubject(rng *rand.Rand) Subject {
	s := Subject{AgentID: fmt.Sprintf("a%d", rng.IntN(6)), Owner: "o"}
	k := rng.IntN(4)
	if rng.IntN(5) == 0 {
		k = 20
	}
	for range k {
		s.Scopes = append(s.Scopes, fmt.Sprintf("s%d", rng.IntN(20)))
	}
	return s
}

// checkIndexMatchesScan decides calls over p both ways: DecideAt, which
// walks the index, and Explain, which walks every rule of the upstream.
// The decisions must be equal in every field, the relationship checks
// asked included, and Visible (the list filter, then the index) must
// agree with the old walk over every rule.
func checkIndexMatchesScan(t *testing.T, rng *rand.Rand, p *Policy, calls int) {
	t.Helper()
	ctx := context.Background()
	for range calls {
		s := randomSubject(rng)
		up := fmt.Sprintf("u%d", rng.IntN(5)) // u4 is named by no rule
		tool := indexCallTools[rng.IntN(len(indexCallTools))]
		a := args(t, indexCallArgs[rng.IntN(len(indexCallArgs))])
		var get CheckEngine
		if rng.IntN(4) > 0 {
			get = parityGet
		}
		got := p.DecideAt(ctx, time.Time{}, s, up, tool, a, get)
		want, _ := p.Explain(ctx, time.Time{}, s, up, tool, a, get, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%+v calls %s.%s with %v:\nindexed %+v\nscanned %+v", s, up, tool, a, got, want)
		}
		v := visibleScan(p, s, up, tool)
		if p.Visible(s, up, tool) != v || p.visibleByRules(s, up, tool) != v {
			t.Fatalf("%+v %s.%s: Visible %v, by rules %v, scanned %v", s, up, tool,
				p.Visible(s, up, tool), p.visibleByRules(s, up, tool), v)
		}
	}
}

func TestIndexMatchesScan(t *testing.T) {
	for seed := range uint64(60) {
		rng := rand.New(rand.NewPCG(seed, 105))
		src := randomPolicy(rng, 1+rng.IntN(120))
		p, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("seed %d: %v\n%s", seed, err, src)
		}
		checkIndexMatchesScan(t, rng, p, 400)
	}
}

func FuzzIndexMatchesScan(f *testing.F) {
	f.Add(uint64(1), uint8(10))
	f.Add(uint64(7), uint8(200))
	f.Add(uint64(105), uint8(1))
	f.Fuzz(func(t *testing.T, seed uint64, n uint8) {
		rng := rand.New(rand.NewPCG(seed, uint64(n)))
		p, err := Parse([]byte(randomPolicy(rng, int(n))))
		if err != nil {
			t.Fatal(err)
		}
		checkIndexMatchesScan(t, rng, p, 50)
	})
}

// walk is the walk toolCandidates sets.
func walk(p *Policy, s Subject, upstream, tool string) *candidates {
	var c candidates
	p.toolCandidates(&c, s, upstream, tool)
	return &c
}

// countWalk is how many rules a walk returns.
func countWalk(c *candidates) int {
	n := 0
	for _, ok := c.next(); ok; _, ok = c.next() {
		n++
	}
	return n
}

// The walk returns, in file order and without repeats, the indexes in
// every dimension, each dimension being the union of its lists; a
// dimension with more lists than it can merge is left out.
func TestCandidates(t *testing.T) {
	var u union
	for _, l := range [][]int32{{1, 4, 9, 30}, {}, {2, 4, 10}, {4, 9, 11}} {
		if !u.add(l) {
			t.Fatal("room")
		}
	}
	if u.n != 3 || u.size() != 10 {
		t.Fatalf("n %d size %d", u.n, u.size())
	}
	var v union
	v.add([]int32{0, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 30, 31})
	c := candidates{nd: 2, dims: [3]union{u, v}}
	var got []int
	for i, ok := c.next(); ok; i, ok = c.next() {
		got = append(got, i)
	}
	if !reflect.DeepEqual(got, []int{2, 4, 9, 11, 30}) {
		t.Fatal(got)
	}
	if _, ok := c.next(); ok {
		t.Fatal("past the end")
	}
	c.rewind()
	if n := countWalk(&c); n != 5 {
		t.Fatal("rewind", n)
	}
	one := candidates{nd: 1, dims: [3]union{u}}
	if n := countWalk(&one); n != 7 {
		t.Fatal(n)
	}
	var full candidates
	full.walkAll([]int{3, 5})
	if i, _ := full.next(); i != 3 {
		t.Fatal(i)
	}
	if i, _ := full.next(); i != 5 {
		t.Fatal(i)
	}
	if _, ok := full.next(); ok {
		t.Fatal("past the end")
	}
	full.rewind()
	if i, _ := full.next(); i != 3 {
		t.Fatal("rewind", i)
	}
	var over union
	ok := true
	for i := range maxMergeLists + 1 {
		ok = over.add([]int32{int32(i)}) && ok
	}
	if ok || over.n != maxMergeLists {
		t.Fatalf("%v %d", ok, over.n)
	}
	if _, ok := (&candidates{}).next(); ok {
		t.Fatal("empty walk")
	}
	// Galloping lands on the first entry at or above x, at every distance.
	long := make([]int32, 1000)
	for i := range long {
		long[i] = int32(2 * i)
	}
	for _, from := range []int{0, 1, 17, 999, 1000} {
		for x := int32(-1); x <= 2001; x++ {
			want := max(from, min(1000, int(x+1)/2))
			if got := seekList(long, from, x); got != want {
				t.Fatalf("seek %d from %d: %d, want %d", x, from, got, want)
			}
		}
	}

	// 20 scopes: the subject dimension cannot be walked, the tool one is.
	var rules []string
	for i := range 20 {
		rules = append(rules, fmt.Sprintf(`{"id":"r%d","effect":"allow","scopes":["s%d"],"upstreams":["u"],"tools":["t%d"]}`, i, i, i))
	}
	p := mustParse(t, `{"version":1,"rules":[`+strings.Join(rules, ",")+`]}`)
	s := Subject{AgentID: "a"}
	for i := range 20 {
		s.Scopes = append(s.Scopes, fmt.Sprintf("s%d", i))
	}
	if c := walk(p, s, "u", "t7"); c.nd != 2 || countWalk(c) != 1 {
		t.Fatalf("%d dimensions for t7", c.nd)
	}
	if d := p.Evaluate(s, "u", "t7", nil); !d.Allowed || d.RuleID != "r7" {
		t.Fatalf("%+v", d)
	}
	// An upstream no rule names: nothing to walk.
	if n := countWalk(walk(p, s, "other", "t7")); n != 0 {
		t.Fatal(n)
	}
	// A tool no rule names, and an agent no rule names.
	if n := countWalk(walk(p, s, "u", "nothing")); n != 0 {
		t.Fatal(n)
	}
	if n := countWalk(walk(p, Subject{AgentID: "z"}, "u", "t7")); n != 0 {
		t.Fatal(n)
	}
}

// tenKPolicy is a policy of exactly MaxRules (10,000) rules shaped like a
// large deployment: 50 upstreams, each with 150 per-agent rules (an exact
// tool and a prefix), 30 team rules by scope over a prefix, some with an
// argument schema, and 10 deny rules for every agent, some only for some
// arguments; then 400 operations rules and 100 deny rules on every
// upstream.
func tenKPolicy(tb testing.TB) (*Policy, []byte) {
	tb.Helper()
	var rules []string
	for u := range 50 {
		for k := range 150 {
			rules = append(rules, fmt.Sprintf(`{"id":"u%d-agent-%d","effect":"allow","agents":["agent-%d-%d"],"upstreams":["up%02d"],"tools":["tool_%d","read_%d_*"]}`, u, k, u, k, u, k, k))
		}
		for k := range 30 {
			r := fmt.Sprintf(`{"id":"u%d-team-%d","effect":"allow","scopes":["team-%d"],"upstreams":["up%02d"],"tools":["search_%d*"]`, u, k, k%10, u, k)
			if k%3 == 0 {
				r += `,"arguments":{"type":"object","required":["q"],"properties":{"q":{"type":"string","maxLength":64}}}`
			}
			rules = append(rules, r+"}")
		}
		for k := range 10 {
			r := fmt.Sprintf(`{"id":"u%d-deny-%d","effect":"deny","agents":["*"],"upstreams":["up%02d"],"tools":["admin_%d_*"]`, u, k, u, k)
			if k%2 == 0 {
				r += `,"arguments":{"type":"object","required":["force"],"properties":{"force":{"enum":[true]}}}`
			}
			rules = append(rules, r+"}")
		}
	}
	for k := range 400 {
		rules = append(rules, fmt.Sprintf(`{"id":"ops-%d","effect":"allow","scopes":["ops-%d"],"upstreams":["*"],"tools":["ops_%d"]}`, k, k%40, k))
	}
	for k := range 100 {
		rules = append(rules, fmt.Sprintf(`{"id":"global-deny-%d","effect":"deny","agents":["*"],"upstreams":["*"],"tools":["danger_%d"]}`, k, k))
	}
	src := []byte(`{"version":1,"rules":[` + strings.Join(rules, ",") + `]}`)
	p, err := Parse(src)
	if err != nil {
		tb.Fatal(err)
	}
	if len(p.Rules) != MaxRules {
		tb.Fatalf("%d rules", len(p.Rules))
	}
	return p, src
}

type tenKCall struct {
	name     string
	s        Subject
	up, tool string
	args     string
	allowed  bool
	rule     string
	allocs   float64 // untraced, as TestDecideUntracedAllocations counts
}

var tenKCalls = []tenKCall{
	{"allowed", Subject{AgentID: "agent-7-120"}, "up07", "tool_120", `{"x":"y"}`, true, "u7-agent-120", 1},
	{"allowed-prefix", Subject{AgentID: "agent-49-3"}, "up49", "read_3_report", `{}`, true, "u49-agent-3", 1},
	{"allowed-scope-schema", Subject{AgentID: "svc", Scopes: []string{"team-2", "ops-5"}}, "up30", "search_12_docs", `{"q":"quarterly"}`, true, "u30-team-12", 2},
	{"allowed-every-upstream", Subject{AgentID: "svc", Scopes: []string{"ops-5"}}, "up11", "ops_205", `{}`, true, "ops-205", 1},
	{"denied-by-rule", Subject{AgentID: "agent-3-3"}, "up03", "admin_3_drop", `{}`, false, "u3-deny-3", 1},
	{"denied-by-schema-rule", Subject{AgentID: "agent-3-3"}, "up03", "admin_4_drop", `{"force":true}`, false, "u3-deny-4", -1},
	{"denied-everywhere", Subject{AgentID: "agent-3-3"}, "up03", "danger_42", `{}`, false, "global-deny-42", 1},
	{"default-deny", Subject{AgentID: "agent-3-3"}, "up03", "tool_4", `{}`, false, DefaultDenyID, 0},
	{"default-deny-unknown-upstream", Subject{AgentID: "agent-3-3"}, "nowhere", "tool_3", `{}`, false, DefaultDenyID, 0},
}

// At MaxRules every decision is the one a walk over every rule gives, and
// costs what it cost before the index over 200 rules: an allow allocates
// only its reason, a denial by a plain rule or by no rule nothing. Once an
// agent's list filter is built, Visible allocates nothing.
func TestTenThousandRules(t *testing.T) {
	p, src := tenKPolicy(t)
	if len(src) > MaxBytes {
		t.Fatalf("%d bytes", len(src))
	}
	ctx := context.Background()
	for _, c := range tenKCalls {
		a := args(t, c.args)
		d := p.DecideAt(ctx, time.Time{}, c.s, c.up, c.tool, a, nil)
		if d.Allowed != c.allowed || d.RuleID != c.rule {
			t.Fatalf("%s: %+v", c.name, d)
		}
		if want, _ := p.Explain(ctx, time.Time{}, c.s, c.up, c.tool, a, nil, 0); !reflect.DeepEqual(d, want) {
			t.Fatalf("%s: indexed %+v, scanned %+v", c.name, d, want)
		}
		if c.allocs >= 0 {
			if n := testing.AllocsPerRun(100, func() { p.DecideAt(ctx, time.Time{}, c.s, c.up, c.tool, a, nil) }); n != c.allocs {
				t.Errorf("%s: %v allocations, want %v", c.name, n, c.allocs)
			}
		}
		if got, want := p.Visible(c.s, c.up, c.tool), visibleScan(p, c.s, c.up, c.tool); got != want {
			t.Errorf("%s: visible %v, scanned %v", c.name, got, want)
		}
		if n := testing.AllocsPerRun(100, func() { p.Visible(c.s, c.up, c.tool) }); n != 0 {
			t.Errorf("%s: Visible allocates %v", c.name, n)
		}
	}
	// The walk returns only the rules matching in every dimension: here
	// at most two.
	for _, c := range tenKCalls {
		if n := countWalk(walk(p, c.s, c.up, c.tool)); n > 2 {
			t.Errorf("%s: walks %d rules", c.name, n)
		}
	}
	// A random sample of calls over the whole policy.
	rng := rand.New(rand.NewPCG(10000, 105))
	for range 2000 {
		u, k := rng.IntN(52), rng.IntN(160)
		s := Subject{AgentID: fmt.Sprintf("agent-%d-%d", u, k)}
		if rng.IntN(2) == 0 {
			s.Scopes = []string{fmt.Sprintf("team-%d", rng.IntN(12)), fmt.Sprintf("ops-%d", rng.IntN(45))}
		}
		up := fmt.Sprintf("up%02d", rng.IntN(52))
		tool := []string{"tool_%d", "read_%d_x", "search_%d_q", "admin_%d_y", "ops_%d", "danger_%d"}[rng.IntN(6)]
		tool = fmt.Sprintf(tool, rng.IntN(420))
		a := args(t, []string{`{}`, `{"q":"x"}`, `{"force":true}`}[rng.IntN(3)])
		d := p.DecideAt(ctx, time.Time{}, s, up, tool, a, nil)
		if want, _ := p.Explain(ctx, time.Time{}, s, up, tool, a, nil, 0); !reflect.DeepEqual(d, want) {
			t.Fatalf("%+v %s.%s: indexed %+v, scanned %+v", s, up, tool, d, want)
		}
		if p.Visible(s, up, tool) != visibleScan(p, s, up, tool) {
			t.Fatalf("%+v %s.%s: visible", s, up, tool)
		}
	}
}

// Each agent's list filter is built once and then answers every tool; a
// change of scopes builds it again; a filter over the budget is marked big
// and Visible walks the index instead; and the cache starts again rather
// than grow past its budget.
func TestListFilterCache(t *testing.T) {
	p := mustParse(t, `{"version":1,"rules":[
	  {"id":"r1","effect":"allow","agents":["a"],"upstreams":["u"],"tools":["t1","p_*"]},
	  {"id":"r2","effect":"allow","scopes":["s"],"upstreams":["*"],"tools":["t2"]},
	  {"id":"d1","effect":"deny","agents":["*"],"upstreams":["u"],"tools":["p_secret"]},
	  {"id":"d2","effect":"deny","agents":["*"],"upstreams":["*"],"tools":["t2"],"arguments":{"type":"object","required":["x"]}}
	]}`)
	a := Subject{AgentID: "a"}
	for _, c := range []struct {
		s    Subject
		up   string
		tool string
		want bool
	}{
		{a, "u", "t1", true}, {a, "u", "p_x", true}, {a, "u", "p_secret", false}, {a, "v", "t1", false},
		{a, "u", "t2", false}, {Subject{AgentID: "a", Scopes: []string{"s"}}, "v", "t2", true},
		{Subject{AgentID: "a", Scopes: []string{"s"}}, "u", "t1", true}, {Subject{AgentID: "b"}, "u", "t1", false},
	} {
		if got := p.Visible(c.s, c.up, c.tool); got != c.want {
			t.Errorf("%+v %s.%s: %v", c.s, c.up, c.tool, got)
		}
	}
	p.Visible(a, "u", "t1") // the table ended with a's scopes changed
	before := p.filters.hits.Load()
	for range 10 {
		p.Visible(a, "u", "t1")
	}
	if got := p.filters.hits.Load() - before; got != 10 {
		t.Fatalf("%d hits", got)
	}
	if f := p.listFilter(a); f.big || f.agent != "a" || len(f.scopes) != 0 {
		t.Fatalf("%+v", f)
	}
	if f := p.listFilter(Subject{AgentID: "a", Scopes: []string{"s"}}); f.scopes[0] != "s" || !f.visible("v", "t2") {
		t.Fatalf("%+v", f)
	}

	// One agent named by enough rules to pass maxFilterCost.
	var rules []string
	for i := range maxFilterCost/4 + 1 {
		rules = append(rules, fmt.Sprintf(`{"id":"r%d","effect":"allow","agents":["*"],"upstreams":["u%d"],"tools":["a%d","b%d","c%d*","d%d"]}`, i, i%32, i, i, i, i))
	}
	big := mustParse(t, `{"version":1,"rules":[`+strings.Join(rules, ",")+`]}`)
	s := Subject{AgentID: "x"}
	if !big.Visible(s, "u5", "a5") || big.Visible(s, "u5", "a6") || !big.Visible(s, "u7", "c7_x") {
		t.Fatal("visible over a big filter")
	}
	if f := big.listFilter(s); !f.big || f.byUpstream != nil || f.cost != 1 {
		t.Fatalf("big %v cost %d", f.big, f.cost)
	}
	if n := testing.AllocsPerRun(50, func() { big.Visible(s, "u5", "a5") }); n != 0 {
		t.Errorf("Visible over a big filter allocates %v", n)
	}

	// Agents whose filters each take a quarter of maxFilterCost: the cache
	// stays within maxCacheCost.
	rules = rules[:0]
	for i := range maxFilterCost / 4 {
		rules = append(rules, fmt.Sprintf(`{"id":"r%d","effect":"allow","agents":["*"],"upstreams":["u"],"tools":["t%d"]}`, i, i))
	}
	wide := mustParse(t, `{"version":1,"rules":[`+strings.Join(rules, ",")+`]}`)
	for i := range 2 * maxCacheCost / (maxFilterCost / 4) {
		if !wide.Visible(Subject{AgentID: fmt.Sprint("agent-", i)}, "u", "t9") {
			t.Fatal("not visible")
		}
		wide.filters.mu.Lock()
		cost := wide.filters.cost
		wide.filters.mu.Unlock()
		if cost > maxCacheCost {
			t.Fatalf("cache cost %d", cost)
		}
	}
	// Replacing a filter gives back its cost.
	wide.filters.mu.Lock()
	cost := wide.filters.cost
	wide.filters.mu.Unlock()
	last := Subject{AgentID: fmt.Sprint("agent-", 2*maxCacheCost/(maxFilterCost/4)-1), Scopes: []string{"new"}}
	wide.Visible(last, "u", "t1")
	wide.filters.mu.Lock()
	defer wide.filters.mu.Unlock()
	if wide.filters.cost != cost {
		t.Fatalf("cost %d after replacing, was %d", wide.filters.cost, cost)
	}
}

// The policy at MaxRules parses within MaxBytes, and one rule more is
// refused.
func TestMaxRulesLimit(t *testing.T) {
	_, src := tenKPolicy(t)
	more := append(src[:len(src)-2:len(src)-2], []byte(`,{"id":"one-more","effect":"allow","agents":["*"],"upstreams":["*"],"tools":["*"]}]}`)...)
	if _, err := Parse(more); err == nil || !strings.Contains(err.Error(), "at most 10000 rules") {
		t.Fatalf("%v", err)
	}
}

// BenchmarkDecide10k decides calls over the 10,000-rule policy, untraced
// as the gateway decides a tools/call. CI holds each to 2 us (#105).
func BenchmarkDecide10k(b *testing.B) {
	p, _ := tenKPolicy(b)
	ctx := context.Background()
	for _, c := range tenKCalls {
		a := args(b, c.args)
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if d := p.DecideAt(ctx, time.Time{}, c.s, c.up, c.tool, a, nil); d.Allowed != c.allowed {
					b.Fatal(d)
				}
			}
		})
	}
	// One tools/list entry: Visible for a warm agent, then 100 tools on
	// one upstream, as ListTools asks.
	s := Subject{AgentID: "agent-7-120", Scopes: []string{"team-3"}}
	b.Run("visible", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !p.Visible(s, "up07", "tool_120") {
				b.Fatal("hidden")
			}
		}
	})
	b.Run("list-100", func(b *testing.B) {
		tools := make([]string, 100)
		for i := range tools {
			tools[i] = fmt.Sprintf("tool_%d", 70+i)
		}
		b.ReportAllocs()
		for b.Loop() {
			for _, t := range tools {
				p.Visible(s, "up07", t)
			}
		}
	})
}

// BenchmarkParse10k compiles the 10,000-rule policy, as a reload does, and
// reports what the compiled policy keeps on the heap, indexes included.
func BenchmarkParse10k(b *testing.B) {
	_, src := tenKPolicy(b)
	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(src); err != nil {
			b.Fatal(err)
		}
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	p, err := Parse(src)
	if err != nil {
		b.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(after.HeapAlloc)-float64(before.HeapAlloc), "retained-B")
	runtime.KeepAlive(p)
}
