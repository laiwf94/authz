package policy

import (
	"slices"
	"sync"
	"sync/atomic"
)

// Deciding a tools/call at 10,000 rules (#105).
//
// Parse builds three indexes over the tool rules (rules with "tools"; a
// resource or prompt rule never matches a tool call), one for each part of
// a call a rule selects on:
//
//   - by upstream: the rules naming it, merged with those naming "*";
//   - by tool: the rules naming it exactly, those naming a prefix of it
//     ("read_*"), and those naming "*";
//   - by subject: the rules naming the agent, those naming one of its
//     scopes, and those naming every agent.
//
// Every list is in file order. A rule can apply to a call only if it is in
// all three dimensions, so a call looks up each dimension's lists and walks
// their intersection in file order by leapfrogging (candidates.next),
// testing each rule it finds in full as before. Evaluation order, and so
// every decision, is what a walk over every rule gives; the walk is only
// shorter. Explaining a call still walks every rule of the upstream, so an
// explanation can say why each rule did not match.
//
// Each index is linear in the policy's selector entries, so a policy's
// memory stays proportional to its source.
//
// tools/list asks Visible once per tool for one agent. The first ask
// builds the agent's list filter: for each upstream, the tool names and
// prefixes some allow rule for the agent names, and those an unconditional
// deny rule names. Visibility does not depend on rule order, so the filter
// answers each later tool with a few map lookups. Filters are cached on
// the policy, keyed by agent id, within a budget of entries; a new policy
// starts with an empty cache.

// maxMergeLists is how many lists one dimension may merge. A dimension
// that needs more (an agent with many scopes, a tool name matching many
// prefixes of different lengths) is not walked; the upstream dimension is
// always one list, so some dimension can always be.
const maxMergeLists = 8

// shortWalk is the length of an upstream's list below which the call
// walks that list alone: testing a few rules is cheaper than looking up
// the other dimensions and leapfrogging.
const shortWalk = 16

// List filter cache budget, in entries (names, prefixes and upstreams). An
// entry costs a map slot, so the cache stays within a few megabytes.
const (
	maxFilterCost = 1 << 15
	maxCacheCost  = 1 << 18
)

// nameIndex finds the rules whose name patterns match a name.
type nameIndex struct {
	exact  map[string][]int32
	prefix map[string][]int32 // by non-empty prefix
	lens   []int              // the distinct prefix lengths, ascending
	any    []int32            // rules naming "*"
}

func newNameIndex() nameIndex {
	return nameIndex{exact: map[string][]int32{}, prefix: map[string][]int32{}}
}

// add records rule i's patterns. Rules are added in file order, so each
// list stays sorted; a rule naming two patterns that share a list is
// added to it once.
func (x *nameIndex) add(i int32, pats []toolPattern) {
	for _, t := range pats {
		switch {
		case t.prefix && t.name == "":
			x.any = appendOnce(x.any, i)
		case t.prefix:
			if _, ok := x.prefix[t.name]; !ok {
				if n := len(t.name); !slices.Contains(x.lens, n) {
					x.lens = append(x.lens, n)
					slices.Sort(x.lens)
				}
			}
			x.prefix[t.name] = appendOnce(x.prefix[t.name], i)
		default:
			x.exact[t.name] = appendOnce(x.exact[t.name], i)
		}
	}
}

// lookup adds to c the lists of the rules that can match name. It reports
// false when they are too many lists to merge.
func (x *nameIndex) lookup(c *union, name string) bool {
	ok := c.add(x.exact[name]) && c.add(x.any)
	for _, n := range x.lens {
		if n > len(name) {
			break
		}
		if l, found := x.prefix[name[:n]]; found {
			ok = c.add(l) && ok
		}
	}
	return ok
}

func appendOnce(l []int32, i int32) []int32 {
	if n := len(l); n > 0 && l[n-1] == i {
		return l
	}
	return append(l, i)
}

// toolIndex indexes the tool rules of a policy.
type toolIndex struct {
	byUpstream  map[string][]int32 // naming the upstream, merged with anyUpstream
	anyUpstream []int32
	tools       nameIndex
	agents      map[string][]int32
	scopes      map[string][]int32
	anyAgent    []int32
}

func buildToolIndex(rules []*Rule) *toolIndex {
	x := &toolIndex{byUpstream: map[string][]int32{}, tools: newNameIndex(),
		agents: map[string][]int32{}, scopes: map[string][]int32{}}
	named := map[string][]int32{}
	for n, r := range rules {
		if len(r.tools) == 0 {
			continue
		}
		i := int32(n)
		if r.anyUpstream {
			x.anyUpstream = append(x.anyUpstream, i)
		}
		for u := range r.upstreams {
			named[u] = append(named[u], i)
		}
		x.tools.add(i, r.tools)
		if r.anyAgent {
			x.anyAgent = append(x.anyAgent, i)
		}
		for a := range r.agents {
			x.agents[a] = append(x.agents[a], i)
		}
		for sc := range r.scopes {
			x.scopes[sc] = append(x.scopes[sc], i)
		}
	}
	for u, l := range named {
		x.byUpstream[u] = mergeSorted32(l, x.anyUpstream)
	}
	return x
}

func mergeSorted32(a, b []int32) []int32 {
	out := make([]int32, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		if j == len(b) || i < len(a) && a[i] < b[j] {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	return out
}

// union is the union of up to maxMergeLists sorted lists of rule
// indexes, walked forwards by seek. The lists stay as they are; pos holds
// how far each has been walked, so a walk can start again.
type union struct {
	lists [maxMergeLists][]int32
	pos   [maxMergeLists]int32
	n     int
}

// add adds a list; an empty one is left out. It reports false when there
// is no room.
func (u *union) add(l []int32) bool {
	if len(l) == 0 {
		return true
	}
	if u.n == len(u.lists) {
		return false
	}
	u.lists[u.n] = l
	u.n++
	return true
}

// size is how many entries the lists hold, repeats included.
func (u *union) size() int {
	n := 0
	for _, l := range u.lists[:u.n] {
		n += len(l)
	}
	return n
}

// seek walks past every entry below x and returns the smallest left.
func (u *union) seek(x int32) (int32, bool) {
	best, found := int32(0), false
	for j := range u.n {
		l := u.lists[j]
		i := seekList(l, int(u.pos[j]), x)
		u.pos[j] = int32(i)
		if i < len(l) && (!found || l[i] < best) {
			best, found = l[i], true
		}
	}
	return best, found
}

// seekList returns the first position at or after i whose entry is at
// least x: a galloping search, so walking a long list in short steps costs
// little.
func seekList(l []int32, i int, x int32) int {
	if i >= len(l) || l[i] >= x {
		return i
	}
	// l[lo] < x; find the first entry >= x in l[lo+1:hi].
	lo, step := i, 1
	for lo+step < len(l) && l[lo+step] < x {
		lo += step
		step *= 2
	}
	hi := min(lo+step+1, len(l))
	lo++
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if l[m] < x {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo
}

// candidates walks rule indexes in file order: every index in all, or the
// indexes in every one of its dimensions, found by leapfrogging: each
// dimension in turn seeks the smallest index the others agree on, so the
// walk skips past runs of rules that one dimension rules out. It lives on
// the caller's stack, allocates nothing, and is filled in place: at
// 600 bytes, copying it costs as much as a short walk.
type candidates struct {
	all  []int
	full bool // all is the walk
	dims [3]union
	nd   int
	from int32 // the next index to look for
	done bool  // the walk has ended
	none bool  // some dimension is empty: the walk is empty
}

// rewind starts the walk again from the first rule.
func (c *candidates) rewind() {
	c.from, c.done = 0, c.none
	for d := range c.nd {
		c.dims[d].pos = [maxMergeLists]int32{}
	}
}

// next returns the next rule index.
func (c *candidates) next() (int, bool) {
	if c.full {
		if int(c.from) >= len(c.all) {
			return 0, false
		}
		c.from++
		return c.all[c.from-1], true
	}
	if c.done || c.nd == 0 {
		return 0, false
	}
	if c.nd == 1 && c.dims[0].n == 1 {
		// One list: no other dimension to agree with.
		l, i := c.dims[0].lists[0], c.dims[0].pos[0]
		if int(i) >= len(l) {
			return 0, false
		}
		c.dims[0].pos[0]++
		return int(l[i]), true
	}
	x, agreed := c.from, 0
	for d := 0; agreed < c.nd; d = (d + 1) % c.nd {
		y, ok := c.dims[d].seek(x)
		if !ok {
			c.done = true
			return 0, false
		}
		if y == x {
			agreed++
		} else {
			x, agreed = y, 1
		}
	}
	c.from = x + 1
	return int(x), true
}

// walkAll sets c to walk every index in all.
func (c *candidates) walkAll(all []int) { c.all, c.full = all, true }

// toolCandidates sets c, which must be zero, to walk in file order the
// tool rules that can apply to a call of tool on upstream by s: those in
// all three dimensions. A dimension with too many lists to merge is left
// out of the walk, which then returns more rules; the caller tests each in
// full.
func (p *Policy) toolCandidates(c *candidates, s Subject, upstream, tool string) {
	x := p.index
	up := &c.dims[0]
	if l, ok := x.byUpstream[upstream]; ok {
		up.add(l)
	} else {
		up.add(x.anyUpstream)
	}
	c.nd = 1
	if up.n == 0 {
		c.none, c.done = true, true
		return
	}
	if len(up.lists[0]) <= shortWalk {
		// Looking up the other dimensions costs more than testing these.
		return
	}
	if x.tools.lookup(&c.dims[c.nd], tool) {
		if c.dims[c.nd].n == 0 {
			c.none, c.done = true, true
			return
		}
		c.nd++
	} else {
		c.dims[c.nd] = union{}
	}
	sub := &c.dims[c.nd]
	ok := sub.add(x.agents[s.AgentID]) && sub.add(x.anyAgent)
	for _, sc := range s.Scopes {
		if !ok {
			break
		}
		ok = sub.add(x.scopes[sc])
	}
	switch {
	case !ok:
		*sub = union{}
	case sub.n == 0:
		c.none, c.done = true, true
	default:
		c.nd++
	}
}

// nameSet answers whether a tool name is named exactly, by a prefix or by
// "*".
type nameSet struct {
	all    bool
	exact  map[string]struct{}
	prefix map[string]struct{}
	lens   []int
}

func (n *nameSet) add(pats []toolPattern) int {
	cost := 0
	for _, t := range pats {
		switch {
		case t.prefix && t.name == "":
			n.all = true
		case t.prefix:
			if n.prefix == nil {
				n.prefix = map[string]struct{}{}
			}
			if _, ok := n.prefix[t.name]; !ok {
				n.prefix[t.name] = struct{}{}
				if !slices.Contains(n.lens, len(t.name)) {
					n.lens = append(n.lens, len(t.name))
					slices.Sort(n.lens)
				}
				cost++
			}
		default:
			if n.exact == nil {
				n.exact = map[string]struct{}{}
			}
			if _, ok := n.exact[t.name]; !ok {
				n.exact[t.name] = struct{}{}
				cost++
			}
		}
	}
	return cost
}

func (n *nameSet) has(name string) bool {
	if n.all {
		return true
	}
	if _, ok := n.exact[name]; ok {
		return true
	}
	for _, l := range n.lens {
		if l > len(name) {
			break
		}
		if _, ok := n.prefix[name[:l]]; ok {
			return true
		}
	}
	return false
}

// toolFilter is what one set of rules says about visibility: the names an
// allow rule names, and those an unconditional deny rule names.
type toolFilter struct {
	allow, deny nameSet
}

// listFilter is one agent's visibility on every upstream: the rules naming
// an upstream in byUpstream, and the rules naming "*" in anyUpstream. A
// tool is visible unless either forbids it, and if either allows it.
type listFilter struct {
	agent       string
	scopes      []string // the subject's scopes it was built for
	byUpstream  map[string]*toolFilter
	anyUpstream toolFilter
	cost        int
	// big is set, and the rest left empty, when the filter would cost more
	// than maxFilterCost: Visible walks the index for this agent instead,
	// and the filter is not built again for every tool.
	big bool
}

func (f *listFilter) visible(upstream, tool string) bool {
	u := f.byUpstream[upstream]
	if f.anyUpstream.deny.has(tool) || u != nil && u.deny.has(tool) {
		return false
	}
	return f.anyUpstream.allow.has(tool) || u != nil && u.allow.has(tool)
}

// filterCache holds list filters by agent id. Reads take no lock; adding
// takes mu, which keeps the cost within maxCacheCost.
type filterCache struct {
	m    sync.Map // agent id -> *listFilter
	mu   sync.Mutex
	cost int
	hits atomic.Int64 // for tests
}

func (c *filterCache) get(s Subject) *listFilter {
	v, ok := c.m.Load(s.AgentID)
	if !ok {
		return nil
	}
	f := v.(*listFilter)
	if !slices.Equal(f.scopes, s.Scopes) {
		return nil
	}
	c.hits.Add(1)
	return f
}

func (c *filterCache) put(f *listFilter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.m.Load(f.agent); ok {
		c.cost -= old.(*listFilter).cost
		c.m.Delete(f.agent)
	}
	if c.cost+f.cost > maxCacheCost {
		// Full: start again rather than track recency on the read path.
		c.m.Clear()
		c.cost = 0
	}
	c.m.Store(f.agent, f)
	c.cost += f.cost
}

// listFilter returns s's list filter, building and caching it on first use.
// A filter that would cost more than maxFilterCost is cached as big.
func (p *Policy) listFilter(s Subject) *listFilter {
	if f := p.filters.get(s); f != nil {
		return f
	}
	f := &listFilter{agent: s.AgentID, scopes: slices.Clone(s.Scopes), byUpstream: map[string]*toolFilter{}}
	x := p.index
	c := candidates{nd: 1}
	sub := &c.dims[0]
	ok := sub.add(x.agents[s.AgentID]) && sub.add(x.anyAgent)
	for _, sc := range s.Scopes {
		if ok {
			ok = sub.add(x.scopes[sc])
		}
	}
	if !ok {
		c = candidates{}
		c.walkAll(p.toolRules)
	}
	for {
		i, more := c.next()
		if !more {
			break
		}
		r := p.Rules[i]
		if !r.matchesSubject(s) {
			continue
		}
		var set func(*toolFilter) *nameSet
		switch {
		case r.Effect == Allow:
			set = func(t *toolFilter) *nameSet { return &t.allow }
		case r.args == nil && r.check == nil && !r.conditional():
			set = func(t *toolFilter) *nameSet { return &t.deny }
		default:
			continue // a deny rule that depends on the call hides nothing
		}
		if r.anyUpstream {
			f.cost += set(&f.anyUpstream).add(r.tools)
		}
		for u := range r.upstreams {
			t := f.byUpstream[u]
			if t == nil {
				t = &toolFilter{}
				f.byUpstream[u] = t
				f.cost++
			}
			f.cost += set(t).add(r.tools)
		}
		if f.cost > maxFilterCost {
			f = &listFilter{agent: f.agent, scopes: f.scopes, cost: 1, big: true}
			break
		}
	}
	p.filters.put(f)
	return f
}
