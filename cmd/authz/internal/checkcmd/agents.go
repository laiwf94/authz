package checkcmd

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/agents/policy"
)

// checkAgents validates the agents config at name as "authz mcp serve"
// would start with it, getenv resolving the upstream and webhook
// credentials it names, and returns it; nil when it is invalid.
func checkAgents(r *report, name string, open func(string) (io.ReadCloser, error), getenv func(string) string) *gateway.Config {
	src, ok := readAll(r, name, open, gateway.MaxConfigBytes)
	if !ok {
		return nil
	}
	c, err := gateway.ParseConfig(src, getenv)
	if err != nil {
		r.problem(name, strings.TrimPrefix(err.Error(), "config: "))
		return nil
	}
	names := make([]string, len(c.Upstreams))
	for i, u := range c.Upstreams {
		names[i] = u.Name
	}
	slices.Sort(names)
	r.ok(fmt.Sprintf("%s: agents config is valid: %d %s, %d %s, %d %s (%s)", name,
		len(c.Agents), plural(len(c.Agents), "agent", "agents"),
		len(c.Admins), plural(len(c.Admins), "admin", "admins"),
		len(c.Upstreams), plural(len(c.Upstreams), "upstream", "upstreams"), strings.Join(names, ", ")))
	return c
}

// checkPolicy validates the tool policy at name; with c, the agents config
// it runs beside, it also warns of rules for upstreams c does not
// configure, which can never apply.
func checkPolicy(r *report, name string, open func(string) (io.ReadCloser, error), c *gateway.Config) {
	src, ok := readAll(r, name, open, policy.MaxBytes)
	if !ok {
		return
	}
	p, err := policy.Parse(src)
	if err != nil {
		r.problem(name, strings.TrimPrefix(err.Error(), "policy: "))
		return
	}
	r.ok(fmt.Sprintf("%s: policy is valid: %d %s", name, len(p.Rules), plural(len(p.Rules), "rule", "rules")))
	if c == nil {
		return
	}
	configured := map[string]bool{}
	for _, u := range c.Upstreams {
		configured[u.Name] = true
	}
	for _, u := range p.NamedUpstreams() {
		if !configured[u] {
			r.warning(name, fmt.Sprintf("rules name upstream %q, which the agents config does not configure; they never apply", u))
		}
	}
}

// readAll reads the file at name, at most limit bytes; one byte more lets
// the parser report the size itself.
func readAll(r *report, name string, open func(string) (io.ReadCloser, error), limit int64) ([]byte, bool) {
	f, err := open(name)
	if err != nil {
		r.problem(name, err.Error())
		return nil, false
	}
	defer f.Close()
	src, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		r.problem(name, err.Error())
		return nil, false
	}
	return src, true
}
