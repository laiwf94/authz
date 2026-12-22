package checkcmd

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/laiwf94/authz/cmd/authz/internal/gateway"
	"github.com/laiwf94/authz/cmd/authz/internal/mcp"
	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/cmd/authz/internal/serve"
	"github.com/laiwf94/authz/internal/authn/check"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/config"
)

// Schema is the platform configuration file the subcommands read: the
// serve, gateway and mcp sections. o configures the gateway's checks
// (wicket's, online or not); o.Getenv also resolves the upstream
// credentials the mcp section's agents config names.
func Schema(ctx context.Context, o check.Options) *config.Schema {
	return config.MustSchema(
		serve.Section(),
		gateway.Section(gateway.SectionOptions{Check: o, Context: ctx}),
		mcp.Section(o.Getenv),
	)
}

// checkConfig validates the platform configuration file at name.
func checkConfig(ctx context.Context, r *report, name string, getenv func(string) string, o check.Options) {
	sc := Schema(ctx, o)
	res, err := sc.LoadResult(name, sc.Environ(getenv))
	if err != nil {
		r.problem(name, strings.TrimPrefix(err.Error(), "config: "))
		return
	}
	for _, p := range res.Problems {
		where := name
		switch {
		case p.Env != "":
			where = p.Env
		case p.Line > 0:
			where = fmt.Sprintf("%s:%d:%d", name, p.Line, p.Column)
		}
		msg := p.Path + ": " + p.Message
		if p.Severity == config.SeverityWarning {
			r.warning(where, msg)
		} else {
			r.problem(where, msg)
		}
	}
	if res.Problems.Err() != nil {
		return
	}
	// The checkpoint signing key is the platform's, read by every
	// subcommand from the environment.
	if _, err := part.AuditSigningFromEnv(getenv); err != nil {
		where, msg, _ := strings.Cut(err.Error(), ": ")
		r.problem(where, msg)
		return
	}
	if probs := sharedAuditLogs(res.Config); len(probs) > 0 {
		for _, p := range probs {
			r.problem(name, p)
		}
		return
	}
	var present []string
	for _, s := range []string{serve.SectionName, gateway.SectionName, mcp.SectionName} {
		if res.Config.Has(s) {
			present = append(present, s)
		}
	}
	sections := "no sections"
	if len(present) > 0 {
		sections = fmt.Sprintf("%d %s (%s)", len(present), plural(len(present), "section", "sections"), strings.Join(present, ", "))
	}
	mode := "offline"
	if o.Online {
		mode = "online"
	}
	warns := res.Problems.Count(config.SeverityWarning)
	r.ok(fmt.Sprintf("%s: config is valid: %s, %d %s (%s checks)", name, sections,
		warns, plural(warns, "warning", "warnings"), mode))
}

// sharedAuditLogs reports sections that write one audit file with
// different rotation limits. Each of serve, gateway and mcp would refuse
// to open the file once another had rotated it under other limits, so the
// file is refused here, before any of them starts.
func sharedAuditLogs(c *config.Config) []string {
	type writer struct {
		section string
		rot     audit.Rotation
		ship    part.ShipSettings
	}
	byFile := map[string][]writer{}
	var order []string
	add := func(section, path string, bytes int64, age config.Duration, ship part.ShipSettings) {
		if path == "" {
			return
		}
		key := filepath.Clean(path)
		if abs, err := filepath.Abs(key); err == nil {
			key = abs
		}
		if _, ok := byFile[key]; !ok {
			order = append(order, key)
		}
		byFile[key] = append(byFile[key], writer{section, part.AuditRotation(bytes, age), ship})
	}
	if s := config.Get[serve.Settings](c, serve.SectionName); s != nil {
		add(serve.SectionName, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge, s.AuditShip)
	}
	if s := config.Get[gateway.Settings](c, gateway.SectionName); s != nil {
		add(gateway.SectionName, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge, s.AuditShip)
	}
	if s := config.Get[mcp.Settings](c, mcp.SectionName); s != nil {
		add(mcp.SectionName, s.AuditLog, s.AuditRotateBytes, s.AuditRotateAge, s.AuditShip)
	}
	var out []string
	for _, f := range order {
		ws := byFile[f]
		for _, w := range ws[1:] {
			if w.rot != ws[0].rot {
				out = append(out, fmt.Sprintf("$.%s.audit_rotate_bytes, $.%s.audit_rotate_age: %s and %s write the audit log %s with different rotation limits (%s, %s); every writer of one file must set the same",
					w.section, w.section, ws[0].section, w.section, f, ws[0].rot, w.rot))
			}
		}
		// A section that does not ship the file leaves it to the others;
		// those that do must ship it alike, as one shipper.
		var ref *writer
		for i := range ws {
			w := &ws[i]
			switch {
			case w.ship.URL == "":
			case ref == nil:
				ref = w
			case !sameShipping(ref.ship, w.ship):
				out = append(out, fmt.Sprintf("$.%s.audit_ship: %s and %s ship the audit log %s differently; every section writing one file that ships it must set the same audit_ship",
					w.section, ref.section, w.section, f))
			}
		}
	}
	// Two files shipped to one log of one sink would be two writers of
	// one chain there: the sink refuses the second.
	dests := map[string]string{}
	for _, f := range order {
		for _, w := range byFile[f] {
			if w.ship.URL == "" || w.ship.Log == "" {
				continue
			}
			d := w.ship.URL + " as " + w.ship.Log
			if other, ok := dests[d]; ok && other != f {
				out = append(out, fmt.Sprintf("$.%s.audit_ship.log: %s already receives the audit log %s as %q; give %s another log name",
					w.section, w.ship.URL, other, w.ship.Log, f))
				continue
			}
			dests[d] = f
		}
	}
	return out
}

// sameShipping compares two audit_ship members as written: the secrets by
// where they come from and, when read, by value.
func sameShipping(a, b part.ShipSettings) bool {
	sec := func(x, y config.Secret) bool { return x.String() == y.String() && x.Value() == y.Value() }
	return a.URL == b.URL && a.Log == b.Log && a.Sink == b.Sink && a.CAFile == b.CAFile && a.Interval == b.Interval &&
		slices.Equal(a.PrivateNetworks, b.PrivateNetworks) && sec(a.Secret, b.Secret) && sec(a.PreviousSecret, b.PreviousSecret)
}
