package config

import (
	"encoding/json"
	"strings"
)

// Scoped checks the configuration a tenant with configuration objects of
// its own is served with: c, with its providers replaced by providers when
// there are any and its apps by apps when there are any, checked with
// every rule a file is checked with (getenv resolves client_secret_env).
// The tenancy section is kept, without the objects its tenants seed. The
// paths of the problems are those of the composed document, so
// $.providers[i] is providers[i] when providers is not empty and c's own
// provider otherwise. The result's Config must not be used when its
// problems hold an error. c is not changed.
func (c *Config) Scoped(providers []Provider, apps []App, getenv func(string) string) *Result {
	cp := *c
	if len(providers) > 0 {
		cp.Providers = providers
	}
	if len(apps) > 0 {
		cp.Apps = apps
	}
	if len(c.Tenancy.Tenants) > 0 {
		cp.Tenancy.Tenants = make([]TenantSeed, len(c.Tenancy.Tenants))
		for i, t := range c.Tenancy.Tenants {
			t.Providers, t.Apps = nil, nil
			cp.Tenancy.Tenants[i] = t
		}
	}
	b, err := json.Marshal(&cp)
	if err != nil {
		r := &Result{pos: map[string]int{}}
		r.Errorf("$", "encoding the configuration: %v", err)
		return r
	}
	return Check(b, getenv)
}

// validateTenantObjects checks the providers and apps each tenant seeds
// by composing them with the file (Scoped), once the rest of the file is
// free of errors. A problem in a seeded object is reported at that
// object; an error elsewhere in the composed configuration, such as a
// file app naming a provider the tenant's own providers lack, is reported
// at the file's setting and names the tenant. Warnings outside the seeded
// objects are the file's own and are not repeated.
func (c *Config) validateTenantObjects(getenv func(string) string, pc *Result) {
	if pc.Snapshot().Count(SeverityError) > 0 {
		return
	}
	for i, ts := range c.Tenancy.Tenants {
		if len(ts.Providers) == 0 && len(ts.Apps) == 0 {
			continue
		}
		base := indexPath("$.tenancy.tenants", i)
		r := c.Scoped(ts.Providers, ts.Apps, getenv)
		for _, p := range r.Problems {
			path, msg, own := p.Path, p.Message, false
			if rest, ok := cutList(path, "$.providers"); ok && len(ts.Providers) > 0 {
				path, own = base+".providers"+rest, true
			} else if rest, ok := cutList(path, "$.apps"); ok && len(ts.Apps) > 0 {
				path, own = base+".apps"+rest, true
			}
			// A message naming another setting of the seeded objects
			// ("also $.apps[0].hosts[0]") names it where the file has it.
			if len(ts.Providers) > 0 {
				msg = strings.ReplaceAll(msg, "$.providers[", base+".providers[")
			}
			if len(ts.Apps) > 0 {
				msg = strings.ReplaceAll(msg, "$.apps[", base+".apps[")
			}
			switch {
			case own:
				pc.Add(p.Severity, path, "%s", msg)
			case p.Severity == SeverityError:
				pc.Add(p.Severity, path, "with tenant %q's own objects: %s", ts.ID, msg)
			}
		}
	}
}

// cutList returns what follows list in path when path is list or one of
// its elements' paths.
func cutList(path, list string) (string, bool) {
	rest, ok := strings.CutPrefix(path, list)
	if !ok || (rest != "" && rest[0] != '[' && rest[0] != '.') {
		return "", false
	}
	return rest, true
}
