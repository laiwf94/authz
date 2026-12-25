package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/server"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// sessionStorage is where the gateway keeps its sessions: the log of
// session_file (or memory) without data_dir and tenancy, or else a
// storage.MVCC (a disk store under data_dir, or memory) holding the
// tenant registry and each scope's sessions.
type sessionStorage struct {
	// sessions are the gateway's own: the admin API's, and those of the
	// default tenant's requests.
	sessions *session.Store
	// tenancy is the server's Tenancy; nil without a tenancy section.
	tenancy *server.Tenancy
	// tenants is the registry; nil without data_dir and tenancy.
	tenants *tenant.Store
	// objects are the tenants' own providers and apps, in the same
	// MVCC; nil when tenants is.
	objects *tenantconfig.Store
	// def is the scope of sessions in tenants.
	def tenant.Scope
	// closeStore closes the MVCC; nil without one.
	closeStore func() error
	// mvcc is the disk store under data_dir that holds the sessions; nil
	// without data_dir.
	mvcc storage.MVCC
}

// close closes the gateway's sessions and the MVCC under them. The server
// must have closed the stores Tenancy.Sessions opened first.
func (ss *sessionStorage) close() error {
	err := ss.sessions.Close()
	if ss.closeStore != nil {
		err = errors.Join(err, ss.closeStore())
	}
	return err
}

// openSessionStorage opens where st and cfg say the sessions are kept,
// registers the tenants of cfg's tenancy section with the providers and
// apps they seed, and builds the server's Tenancy from it. getenv
// resolves the client_secret_env of the providers tenants keep in the
// store when they are checked; nil treats every variable as empty.
func openSessionStorage(st settings, cfg *config.Config, getenv func(string) string, now func() time.Time, log *slog.Logger) (*sessionStorage, error) {
	timeouts := session.Options{IdleTimeout: time.Duration(cfg.Session.IdleTimeout),
		AbsoluteTimeout: time.Duration(cfg.Session.AbsoluteTimeout), Now: now}
	ten := &cfg.Tenancy
	if st.dataDir == "" && !ten.Enabled() {
		o := timeouts
		o.Path = st.sessionFile
		s, err := session.Open(o)
		if err != nil {
			return nil, err
		}
		return &sessionStorage{sessions: s}, nil
	}
	if st.sessionFile != "" {
		if st.dataDir != "" {
			return nil, errors.New("set the data directory or the session file, not both: the data directory holds the sessions")
		}
		return nil, errors.New("a session file cannot hold the sessions of tenants; use a data directory with tenancy")
	}
	var (
		m          storage.MVCC
		closeStore func() error
	)
	if st.dataDir != "" {
		start := time.Now()
		ds, err := diskstore.Open(st.dataDir, diskstore.Options{})
		if err != nil {
			return nil, fmt.Errorf("data directory: %w", err)
		}
		m, closeStore = ds, ds.Close
		log.Info("sessions on disk", "data_dir", st.dataDir, "open_seconds", time.Since(start).Seconds())
	} else {
		ms := memstore.New()
		m, closeStore = ms, ms.Close
	}
	ss, err := openTenancy(m, cfg, getenv, timeouts)
	if err != nil {
		return nil, errors.Join(err, closeStore())
	}
	ss.closeStore = closeStore
	if st.dataDir != "" {
		ss.mvcc = m
	}
	return ss, nil
}

// openTenancy registers the tenants of cfg's tenancy section in m, with
// the providers and apps each one seeds, and opens the default tenant's
// sessions in it.
func openTenancy(m storage.MVCC, cfg *config.Config, getenv func(string) string, timeouts session.Options) (*sessionStorage, error) {
	ten, publicURL := &cfg.Tenancy, cfg.PublicURL
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers}})
	if err != nil {
		return nil, err
	}
	objs, err := tenantconfig.New(ts, getenv)
	if err != nil {
		return nil, err
	}
	if err := seedTenants(ts, objs, cfg); err != nil {
		return nil, err
	}
	ss := &sessionStorage{tenants: ts, objects: objs, def: tenant.In(ten.Default())}
	o := timeouts
	o.Storage, o.Scope = ts, ss.def
	if ss.sessions, err = session.Open(o); err != nil {
		return nil, fmt.Errorf("sessions of %s: %w", ss.def, err)
	}
	if !ten.Enabled() {
		return ss, nil
	}
	ro := ten.ResolverOptions(publicURL, server.TenantCookieBase)
	ro.Usable = ts.Usable
	rv, err := tenant.NewResolver(ro)
	if err != nil {
		ss.sessions.Close()
		return nil, fmt.Errorf("tenancy: %w", err)
	}
	// Each tenant is served with its own providers and apps composed
	// with the file (objs.Config); the server builds them again after a
	// write to them (serve wires objs.OnChange to TenantChanged).
	ss.tenancy = &server.Tenancy{Resolver: rv, Sessions: func(sc tenant.Scope) (*session.Store, error) {
		o := timeouts
		o.Storage, o.Scope = ts, sc
		return session.Open(o)
	}, Config: objs.Config, Objects: objs}
	return ss, nil
}

// seedTenants registers the default tenant and the tenants and
// organizations cfg's tenancy section lists: each one missing is created,
// and each listed one gets the file's display name and disabled flag.
// Scopes the registry holds that the file does not list are left as they
// are. The providers and apps a tenant lists are stored as its own
// (tenantconfig.Store.Seed), checked against cfg.
func seedTenants(ts *tenant.Store, objs *tenantconfig.Store, cfg *config.Config) error {
	if _, err := ts.EnsureTenant(cfg.Tenancy.Default()); err != nil {
		return fmt.Errorf("default tenant: %w", err)
	}
	for _, t := range cfg.Tenancy.Tenants {
		if err := seedTenant(ts, objs, cfg, t); err != nil {
			return fmt.Errorf("tenant %s: %w", t.ID, err)
		}
	}
	return nil
}

func seedTenant(ts *tenant.Store, objs *tenantconfig.Store, cfg *config.Config, t config.TenantSeed) error {
	cur, err := ts.Tenant(t.ID)
	switch {
	case errors.Is(err, tenant.ErrNotFound):
		_, err = ts.CreateTenant(tenant.Tenant{ID: t.ID, DisplayName: t.DisplayName})
	case err == nil && (cur.DisplayName != t.DisplayName || cur.Disabled):
		_, err = ts.UpdateTenant(t.ID, func(x *tenant.Tenant) error {
			x.DisplayName, x.Disabled = t.DisplayName, false
			return nil
		})
	}
	if err != nil {
		return err
	}
	// Objects are stored while the tenant is enabled; it is disabled
	// last.
	if len(t.Providers) > 0 || len(t.Apps) > 0 {
		if _, err := objs.Seed(cfg, t.ID, tenantconfig.Objects{Providers: t.Providers, Apps: t.Apps}); err != nil {
			return err
		}
	}
	// Organizations are created while the tenant is enabled; it is
	// disabled last.
	for _, o := range t.Organizations {
		cur, err := ts.Org(t.ID, o.ID)
		switch {
		case errors.Is(err, tenant.ErrNotFound):
			if _, err = ts.CreateOrg(tenant.Organization{Tenant: t.ID, ID: o.ID, DisplayName: o.DisplayName, Disabled: o.Disabled}); err != nil {
				return fmt.Errorf("organization %s: %w", o.ID, err)
			}
		case err != nil:
			return fmt.Errorf("organization %s: %w", o.ID, err)
		case cur.DisplayName != o.DisplayName || cur.Disabled != o.Disabled:
			if _, err := ts.UpdateOrg(t.ID, o.ID, func(x *tenant.Organization) error {
				x.DisplayName, x.Disabled = o.DisplayName, o.Disabled
				return nil
			}); err != nil {
				return fmt.Errorf("organization %s: %w", o.ID, err)
			}
		}
	}
	if t.Disabled {
		_, err = ts.UpdateTenant(t.ID, func(x *tenant.Tenant) error {
			x.Disabled = true
			return nil
		})
	}
	return err
}

// openOrgs keeps the members and invitations of the tenants'
// organizations in the registry's MVCC, invitation links sealed with
// keys (the cookie key ring, so a link stops opening once the keys that
// sealed it are rotated out), on the server's Tenancy. Without tenancy
// there are no organizations to keep.
func (ss *sessionStorage) openOrgs(keys *seal.Keyring, now func() time.Time) error {
	if ss.tenancy == nil {
		return nil
	}
	st, err := orgs.New(ss.tenants, keys, orgs.Options{Clock: nowClock{Clock: clock.Real(), now: now}})
	if err != nil {
		return fmt.Errorf("organizations: %w", err)
	}
	ss.tenancy.Orgs = st
	return nil
}

// nowClock is the real clock telling the gateway's time.
type nowClock struct {
	clock.Clock
	now func() time.Time
}

func (c nowClock) Now() time.Time { return c.now() }

// tenancyChanges lists what a reloaded configuration changes that the
// running resolver was built from, which applies on restart.
func tenancyChanges(started, cur *config.Config) []string {
	var out []string
	if !reflect.DeepEqual(started.Tenancy, cur.Tenancy) {
		out = append(out, "tenancy")
	}
	if started.Tenancy.Enabled() && started.PublicURL != cur.PublicURL {
		out = append(out, "public_url")
	}
	return out
}
