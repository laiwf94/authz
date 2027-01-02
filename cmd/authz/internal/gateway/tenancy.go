package gateway

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"sync"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/server"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/replication"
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
	// fence guards mvcc: every write goes through it, and once a newer
	// epoch promoted elsewhere fences this leader, writes fail with
	// replication.ErrFenced. Nil without data_dir.
	fence *replication.Fence
	// scopes holds the store of every scope other than the default
	// tenant's that the gateway has opened; nil without tenancy.
	scopes *scopeSessions
	// directory signs in the tenants' directory users, kept in tenants;
	// nil without tenants and on a follower, whose copy of the store
	// cannot count failed sign-ins.
	directory *server.DirectoryLogin
	// closeBreach closes the breached-password data the directory's
	// password store reads; nil without a directory.
	closeBreach io.Closer
	// mailQueue delivers the directory's emails through the submission
	// server of the smtp settings; nil with a pickup directory or none.
	// mailObserve, set before it runs, sees each delivery attempt.
	mailQueue   *mail.Queue
	mailObserve func(mail.Outcome)
}

// sessionsOf returns the store of scope sc: sessions for the zero scope
// and the default tenant's, else the scope's, opened the first time.
// Without tenancy only the default tenant has sessions.
func (ss *sessionStorage) sessionsOf(sc tenant.Scope) (*session.Store, error) {
	if sc == (tenant.Scope{}) || sc == ss.def {
		return ss.sessions, nil
	}
	if ss.scopes == nil {
		return nil, fmt.Errorf("%w: scope %s: this gateway has no tenancy", tenant.ErrNotFound, sc)
	}
	return ss.scopes.get(sc)
}

// eachSessions calls fn with every store the gateway has open, the
// default tenant's first, which it names with the zero scope.
func (ss *sessionStorage) eachSessions(fn func(tenant.Scope, *session.Store)) {
	fn(tenant.Scope{}, ss.sessions)
	if ss.scopes != nil {
		ss.scopes.each(fn)
	}
}

// scopeSessions opens the session store of each scope other than the
// default tenant's once, and keeps it. It is the server's
// Tenancy.Sessions, so the server, a leader storing its followers'
// touches and a follower taking in replicated batches all use one store
// a scope. The server closes the stores it was given; closing a store
// over a tenant.Store closes nothing it holds, so the store stays usable
// for whoever still has it.
type scopeSessions struct {
	open func(tenant.Scope) (*session.Store, error)
	mu   sync.Mutex
	m    map[tenant.Scope]*session.Store
}

func newScopeSessions(open func(tenant.Scope) (*session.Store, error)) *scopeSessions {
	return &scopeSessions{open: open, m: map[tenant.Scope]*session.Store{}}
}

// get returns sc's store, opening it the first time. A failed open is not
// kept, so the next call tries again. The scope must be usable: a store
// is not opened for a scope the registry does not hold or has disabled.
func (s *scopeSessions) get(sc tenant.Scope) (*session.Store, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.m[sc]; st != nil {
		return st, nil
	}
	st, err := s.open(sc)
	if err != nil {
		return nil, err
	}
	s.m[sc] = st
	return st, nil
}

// each calls fn with every open store, in no particular order.
func (s *scopeSessions) each(fn func(tenant.Scope, *session.Store)) {
	s.mu.Lock()
	list := make(map[tenant.Scope]*session.Store, len(s.m))
	maps.Copy(list, s.m)
	s.mu.Unlock()
	for sc, st := range list {
		fn(sc, st)
	}
}

// close closes the gateway's sessions and the MVCC under them. The server
// must have closed the stores Tenancy.Sessions opened first.
func (ss *sessionStorage) close() error {
	err := ss.sessions.Close()
	if ss.closeBreach != nil {
		err = errors.Join(err, ss.closeBreach.Close())
	}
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
		leader     *promotion.Leader
	)
	if st.dataDir != "" {
		start := time.Now()
		if err := promotion.CheckLayout(st.dataDir, false, PromoteCommand); err != nil {
			return nil, fmt.Errorf("data directory: %w", err)
		}
		var err error
		if leader, err = promotion.OpenLeader(st.dataDir); err != nil {
			return nil, fmt.Errorf("data directory: %w", err)
		}
		// Every write goes through the fence; the replication server
		// serves the store under it.
		m, closeStore = leader.Fence.Store(), leader.Close
		attrs := []any{"data_dir", st.dataDir, "revision", uint64(leader.Disk.Head()), "epoch", leader.Fence.Epoch().Epoch}
		if leader.Promoted {
			attrs = append(attrs, "promoted_copy", true)
		}
		log.Info("sessions on disk", append(attrs, "open_seconds", time.Since(start).Seconds())...)
		if by, ok := leader.Fence.Fenced(); ok {
			log.Warn("this leader was fenced by a newer epoch promoted elsewhere; it refuses writes", "epoch", leader.Fence.Epoch().Epoch, "fenced_by", by)
		}
	} else {
		ms := memstore.New()
		m, closeStore = ms, ms.Close
	}
	ss, err := openTenancy(m, cfg, getenv, timeouts)
	if err != nil {
		return nil, errors.Join(err, closeStore())
	}
	ss.closeStore = closeStore
	if leader != nil {
		ss.mvcc, ss.fence = leader.Disk, leader.Fence
	}
	return ss, nil
}

// openTenancy registers the tenants of cfg's tenancy section in m, with
// the providers and apps each one seeds, and opens the default tenant's
// sessions in it. With timeouts.Follower, m is a follower's copy of its
// leader's store: nothing is registered, since the leader did that and
// the copy cannot be written, and every scope's sessions are opened as a
// follower's.
func openTenancy(m storage.MVCC, cfg *config.Config, getenv func(string) string, timeouts session.Options) (*sessionStorage, error) {
	ten, publicURL := &cfg.Tenancy, cfg.PublicURL
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers,
		storage.SpaceDirectory}})
	if err != nil {
		return nil, err
	}
	objs, err := tenantconfig.New(ts, getenv)
	if err != nil {
		return nil, err
	}
	if !timeouts.Follower {
		if err := seedTenants(ts, objs, cfg); err != nil {
			return nil, err
		}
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
	ro.Usable, ro.Check = ts.Usable, ts.Check
	rv, err := tenant.NewResolver(ro)
	if err != nil {
		ss.sessions.Close()
		return nil, fmt.Errorf("tenancy: %w", err)
	}
	// Each tenant is served with its own providers and apps composed
	// with the file (objs.Config); the server builds them again after a
	// write to them (serve wires objs.OnChange to TenantChanged, and a
	// follower calls it for each tenant a replicated batch changed).
	ss.scopes = newScopeSessions(func(sc tenant.Scope) (*session.Store, error) {
		if err := ts.Usable(sc); err != nil {
			return nil, err
		}
		o := timeouts
		o.Storage, o.Scope = ts, sc
		return session.Open(o)
	})
	ss.tenancy = &server.Tenancy{Resolver: rv, Sessions: ss.scopes.get, Config: objs.Config, Objects: objs}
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

// openDirectory keeps the tenants' users, their passwords and the failed
// sign-in counters in the registry's MVCC, for password providers. It
// needs that MVCC (a data directory or tenancy) and a leader: a follower
// cannot count failures in its copy, so it serves no password sign-ins.
// pw sets the passwords' argon2id defaults, hashing concurrency, the
// default password policy and the breached-password check it applies,
// whose file or directory stays open until close.
func (ss *sessionStorage) openDirectory(follower bool, now func() time.Time, pw config.Passwords) error {
	if ss.tenants == nil || follower {
		return nil
	}
	clk := nowClock{Clock: clock.Real(), now: now}
	users, err := directory.New(ss.tenants, directory.Options{Clock: clk})
	if err != nil {
		return err
	}
	o := pw.StoreOptions()
	o.Clock = clk
	ck, closeBreach, err := pw.Breach.Open(nil)
	if err != nil {
		return err
	}
	o.Breach = ck
	pws, err := password.NewStore(ss.tenants, o)
	if err != nil {
		return errors.Join(fmt.Errorf("passwords: %w", err), closeBreach.Close())
	}
	lo, err := lockout.New(ss.tenants, lockout.Options{Clock: clk})
	if err != nil {
		return errors.Join(fmt.Errorf("sign-in lockout: %w", err), closeBreach.Close())
	}
	ss.directory = &server.DirectoryLogin{Users: users, Passwords: pws, Lockout: lo}
	ss.closeBreach = closeBreach
	return nil
}

// openEmails turns on the email verification, change-of-email and
// recovery links of the directory's users, sealed with keys and sent from
// the address from: written as files to the pickup directory dir, or
// queued in the store for the submission server of sm, signed with its
// DKIM key. Without a directory, or without dir or a server, there are
// none.
func (ss *sessionStorage) openEmails(keys *seal.Keyring, now func() time.Time, dir, from string, sm smtpSettings, log *slog.Logger) error {
	if ss.directory == nil || (dir == "" && sm.addr == "") {
		return nil
	}
	clk := nowClock{Clock: clock.Real(), now: now}
	es, err := emailtoken.New(ss.tenants, keys, ss.directory.Users, emailtoken.Options{Clock: clk})
	if err != nil {
		return fmt.Errorf("email links: %w", err)
	}
	var sender mail.Sender = &mail.Pickup{Dir: dir, Now: now}
	if sm.addr != "" {
		d, err := sm.dkim()
		if err != nil {
			return fmt.Errorf("dkim: %w", err)
		}
		q, err := mail.NewQueue(ss.tenants, sm.smtp(), mail.QueueOptions{Clock: clk, DKIM: d, Log: log,
			Observe: func(o mail.Outcome) {
				if ss.mailObserve != nil {
					ss.mailObserve(o)
				}
			}})
		if err != nil {
			return fmt.Errorf("mail queue: %w", err)
		}
		ss.mailQueue, sender = q, q
	}
	ss.directory.Emails, ss.directory.Mail, ss.directory.MailFrom = es, sender, from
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
	// The password store is built once, with these.
	if started.Passwords.Argon2id != cur.Passwords.Argon2id {
		out = append(out, "passwords.argon2id")
	}
	if started.Passwords.MaxConcurrentHashes != cur.Passwords.MaxConcurrentHashes {
		out = append(out, "passwords.max_concurrent_hashes")
	}
	if started.Passwords.Policy != cur.Passwords.Policy {
		out = append(out, "passwords.policy")
	}
	if started.Passwords.Breach != cur.Passwords.Breach {
		out = append(out, "passwords.breach")
	}
	return out
}
