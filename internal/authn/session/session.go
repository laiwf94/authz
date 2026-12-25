// Package session keeps server-side sessions: in memory, optionally backed by
// an append-only log or a storage.MVCC (see storage.go) so sessions and
// revocations survive restarts.
//
// The browser holds only a random 256-bit secret (inside a sealed cookie).
// The store keys sessions by a hash of that secret, so neither the log file
// nor the admin API ever contains a value that could be replayed as a cookie.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Defaults and limits.
const (
	DefaultIdleTimeout     = 8 * time.Hour
	DefaultAbsoluteTimeout = 24 * time.Hour
	DefaultMaxSessions     = 100_000
	DefaultMaxPerSubject   = 20
	// touchInterval bounds how often a session's last-seen time is written
	// to the log. Idle expiry is therefore accurate to this interval after a
	// restart, and only ever in the safe direction (earlier).
	touchInterval = time.Minute
	secretBytes   = 32
)

// compactSlack is how many dead records the log may hold beyond twice the
// live sessions before Sweep rewrites it.
var compactSlack = 1024

// Errors.
var (
	ErrNotFound    = errors.New("session: not found or expired")
	ErrFull        = errors.New("session: too many sessions")
	ErrUnavailable = errors.New("session: storage unavailable")
	ErrExpired     = errors.New("session: the identity provider's session has already ended")
)

// Session is one signed-in browser.
type Session struct {
	ID        string          `json:"id"` // public handle, safe to show and log
	Identity  policy.Identity `json:"identity"`
	CreatedAt time.Time       `json:"created_at"`
	LastSeen  time.Time       `json:"last_seen_at"`
	ExpiresAt time.Time       `json:"expires_at"` // absolute expiry

	// refresh is the identity provider's refresh token, sealed by the
	// caller: the store only keeps it, and it never leaves through List or
	// the admin API. revalidated is when the provider last confirmed the
	// session (CreatedAt until it first does).
	refresh       string
	revalidated   time.Time
	persistedSeen time.Time
	// sid is the identity provider's handle for its own session behind
	// this one (OpenID Connect sid), so a logout at the provider can name
	// it. Like refresh it stays out of List and the admin API.
	sid string
	// device and ip describe the browser that signed in: a short label
	// derived from its User-Agent and its address. They are for the user's
	// own sessions page, not for the admin API.
	device string
	ip     string
	// consistency is the authorization engine's consistency token from
	// this session's latest relationship check, read at consistencyRev:
	// the next check reads a snapshot at least as fresh. It is a cache,
	// kept in memory only; after a restart the next check starts afresh.
	consistency    string
	consistencyRev uint64
	// authTime and acr are when and how the user authenticated at the
	// identity provider (auth_time and acr, or AuthnInstant and
	// AuthnContextClassRef), for path rules that ask for a step-up; zero
	// when the provider did not say. stepUp names the rule a step-up login
	// was made for, so a session that fails it at once is not sent round
	// again.
	authTime time.Time
	acr      string
	stepUp   string
}

// copy returns a copy of s that shares no slice or map with it, so a
// caller cannot change the store's session or race with it.
func (s *Session) copy() Session {
	cp := *s
	cp.Identity = s.Identity.Clone()
	return cp
}

// Auth returns when and how the user authenticated at the provider.
func (s *Session) Auth() policy.Auth { return policy.Auth{Time: s.authTime, ACR: s.acr} }

// StepUp returns the path rule the session's login stepped up for, or "".
func (s *Session) StepUp() string { return s.stepUp }

// MaxStepUpBytes bounds the rule name a session keeps.
const MaxStepUpBytes = 64

// ErrBadClaims is an identity whose claims break the limits of
// policy.CleanClaims.
var ErrBadClaims = errors.New("session: claims are not clean or too large")

// ErrBadAuth is an acr or step-up rule name the store cannot keep.
var ErrBadAuth = errors.New("session: acr must be a valid authentication context class and step-up rule at most 64 printable ASCII characters")

func validAuth(acr, stepUp string) bool {
	if acr != "" && !policy.ValidACR(acr) {
		return false
	}
	if len(stepUp) > MaxStepUpBytes {
		return false
	}
	for i := 0; i < len(stepUp); i++ {
		if stepUp[i] < 0x21 || stepUp[i] > 0x7e {
			return false
		}
	}
	return true
}

// ConsistencyToken returns the consistency token of the session's latest
// relationship check, or "" when it has made none.
func (s *Session) ConsistencyToken() string { return s.consistency }

// MaxConsistencyTokenBytes bounds a consistency token the store keeps.
const MaxConsistencyTokenBytes = 512

// SetConsistency records the snapshot a relationship check of session id
// read: rev and its token. The token is kept only when rev is newer than
// the one the session holds, so concurrent checks finishing out of order
// never move the session back; a token that is empty or longer than
// MaxConsistencyTokenBytes is ignored. It reports whether the token was
// kept; a session that ended keeps nothing.
func (s *Store) SetConsistency(id string, rev uint64, token string) bool {
	if token == "" || len(token) > MaxConsistencyTokenBytes {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok || !s.live(sess, s.opts.Now()) || rev <= sess.consistencyRev {
		return false
	}
	sess.consistency, sess.consistencyRev = token, rev
	return true
}

// Device returns the label of the browser that signed in, or "".
func (s *Session) Device() string { return s.device }

// IP returns the address the session signed in from, or "".
func (s *Session) IP() string { return s.ip }

// MaxDeviceBytes bounds a device label the store keeps.
const MaxDeviceBytes = 64

// ErrBadDevice is a device label that is too long or not printable ASCII,
// or an address that does not parse.
var ErrBadDevice = errors.New("session: device must be at most 64 printable ASCII characters and ip a valid address")

// validDevice reports whether device and ip can be kept on a session.
func validDevice(device, ip string) bool {
	if len(device) > MaxDeviceBytes {
		return false
	}
	for i := 0; i < len(device); i++ {
		if device[i] < 0x20 || device[i] > 0x7e {
			return false
		}
	}
	if ip == "" {
		return true
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && !a.Is4In6() && a.Zone() == "" && a.String() == ip
}

// SID returns the identity provider's session handle, or "" when it gave
// none.
func (s *Session) SID() string { return s.sid }

// MaxSIDBytes bounds a provider session handle the store keeps.
const MaxSIDBytes = 255

// ErrBadSID is a provider session handle that is too long or not printable
// ASCII.
var ErrBadSID = errors.New("session: provider session id must be 1-255 printable ASCII characters")

// ValidSID reports whether sid can be kept as a provider session handle.
func ValidSID(sid string) bool {
	if sid == "" || len(sid) > MaxSIDBytes {
		return false
	}
	for i := 0; i < len(sid); i++ {
		if sid[i] < 0x21 || sid[i] > 0x7e {
			return false
		}
	}
	return true
}

// Revalidated returns when the identity provider last confirmed the
// session: its creation, or the latest accepted refresh.
func (s *Session) Revalidated() time.Time { return s.revalidated }

// MaxSealedRefreshBytes bounds a sealed refresh token the store keeps: the
// longest value internal/platform/seal opens.
const MaxSealedRefreshBytes = 4096

// ErrTooLarge is a sealed refresh token longer than MaxSealedRefreshBytes.
var ErrTooLarge = errors.New("session: sealed refresh token too large")

// Options configures a Store.
type Options struct {
	// Path of the append-only log; empty keeps sessions in memory only.
	Path string
	// Storage, when set, keeps the sessions in the sessions key space of
	// Scope in it instead of a log; Path must then be empty. Storage must
	// scope storage.SpaceSessions and Scope must exist and be enabled. The
	// store must be the only writer of the scope's sessions, and Close
	// does not close Storage.
	Storage *tenant.Store
	// Scope is the tenant or organization whose sessions the store keeps
	// in Storage.
	Scope tenant.Scope
	// Follower, with Storage, makes the store a reader of the sessions a
	// leader's store writes, replicated into Storage (see follower.go):
	// it changes nothing in Storage, takes in what replication brought
	// with Sync, keeps the touches of its lookups for TakeTouches, and
	// every other write fails with ErrReadOnly.
	Follower        bool
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	MaxSessions     int
	MaxPerSubject   int
	Now             func() time.Time
}

// Store holds sessions. It is safe for concurrent use.
type Store struct {
	opts Options

	mu        sync.Mutex
	byID      map[string]*Session
	bySubject map[string]map[string]bool
	// bySID indexes sessions by provider and provider session handle, for
	// back-channel logout.
	bySID map[string]map[string]bool
	log   *logFile // nil when in memory only or on storage

	kv    *tenant.Store // nil unless on storage
	scope tenant.Scope  // the scope of kv the sessions are kept in
	ownKV bool          // kv's MVCC was opened for this store, which closes it
	// dead holds the sessions dropped from memory (revoked or expired)
	// whose keys may still be in kv; the next commit deletes them.
	dead map[string]struct{}

	// follower is Options.Follower; synced is the revision of kv's MVCC
	// the follower has taken in, and touches the last-seen times of its
	// lookups that TakeTouches has not handed over yet, by session id.
	follower bool
	synced   storage.Revision
	touches  map[string]time.Time
}

// Open loads the log at opts.Path or the sessions in opts.Storage (if
// either), drops expired sessions and compacts the log or deletes their keys.
func Open(opts Options) (*Store, error) {
	if opts.Storage != nil && opts.Path != "" {
		return nil, ErrStorageAndPath
	}
	if opts.Follower && opts.Storage == nil {
		return nil, ErrFollowerStorage
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = DefaultIdleTimeout
	}
	if opts.AbsoluteTimeout <= 0 {
		opts.AbsoluteTimeout = DefaultAbsoluteTimeout
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = DefaultMaxSessions
	}
	if opts.MaxPerSubject <= 0 {
		opts.MaxPerSubject = DefaultMaxPerSubject
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Store{opts: opts, byID: map[string]*Session{}, bySubject: map[string]map[string]bool{},
		bySID: map[string]map[string]bool{}}
	if opts.Follower {
		if err := s.openFollower(opts.Storage, opts.Scope); err != nil {
			return nil, err
		}
		return s, nil
	}
	kv, scope, own := opts.Storage, opts.Scope, false
	if kv == nil && testStorage != nil {
		m, err := testStorage(opts.Path)
		if err != nil {
			return nil, err
		}
		if kv, err = ownedTenants(m); err != nil {
			return nil, err
		}
		scope, own = tenant.In(tenant.Default), true
	}
	if kv != nil {
		if err := s.openStorage(kv, scope, own); err != nil {
			if own {
				kv.MVCC().Close()
			}
			return nil, err
		}
		return s, nil
	}
	if opts.Path == "" {
		return s, nil
	}
	lf, sessions, err := openLog(opts.Path)
	if err != nil {
		return nil, err
	}
	s.log = lf
	now := opts.Now()
	for _, sess := range sessions {
		if s.live(sess, now) {
			s.index(sess)
		}
	}
	if err := s.log.compact(s.snapshot()); err != nil {
		s.log.close()
		return nil, err
	}
	return s, nil
}

// SetTimeouts changes the idle and absolute timeouts (after a configuration
// reload). The idle timeout applies to existing sessions at once; the
// absolute timeout applies to sessions created from now on.
func (s *Store) SetTimeouts(idle, absolute time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idle > 0 {
		s.opts.IdleTimeout = idle
	}
	if absolute > 0 {
		s.opts.AbsoluteTimeout = absolute
	}
}

// Close releases the log file. It does not close Options.Storage.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownKV {
		s.ownKV = false
		return s.kv.MVCC().Close()
	}
	if s.log == nil {
		return nil
	}
	return s.log.close()
}

func subjectKey(provider, subject string) string { return provider + "\x00" + subject }

// IDFromSecret derives the public session id from the cookie secret.
func IDFromSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:16])
}

func (s *Store) live(sess *Session, now time.Time) bool {
	return now.Before(sess.ExpiresAt) && now.Sub(sess.LastSeen) < s.opts.IdleTimeout
}

func (s *Store) index(sess *Session) {
	s.byID[sess.ID] = sess
	k := subjectKey(sess.Identity.Provider, sess.Identity.Subject)
	if s.bySubject[k] == nil {
		s.bySubject[k] = map[string]bool{}
	}
	s.bySubject[k][sess.ID] = true
	if sess.sid != "" {
		k := subjectKey(sess.Identity.Provider, sess.sid)
		if s.bySID[k] == nil {
			s.bySID[k] = map[string]bool{}
		}
		s.bySID[k][sess.ID] = true
	}
}

func (s *Store) unindex(sess *Session) {
	delete(s.byID, sess.ID)
	if s.dead != nil {
		s.dead[sess.ID] = struct{}{}
	}
	k := subjectKey(sess.Identity.Provider, sess.Identity.Subject)
	delete(s.bySubject[k], sess.ID)
	if len(s.bySubject[k]) == 0 {
		delete(s.bySubject, k)
	}
	if sess.sid != "" {
		k := subjectKey(sess.Identity.Provider, sess.sid)
		delete(s.bySID[k], sess.ID)
		if len(s.bySID[k]) == 0 {
			delete(s.bySID, k)
		}
	}
}

func (s *Store) snapshot() []*Session {
	out := make([]*Session, 0, len(s.byID))
	for _, sess := range s.byID {
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Create starts a session for id and returns the cookie secret. The
// absolute expiry is the configured timeout, or notAfter if that is earlier
// (an identity provider may cap the session, e.g. SAML SessionNotOnOrAfter).
func (s *Store) Create(id policy.Identity, notAfter time.Time) (string, *Session, error) {
	return s.CreateWithRefresh(id, notAfter, "")
}

// CreateWithRefresh is Create for a session the identity provider can be
// asked about again: sealedRefresh is its refresh token, already sealed by
// the caller, kept until the session ends and handed back by Due.
func (s *Store) CreateWithRefresh(id policy.Identity, notAfter time.Time, sealedRefresh string) (string, *Session, error) {
	return s.CreateWith(id, Extra{NotAfter: notAfter, Refresh: sealedRefresh})
}

// Extra is what a login may add to a session beyond the identity.
type Extra struct {
	// NotAfter caps the absolute expiry (zero: the configured timeout).
	NotAfter time.Time
	// Refresh is the provider's refresh token, already sealed by the
	// caller.
	Refresh string
	// SID is the provider's handle for its session (OpenID Connect sid),
	// indexed so EndProviderSessions can find the session by it.
	SID string
	// Device is a short label for the browser (see MaxDeviceBytes) and IP
	// the address it signed in from, in netip's canonical form. Both are
	// shown on the user's own sessions page.
	Device string
	IP     string
	// AuthTime and ACR are when and how the user authenticated at the
	// provider; StepUp names the path rule the login stepped up for.
	AuthTime time.Time
	ACR      string
	StepUp   string
}

// CreateWith is Create with everything a login can bring.
func (s *Store) CreateWith(id policy.Identity, e Extra) (string, *Session, error) {
	if s.follower {
		return "", nil, ErrReadOnly
	}
	notAfter, sealedRefresh := e.NotAfter, e.Refresh
	if len(sealedRefresh) > MaxSealedRefreshBytes {
		return "", nil, ErrTooLarge
	}
	if e.SID != "" && !ValidSID(e.SID) {
		return "", nil, ErrBadSID
	}
	if !validDevice(e.Device, e.IP) {
		return "", nil, ErrBadDevice
	}
	if !validAuth(e.ACR, e.StepUp) {
		return "", nil, ErrBadAuth
	}
	if err := policy.CheckClaims(id.Claims); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrBadClaims, err)
	}
	// The store keeps its own copy: the caller's slices and maps are its own.
	id = id.Clone()
	var raw [secretBytes]byte
	_, _ = rand.Read(raw[:])
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	exp := now.Add(s.opts.AbsoluteTimeout)
	if !notAfter.IsZero() && notAfter.Before(exp) {
		exp = notAfter
	}
	if !exp.After(now) {
		return "", nil, ErrExpired
	}
	sess := &Session{ID: IDFromSecret(secret), Identity: id, CreatedAt: now, LastSeen: now, ExpiresAt: exp,
		refresh: sealedRefresh, revalidated: now, persistedSeen: now, sid: e.SID,
		device: e.Device, ip: e.IP, authTime: e.AuthTime, acr: e.ACR, stepUp: e.StepUp}

	if len(s.byID) >= s.opts.MaxSessions {
		s.sweepLocked(now)
		if len(s.byID) >= s.opts.MaxSessions {
			return "", nil, ErrFull
		}
	}
	// Keep at most MaxPerSubject sessions per user: the oldest are revoked.
	var evict []*Session
	if ids := s.bySubject[subjectKey(id.Provider, id.Subject)]; len(ids) >= s.opts.MaxPerSubject {
		for sid := range ids {
			evict = append(evict, s.byID[sid])
		}
		sort.Slice(evict, func(i, j int) bool { return evict[i].CreatedAt.Before(evict[j].CreatedAt) })
		evict = evict[:len(evict)-s.opts.MaxPerSubject+1]
	}
	recs := []record{createRecord(sess)}
	for _, e := range evict {
		recs = append(recs, record{Op: opRevoke, ID: e.ID})
	}
	if err := s.append(true, recs...); err != nil {
		return "", nil, err
	}
	for _, e := range evict {
		s.unindex(e)
		delete(s.dead, e.ID) // the commit deleted it
	}
	s.index(sess)
	cp := sess.copy()
	return secret, &cp, nil
}

// Lookup returns the live session for a cookie secret and refreshes its
// idle timer.
func (s *Store) Lookup(secret string) (*Session, error) {
	id := IDFromSecret(secret)
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	if !s.live(sess, now) {
		s.unindex(sess)
		return nil, ErrNotFound
	}
	sess.LastSeen = now
	if now.Sub(sess.persistedSeen) >= touchInterval {
		// A lost touch only makes a session expire earlier, so touches are
		// not fsynced and a failed touch does not fail the request, unless
		// it failed because the session's tenant or organization is
		// disabled: then the session stops working until it is enabled.
		err := s.append(false, record{Op: opTouch, ID: id, Time: now})
		if err == nil {
			sess.persistedSeen = now
		} else if errors.Is(err, tenant.ErrDisabled) {
			return nil, err
		}
	}
	cp := sess.copy()
	return &cp, nil
}

// Get returns a copy of the live session with public handle id, without
// touching its idle timer: for the admin API, which looks at a session
// without using it.
func (s *Store) Get(id string) (*Session, bool) {
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok || !s.live(sess, now) {
		return nil, false
	}
	cp := sess.copy()
	return &cp, true
}

// Due is a session whose identity provider should be asked again.
type Due struct {
	ID          string
	Subject     string
	Refresh     string    // sealed; "" when the provider issued none
	Revalidated time.Time // last confirmation
}

// Due returns the live sessions of provider last confirmed at or before
// before, oldest confirmation first, at most limit of them (0: all).
func (s *Store) Due(provider string, before time.Time, limit int) []Due {
	now := s.opts.Now()
	s.mu.Lock()
	var out []Due
	for k, set := range s.bySubject {
		if p, _, _ := strings.Cut(k, "\x00"); p != provider {
			continue
		}
		for id := range set {
			sess := s.byID[id]
			if s.live(sess, now) && !sess.revalidated.After(before) {
				out = append(out, Due{ID: id, Subject: sess.Identity.Subject, Refresh: sess.refresh, Revalidated: sess.revalidated})
			}
		}
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Revalidated.Equal(out[j].Revalidated) {
			return out[i].Revalidated.Before(out[j].Revalidated)
		}
		return out[i].ID < out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Revalidated records that the identity provider confirmed the session at
// at. A non-empty sealedRefresh replaces the stored refresh token (the
// provider rotated it) and is fsynced before Revalidated returns, since the
// old token may no longer work. Without one the record is not fsynced: a
// lost confirmation only makes the session due again sooner. It returns
// ErrNotFound when the session ended in the meantime.
func (s *Store) Revalidated(id, sealedRefresh string, at time.Time) error {
	if s.follower {
		return ErrReadOnly
	}
	if len(sealedRefresh) > MaxSealedRefreshBytes {
		return ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok || !s.live(sess, s.opts.Now()) {
		return ErrNotFound
	}
	rotated := sealedRefresh != "" && sealedRefresh != sess.refresh
	rec := record{Op: opRevalidate, ID: id, Time: at}
	if rotated {
		rec.Refresh = sealedRefresh
	}
	if err := s.append(rotated, rec); err != nil {
		if rotated {
			// The provider may already refuse the old token; keep the new
			// one in memory so this process can go on using it.
			sess.refresh = sealedRefresh
		}
		return err
	}
	if rotated {
		sess.refresh = sealedRefresh
	}
	if at.After(sess.revalidated) {
		sess.revalidated = at
	}
	return nil
}

// Revoke ends the session with this public id. It returns false if no such
// live session exists. The session stops working immediately even if the
// log write fails; the error then says the revocation may not survive a
// restart.
func (s *Store) Revoke(id string) (bool, error) {
	if s.follower {
		return false, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok {
		return false, nil
	}
	s.unindex(sess)
	return true, s.append(true, record{Op: opRevoke, ID: id})
}

// RevokeSubject ends every session of one user and returns how many. An
// empty provider matches the subject at every provider.
func (s *Store) RevokeSubject(provider, subject string) (int, error) {
	if s.follower {
		return 0, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for k, set := range s.bySubject {
		p, sub, _ := strings.Cut(k, "\x00")
		if sub == subject && (provider == "" || p == provider) {
			for id := range set {
				ids = append(ids, id)
			}
		}
	}
	recs := make([]record, 0, len(ids))
	for _, id := range ids {
		recs = append(recs, record{Op: opRevoke, ID: id})
		s.unindex(s.byID[id])
	}
	if len(recs) == 0 {
		return 0, nil
	}
	return len(recs), s.append(true, recs...)
}

// Ended is a session EndProviderSessions ended.
type Ended struct {
	ID      string
	Subject string
}

// EndProviderSessions ends the sessions of provider that a logout at the
// provider names, as OpenID Connect Back-Channel Logout 1.0 section 2.7
// asks: with sid, the sessions carrying that provider session handle (and,
// with subject too, only those of that subject); with subject alone, every
// session of the subject at the provider. At least one must be non-empty.
// The sessions stop working at once; the error says the revocations may not
// survive a restart. The ended sessions are returned in id order.
func (s *Store) EndProviderSessions(provider, subject, sid string) ([]Ended, error) {
	if s.follower {
		return nil, ErrReadOnly
	}
	if provider == "" || (subject == "" && sid == "") {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var set map[string]bool
	if sid != "" {
		set = s.bySID[subjectKey(provider, sid)]
	} else {
		set = s.bySubject[subjectKey(provider, subject)]
	}
	var out []Ended
	for id := range set {
		sess := s.byID[id]
		if subject != "" && sess.Identity.Subject != subject {
			continue
		}
		out = append(out, Ended{ID: id, Subject: sess.Identity.Subject})
	}
	if len(out) == 0 {
		return nil, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	recs := make([]record, len(out))
	for i, e := range out {
		recs[i] = record{Op: opRevoke, ID: e.ID}
		s.unindex(s.byID[e.ID])
	}
	return out, s.append(true, recs...)
}

// UserSessions returns the live sessions of one user at one provider, most
// recently used first (ties by id), for the user's own sessions page.
func (s *Store) UserSessions(provider, subject string) []Session {
	now := s.opts.Now()
	s.mu.Lock()
	var out []Session
	for id := range s.bySubject[subjectKey(provider, subject)] {
		if sess := s.byID[id]; s.live(sess, now) {
			out = append(out, sess.copy())
		}
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RevokeUser ends the session with this public id only if it belongs to
// subject at provider, so a user can end their own sessions and no one
// else's. It returns false when there is no such live session of theirs.
// Like Revoke, the session stops working even if the log write fails.
func (s *Store) RevokeUser(provider, subject, id string) (bool, error) {
	if s.follower {
		return false, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok || sess.Identity.Provider != provider || sess.Identity.Subject != subject || !s.live(sess, s.opts.Now()) {
		return false, nil
	}
	s.unindex(sess)
	return true, s.append(true, record{Op: opRevoke, ID: id})
}

// List returns live sessions, oldest first. A non-empty subject filters to
// that user (any provider).
func (s *Store) List(subject string, limit int) []Session {
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Session
	for _, sess := range s.snapshot() {
		if !s.live(sess, now) || (subject != "" && sess.Identity.Subject != subject) {
			continue
		}
		out = append(out, sess.copy())
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// Len returns the number of sessions held, including ones that expired
// since the last sweep.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

// Sweep drops expired sessions from memory and compacts the log when it
// holds mostly dead records, or deletes their keys from Options.Storage.
// Call it periodically.
func (s *Store) Sweep() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.opts.Now())
	if s.follower {
		return nil // the leader deletes the rows of expired sessions
	}
	if s.kv != nil {
		return s.commitLocked(nil)
	}
	if s.log != nil && s.log.records() > 2*len(s.byID)+compactSlack {
		return s.log.compact(s.snapshot())
	}
	return nil
}

func (s *Store) sweepLocked(now time.Time) {
	for _, sess := range s.byID {
		if !s.live(sess, now) {
			s.unindex(sess)
		}
	}
}

// append makes recs part of the log, or commits them to the storage; with
// sync the log fsyncs them before returning (a storage commit is always as
// durable as the MVCC makes it).
func (s *Store) append(sync bool, recs ...record) error {
	if s.follower {
		return s.keepTouches(recs)
	}
	if s.kv != nil {
		return s.commitLocked(recs)
	}
	if s.log == nil {
		return nil
	}
	return s.log.append(sync, recs)
}
