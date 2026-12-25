// Package tenant is the platform's tenant and organization model: a
// registry of tenants and the organizations inside them, kept in a
// storage.MVCC, and scoped transactions that read and write a track's rows
// for exactly one tenant and organization.
//
// A tenant is an isolated deployment of the whole platform inside one
// process: its own providers, apps, users, sessions, relationships, MCP
// policies and audit records. An organization is a group of members inside
// a tenant (a customer of a B2B application, a department), and holds rows
// of its own. A Scope names one of them: a tenant, or an organization in a
// tenant.
//
// Isolation is enforced by construction. A Tx is bound to one Scope when it
// is opened and only takes keys as tuples of strings within a key space;
// it prefixes every key with its scope's tenant and organization, tuple
// encoded (storage.AppendString), so no part a caller passes can end the
// prefix early or name another scope's keys, and it never hands out a raw
// key or a key outside its prefix. Code that holds a Tx therefore cannot
// read or change another tenant's rows, or another organization's in the
// same tenant, whatever strings it is given.
//
// Keys, part of the on-disk format:
//
//	registry   SpaceTenants "t" tenant          -> Tenant as JSON
//	           SpaceTenants "o" tenant org      -> Organization as JSON
//	rows       <space> tenant org <parts...>    -> the track's value
//
// Rows of a whole tenant have the empty organization. A Store scopes only
// the key spaces it is given: a space it was not given is refused, so a
// store can share an MVCC with code that keeps its own layout in another
// space.
package tenant

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Default is the tenant that single-tenant configurations live in.
const Default = "default"

// MaxIDLen is the longest tenant or organization ID: a DNS label, so a
// tenant can be resolved from a host name.
const MaxIDLen = 63

// Errors returned by the package. They are wrapped with detail.
var (
	// ErrInvalid is a malformed ID, scope, space or record.
	ErrInvalid = errors.New("tenant: invalid argument")
	// ErrNotFound is a tenant or organization that does not exist.
	ErrNotFound = errors.New("tenant: not found")
	// ErrExists is a tenant or organization created twice.
	ErrExists = errors.New("tenant: already exists")
	// ErrDisabled is a transaction on a disabled tenant.
	ErrDisabled = errors.New("tenant: disabled")
	// ErrReadOnly is a write in a View transaction, or through a Tx after
	// its function returned.
	ErrReadOnly = errors.New("tenant: transaction is read-only")
)

// ValidID checks a tenant or organization ID: 1 to 63 characters of
// lowercase letters, digits and hyphens, starting and ending with a letter
// or a digit (a DNS label).
func ValidID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: empty ID", ErrInvalid)
	}
	if len(id) > MaxIDLen {
		return fmt.Errorf("%w: ID of %d characters exceeds %d", ErrInvalid, len(id), MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0 && i < len(id)-1:
		default:
			return fmt.Errorf("%w: ID %q: use lowercase letters, digits and inner hyphens", ErrInvalid, id)
		}
	}
	return nil
}

// Scope is a tenant, or an organization in a tenant when Org is set.
type Scope struct {
	Tenant string
	Org    string
}

// In is the scope of a whole tenant.
func In(tenant string) Scope { return Scope{Tenant: tenant} }

// InOrg is the scope of an organization in a tenant.
func InOrg(tenant, org string) Scope { return Scope{Tenant: tenant, Org: org} }

// Validate checks both IDs.
func (s Scope) Validate() error {
	if err := ValidID(s.Tenant); err != nil {
		return fmt.Errorf("tenant: %w", err)
	}
	if s.Org != "" {
		if err := ValidID(s.Org); err != nil {
			return fmt.Errorf("organization: %w", err)
		}
	}
	return nil
}

// IsOrg reports whether the scope is an organization.
func (s Scope) IsOrg() bool { return s.Org != "" }

// TenantScope is the scope of s's whole tenant.
func (s Scope) TenantScope() Scope { return Scope{Tenant: s.Tenant} }

// String is "tenant" or "tenant/org".
func (s Scope) String() string {
	if s.Org == "" {
		return s.Tenant
	}
	return s.Tenant + "/" + s.Org
}

type scopeKey struct{}

// WithScope returns ctx carrying s, for a request whose tenant has been
// resolved.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

// FromContext returns the scope WithScope or WithResolution put in ctx.
func FromContext(ctx context.Context) (Scope, bool) {
	switch v := ctx.Value(scopeKey{}).(type) {
	case Scope:
		return v, true
	case *Resolution:
		return v.Scope, true
	}
	return Scope{}, false
}

// Tenant is a registered tenant.
type Tenant struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name,omitempty"`
	Disabled    bool      `json:"disabled,omitempty"`
	Created     time.Time `json:"created"`
}

// Organization is a registered organization in a tenant.
type Organization struct {
	Tenant      string    `json:"tenant"`
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name,omitempty"`
	Disabled    bool      `json:"disabled,omitempty"`
	Created     time.Time `json:"created"`
}

// Scope is the organization's scope.
func (o Organization) Scope() Scope { return InOrg(o.Tenant, o.ID) }
