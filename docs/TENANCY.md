# Tenants and organizations

`authz gateway` can serve many tenants from one process. Each tenant has its
own identity providers, apps and access rules, its own sessions and
cookies, and its own organizations. An organization has members, roles and
invitations. This guide explains how to turn tenancy on, give each tenant
its own sign-on and invite people into an organization. It follows the
setup that `TestGatewayTenancyEndToEnd` (cmd/authz) runs through the binary.
docs/DESIGN.md covers how it works inside ("Tenancy in the gateway" and
the sections after it).

## Terms

- **Tenant.** A customer of the platform, such as `acme`. Its rows
  (sessions, configuration objects, organization members) are kept apart
  from every other tenant's in the store layer: each read and write goes
  through a transaction scoped to one tenant, which cannot reach another
  tenant's rows.
- **Organization.** A group inside a tenant, such as `acme/eng`. It is
  served with its tenant's providers and apps, has a scope of its own for
  sessions and members, and is the only place an `org` access rule can be
  met.
- **Scope.** A tenant or an organization. Each scope has an address (a
  public URL), a cookie and a session store of its own.
- **Default tenant.** `default`. It is served at `public_url` with the
  configuration file's providers and apps. A gateway without tenancy
  serves only this tenant.

## Turning tenancy on

Add a `tenancy` member to the gateway's configuration and give the
gateway a data directory (`data_dir` or `WICKET_DATA_DIR`). The tenant
registry, every scope's sessions, the tenants' own providers and apps and
the organizations' members are all kept there. This file gives acme and
globex a provider and a wiki app each. Both wikis use the same host,
`wiki.example.com`:

```json
{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "staff", "type": "oidc", "display_name": "Staff",
    "issuer": "https://idp.example.com", "client_id": "staff", "client_secret_env": "STAFF_SECRET"}],
  "apps": [{"id": "home", "hosts": ["home.example.com"], "providers": ["staff"],
    "allow": {"any_user": true}}],
  "tenancy": {
    "path_prefix": "/t",
    "hosts": {"login.globex.example": "globex"},
    "login_hint_domains": {"acme.example": "acme"},
    "tenants": [
      {"id": "acme", "display_name": "Acme",
       "organizations": [{"id": "eng", "display_name": "Acme Engineering"}],
       "providers": [{"id": "acme-sso", "type": "oidc", "display_name": "Acme SSO",
         "issuer": "https://sso.acme.example", "client_id": "gateway", "client_secret_env": "ACME_SECRET"}],
       "apps": [{"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["acme-sso"],
         "allow": {"any_user": true},
         "paths": [{"path": "/eng", "allow": {"org": {"roles": ["dev"]}}}]}]},
      {"id": "globex", "display_name": "Globex",
       "organizations": [{"id": "ops"}],
       "providers": [{"id": "globex-sso", "type": "oidc", "display_name": "Globex SSO",
         "issuer": "https://sso.globex.example", "client_id": "gateway", "client_secret_env": "GLOBEX_SECRET"}],
       "apps": [{"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["globex-sso"],
         "allow": {"any_user": true}}]}
    ]
  }
}
```

Run `authz gateway check gateway.json` first. It checks the `tenancy`
member with the resolver's own rules, and each tenant's providers and
apps combined with the rest of the file. Each problem is reported at the
setting it is about, for example `$.tenancy.tenants[0].apps[0].hosts[0]`.

| Member | Meaning |
|---|---|
| `host_suffix` | `<tenant>.<host_suffix>` serves that tenant |
| `hosts` | a host for a tenant (`acme`) or an organization (`acme/eng`) |
| `path_prefix` | `<prefix>/<tenant>` and `<prefix>/<tenant>/o/<org>` serve that scope |
| `login_hint_domains` | `/login?login_hint=user@acme.example` signs in at that scope |
| `default_tenant` | where requests that name no tenant go (`default` when empty) |
| `require_tenant` | refuse requests that name no tenant (404 `tenant_required`) |
| `tenants` | tenants to register at start-up, with `display_name`, `disabled`, `organizations`, `providers` and `apps` |

At least one of the first four is required. A path prefix may not hide
one of the gateway's own routes, and a host in `hosts` may not be
`public_url`'s.

The tenants and organizations in the file are registered when the
gateway starts. Ones that are missing are created, and listed ones get
the file's display name and `disabled` flag. Scopes the registry holds
that the file does not list are kept. A request for a missing scope is
answered 404 `tenant_not_found`, and one for a disabled scope 403
`tenant_disabled`. These answers are never served from the default
tenant. The `tenancy` member is read once, at start-up: a reload that
changes it logs that the change applies at the next restart. The rest of
the reload applies at once.

## Addresses, cookies and callbacks

With the file above, the gateway at `https://auth.example.com` serves:

| Scope | Address | Cookie |
|---|---|---|
| default | `https://auth.example.com` | `__Host-wicket` |
| acme | `https://auth.example.com/t/acme` | `__Host-wicket.acme` |
| acme/eng | `https://auth.example.com/t/acme/o/eng` | `__Host-wicket.acme.eng` |
| globex | `https://login.globex.example` (and `/t/globex`) | `__Host-wicket.globex` |

Every route of the gateway is served under each address: `/login`,
`/callback/<provider>`, `/auth`, `/logout`, the sessions page and the
SAML endpoints. Each scope's cookie is the gateway's cookie name followed
by `.<tenant>` or `.<tenant>.<org>`. So a browser holds one session per
scope even where scopes share a host, and a session made in one scope is
unknown in every other scope, whatever name it is sent under.

Register each address's callback with the provider. The gateway sends
`<address>/callback/<provider>` as the redirect URI. A provider that
users sign in to at a tenant and at its organizations needs a callback
for each: acme's needs `https://auth.example.com/t/acme/callback/acme-sso`
and `https://auth.example.com/t/acme/o/eng/callback/acme-sso`. SAML
providers get one service provider per scope: each scope has its own
entity ID, ACS and single logout, and the scope's metadata is at its
address.

The proxy in front of the gateway sends forward-auth requests to the
scope's address, for example `/t/acme/auth` for acme's wiki. The proxy
configurations in docs/proxies.md work unchanged, with the address's
path in front of `/auth`.

## Each tenant's providers and apps

A tenant with providers of its own is served with those in place of the
file's providers. A tenant with apps of its own is served with those in
place of the file's apps. The file still gives everything else: the
public URL, timeouts and keys, and whichever of the two lists the tenant
does not set. Its organizations are served with the tenant's objects. A
tenant with no objects of its own is served with the file as it is, at
no cost.

The objects live in the data directory. You can write them in two ways:

- **The file, as a seed.** `providers` and `apps` in a `tenancy.tenants`
  entry are stored when the gateway starts. Each listed object replaces
  the stored one with the same ID. Objects the file does not list are
  kept. A start with the same file writes nothing.
- **The admin API**, on the admin listener with the admin token:

  | Call | Does |
  |---|---|
  | `GET /admin/tenants/{tenant}/config` | all the tenant's objects |
  | `PUT /admin/tenants/{tenant}/config` `{"providers": [...], "apps": [...]}` | exactly these objects, in one commit (`{}` serves the file's again) |
  | `GET`, `PUT`, `DELETE /admin/tenants/{tenant}/providers/{id}` | one provider |
  | `GET`, `PUT`, `DELETE /admin/tenants/{tenant}/apps/{id}` | one app |

Every write is checked with the rules a file is checked with, on the
tenant's objects combined with the running file. A write that does not
combine is refused with 400 `invalid_config` and the problems. Client
secrets are never stored: give `client_secret_env` or
`client_secret_file`. The next request to the tenant is served with the
write; requests already in flight finish with what they started with. If
a tenant's providers cannot be built (for example, its identity provider
is down), only that tenant is refused, with 503 `tenant_unavailable` and
`Retry-After`.

## Organizations: members, roles and invitations

An organization's members are users of its tenant's providers, named by
provider and subject, each with up to 32 roles. The roles mean nothing
until an access rule names them.

The admin API, under `/admin/tenants/{tenant}/orgs/{org}/`:

| Call | Does |
|---|---|
| `GET members` | list members |
| `PUT members/{provider}/{sub}` `{"roles": ["dev"], "email": "..."}` | add or replace a member |
| `DELETE members/{provider}/{sub}` | remove a member |
| `POST invitations` `{"email", "roles", "ttl_seconds", "invited_by"}` | make an invitation; the answer holds its `url` |
| `GET invitations`, `GET invitations/{id}` | list, read (tokens are never shown again) |
| `DELETE invitations/{id}` | revoke a pending invitation |

For example, to invite alice to acme's engineering organization with the
dev role:

```sh
curl -s -H "Authorization: Bearer $WICKET_ADMIN_TOKEN" \
  -d '{"email":"alice@example.org","roles":["dev"]}' \
  http://127.0.0.1:4181/admin/tenants/acme/orgs/eng/invitations
```

The answer's `url` is the accept page at the organization's address:
`https://auth.example.com/t/acme/o/eng/invitation?token=...`. Send it to
alice. An invitation lasts 7 days by default and 30 at most. It can be
accepted once. When it names an email address, only a user whose
provider asserts that address can accept it. For an OpenID provider, the
email must be verified.

When alice opens the link:

1. If she is not signed in at the organization's address, the page offers
   the tenant's providers. Signing in there brings her back to the page.
   A session at the tenant's own address does not count, because the
   organization is a scope of its own.
2. Signed in, she gets a form to accept. The form works only for her
   session, that invitation and that address.
3. Accepting makes her a member with the invitation's roles, added to any
   roles she already holds. The same commit marks the invitation
   accepted, so of two acceptances of one link exactly one succeeds.

A link opened at another scope's address is redirected to the
organization's address. A used, revoked or expired link is answered 410.
A link changed in any way, or moved to another organization, is refused.

## Access rules that need an organization

`allow.org`, on an app or on one of its path rules, admits members of the
request's organization. `roles` lists roles the member must all hold, and
`any_roles` lists roles of which the member must hold one. `{}` admits any
member. With the file above, acme's wiki lets any acme user in, but `/eng`
needs the dev role in the organization the request is made in:

| Request | Answer |
|---|---|
| alice, signed in at `/t/acme`, opens `/eng` | 403, `org_required`: no organization at the tenant's address |
| alice, signed in at `/t/acme/o/eng`, before accepting | 403, `org_not_member` |
| alice, at `/t/acme/o/eng`, after accepting | 200 |
| a member without dev, at `/t/acme/o/eng` | 403, `org_role_missing` |

The membership is read on each request that needs it, so a role granted
or taken through the admin API counts on the next request, with no new
sign-in. `POST /admin/explain` with `"tenant": "acme/eng"` shows the
membership and why each rule holds or does not hold.

## Admin calls for one scope

Session calls take the scope. `GET /admin/sessions?tenant=acme`,
`DELETE /admin/sessions/{id}?tenant=acme/eng`, and
`POST /admin/sessions/revoke` or `POST /admin/explain` with
`"tenant": "acme"` work on that scope's sessions only. A session of
another scope is 404 there. Without `tenant`, a call works on the default
tenant. On a gateway without tenancy, a `tenant` is refused with 400
rather than ignored.

## Audit

Every record and log line made for a scope carries `tenant` (`acme` or
`acme/eng`). The tenancy-specific events are:

- `tenant_config_written` and `tenant_config_rejected`
- `org_member_written`, `org_invitation_written` and
  `org_invitation_accepted`
- `org_request_rejected`, with a `reason`: `invalid_token`, `expired`,
  `revoked`, `already_accepted`, `wrong_user`, `csrf_token_invalid` or
  `not_signed_in`

Refused requests are `access_denied` with the reason, as without tenancy.
`wicket_org_invitations_accepted_total` counts acceptances by result.

## Moving a single-tenant gateway to tenancy

An existing configuration becomes the default tenant. Its providers,
apps, `public_url` and cookie are unchanged, so nothing changes for its
users:

1. Add a `tenancy` section, set `data_dir` (or `WICKET_DATA_DIR`), and
   remove `session_file` (`WICKET_SESSION_FILE`). A session file cannot
   hold tenants' sessions, so the two are refused together.
2. Run `authz gateway check`, then restart the gateway.

Sessions in a data directory written before tenancy are moved into the
default tenant the first time the gateway opens it. Sessions in a session
file are not read from the data directory, so users of a gateway that
used `session_file` sign in once after the move. Other tenants then get
their providers and apps from the seed or the admin API.

## Limits

One node serves 10,000 tenants. In CI, an idle tenant costs about 2.3 KB
of resident memory (the limit is 4 KB), and tenant routing adds about
0.6 µs to a request (the limit is 1 µs). `BenchmarkTenantRouting` and
`BenchmarkTenantMemory` measure these; bench/README.md and docs/DESIGN.md
("10,000 tenants on one node") explain how.

The isolation fuzz tests call every forward-auth route and identity
admin endpoint at random across tenants. They check from the stored rows
that no call reads or changes another tenant's rows:
`FuzzTenantIsolation` (gateway), `FuzzAuthzTenantIsolation`
(authorization API) and the MCP admin API's.
