# Identity providers

`authz gateway` signs people in through OpenID Connect and SAML 2.0
providers. Each entry of the config file's `providers` list is one provider,
and an app names the providers its users may sign in with. This page covers
how the gateway authenticates to a provider and how it trusts one:

- client secrets and `private_key_jwt`
- pushed authorization requests
- multi-tenant issuers
- signed SAML metadata that refreshes on a schedule

It also lists the products these settings are tested against.

Every refusal below has an exact reason. The reason appears in the
gateway's log line, its audit record and the `reason` label of
`wicket_logins_total`. The browser gets a generic error page with a
reference to the log line.

## OpenID Connect

```json
{
  "public_url": "https://auth.example.com",
  "providers": [{
    "id": "corp", "type": "oidc", "display_name": "Corporate account",
    "issuer": "https://idp.example.com",
    "client_id": "gateway", "client_secret_env": "CORP_SECRET"
  }],
  "apps": [{"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["corp"], "allow": {"any_user": true}}]
}
```

The gateway reads the provider's discovery document at
`<issuer>/.well-known/openid-configuration` and its key set. It signs users
in with the authorization code flow and S256 PKCE. Register
`<public_url>/callback/<id>` as the redirect URI at the provider
(`https://auth.example.com/callback/corp` here). `ca_file` adds a CA for a
provider whose certificate the system does not trust.
`authz gateway check -online` fetches discovery and the keys and reports
what it found, without starting the gateway.

### Client authentication

`client_auth` takes four values:

| Value | Meaning |
| --- | --- |
| `client_secret_basic` | The default. The client secret goes in HTTP Basic authentication. |
| `client_secret_post` | The client secret goes in the form body. |
| `private_key_jwt` | No shared secret. See below. |
| `none` | A public client. Not allowed with introspection. |

The secret comes from `client_secret_env` or `client_secret_file`, never
from the config file itself.

With `private_key_jwt` (OpenID Connect Core section 9, RFC 7523), the
gateway proves who it is with a one-minute JWT signed by a key on a
rotating ring:

- The provider verifies the JWT against the public keys the gateway
  publishes at `<public_url>/jwks/client`. Register that URL at the
  provider as the client's JWKS URI.
- `client_key_alg` picks the ring: `ES256` (the default), `RS256` or
  `EdDSA`. Providers that use the same algorithm share a ring.
- `client_assertion_audience` is `token_endpoint` (the default, which every
  provider takes) or `issuer` (which RFC 7523bis recommends).
- Rotation: `WICKET_CLIENT_ROTATE_EVERY` (default 168h) sets how long a key
  signs, and `WICKET_CLIENT_OVERLAP` (default 1h) how long a retired key
  stays published. The ring publishes the next key a whole period before
  it signs with it, so a provider that caches the key set never sees an
  unknown key and nothing changes at the provider.
- The rings live in `WICKET_KEYS_FILE` with the gateway's other keys
  ([docs/DESIGN.md](DESIGN.md#key-rings-in-the-gateway)).

```json
{
  "id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "gateway",
  "client_auth": "private_key_jwt", "client_key_alg": "ES256", "client_assertion_audience": "issuer"
}
```

### Pushed authorization requests

With a pushed authorization request (RFC 9126), the gateway posts the
authorization request to the provider's
`pushed_authorization_request_endpoint`, with its client authentication.
The browser then carries only `client_id` and the `request_uri` the
provider returned. Nothing in the request can be read or changed in the
browser.

`par` says when a request is pushed:

| Value | When |
| --- | --- |
| `auto` | The default. When discovery says `require_pushed_authorization_requests`. |
| `always` | For every login. Use this for a provider that requires PAR of this client only, which discovery cannot show. Discovery fails if the provider has no PAR endpoint. |
| `never` | Never. Discovery fails if the provider requires PAR. |

`par_fallback` says what happens when a push gets no answer (unreachable,
429 or 5xx):

- `refuse` (the default): the login fails with `par_failed` (502).
- `redirect`: the request goes through the browser instead, unless the
  provider requires PAR.

A push the provider refuses (400 or 401) is never retried through the
browser.

## Multi-tenant providers

Some providers serve many tenants from one discovery document and one key
set, and each tenant's tokens name their own issuer. Microsoft Entra ID's
`organizations` and `common` endpoints are the best-known example: they
publish the issuer `https://login.microsoftonline.com/{tenantid}/v2.0`,
and each token says which tenant issued it in its `tid` claim. Two easy
mistakes are dangerous here:

- A relying party that accepts any issuer of that shape signs in the users
  of every tenant in the world.
- One that reads `tid` without comparing it with `iss` can be told one
  tenant's token came from another.

`issuer_template` makes a provider multi-tenant:

```json
{
  "id": "entra", "type": "oidc", "display_name": "Work account",
  "issuer": "https://login.microsoftonline.com/organizations/v2.0",
  "issuer_template": "https://login.microsoftonline.com/{tenantid}/v2.0",
  "tenants": ["9188040d-6c67-4c5b-b112-36a304b66dad", "72f988bf-86f1-41af-91ab-2d7cd011db47"],
  "client_id": "gateway", "client_secret_env": "ENTRA_SECRET"
}
```

- `issuer` is where discovery is fetched. That document may publish
  `issuer` itself or the template.
- `issuer_template` is the issuer of each tenant's tokens, with
  `{tenantid}` (once) where the tenant goes. It must give an https URL
  with no query or fragment.
- `tenants` is the allow-list: 1 to 1,000 tenant ids, compared exactly.
  Case matters, so list the ids as the provider writes them.
- `tenant_claim` names the claim that carries the tenant. The default is
  `tid`.

Every token from the provider is checked in this order, after its
signature: ID tokens at sign-in and on refresh, back-channel logout
tokens, access tokens presented to an app's `bearer`, and introspection
answers.

| Check | Reason when it fails |
| --- | --- |
| The tenant claim is 1-64 letters, digits, `.`, `_` or `-` | `<token>_tenant_missing` |
| The tenant is in `tenants` | `<token>_tenant_not_allowed` (the message names the tenant) |
| `iss` is exactly the template with that tenant in it | `<token>_wrong_issuer` |

`<token>` is `id_token`, `logout_token` or `access_token`. A refused
sign-in gets a 400 and creates no session. A refused refresh ends the
session as `refresh_refused`.

A subject is unique only within its issuer. The gateway therefore names a
multi-tenant provider's user `<tenant>/<sub>`: in `X-Auth-User`, in the
upstream token's `sub`, in audit records and in the admin API. Two tenants
that hand out the same `sub` are two users. A back-channel logout from one
tenant ends only that tenant's user.

### Rules by tenant

`tid` is a claim like any other, so an app or a path rule can hold users to
some of the allowed tenants:

```json
{
  "id": "payroll", "hosts": ["payroll.example.com"], "providers": ["entra"],
  "allow": {"claims": [{"claim": "tid", "equals": "9188040d-6c67-4c5b-b112-36a304b66dad"}]}
}
```

### Changing the allow-list

Edit `tenants` and reload: send SIGHUP or call `POST /admin/reload`. A
gateway started from the platform config file (`-config`) picks up the
change on its own, within seconds. A tenant you add can sign in at
once. A tenant you remove is refused at its next sign-in, refresh and
bearer token.

Sessions that the removed tenant's users already hold end with the
reload ([#274](https://github.com/laiwf94/authz/issues/274)). The next
request each one makes to forward-auth or the sessions page is answered as
if the user were signed out (401 with the login redirect), and the session
is ended and recorded as `session_ended` with the reason
`tenant_not_allowed`, and counted in
`wicket_sessions_ended_total{reason="tenant_not_allowed"}`.
`POST /admin/explain` answers for such a session as for no session and
leaves it in place. The tenant of a session is the part of its subject
before the first `/`.

### Trying it locally

`authz fakeidp` can act as a multi-tenant provider. Discovery, at its
issuer URL, publishes `issuer_template`, and `user_tenants` puts each demo
user (alice, bob, carol) in a tenant:

```json
{
  "issuer": "https://127.0.0.1:9443",
  "issuer_template": "https://127.0.0.1:9443/{tenantid}/v2.0",
  "user_tenants": {"alice": "contoso", "bob": "fabrikam", "carol": "northwind"},
  "clients": [{"id": "gateway", "secret_env": "ENTRA_SECRET", "redirect_uris": ["https://auth.example.com/callback/entra"]}]
}
```

```console
$ authz fakeidp gencert -dir certs -hosts 127.0.0.1
$ ENTRA_SECRET=dev-secret authz fakeidp -config fakeidp.json -addr 127.0.0.1:9443 \
    -tls-cert certs/tls.pem -tls-key certs/tls-key.pem
```

Point a provider with `"issuer": "https://127.0.0.1:9443"`, the template
above, `"tenants": ["contoso", "fabrikam"]` and
`"ca_file": "certs/ca.pem"` at it. Then check the setup with
`authz gateway check -online`.

`TestGatewayMultiTenantEndToEnd` (`cmd/authz/multitenant_e2e_test.go`) runs
this setup through the binary, with three tenants of which two are
allowed, on every CI run:

1. `authz gateway check -online` accepts the setup.
2. alice and bob sign in as `<tenant>/alice` and `<tenant>/bob`.
3. A `tid` rule lets only alice's tenant into a payroll app.
4. carol is refused with `id_token_tenant_not_allowed`, which is logged and
   counted.
5. carol signs in after a reload adds her tenant.
6. bob's next sign-in is refused after a reload drops his tenant.
7. SIGTERM stops both processes cleanly.

## SAML 2.0

```json
{
  "id": "partner", "type": "saml", "display_name": "Partner SSO",
  "idp_metadata_url": "https://idp.partner.example/metadata",
  "idp_metadata_signing_cert_file": "/etc/authz/partner-metadata-signer.pem",
  "idp_metadata_refresh": "6h",
  "sp_key_file": "/etc/authz/sp-key.pem", "sp_cert_file": "/etc/authz/sp.pem", "sign_requests": true
}
```

- The gateway's metadata for the provider is at
  `<public_url>/saml/<id>/metadata`, and its ACS is
  `<public_url>/saml/<id>/acs`.
- Responses and assertions must be signed by a certificate in the
  provider's metadata.
- With `sp_key_file` the gateway can take encrypted assertions, and with
  `sign_requests` it signs its AuthnRequests.
- Metadata comes from `idp_metadata_file` or `idp_metadata_url`.

### Signed metadata and refresh

`idp_metadata_signing_cert_file` is a PEM bundle of the certificates the
metadata must be signed by. When it is set, unsigned metadata is refused,
at load and at every reload. The signature is held to a strict shape:

- an enveloped signature over the root `EntityDescriptor`
- one Reference to that element's unique ID
- exclusive canonicalization
- SHA-2
- a certificate that is valid now

Only the signed bytes are read.

`idp_metadata_refresh` (1m to 168h) fetches `idp_metadata_url` again on a
schedule. It needs the signing certificate, because unsigned metadata is
never taken on a schedule.

- A shorter `cacheDuration` in the document brings the next fetch forward,
  and so does reaching half the time left before `validUntil`.
- After a failure the gateway retries from one minute, doubling up to the
  period.

A new copy is used only when it passes every check below. Otherwise the
copy in use stays and the refresh is counted under its reason:

| Check | Reason |
| --- | --- |
| Fetched | `metadata_fetch_failed` |
| Well-formed | `metadata_malformed` |
| Signed | `metadata_unsigned` |
| Signed by a configured certificate, in the strict shape | `metadata_signature_invalid` |
| Its `validUntil` has not passed | `metadata_expired` |
| Not older than the copy in use: its `validUntil` is not earlier, and it has one if the copy in use did | `metadata_stale` |
| The same `entityID` | `metadata_entity_changed` |
| Does not demand signed requests the gateway does not send | `metadata_incompatible` |

Refreshes are counted in
`wicket_saml_metadata_refreshes_total{provider,result}`. The result is
`updated`, `unchanged` or one of the reasons above.

Metadata whose `validUntil` has passed is never used. Until a refresh
brings a current copy, sign-ins fail with 502 `metadata_expired`, and so
do ACS responses and logout messages. `authz gateway check` warns when
metadata expires within a week and is not refreshed.

## Tested against

`.github/workflows/interop.yml` runs the gateway against real products
([docs/DESIGN.md](DESIGN.md), "Interop matrix"):

| Row | Keycloak | SimpleSAMLphp |
| --- | --- | --- |
| Code flow, S256 PKCE required by the client | yes | - |
| `private_key_jwt`, keys fetched from `/jwks/client` | yes | - |
| PAR required by the client (`par` `always`) | yes | - |
| SAML response and assertion both signed | yes | yes |
| SAML assertion encrypted to the SP certificate | yes | yes |
| Signed metadata over https, refreshed on its schedule | - | yes |
| Key rotation mid-run | realm key and client key | IdP signing key |

Multi-tenant issuers are covered by the end-to-end test above. The
provider attack suites in `internal/authn/server/providerattacks_test.go`
cover the rest: issuer confusion across tenants, metadata signed by the
wrong key, expired or rolled-back metadata, and PAR `request_uri` replay.
