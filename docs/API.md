# Protecting an API for browsers and services

`authz gateway` puts one API behind one set of rules for every kind of
caller: people in a browser with a session cookie, developers with a token
from `authz login`, and services with OAuth access tokens, plain or bound to
a key or a certificate. The API itself reads only the gateway's `X-Auth-*`
headers and never sees a cookie decision or a token check. This page walks
through such an API, the configuration it needs, what each caller does and
what each gets back. The internals of each check are in
[DESIGN.md](DESIGN.md#access-tokens-85).

The whole page runs end to end in CI as `TestAPIForBrowsersAndServices`
([cmd/authz/api_e2e_test.go](../cmd/authz/api_e2e_test.go)). It uses the
built `authz fakeidp`, `authz gateway` and `authz login` binaries behind a
TLS proxy that behaves as the nginx configuration below.

## The API

An orders API at `https://orders.example.com`, known to the identity
provider by the resource indicator `https://orders.example`:

| Request | Who may |
|---|---|
| `GET /health` | anyone |
| `GET /orders` | any signed-in user; a token with `orders:read` |
| `POST /orders` | a token with `orders:write` (services only) |
| `/admin` | the `admins` group, in a browser or with a token |
| anything else | any signed-in user, any token for the API |

## Gateway configuration

```json
{
  "public_url": "https://orders.example.com/_wicket",
  "providers": [
    {
      "id": "corp",
      "type": "oidc",
      "issuer": "https://idp.example.com",
      "client_id": "orders-web",
      "client_secret_env": "ORDERS_WEB_SECRET",
      "introspection": {"cache_ttl": "30s", "negative_ttl": "5s"}
    }
  ],
  "apps": [
    {
      "id": "orders",
      "hosts": ["orders.example.com"],
      "providers": ["corp"],
      "allow": {"any_user": true},
      "public": ["/health"],
      "bearer": {
        "audiences": ["https://orders.example"],
        "introspect": "corp",
        "mtls": {"format": "escaped-pem", "header": "X-Client-Cert"}
      },
      "paths": [
        {"path": "/orders", "methods": ["GET"], "allow": {"any_user": true, "scopes": ["orders:read"]}},
        {"path": "/orders", "methods": ["POST"], "allow": {"scopes": ["orders:write"]}},
        {"path": "/admin", "allow": {"groups": ["admins"]}}
      ]
    }
  ]
}
```

What each part does:

- **`bearer.audiences`** turns on the token path. A token must have an
  `aud` naming one of these, so a token minted for another API is refused.
  An app without `bearer.audiences` reads no `Authorization` header.
- **`scopes`** in an `allow` are conditions on tokens only, because they
  describe what a client was delegated. A browser session is the user, and
  `any_user`, `emails`, `email_domains`, `groups` and `claims` decide it.
  With `scopes` and none of those lists, as on `POST /orders`, the rule
  admits tokens and no session. `audiences` in an `allow` narrows a rule to
  some of the app's audiences in the same way.
- **`introspect`** names the provider whose introspection endpoint
  (RFC 7662) answers for tokens that are not RFC 9068 JWTs, such as opaque
  developer tokens. The endpoint comes from the provider's discovery
  document, or from `introspection.endpoint`. Answers are cached for at
  most `cache_ttl` and never past the token's `exp`, so a revoked token is
  refused at most `cache_ttl` after its revocation. Inactive answers are
  cached for `negative_ttl`.
- **`mtls`** says where the proxy puts the client certificate it saw, for
  certificate-bound tokens (RFC 8705). The formats are `rfc9440`
  (`Client-Cert`), `escaped-pem` (nginx), `base64-der` (Traefik, HAProxy)
  and `xfcc` (Envoy). The header is believed only from the gateway's
  trusted proxies (`WICKET_TRUSTED_PROXIES`, loopback by default).
- DPoP-bound tokens (RFC 9449) need no setting. `bearer.dpop` can require
  them (`required`), require server nonces (`nonce`), or narrow the proof
  algorithms and their maximum age.

The gateway refuses a configuration with token conditions on an app
without `bearer.audiences`, or with an `introspect` that does not name one
of the app's OpenID Connect providers, or names one with `client_auth`
`none`, which has no credentials to introspect with. `authz gateway check
-online` also fetches every provider's metadata.

## The proxy

The proxy sends every request to forward-auth with the caller's
`Cookie`, `Authorization` and `DPoP` headers. It adds the client
certificate of the TLS connection, and never a certificate header the
caller wrote. It sends a browser that must sign in to the login URL, and
passes every other refusal back with the gateway's `WWW-Authenticate`,
because API clients act on it.

For nginx, this is the configuration in
[proxies.md](proxies.md#nginx-auth_request) with four additions. nginx
already copies the caller's headers into the `auth_request` subrequest, so
`Authorization` and `DPoP` need no line.

1. Ask for a client certificate without verifying it against a CA.
   RFC 8705 lets services use self-signed certificates, because the
   binding is the token's thumbprint of the certificate.
2. Forward the certificate in the header `bearer.mtls` names. Setting it
   in the auth location replaces any copy the caller sent, and an empty
   value (no certificate) drops it.
3. Keep the challenge with `auth_request_set`.
4. Redirect only browsers to sign in, and answer anything else with the
   status and challenge.

```nginx
# http context
map "$http_accept|$auth_redirect" $wicket_sign_in {
  default         0;
  "~text/html.*\|." 1;   # a browser, and the gateway gave a login URL
}

server {
  listen 443 ssl;
  server_name orders.example.com;
  ssl_verify_client optional_no_ca;                          # 1

  location = /_wicket/auth {
    internal;
    proxy_pass http://gateway:4180/auth?app=orders;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-Proto  $scheme;
    proxy_set_header X-Forwarded-Host   $http_host;
    proxy_set_header X-Forwarded-Uri    $request_uri;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Client-Cert      $ssl_client_escaped_cert; # 2
  }

  location / {
    auth_request /_wicket/auth;
    # ... the auth_request_set and proxy_set_header lines of proxies.md ...
    auth_request_set $auth_challenge $upstream_http_www_authenticate; # 3
    error_page 401 = @unauthorized;
    error_page 403 = @forbidden;
    proxy_pass http://myapp:8080;
  }

  location @unauthorized {                                    # 4
    add_header WWW-Authenticate $auth_challenge always;
    if ($wicket_sign_in) { return 302 $auth_redirect; }
    return 401;
  }

  location @forbidden {
    add_header WWW-Authenticate $auth_challenge always;
    return 403;
  }
}
```

With `bearer.dpop.nonce`, also keep and return `DPoP-Nonce` the same way.
`TestAPIForBrowsersAndServices` drives its proxy by this contract, with
the certificate in an RFC 9440 `Client-Cert` header.

## The callers

### A person in a browser

A browser without a session is sent to sign in at `corp` and comes back
to the page it asked for. With the session cookie, `GET /orders` and, for
an `admins` member, `/admin` are let through, and the app gets
`X-Auth-User`, `X-Auth-Email`, `X-Auth-Groups` and `X-Auth-Provider`.
`POST /orders` is a 403, because only tokens with `orders:write` may place
orders.

### A developer on the command line

`authz login` signs in through the browser, or with a device code over
SSH, and keeps the tokens in the system keychain. Ask for the API's
resource and the scopes the calls need:

```console
$ authz login -issuer https://idp.example.com -client-id authz-cli \
    -resource https://orders.example -scope "openid offline_access orders:read"
$ curl -H "Authorization: Bearer $(authz login token)" https://orders.example.com/orders
```

`AUTHZ_LOGIN_ISSUER`, `AUTHZ_LOGIN_CLIENT_ID` and `AUTHZ_LOGIN_SCOPE` set
the defaults of the three flags. `authz login token` renews the access
token with the refresh token when it is about to expire. Many providers
issue opaque access tokens to such clients, and the gateway checks those
through introspection. The developer is let through as themselves, with
their groups, and held to the token's scopes, so `POST /orders` is a 403
`insufficient_scope`. `authz login logout` revokes the tokens at the
provider, and the gateway refuses the access token as
`access_token_inactive` once its cached answer ends.

### A service with an access token

A backend service uses the client credentials grant for itself and names
the API (RFC 8707). A provider issuing RFC 9068 JWTs returns one the
gateway verifies with the provider's keys, without a call per request:

```console
$ curl -u billing:$BILLING_SECRET https://idp.example.com/token \
    -d grant_type=client_credentials -d resource=https://orders.example \
    -d "scope=orders:read orders:write"
$ curl -H "Authorization: Bearer $TOKEN" -X POST https://orders.example.com/orders
```

The app sees the token's `sub` as `X-Auth-User`. In a client credentials
token, that is usually the client ID. A token for any
other API is a 401 `access_token_wrong_audience`, even when the same
provider signed it. A session cookie sent along with a token is not read.

### A service with a DPoP-bound token

A token bound to the service's key (`cnf.jkt`) is useless to anyone who
copies it. The service sends `Authorization: DPoP <token>` and a fresh
`DPoP` proof per request, signed with its key for the method, the URL and
the token. A proof sent twice is a 401 `dpop_replay`, and the token sent
as Bearer is a 401 `access_token_sender_constrained`.

### A service with a certificate-bound token

A token bound to the service's client certificate (`cnf.x5t#S256`) works
only on a TLS connection where the service presented that certificate.
The same token over a connection with another certificate is a 401
`mtls_certificate_mismatch`. With no certificate, including when the
caller writes the certificate header itself, it is a 401
`mtls_certificate_missing`.

## What callers get back

| Answer | When | `WWW-Authenticate` |
|---|---|---|
| `200` and `X-Auth-*` | the rule lets the caller in | |
| `401` | no credentials | `Cookie`, `Bearer` and `DPoP` (with the accepted `algs`) |
| `302` / `X-Auth-Redirect` | a browser without a session | |
| `401` | a refused token | `Bearer` or `DPoP`, `error="invalid_token"` and the reason |
| `401` | a refused DPoP proof | `DPoP`, `error="invalid_dpop_proof"` and the reason |
| `403` | a token without a scope the rule needs | `error="insufficient_scope"` |
| `403` | a caller the rule does not admit | |
| `503` | the provider's keys or introspection endpoint cannot be reached | |

The reason is in `error_description` as `the access token was refused:
<reason>` (or `the DPoP proof was refused: <reason>`), in the gateway's
log, and in the `wicket_bearer_tokens_total{result}` metric. Tokens,
proofs and cookies are never logged. Every reason, and the attack each
one stops, is in the attack suite
([internal/authn/server/api_test.go](../internal/authn/server/api_test.go)).

## Trying it locally

`authz fakeidp` can stand in for the provider. It issues opaque,
introspectable access tokens for sign-ins, for the resources the client
asks for. It also issues RFC 9068 JWTs with the client credentials grant
to clients whose `scopes` list the scopes they may ask for. The JWT is
bound to a DPoP key when the token request carries a proof, and to a
client certificate when the TLS connection has one:

```json
{
  "issuer": "https://localhost:9443",
  "clients": [
    {"id": "orders-web", "secret_env": "ORDERS_WEB_SECRET",
     "redirect_uris": ["https://orders.example.com/_wicket/callback/corp"]},
    {"id": "authz-cli", "public": true, "redirect_uris": ["http://127.0.0.1/callback"]},
    {"id": "billing", "secret_env": "BILLING_SECRET", "scopes": ["orders:read", "orders:write"]}
  ]
}
```

Its introspection endpoint is `/introspect`, which is not in its discovery
document, so set `introspection.endpoint` on the provider when using it.
