# wicket design

A request should reach an app only for a user who completed a login with an
identity provider the app accepts, and only as that user. wicket makes every
check the OpenID Connect and SAML specifications require of a relying party,
and the app needs no authentication code of its own: it trusts the proxy, or
better, verifies a short-lived token with a public key.

Unsafe choices are not configurable. There is no way to accept `alg: none`,
HMAC-signed ID tokens, SHA-1 XML signatures, unsigned SAML assertions,
IdP-initiated SAML, plain-HTTP identity providers or open redirects. Every
input is bounded in size, count and time, and the per-request path does no
network I/O and no public-key operation. Operating it means one binary, one
JSON file for providers and apps, environment variables for secrets, atomic
reload and an audit log.

This version does not run as several replicas sharing sessions (see
[Several replicas](#several-replicas)), and it leaves out SAML Single Logout,
IdP-initiated SAML, bearer-token (API key) authentication, and acting as an
identity provider.

## Request flows

### Forward-auth

```text
browser ──GET /page──▶ proxy ──GET /auth (headers, cookie)──▶ wicket
                         ◀── 200 + X-Auth-* ── (signed in and allowed)
                         ◀── 401 + X-Auth-Redirect ── (not signed in)
                         ◀── 403 ── (signed in, not allowed)
```

wicket rebuilds the original URL from `X-Original-URL`, or
`X-Forwarded-Proto/-Host/-Uri` (nginx, Traefik), or the `/auth/envoy/` path
suffix and `Host` (Envoy). It picks the app by `?app=` or by host, opens the
session cookie, looks up the session, and evaluates the app's policy.

The 401 carries the login URL, with the original URL as the return address
if it passes the redirect check. nginx's `auth_request` can only act on 401,
so nginx turns it into a redirect itself. Traefik and Envoy pass the auth
server's answer to the client, so with `?redirect=1` (always on the Envoy
endpoint) wicket answers browser page loads with a 302. "Browser page load"
means GET or HEAD, `Accept` containing `text/html`, and no
`X-Requested-With`; anything else gets a 401 JSON error, because redirecting
an API call to an HTML login page helps no one.

An unknown host gets 403: deny by default, including for configuration
mistakes.

### OpenID Connect login (Core 1.0, RFC 6749, RFC 7636, RFC 9700)

1. `GET /login`: wicket draws a random `state`, `nonce` and PKCE
   `code_verifier` (32 bytes each), seals them with the app, provider, return
   URL and a 10-minute expiry into a cookie named after a hash of the state,
   and redirects to the authorization endpoint with `code_challenge`
   (S256).
2. `GET /callback/{provider}`: the cookie named by the returned `state` must
   exist (login CSRF otherwise), open, match the state in constant time, be
   for this provider, be unexpired, and not have been used before (a
   bounded set of consumed states). The cookie is cleared immediately.
3. The code is redeemed at the token endpoint with the verifier and client
   authentication (`client_secret_basic`, `client_secret_post`, or none). A
   stolen or swapped code is useless without the verifier, which never left
   the browser's sealed cookie.
4. The ID token is validated as Core section 3.1.3.7 requires: algorithm in
   the provider's allow-list, signature with a key from the provider's JWKS
   that fits that algorithm, `iss` exactly, `aud` containing the client id
   and no untrusted extra audience, `azp` when present (and required with
   several audiences), `exp`, `nbf` and `iat` with bounded skew, `iat` at
   most 10 minutes old, `nonce` in constant time, `sub` 1-255 printable
   ASCII, `at_hash` when present. A `typ` other than `JWT` is refused so an
   access token can't pass as an ID token (RFC 8725 section 3.11).
5. Optionally userinfo is fetched; its `sub` must equal the ID token's
   (Core section 5.3.2) before its claims fill gaps.

An email the provider marks `email_verified: false` is dropped before policy
evaluation, so an unverified address can't match an `emails` rule.

### SAML login (SAML 2.0 Core, Bindings, Profiles)

1. `GET /login`: wicket creates an AuthnRequest with a random ID and sends
   it over HTTP-Redirect (deflate, base64, optional RSA-SHA256 query
   signature over the exact parameter string, Bindings section 3.4.4.1). The
   request ID and a random RelayState are sealed into a cookie as above.
2. `POST /saml/{provider}/acs`: the IdP's form POST is cross-site, so this
   cookie is `SameSite=None` (still Secure, HttpOnly, sealed, single-use,
   10 minutes). The RelayState selects the cookie; the response must answer
   exactly the request ID inside it.

Validation order matters; it is the core of the defense against XML
signature wrapping:

1. Base64-decode within a size limit; parse after a token-level scan that
   rejects DOCTYPE (no entities, external or internal), comments,
   processing instructions, more than 48 levels of nesting and more than
   50,000 tokens.
2. Count `Assertion` and `EncryptedAssertion` elements **anywhere** in the
   document. Anything but exactly one is rejected. This alone defeats the
   classic wrapping layouts, which need a second assertion somewhere (in
   `Extensions`, `ds:Object`, `Advice`, a nested Response).
3. If the Response has a signature as a direct child, verify it (below) and
   **replace the Response with the element rebuilt from the signed bytes**.
   From here on, nothing from the original tree is read.
4. Check Status (Success), Destination (required when the Response is
   signed, Profiles 4.1.4.5), InResponseTo when present, and Issuer.
5. Take the single assertion, which must be a direct child; decrypt it if
   it is an `EncryptedAssertion`.
6. If the assertion has its own signature, verify it and again continue
   only with the rebuilt, signed element.
7. Require that at least one of the two signatures was present.
8. Check the assertion: Issuer, Conditions time window, every
   `AudienceRestriction` contains our entity id (Core 2.5.1.4), a bearer
   `SubjectConfirmation` whose data has our ACS as Recipient, our request ID
   as InResponseTo, no NotBefore, and an unexpired NotOnOrAfter at most
   24 hours away (Profiles 4.1.4.2), exactly one AuthnStatement.
9. Claim the assertion ID in the replay cache until it expires.
10. Read NameID and attributes. Every value must be plain text: an element
    with child elements is refused, and split character data (text, CDATA,
    text) is joined so no part can be dropped.

Signature verification is delegated to goxmldsig, but only after wicket
holds the signature to a narrow shape: the `ds:Signature` is a direct child
of the element it signs, there is exactly one, it has exactly one
`Reference`, the Reference URI is `#` plus the element's own ID, that ID
appears exactly once in the whole document, the only transforms are
enveloped-signature and exclusive canonicalization without comments, and
the signature and digest algorithms are SHA-256 or stronger. The certificate
must be one from the IdP's metadata and currently within its validity
period; a certificate in the message's `KeyInfo` is only used if it is
byte-for-byte one of those.

These checks follow the attack catalogue in Somorovsky, Mayer, Schwenk,
Kampmann and Jensen, ["On Breaking SAML: Be Whoever You Want to Be"][xsw],
and the earlier McIntosh and Austel, ["XML Signature Element Wrapping
Attacks and Countermeasures"][mcintosh]. Their central observation: wrapping
works whenever the code that verifies the signature and the code that reads
the data can be made to look at different elements. Using only the rebuilt
signed element closes that gap; the shape checks and the assertion count
close it a second time, so neither defense depends on the other. The test
suite has one case per layout; the mutation property test checks the general
claim.

Comments are rejected outright because of the truncation attack (CVE-2017-11427
and related): exclusive canonicalization without comments ignores
`<!---->`, so `alice@example.com<!---->.evil.com` verifies as signed, and a
parser that returns only the first text node reads `alice@example.com`.
No legitimate IdP needs comments in a response.

Encrypted assertions follow XML Encryption 1.1. The content key is
transported with RSA-OAEP (`rsa-oaep-mgf1p` or `xenc11#rsa-oaep`,
SHA-1/256/512 digests and MGF1 variants); RSA PKCS#1 v1.5 key transport is
refused because of Bleichenbacher-style oracles. Content is AES-128/256-GCM,
or AES-128/256-CBC **only when the Response signature has already been
verified**, since that signature covers the ciphertext. Decrypting
unauthenticated CBC ciphertext is the padding oracle in Jager and
Somorovsky, ["How to Break XML Encryption"][xmlenc]; with the rule, an
attacker can't submit chosen ciphertext at all. Every failure after the
algorithm checks returns the same error.

### Sessions and cookies

After a successful login the previous session (if any) is revoked and a new
one created, so a session id never survives a login (session fixation). The
browser receives:

```text
__Host-wicket = base64url( 0x01 | key id (4) | nonce (12) | AES-256-GCM(session secret) | tag )
                additional data: 0x01 | key id | purpose ("session")
```

The plaintext is a random 256-bit secret. The server stores sessions under
`hex(SHA-256(secret))[:32]`, the public session id used in logs and the admin
API. Neither the log file nor the admin API holds anything that could be
replayed as a cookie, and stealing the cookie-sealing keys alone does not
give access to any session.

The purpose in the additional data means a value sealed for one use (a login
state, a logout CSRF token) can never be presented as another. Key ids are
derived from the keys, so rotation is: put the new key first in
`WICKET_COOKIE_KEYS` (it seals; all keys open), wait for the absolute
session timeout, remove the old key. Random 96-bit GCM nonces bound one key
to about 2^32 seals before the collision risk matters; rotating keys
periodically keeps far below that.

Cookies are `Secure; HttpOnly; SameSite=Lax; Path=/` with the `__Host-`
prefix, which also forbids a `Domain`. With `cookie_domain` set (single
sign-on across subdomains), the session cookie becomes `__Secure-wicket`
with that domain; login-state cookies always stay `__Host-`.

### Session store

Sessions are in memory: a map by id and an index by (provider, subject).
Each session has an idle timeout (refreshed on every `/auth`) and an
absolute expiry, capped further by SAML `SessionNotOnOrAfter`. A user keeps
at most 20 sessions (the oldest are revoked); the store holds at most
100,000 and refuses new logins beyond that rather than evicting live users.

With `WICKET_SESSION_FILE`, every change is appended to a log, one line per
record, framed like a write-ahead log:

```text
<crc32c of the JSON, 8 hex digits> <JSON record>\n
records: {"op":"create","session":{...}}  {"op":"touch","id":...,"t":...}  {"op":"revoke","id":...}
```

- Creates and revocations are fsynced before the request completes. A
  revocation is applied in memory first, so it takes effect even if the disk
  fails; the admin API then reports that it may not survive a restart.
- Touches (idle-timer refreshes) are written at most once a minute per
  session and not fsynced. A lost touch only makes a session expire earlier
  after a crash, never later.
- On start the log is replayed. A torn last line is a write that never
  completed and is dropped; a bad line anywhere else is damage, and startup
  stops instead of guessing. The live sessions are then written to a
  temporary file, fsynced and renamed over the log. The periodic sweep
  compacts it the same way once it holds more than twice as many records as
  live sessions, plus 1,024.
- If a failed append can't be truncated away, the log refuses all further
  writes instead of appending after garbage.

The test suite cuts the log at every byte offset and checks that recovery
returns exactly the sessions whose records are complete.

One mutex guards the store, which is a trade-off. A lookup is a map access
plus a timestamp update, about 140 ns, and the parallel forward-auth
benchmark still reaches roughly 900,000 decisions per second on 16 cores.
Sharding is easy if a deployment ever needs more.

### Revalidation

Without revalidation a session lives until it expires even after the user
is disabled at the provider. With `"revalidate": {"interval": "5m"}` on an
OpenID provider the gateway asks the provider about every session at that
interval, with the session's refresh token (RFC 6749 section 6):

- At login the refresh token is sealed with the session key ring (purpose
  `refresh`) around a 16-byte hash of the provider and subject, and stored
  with the session; providers without `revalidate` get no token stored. The
  session log carries it on the create record and on a `revalidate` record
  (`{"op":"revalidate","id":...,"t":...,"refresh":...}`) when the provider
  rotates it. A rotated token is fsynced before the pass moves on, since the
  provider may already refuse the old one; a confirmation without rotation
  is not, because losing it only makes the session due again sooner.
  Compaction keeps the latest token and confirmation time. The token is not
  in `GET /admin/sessions`, and no log line or error carries it.
- Every 10 seconds a pass takes, per provider and oldest confirmation
  first, up to 2,000 sessions last confirmed an interval ago, and redeems
  their tokens with 8 requests in flight at most. Passes never overlap and
  stop after 2 minutes; whatever is left goes in the next one.
- `invalid_grant` is the provider saying no: the session ends at once and
  `authn.session_ended` is audited with reason `refresh_refused`. So is a
  new ID token for another subject (OpenID Connect Core 12.2: same issuer,
  audience, signature and subject; no nonce is expected).
- Anything else is no answer: the provider down, a 5xx, a timeout, a
  client error such as `invalid_client`, a bad ID token, or a session with
  no usable token (the provider issued none, or it no longer opens). With
  `on_failure` `end` (the default) the session ends with reason
  `refresh_failed` (or `no_refresh_token`, `refresh_token_unreadable`). With
  `grace` it is kept, retried every pass, and ended once `interval + grace`
  has passed since its last confirmation.

Refresh tokens longer than 3,000 bytes or with characters outside printable
ASCII are not kept (the sealed value must fit seal's 4,096-byte limit); such
a session follows `on_failure` at its first revalidation, and the login
logs a warning. Some providers issue refresh tokens only for the
`offline_access` scope; add it to `scopes` for them.

### Back-channel logout

`POST /backchannel-logout/{provider}` is the relying party side of OpenID
Connect Back-Channel Logout 1.0. Register
`<public_url>/backchannel-logout/<provider id>` as the client's
`backchannel_logout_uri` at the provider (with
`backchannel_logout_session_required` if it offers it) and the provider
posts a logout token there when a user's session ends on its side: they
signed out, an administrator ended the session, or the user was disabled.

- At login the ID token's `sid` claim, when present, is kept with the
  session: in memory, and on the create record in the session log
  (`"sid":...`), so it survives restarts and compaction. A `sid` that is
  not a string of 1-255 printable ASCII characters fails the login
  (`claims_invalid`) rather than giving a session no logout could name. It
  is not in `GET /admin/sessions`.
- The store keeps two indexes per provider: by subject (as before) and by
  `sid`. A token naming a `sid` ends the sessions with that handle, only
  those of its `sub` when it names one too; a token naming only `sub` ends
  every session of the user at that provider. Each is a map lookup, about
  230 ns among 100,000 sessions, and the revocations are fsynced together.
- The token is checked as section 2.6 lists: a form POST with exactly one
  `logout_token` in the body (not the query); a JWS under the provider's
  allowed algorithms, verified with its JWKS (an unknown `kid` re-fetches
  under the same once-a-minute limit as ID tokens); `typ` absent, `JWT` or
  `logout+jwt`; `iss` the provider, `aud` the client (other audiences only
  if trusted, `azp` checked as for ID tokens); `exp` and `iat` present and
  current, `iat` at most 10 minutes old; `events` an object whose
  `http://schemas.openid.net/event/backchannel-logout` member is an object;
  a `jti`; a `sub`, a `sid` or both; and no `nonce`, so an ID token can't be
  posted as a logout token.
- Each `jti` is used once per provider. It is remembered until the token
  stops being accepted (the earlier of `exp` and `iat` + 10 minutes, plus
  the skew), so a captured token that names only a user can't end the
  sessions they start afterwards. The cache holds 100,000 IDs and refuses
  new ones when full of live ones. It is in memory: after a restart a token
  from the last 10 minutes could be replayed once, and could only end
  sessions of the user it already named.
- A valid token answers 200 with no body, whether or not any session
  matched (the provider can't know which sessions this relying party still
  holds). Anything else answers 400 with
  `{"error":"invalid_request","error_description":"<reason>"}` (section
  2.8) and is audited as `authn.logout_rejected` with the provider and the
  reason: `logout_request_invalid`, `logout_provider_unknown`,
  `logout_token_invalid`, `logout_token_wrong_audience` (and the other
  claim reasons), `logout_token_no_event`, `logout_token_nonce`,
  `logout_token_no_target`, `logout_token_no_jti`, `logout_token_replayed`,
  `logout_token_replay_cache_full`. Responses carry `Cache-Control:
  no-store`.
- Every ended session is audited as `authn.session_ended` with reason
  `backchannel_logout` and counted in `wicket_sessions_ended_total`;
  requests are counted in
  `wicket_backchannel_logouts_total{provider,result}` (`accepted`,
  `rejected`; an unknown provider id is counted as `unknown`). If the
  session log can't be written the sessions still end at once, the error
  is logged, and the provider gets 200: a retry would be refused as a
  replay anyway.

`authz fakeidp` puts a `sid` in its ID tokens (one per login, kept across
refreshes), advertises `backchannel_logout_supported`, and its `Logout`
sends a logout token to every client with a back-channel logout URI.

### SAML single logout

`/saml/{provider}/slo` is the service provider's SingleLogoutService (SAML
2.0 Profiles section 4.4), for the HTTP-Redirect binding (GET) and the
HTTP-POST binding (POST), in both directions. It is on for a SAML provider
when it has an SP key (`sp_key_file`, `sp_cert_file`) and the IdP metadata
lists a SingleLogoutService for either binding; the SP metadata then lists
`/saml/<id>/slo` for both. Without either, sign-out stays local and the
endpoint answers 400.

- **Every message is signed, both ways.** Messages travel through the
  browser, so only a signature tells the gateway the IdP sent them (Profiles
  4.4.3.1, 4.4.4.1). The gateway signs its own with the SP key: the
  HTTP-Redirect query signature (RSA-SHA256 over `SAMLRequest`,
  `RelayState`, `SigAlg` as sent, Bindings 3.4.4.1), or an enveloped XML
  signature with exclusive canonicalization for HTTP-POST. It requires the
  same of the IdP: a query signature checked against the IdP's
  certificates over the parameters exactly as they arrived (RSA or ECDSA
  with SHA-256/384/512, the key type matching `SigAlg`; SHA-1 is refused),
  or an enveloped signature held to the same shape rules as assertions
  (one Reference to the root's ID, that ID unique, SHA-2), after which only
  the signed bytes are read. An unsigned message, a repeated query
  parameter, or an HTTP-Redirect message that also carries an XML
  signature is refused.
- **Checks on the signed content.** Version 2.0 and a valid ID;
  `IssueInstant` present, not ahead of the clock by more than the skew and
  at most 10 minutes old; `Destination` present and equal to this
  SingleLogoutService; one `Issuer`, the IdP's entity id (an entity
  format, if any); `RelayState` at most 80 bytes of plain text. A
  LogoutRequest's `NotOnOrAfter` must not have passed; it needs exactly one
  plain `NameID` (an `EncryptedID` or `BaseID` is refused) and at most 16
  `SessionIndex` elements of 1-255 visible ASCII characters. A
  LogoutResponse needs an `InResponseTo` and a `Status`. Each message ID is
  accepted once, remembered for 10 minutes plus skew in the same 100,000-ID
  cache as assertion IDs, which fails closed when full.
- **Session index lookup.** At login the assertion's `AuthnStatement
  SessionIndex` is kept with the session, exactly as an OpenID Connect
  `sid` (same session-log field, same per-provider index, not in the admin
  API). A SessionIndex the gateway could not match exactly (longer than 255
  bytes or not visible ASCII) fails the login with `malformed_response`
  rather than leave a session that no logout can name.
- **IdP-initiated.** A LogoutRequest with SessionIndexes ends the sessions
  of its NameID at that provider carrying any of them; without one it ends
  every session of the NameID at that provider (Core 3.7.3.2). The
  revocations are fsynced, each ended session is audited as
  `authn.session_ended` with reason `saml_logout` and counted in
  `wicket_sessions_ended_total`, and the browser's own cookie is cleared if
  its session was among them. The gateway answers with a signed
  LogoutResponse, status Success whether or not a session matched, on the
  binding the request came on (or the IdP's other one), to the endpoint's
  `ResponseLocation` if it has one, echoing `RelayState`.
- **SP-initiated.** `POST /logout` ends the session here first, as before,
  then sends the browser to the IdP with a signed LogoutRequest naming the
  session's NameID and SessionIndex (HTTP-Redirect if the IdP offers it,
  else HTTP-POST). The request ID, the return URL and a random RelayState
  travel in a sealed, single-use `__Host-wicket-login-*` cookie, like a
  pending login's (SameSite=None, since the answer may be a cross-site
  POST; 10 minutes). The IdP's LogoutResponse must carry that RelayState,
  come with that cookie and answer that request ID; the browser then goes
  to the return URL. A status other than plain Success (such as
  `PartialLogout`) is logged as a warning and counted as `partial`: the
  session here has already ended.
- **HTTP-POST pages.** The self-submitting form for the HTTP-POST binding
  is the one page with a script: its Content-Security-Policy allows exactly
  that script (`document.forms[0].submit()`) and the page stylesheet by
  hash, and form posts to https only. Without scripts the page shows a
  Continue button.
- Refused messages answer 400 with an error page and are audited as
  `authn.logout_rejected` with the provider and the reason:
  `logout_provider_unknown`, `malformed_response`, `signature_missing`,
  `signature_invalid`, `signature_wrapping`, `wrong_destination`,
  `wrong_issuer`, `assertion_expired`, `assertion_not_yet_valid`,
  `no_valid_subject`, `logout_replayed`, `wrong_in_response_to`, and the
  pending-logout cookie reasons (`state_cookie_missing`, `state_mismatch`,
  `state_replayed`, `login_expired`). Messages are counted in
  `wicket_saml_logouts_total{provider,initiator,result}`: `initiator` is
  `idp` or `sp` (empty for a message refused before it was read), `result`
  is `accepted`, `sent`, `partial`, `rejected` or `error`.

The test identity provider (`internal/authn/fakeidp`) can list a
SingleLogoutService for either binding, records
a SessionIndex per SAML login, ends the sessions a service provider's
LogoutRequest names and answers it, and builds IdP-initiated requests.

### Logout interop with Keycloak

`.github/workflows/interop.yml` runs both logout protocols and revalidation
against a real Keycloak (26.4.2, pinned in `scripts/interop-keycloak.sh`) on every push and
pull request. The script makes a throwaway CA and one certificate for
`localhost` and `127.0.0.1`, starts Keycloak on `https://localhost:8443`
with an in-memory database, a random admin password and the CA in its
truststore (so it can post to the gateway), and runs the tests in
`cmd/authz/internal/interop` (`-tags interop`). Each test creates its own
realm through the admin API, runs `authz gateway` in process on a free
loopback port, and signs browsers in through Keycloak's own login pages.
A logout at Keycloak must end the matching gateway session within 2 s;
locally the slowest takes under 300 ms.

- OpenID Connect: an administrator ends one of alice's two Keycloak
  sessions, and only that browser is signed out (by `sid`). Alice then
  signs out on Keycloak's end-session page on her other browser, and then
  an administrator signs bob out everywhere. Bob stays signed in until it is
  his turn. Each is one `authn.session_ended` with reason
  `backchannel_logout` and no `authn.logout_rejected`.
- SAML, IdP-initiated: the same two Keycloak logouts arrive as signed
  LogoutRequests on the back channel (POST binding) naming one
  SessionIndex. Only that browser is signed out (`saml_logout`).
- SAML, SP-initiated: bob signs out at the gateway. Keycloak verifies the
  signed LogoutRequest against the SP certificate registered on its client,
  ends its session, and answers with a signed LogoutResponse that brings
  the browser to `/logged-out` with status Success.
- A disabled user (`TestKeycloakDisabledUser`): the provider has
  `"revalidate": {"interval": "30s", "on_failure": "grace", "grace": "15m"}`
  and the realm revokes each refresh token once it is used
  (`revokeRefreshToken`, no reuse), so a gateway that kept a rotated-out
  token would be refused. Alice (two browsers) and bob sign in and are each
  confirmed once. An administrator then disables alice. Keycloak keeps her
  two sessions and sends no back-channel logout, so nothing reaches the
  gateway until her sessions are due; their refresh then gets
  `invalid_grant`, and both end as `authn.session_ended` with reason
  `refresh_refused`, despite the grace, which only covers a provider that
  can't be asked. They must end within one interval plus one scheduler tick
  (`RevalidateEvery`, 10 s) plus 5 s of the disable: 45 s; locally they end
  after about 40 s. Bob is meanwhile confirmed twice more on the tokens each
  revalidation rotated in and stays signed in, with no session kept inside
  a grace. Enabled again, alice signs in and is confirmed like anyone. A
  deployment that needs a disabled user out sooner sets a shorter interval
  (each pass costs one refresh request per due session), or ends the
  Keycloak sessions too, which the back-channel logout above turns into an
  immediate sign-out.

The Keycloak settings the tests use are the ones a deployment needs:

| Keycloak client | Setting |
|---|---|
| OpenID Connect | Confidential, standard flow, redirect URI `<public_url>/callback/<id>`; *Front channel logout* off; *Backchannel logout URL* `<public_url>/backchannel-logout/<id>` with *Backchannel logout session required* on (the token carries `sid`). |
| SAML | Client ID `<public_url>/saml/<id>/metadata`; ACS POST URL `<public_url>/saml/<id>/acs`; *Logout Service POST* and *Redirect Binding URL* `<public_url>/saml/<id>/slo`; *Front channel logout* off, so Keycloak sends LogoutRequests itself; *Sign documents*, *Sign assertions* and *Client signature required* on, with the gateway's `sp_cert_file` as the client's signing certificate; RSA_SHA256. |

The gateway reads Keycloak's IdP metadata from
`/realms/<realm>/protocol/saml/descriptor`, which lists the
SingleLogoutService, and needs `sign_requests` for Keycloak to accept its
LogoutRequests. Keycloak's `truststore-paths` must hold the CA of the
gateway's certificate, since it posts logouts to the gateway itself.

```console
$ ./scripts/interop-keycloak.sh                                  # Keycloak in Docker
$ KEYCLOAK_HOME=/opt/keycloak-26.4.2 ./scripts/interop-keycloak.sh  # an unpacked distribution, Java 21
```

### JWKS cache

Keys are fetched from the discovered `jwks_uri` on first use and cached for
the response's `max-age`, clamped to 5 minutes - 24 hours (1 hour without
one). A token whose `kid` is unknown triggers one re-fetch, because
providers rotate keys, but at most once a minute: a stream of tokens with
invented kids can't turn wicket into a request amplifier. If a refresh fails,
the previous keys keep working; the first fetch failing is an error. A token
without `kid` is accepted only when exactly one cached key fits its
algorithm. Discovery metadata is cached for an hour, with failures
remembered for 30 seconds.

Back-channel requests (discovery, token, JWKS, userinfo, SAML metadata) use
a 10-second timeout, a 1 MiB response limit, TLS 1.2+, and never follow
redirects: the client secret and access token are only ever sent to the
endpoint they were meant for. Endpoints must be https, and the discovery
document's `issuer` must equal the configured issuer (Discovery 1.0
section 4.3), so a provider can't redirect wicket's credentials elsewhere.
`ca_file` pins a provider to a private CA instead of the system roots.

### Identity for upstreams

On success, wicket returns:

| Header | Value |
|---|---|
| `X-Auth-User` | the subject (`sub` or NameID) |
| `X-Auth-Email` | the verified email, lower-cased |
| `X-Auth-Groups` | groups, comma-separated |
| `X-Auth-Provider` | the identity provider id |
| `X-Auth-Token` | ES256 JWT: `iss` (public URL), `aud` (app id), `sub`, `email`, `name`, `groups`, `idp`, `sid`, `iat`, `nbf`, `exp` |

Header values percent-encode everything outside printable ASCII, and `%`
and `,`, so a group name can't add a group or break a header.

Headers alone are not enough, because a header is just text. Any client
that can reach the app without passing through the proxy (another service
on the same network, a misrouted path, a second proxy rule without
forward-auth) can send `X-Auth-User: admin`. Even through the proxy, a
configuration that forgets to strip client copies passes them on. The
proxy configurations in [docs/proxies.md](../../docs/proxies.md) always overwrite or remove
the headers. The token closes the remaining gap: an app that verifies it
against `/.well-known/jwks.json` (signature, `iss`, its own `aud`, `exp`)
accepts identity only from wicket. `aud` is the app id, so a token captured
from one app is useless at another. Subjects are only unique per provider,
so apps should key users by `idp` and `sub` together.

Tokens live 2 minutes by default (`upstream_token_ttl`, 10 seconds to 15
minutes, never past the session) and are reused until half their lifetime
has passed, so signing stays off the hot path. Revoking a session stops new
tokens immediately; an already-issued token stays valid until it expires,
which is why the lifetime is short. Signing keys are P-256; the `kid` is the
key's RFC 7638 thumbprint, so it is stable without configuration. Several
keys can be published (`WICKET_SIGNING_KEYS`, the first signs) for
rotation.

### Return URLs

A return URL must be absolute https (or a path starting with a single `/`,
resolved against the public URL), with no user info, a host on the
allow-list (app hosts, the public URL host, `redirect_hosts`, where `*.domain`
needs at least one extra label and a port-less entry means 443), and no
backslash, whitespace, control character or percent-encoded host. wicket
returns Go's re-serialization of the parsed URL, never the input string, so
the browser follows exactly what was checked. These are the techniques
RFC 9700 section 4.11 and the OAuth threat literature list for open
redirectors.

### Logout

`GET /logout` shows a confirmation page whose form carries a token sealed
with the "logout" purpose around the session id. `POST /logout` needs that
token for the current session; a browser that sends `Origin` must be on the
gateway's origin. Nothing is cleared until the token checks out, so a forged
POST can't even sign the browser out. The session is revoked server-side;
for OpenID Connect providers with an `end_session_endpoint` the browser then
continues there (RP-Initiated Logout 1.0, with `client_id` and an optional
registered `post_logout_redirect_uri`). For SAML providers with single
logout the browser carries a LogoutRequest to the IdP and comes back
through the SingleLogoutService (see [SAML single logout](#saml-single-logout));
other SAML sessions end locally.

### Configuration and reload

Providers and apps come from one JSON file, decoded strictly and validated
as a whole: ids, https URLs, durations within limits, hosts unique across
apps, every app's providers defined, secrets present. Secrets are never in
the file; `client_secret_env` or `client_secret_file` name where they are.

Validation collects every problem instead of stopping at the first, and
each one carries a JSON path (`$.apps[1].hosts[0]`) and a line and column.
It runs in two passes. The schema pass walks the token stream against the
`Config` type, so it can report what `encoding/json` hides or reports
without a location: unknown fields (with a suggestion for a near miss),
duplicate keys, field names in the wrong case (which `encoding/json` would
silently accept), wrong types, bad durations, trailing data. It drops
those values and hands the rest to the semantic pass, which checks the
meaning: provider references, hosts that overlap once `host` and
`host:443` are seen as the same origin, host syntax exactly as the return
URL validator parses it, each app's `default_url` against the same
validator a login's `rd` goes through, client authentication against the
secret, scopes and algorithms. Things that are allowed but probably wrong
(an unused provider, an app with no allow rule, a provider listed twice)
are warnings and never stop a load.

Startup, reload and `wicket check` share that code, so the checker can't
pass a file the gateway would refuse. `wicket check` adds what startup only
finds when it builds the runtime: it reads the CA bundles, SP keys and
certificates (key size, the certificate matching the key, expiry) and SAML
metadata files, and with `-online` it fetches each provider's discovery
document and signing keys (at least one must fit the allowed algorithms)
and SAML metadata URL, with a time limit per provider and the providers
checked in parallel.

A reload (`SIGHUP` or `POST /admin/reload`) builds a complete new runtime
(provider clients, SAML metadata, compiled policies, redirect allow-list)
and swaps one pointer. Requests in flight finish with the old one. Any error
keeps the old configuration and is audited. Sessions survive reloads; a
session from a provider an app no longer accepts is simply denied by the
policy. The SAML replay cache and the consumed-state set live outside the
runtime, so a reload doesn't reopen a replay window.

### Policy

An app accepts a list of providers and allows a user when both the
session's provider is accepted and one of: `any_user`, an exact email
(case-insensitive), the email's domain (exact, so `sub.example.com` doesn't
match `example.com`), or a group (exact, case-sensitive, because groups are
identifiers). An app with no allow rules allows nobody. Rules compile to
hash sets, so evaluation is linear in the user's groups.

An `org` condition (`policy.OrgCondition`) is checked like a claim
condition, before the lists: the request must be in an organization
(its scope, as the tenancy resolver named it) whose member records hold
the identity's provider and subject with every role in `roles` and one
of `any_roles`. The server reads the member record only when the
selected rule has such a condition, into a copy of the identity
(`Identity.Org`), never the session, so membership changes count on the
next request. A read failure is `org_unavailable`, answered 503 like an
engine outage.

### Rate limiting and client addresses

Login, callback, ACS and logout share a token bucket per client address
(30 per minute by default). The client address is the TCP peer unless the
peer is in `WICKET_TRUSTED_PROXIES`, in which case `X-Forwarded-For` is read
right to left past trusted hops; a client can't pick its own rate-limit key
by sending the header. The bucket map is bounded (idle buckets are dropped
first). A clock that steps backwards does not drain buckets. `/auth` is not
rate limited: it is called by the proxy for every request and does no
expensive work.

## Failure modes

| Failure | Behavior |
|---|---|
| Identity provider down | New logins fail with a 502 page and an audit reason (`discovery_failed`, `token_exchange_failed`, `jwks_failed`). Existing sessions are unaffected: `/auth` never calls the provider. With `revalidate`, sessions due for revalidation end (`on_failure` `end`) or live on for the grace (`grace`). Cached metadata and keys keep working while they are fresh, and stale ones keep working if a refresh fails. |
| Provider rotates keys | The first token with the new `kid` triggers a re-fetch. |
| Disk full or failing | Logins fail cleanly (503); revocations take effect in memory and the admin API says they were not saved. A log that can't be repaired refuses writes until restart. |
| Crash or `kill -9` | Sessions and revocations that were acknowledged are recovered; a torn last record is dropped. Idle timers may be up to a minute older. |
| Bad configuration on reload | Refused; the running configuration stays; `config_load_failed` is audited. |
| Session store full | New logins get 503 (`session_store_full`); existing users are not evicted. |
| Replay or consumed-state set full | Fails closed: the login is refused rather than forgetting what was used. Filling either needs valid IdP logins or many client addresses past the rate limit; see Limits. |
| Clock skew | `clock_skew` (default 2 minutes, at most 10) applies to every time comparison. |
| Proxy misrouting headers | The upstream token still has to verify; header-only apps are exposed, which is why the proxy configurations strip them. |

## Limits

| Limit | Value | Why |
|---|---|---|
| Config file | 1 MiB, 64 providers, 1,024 apps, 10,000 allow entries per app | Bounds startup and reload work. |
| Login lifetime | 10 minutes; 5 pending logins per browser | Bounds the window for a stolen state cookie; stops a page from filling the cookie jar and evicting the session cookie. |
| Consumed login states | 100,000 | Single-use states; fails closed. |
| Session timeouts | idle 8 h, absolute 24 h (defaults; absolute at most 30 days) | Configurable per deployment. |
| Sessions | 100,000 total, 20 per user | Memory bound; per-user cap limits a stolen-credential spree. |
| Session log record | 64 KiB | Replay never buffers unbounded lines. |
| Cookie value | 4,096 bytes; 16 keys in the ring | Browser limits; rotation needs few keys. |
| JWS | 64 KiB, asymmetric algorithms only | |
| JWK set | 1 MiB, 100 keys, RSA 2,048-8,192 bits | Bounds parse cost. |
| ID token age | `iat` at most 10 minutes old | Tokens come straight from the token endpoint. |
| Subject / groups | `sub` 255 ASCII bytes; 256 groups of 256 bytes | Header and token size. |
| SAML response | 256 KiB XML, 48 levels, 50,000 tokens; ACS form 512 KiB | Bounds parse cost. |
| SAML values | NameID and attribute values 512 bytes; 256 values per attribute | |
| SAML confirmation | NotOnOrAfter at most 24 hours ahead | Bounds replay-cache retention. |
| Replay cache | 100,000 assertion and logout message IDs | Fails closed when full. |
| SAML logout messages | IssueInstant at most 10 minutes old; 16 SessionIndexes of 255 visible ASCII bytes; RelayState 80 bytes | Bounds replay-cache retention and the session index. |
| Back-channel calls | 10 s each, 1 MiB responses, 25 s per callback | |
| Revalidation | interval 30 s - 24 h, grace at most 24 h; 2,000 sessions per provider per pass, 8 requests in flight, 2 min per pass; refresh tokens 3,000 bytes | Bounds the load on the provider and the session record. |
| Upstream token | 10 s - 15 min (default 2 min); 100,000 cached | |
| Login rate | 30 per minute per client address (default) | |
| HTTP server | 32 KiB headers, 15 s read, 45 s write | |
| Admin API | 64 KiB JSON bodies, 1,000 sessions per listing | |

## Threat model and hardening

Attackers may control browsers (their own and, through links and pages, the
requests a victim's browser makes), send arbitrary traffic to every public
endpoint, hold valid accounts at an identity provider, capture messages that
pass through browsers (authorization codes, SAML responses), and reach
upstream apps directly. They do not control the identity providers' signing
keys, the gateway's host, or TLS.

Beyond the protocol checks above, client secrets come from the environment or
files and cookie keys from the environment, and nothing secret is logged.
Provider error messages are truncated to printable text before logging, and
errors shown to browsers carry only a request id. State, nonce, `at_hash`,
logout tokens and the admin token are compared in constant time (the admin
token as SHA-256 digests).

The logout endpoints have their own attack suites, run end to end
through the gateway (`internal/authn/server/logoutattacks_test.go`). Each
case checks the 400, the audited reason, and that the session it names is
still signed in. The attacker gets more than a real one would: back-channel
tokens are signed with the provider's own key, so only the claim under test
is wrong, and SAML messages are the IdP's genuine signed ones, altered after
signing or stripped of their signature. The suites cover:

- **Replayed logout tokens.** The same token again, the same token
  percent-encoded differently, a new token reusing a jti, a replay after a
  reload, a replay after the token expired, and 16 concurrent copies (exactly
  one is accepted). A captured token naming only a user never ends a session
  that user starts later.
- **The wrong audience or issuer.** Another client; no audience, an empty
  one, or one in another case; the issuer or the endpoint as the audience;
  this client among untrusted audiences; a foreign `azp`; another tenant's
  issuer at the same provider.
- **A missing or wrong `events` claim.** None at all, null or empty; a list
  or a string; front-channel, CAEP or RISC events only; the event URI under
  https, with a trailing slash or in upper case; the event member as
  something other than an object; a refreshed ID token, which has no nonce;
  security event tokens and access tokens that carry the event.
- **Unsigned SAML logout.** On HTTP-Redirect: unsigned; `Signature` or
  `SigAlg` removed or empty; `SigAlg` swapped; RSA-SHA1 with the IdP's real
  key; the attacker's key; `RelayState` added or removed after signing;
  another message under a real signature; a repeated `SAMLRequest`; an
  XML-signed message without a query signature. On HTTP-POST: unsigned;
  signature removed; the attacker's key; NameID or SessionIndex changed after
  signing; a signed request wrapped inside an unsigned one; a signature moved
  from another request; query-signature fields in the form. The IdP's
  LogoutResponse to an SP-initiated sign-out with its signature stripped, on
  each binding, is refused before the pending sign-out is consumed, so the
  genuine answer still completes it.

The admin API is on a separate listener, loopback-only unless
`WICKET_ADMIN_TOKEN` (at least 16 characters) is set; wicket refuses to start
with a non-loopback admin address and no token. Metrics are there too, since
session counts are operational data.

wicket's few HTML pages use `html/template` and a Content-Security-Policy of
`default-src 'none'` with the one stylesheet allowed by hash,
`frame-ancestors 'none'`, and no scripts (the one exception is the
HTTP-POST binding's self-submitting form for SAML single logout, which
allows its one script by hash). Every response has
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and HSTS.

The audit log is one JSON line per event with `"audit":true`:
`login_succeeded`, `login_failed` (with a reason code such as
`state_cookie_missing`, `nonce_mismatch`, `signature_wrapping`,
`assertion_replayed`), `login_rejected`, `access_denied`, `logout`,
`logout_rejected` (a bad CSRF token, a refused back-channel logout
token or SAML logout message, with its reason), `session_revoked`, `session_ended` (a session the
provider refused or could not vouch for at revalidation, or ended with a
back-channel logout or a SAML LogoutRequest, with its reason),
`config_loaded`, `config_load_failed`, `tenant_config_written`,
`tenant_config_rejected` (writes to a tenant's own providers and apps on
the admin API), `org_member_written`, `org_invitation_written` (an
organization's members and invitations changed on the admin API),
`org_invitation_accepted` and `org_request_rejected` (an acceptance on the
accept page, or a refused admin write or acceptance, with its reason).
Entries carry the request id, provider, subject, email, public session id and
client address. They contain personal data; the session log does too, and is
created with mode 0600.

### Dependencies

Two modules, both pinned: `github.com/russellhaering/goxmldsig` v1.6.1 for
XML signature verification and `github.com/beevik/etree` v1.8.1, the element
tree it works on (plus `github.com/jonboulle/clockwork`, which goxmldsig
uses for its clock). Everything else, including JOSE, OpenID Connect and XML
Encryption, is built on the standard library.

The exception is deliberate. Verifying an XML signature means implementing
Exclusive XML Canonicalization and the XML-DSig processing model, and
hand-written versions of exactly those have been a recurring source of
authentication bypasses in SAML libraries (the wrapping and comment-handling
attacks cited above were found in many independent implementations).
goxmldsig is small, focused, maintained, has a public security policy, and
returns the canonical signed bytes, which is what makes the "use only the
signed element" rule possible. wicket still does not rely on it alone: the
shape checks, the assertion count and the parser restrictions above stand
on their own. `govulncheck` runs in CI.

## Several replicas

Running more than one replica would change six things.

The in-memory map and log would be replaced by a session store all replicas
use, keyed by the hashed session id: Redis with TTLs, or a SQL table with an
expiry index. Revocation becomes a delete visible to all replicas.
Idle-timer touches should stay coarse (once a minute) to keep write load low.

The SAML replay cache and consumed login states need an atomic "insert if
absent with TTL" across replicas (Redis `SET NX PX`, or a unique-key insert).

All replicas need the same cookie keys and upstream signing keys; the
configuration already supports lists for rotation. Moving keys to a KMS would
remove them from the environment.

JWKS, discovery and upstream tokens stay per-replica caches; they are correct
without coordination.

Per-replica rate-limit buckets multiply the limit by the replica count, so a
shared limiter or the proxy's own limiter at the edge would take over.

Back-channel logout and SAML single logout already find sessions by the
provider's session id (`sid`, SessionIndex); with a shared store that index
and the logout-message replay cache would live there too.

[xsw]: https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky
[mcintosh]: https://doi.org/10.1145/1103022.1103026
[xmlenc]: https://doi.org/10.1145/2046707.2046756
