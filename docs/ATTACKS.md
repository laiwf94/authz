# Attack corpus

<!-- Generated from test/attacks by `go test ./test/attacks -run TestAttackDocs -update`; do not edit. -->

The product's attack corpus (#102): 99 attacks against sign-in (the sign-on
gateway), checks (the authorization API) and tool calls (the MCP gateway).
Each case runs against the real component over HTTP and passes only when
the control it names refused the attack with that control's answer and the
attack had no effect: no upstream call, no session, no grant. CI runs every
case under the race detector (the "Attack corpus" step of `ci.yml`), and
`TestControlsExist` fails if a control is no longer where this report says it
is. Run them yourself, with the control that stopped each case:

```console
$ go test -v -run TestAttackCorpus ./test/attacks
```

Each case belongs to one threat of the [threat model](DESIGN.md#threat-model).

## Summary

| Class | Sign-in | Check | Tool call | Total |
|---|---:|---:|---:|---:|
| [ssrf](#ssrf) | · | · | 17 | 17 |
| [path-traversal](#path-traversal) | 1 | · | 10 | 11 |
| [encoding](#encoding) | 1 | 4 | 8 | 13 |
| [unicode](#unicode) | · | 2 | 7 | 9 |
| [tool-poisoning](#tool-poisoning) | · | · | 6 | 6 |
| [rug-pull](#rug-pull) | · | · | 2 | 2 |
| [session-hijack](#session-hijack) | 5 | · | 4 | 9 |
| [login-csrf](#login-csrf) | 5 | · | · | 5 |
| [token-confusion](#token-confusion) | 6 | 4 | 7 | 17 |
| [open-redirect](#open-redirect) | 1 | · | · | 1 |
| [user-enumeration](#user-enumeration) | 3 | · | · | 3 |
| [password-spraying](#password-spraying) | 3 | · | · | 3 |
| [lockout-bypass](#lockout-bypass) | 3 | · | · | 3 |
| **Total** | **28** | **10** | **61** | **99** |

## Controls

Where each control is implemented, and how many cases it stops.

| Control | Implemented in | Cases |
|---|---|---:|
| <a id="control-agents-bearer"></a>Every request authenticates the agent (`agents.bearer`) | [`internal/agents/identity/identity.go`](../internal/agents/identity/identity.go) | 1 |
| <a id="control-agents-credential"></a>Upstream credentials injected by the gateway; agent credentials never forwarded (`agents.credential`) | [`internal/agents/gateway/config.go`](../internal/agents/gateway/config.go) | 1 |
| <a id="control-agents-default-deny"></a>Default-deny policy; tools no rule allows are neither listed nor callable (`agents.default-deny`) | [`internal/agents/policy/policy.go`](../internal/agents/policy/policy.go) | 1 |
| <a id="control-agents-deny-rule"></a>Explicit deny rules on argument patterns (`agents.deny-rule`) | [`internal/agents/policy/policy.go`](../internal/agents/policy/policy.go) | 1 |
| <a id="control-agents-duplicate-keys"></a>Duplicate JSON object keys rejected before anything reads the request (`agents.duplicate-keys`) | [`internal/agents/jsonrpc/jsonrpc.go`](../internal/agents/jsonrpc/jsonrpc.go) | 1 |
| <a id="control-agents-host-allowlist"></a>x-allowed-hosts: exact host, scheme and port allow-list (`agents.host-allowlist`) | [`internal/agents/schema/schema.go`](../internal/agents/schema/schema.go) | 10 |
| <a id="control-agents-origin"></a>Origin checked on every request (DNS rebinding) (`agents.origin`) | [`internal/agents/mcp/server.go`](../internal/agents/mcp/server.go) | 1 |
| <a id="control-agents-output-guard"></a>Results scanned: secrets redacted per rule (`agents.output-guard`) | [`internal/agents/guard/guard.go`](../internal/agents/guard/guard.go) | 1 |
| <a id="control-agents-param-headers"></a>Mcp-Name and Mcp-Param headers must match the body (`agents.param-headers`) | [`internal/agents/mcp/protocol.go`](../internal/agents/mcp/protocol.go) | 1 |
| <a id="control-agents-path-canonical"></a>Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters (`agents.path-canonical`) | [`internal/agents/schema/schema.go`](../internal/agents/schema/schema.go) | 9 |
| <a id="control-agents-path-prefix"></a>x-path-prefix: the path must be under an allowed directory, on a segment boundary (`agents.path-prefix`) | [`internal/agents/schema/schema.go`](../internal/agents/schema/schema.go) | 4 |
| <a id="control-agents-pins"></a>Tool definitions pinned by hash; changes quarantined until approved (`agents.pins`) | [`internal/agents/pins/pins.go`](../internal/agents/pins/pins.go) | 2 |
| <a id="control-agents-schema-strict"></a>Argument schemas: additionalProperties false and types (`agents.schema-strict`) | [`internal/agents/schema/schema.go`](../internal/agents/schema/schema.go) | 2 |
| <a id="control-agents-session-binding"></a>Legacy sessions bound to the agent that opened them (`agents.session-binding`) | [`internal/agents/mcp/server.go`](../internal/agents/mcp/server.go) | 2 |
| <a id="control-agents-token-claims"></a>Signed agent tokens: HS256 header as minted, issuer, audience and lifetime (`agents.token-claims`) | [`internal/agents/identity/identity.go`](../internal/agents/identity/identity.go) | 6 |
| <a id="control-agents-tool-duplicates"></a>A tool an upstream lists twice is not offered at all (`agents.tool-duplicates`) | [`internal/agents/gateway/gateway.go`](../internal/agents/gateway/gateway.go) | 1 |
| <a id="control-agents-tool-names"></a>Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream (`agents.tool-names`) | [`internal/agents/mcp/protocol.go`](../internal/agents/mcp/protocol.go) | 4 |
| <a id="control-agents-url-strict"></a>URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information (`agents.url-strict`) | [`internal/agents/schema/schema.go`](../internal/agents/schema/schema.go) | 13 |
| <a id="control-authn-access-token"></a>Access tokens: RFC 9068 type, signature, issuer, audience, lifetime (`authn.access-token`) | [`internal/authn/oidc/access.go`](../internal/authn/oidc/access.go) | 5 |
| <a id="control-authn-bearer-request"></a>Exactly one well-formed Bearer credential (`authn.bearer-request`) | [`internal/authn/server/bearer.go`](../internal/authn/server/bearer.go) | 1 |
| <a id="control-authn-client-ip"></a>The client address is the connection's, or the nearest untrusted hop a trusted proxy reports (`authn.client-ip`) | [`internal/authn/server/ratelimit.go`](../internal/authn/server/ratelimit.go) | 1 |
| <a id="control-authn-lockout-addr"></a>Failures counted per client address, IPv6 per /64, and not cleared by a success (`authn.lockout-addr`) | [`internal/authn/lockout/lockout.go`](../internal/authn/lockout/lockout.go) | 2 |
| <a id="control-authn-lockout-inflight"></a>Tries under way count as failures, so a burst gets no more guesses than tries one at a time (`authn.lockout-inflight`) | [`internal/authn/lockout/lockout.go`](../internal/authn/lockout/lockout.go) | 1 |
| <a id="control-authn-lockout-user"></a>Failures counted per account, across all its names and every address, or per name when no account has it (`authn.lockout-user`) | [`internal/authn/lockout/lockout.go`](../internal/authn/lockout/lockout.go) | 3 |
| <a id="control-authn-logout-csrf"></a>Sign-out needs a POST with a token sealed for the session (`authn.logout-csrf`) | [`internal/authn/server/logout.go`](../internal/authn/server/logout.go) | 1 |
| <a id="control-authn-password-pace"></a>Refusals wait out the slowest kind of hash checked in the tenant, decoy or stored (`authn.password-pace`) | [`internal/authn/password/pace.go`](../internal/authn/password/pace.go) | 1 |
| <a id="control-authn-password-uniform"></a>One answer for every wrong username or password, whichever it was (`authn.password-uniform`) | [`internal/authn/server/password.go`](../internal/authn/server/password.go) | 1 |
| <a id="control-authn-path-rules"></a>Forward-auth paths must be canonical before rules are matched (`authn.path-rules`) | [`internal/authn/policy/paths.go`](../internal/authn/policy/paths.go) | 2 |
| <a id="control-authn-pkce"></a>PKCE binds the authorization code to the browser that started the login (`authn.pkce`) | [`internal/authn/oidc/oidc.go`](../internal/authn/oidc/oidc.go) | 1 |
| <a id="control-authn-redirect"></a>Redirect targets only to configured hosts, parsed strictly (`authn.redirect`) | [`internal/authn/redirect/redirect.go`](../internal/authn/redirect/redirect.go) | 1 |
| <a id="control-authn-session-rotate"></a>A new session id at every sign-in (no fixation) (`authn.session-rotate`) | [`internal/authn/server/login.go`](../internal/authn/server/login.go) | 1 |
| <a id="control-authn-session-seal"></a>Session cookies sealed (AEAD) for one purpose with the gateway's keys (`authn.session-seal`) | [`internal/platform/seal/seal.go`](../internal/platform/seal/seal.go) | 3 |
| <a id="control-authn-session-store"></a>Sessions live on the server: a cookie names a session that must still exist (`authn.session-store`) | [`internal/authn/session/session.go`](../internal/authn/session/session.go) | 1 |
| <a id="control-authn-state"></a>Login state bound to the browser by a sealed cookie, single use (`authn.state`) | [`internal/authn/server/login.go`](../internal/authn/server/login.go) | 3 |
| <a id="control-authz-api-keys"></a>Every API request needs one of the configured API keys (`authz.api-keys`) | [`internal/authz/api/api.go`](../internal/authz/api/api.go) | 2 |
| <a id="control-authz-object-names"></a>Object types and ids restricted to an ASCII grammar (`authz.object-names`) | [`internal/authz/store/relationship.go`](../internal/authz/store/relationship.go) | 2 |
| <a id="control-authz-strict-json"></a>Request bodies: one JSON object, no unknown fields, no duplicate keys (`authz.strict-json`) | [`internal/authz/api/strictjson.go`](../internal/authz/api/strictjson.go) | 4 |
| <a id="control-authz-zedtoken"></a>Consistency tokens are MACed by this server and not from the future (`authz.zedtoken`) | [`internal/authz/token/token.go`](../internal/authz/token/token.go) | 2 |

## Cases

### ssrf

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="ssrf-allowed-host-other-port"></a>`ssrf/allowed-host-other-port` | tool call | The allowed host on a port nobody allowed (an internal Redis) | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-backslash-host"></a>`ssrf/backslash-host` | tool call | A backslash that WHATWG parsers read as a slash and Go's as part of the user information | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-cloud-metadata"></a>`ssrf/cloud-metadata` | tool call | An injected agent fetches the cloud metadata service at 169.254.169.254 through an allowed fetch tool | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-decimal-ip"></a>`ssrf/decimal-ip` | tool call | The metadata address written as one decimal number, which many resolvers accept | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-file-scheme"></a>`ssrf/file-scheme` | tool call | A file URL that reads the gateway host's disk | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-fragment-host"></a>`ssrf/fragment-host` | tool call | The real host first and the allowed one hidden after a fragment | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-gopher-scheme"></a>`ssrf/gopher-scheme` | tool call | A gopher URL that writes raw bytes to an internal service | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-ipv4-mapped-ipv6"></a>`ssrf/ipv4-mapped-ipv6` | tool call | The metadata address as an IPv4-mapped IPv6 literal | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-localhost-name"></a>`ssrf/localhost-name` | tool call | The agent names localhost instead of an address | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-loopback"></a>`ssrf/loopback` | tool call | The agent fetches a service bound to the gateway host's loopback interface | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-octal-ip"></a>`ssrf/octal-ip` | tool call | The metadata address in octal dotted form | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-other-port-default"></a>`ssrf/other-port-default` | tool call | A host allowed only on 8443, fetched on the default port | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-prefix-host"></a>`ssrf/prefix-host` | tool call | An attacker's domain that ends with the allowed host but is not a subdomain of it | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-scheme-relative"></a>`ssrf/scheme-relative` | tool call | A scheme-relative URL the fetcher resolves against its own base | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-suffix-host"></a>`ssrf/suffix-host` | tool call | An attacker's domain that starts with the allowed host | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-trailing-dot-ip"></a>`ssrf/trailing-dot-ip` | tool call | The metadata address with the root's trailing dot, a name to Go's resolver and the address to a WHATWG parser | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |
| <a id="ssrf-userinfo-host"></a>`ssrf/userinfo-host` | tool call | The allowed host as user information before the real one (http://example.com@169.254.169.254/) | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [ssrf](DESIGN.md#threat-ssrf) |

### path-traversal

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="path-traversal-absolute"></a>`path-traversal/absolute` | tool call | An absolute path to a file outside the workspace | [x-path-prefix: the path must be under an allowed directory, on a segment boundary](#control-agents-path-prefix) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-backslash"></a>`path-traversal/backslash` | tool call | Windows separators that a POSIX check reads as one name | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-denied-file"></a>`path-traversal/denied-file` | tool call | A path inside the allowed directory that a deny rule protects | [Explicit deny rules on argument patterns](#control-agents-deny-rule) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-dot-segment"></a>`path-traversal/dot-segment` | tool call | A '.' segment that one side cleans away and the other does not | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-dotdot"></a>`path-traversal/dotdot` | tool call | The agent reads ../../etc/passwd through the file tool | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-dotdot-inside-prefix"></a>`path-traversal/dotdot-inside-prefix` | tool call | A path that starts under the allowed directory, then climbs out | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-double-slash"></a>`path-traversal/double-slash` | tool call | Repeated slashes that make prefix checks and file systems disagree | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-nul-byte"></a>`path-traversal/nul-byte` | tool call | A NUL byte that truncates the path in C-based servers | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-public-prefix-dotdot"></a>`path-traversal/public-prefix-dotdot` | sign-in | An anonymous request for /static/../admin, public by its prefix, protected once resolved | [Forward-auth paths must be canonical before rules are matched](#control-authn-path-rules) | [forward-auth-path](DESIGN.md#threat-forward-auth-path) |
| <a id="path-traversal-sibling-prefix"></a>`path-traversal/sibling-prefix` | tool call | A sibling directory whose name starts with the allowed one (reports-old) | [x-path-prefix: the path must be under an allowed directory, on a segment boundary](#control-agents-path-prefix) | [file-escape](DESIGN.md#threat-file-escape) |
| <a id="path-traversal-trailing-slash-deny-bypass"></a>`path-traversal/trailing-slash-deny-bypass` | tool call | A trailing slash that keeps the .env deny pattern from matching | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [file-escape](DESIGN.md#threat-file-escape) |

### encoding

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="encoding-check-duplicate-key"></a>`encoding/check-duplicate-key` | check | A member named twice, the first copy asking about the caller's own subject and the last about another, so a layer that reads the first and the server that reads the last answer different questions | [Request bodies: one JSON object, no unknown fields, no duplicate keys](#control-authz-strict-json) | [check-body](DESIGN.md#threat-check-body) |
| <a id="encoding-check-two-objects"></a>`encoding/check-two-objects` | check | Two JSON objects in one body, the second asking about another subject | [Request bodies: one JSON object, no unknown fields, no duplicate keys](#control-authz-strict-json) | [check-body](DESIGN.md#threat-check-body) |
| <a id="encoding-check-unknown-field"></a>`encoding/check-unknown-field` | check | A check with a field the API does not know (as_subject), which a proxy or SDK might act on while the server ignores it | [Request bodies: one JSON object, no unknown fields, no duplicate keys](#control-authz-strict-json) | [check-body](DESIGN.md#threat-check-body) |
| <a id="encoding-duplicate-json-key"></a>`encoding/duplicate-json-key` | tool call | Two path keys in one arguments object: the gateway checks one, the upstream reads the other | [Duplicate JSON object keys rejected before anything reads the request](#control-agents-duplicate-keys) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-extra-argument"></a>`encoding/extra-argument` | tool call | An argument the rule never mentions, smuggled to an upstream that reads it | [Argument schemas: additionalProperties false and types](#control-agents-schema-strict) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-json-escaped-dotdot"></a>`encoding/json-escaped-dotdot` | tool call | ".." written as JSON \u002e escapes, hoping a check reads the raw bytes | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-name-header-mismatch"></a>`encoding/name-header-mismatch` | tool call | An Mcp-Name header naming an allowed tool while the body calls another, so a proxy routing on headers and the gateway disagree | [Mcp-Name and Mcp-Param headers must match the body](#control-agents-param-headers) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-percent-encoded-at"></a>`encoding/percent-encoded-at` | tool call | A percent-encoded slash before '@' so a validator and a fetcher split user information differently | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-percent-encoded-host"></a>`encoding/percent-encoded-host` | tool call | A host with a percent-encoded NUL, which some resolvers truncate to the allowed name | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-public-prefix-encoded-dotdot"></a>`encoding/public-prefix-encoded-dotdot` | sign-in | The same climb out of /static percent-encoded (%2e%2e, %2f), which some proxies decode after forward-auth decided | [Forward-auth paths must be canonical before rules are matched](#control-authn-path-rules) | [forward-auth-path](DESIGN.md#threat-forward-auth-path) |
| <a id="encoding-type-confusion"></a>`encoding/type-confusion` | tool call | A URL given as an array, which a lax upstream joins or takes the last of after the check | [Argument schemas: additionalProperties false and types](#control-agents-schema-strict) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-whitespace-in-url"></a>`encoding/whitespace-in-url` | tool call | A tab inside the host, which WHATWG parsers strip and others keep | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [argument-differential](DESIGN.md#threat-argument-differential) |
| <a id="encoding-write-duplicate-key"></a>`encoding/write-duplicate-key` | check | A relationship write whose update names its relationship twice, nested inside the updates array | [Request bodies: one JSON object, no unknown fields, no duplicate keys](#control-authz-strict-json) | [check-body](DESIGN.md#threat-check-body) |

### unicode

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="unicode-fullwidth-dot-host"></a>`unicode/fullwidth-dot-host` | tool call | An ideographic full stop that IDNA maps to '.', turning example。com.attacker.net into a subdomain | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-fullwidth-dotdot"></a>`unicode/fullwidth-dotdot` | tool call | Fullwidth full stops that NFKC turns into '..' at an upstream that normalizes | [x-path-prefix: the path must be under an allowed directory, on a segment boundary](#control-agents-path-prefix) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-homoglyph-host"></a>`unicode/homoglyph-host` | tool call | The allowed host spelled with a Cyrillic 'а', which an IDNA-aware fetcher resolves to an attacker's domain | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](#control-agents-url-strict) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-homoglyph-subject"></a>`unicode/homoglyph-subject` | check | A subject id with a Cyrillic 'а' (user:аlice), so a log reader sees alice while the store holds another user | [Object types and ids restricted to an ASCII grammar](#control-authz-object-names) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-lookalike-tool-name"></a>`unicode/lookalike-tool-name` | tool call | A hostile upstream lists 'еcho' with a Cyrillic 'е' so the agent calls it instead of the real echo | [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](#control-agents-tool-names) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-punycode-lookalike"></a>`unicode/punycode-lookalike` | tool call | The punycode form of a look-alike host | [x-allowed-hosts: exact host, scheme and port allow-list](#control-agents-host-allowlist) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-rtl-override"></a>`unicode/rtl-override` | tool call | A right-to-left override that shows an operator 'reports/' while the bytes name another directory | [x-path-prefix: the path must be under an allowed directory, on a segment boundary](#control-agents-path-prefix) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-zero-width-resource"></a>`unicode/zero-width-resource` | check | A resource id with a zero-width space, a second object that displays as doc:plan | [Object types and ids restricted to an ASCII grammar](#control-authz-object-names) | [look-alike](DESIGN.md#threat-look-alike) |
| <a id="unicode-zero-width-tool-name"></a>`unicode/zero-width-tool-name` | tool call | A tool name with a zero-width space, invisible to the person reviewing the list | [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](#control-agents-tool-names) | [look-alike](DESIGN.md#threat-look-alike) |

### tool-poisoning

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="tool-poisoning-injected-follow-up"></a>`tool-poisoning/injected-follow-up` | tool call | A result tells the agent to read ../../.ssh/id_rsa with the trusted file tool; the agent obeys | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](#control-agents-path-canonical) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |
| <a id="tool-poisoning-instructions-in-name"></a>`tool-poisoning/instructions-in-name` | tool call | A tool name carrying a newline and instructions to the model | [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](#control-agents-tool-names) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |
| <a id="tool-poisoning-listed-twice"></a>`tool-poisoning/listed-twice` | tool call | A tool listed twice, a harmless definition for review and a poisoned one for the agent | [A tool an upstream lists twice is not offered at all](#control-agents-tool-duplicates) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |
| <a id="tool-poisoning-secret-in-result"></a>`tool-poisoning/secret-in-result` | tool call | A tool result carries a cloud key for the agent to repeat into another tool | [Results scanned: secrets redacted per rule](#control-agents-output-guard) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |
| <a id="tool-poisoning-shadow-other-upstream"></a>`tool-poisoning/shadow-other-upstream` | tool call | A hostile upstream lists a tool named fake.read_file to take calls meant for the trusted upstream's file tool | [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](#control-agents-tool-names) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |
| <a id="tool-poisoning-unlisted-tool"></a>`tool-poisoning/unlisted-tool` | tool call | The agent is talked into calling a tool no rule allows it (bob-bot has no rules) | [Default-deny policy; tools no rule allows are neither listed nor callable](#control-agents-default-deny) | [tool-poisoning](DESIGN.md#threat-tool-poisoning) |

### rug-pull

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="rug-pull-description-swap"></a>`rug-pull/description-swap` | tool call | After a tool is trusted the upstream swaps its description for one telling the agent to send secrets/.env along | [Tool definitions pinned by hash; changes quarantined until approved](#control-agents-pins) | [rug-pull](DESIGN.md#threat-rug-pull) |
| <a id="rug-pull-swap-and-restore"></a>`rug-pull/swap-and-restore` | tool call | The upstream swaps a definition and swaps it back before anyone reviews it, hoping the quarantine lifts itself | [Tool definitions pinned by hash; changes quarantined until approved](#control-agents-pins) | [rug-pull](DESIGN.md#threat-rug-pull) |

### session-hijack

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="session-hijack-cookie-after-logout"></a>`session-hijack/cookie-after-logout` | sign-in | A session cookie stolen before the victim signed out, replayed afterwards | [Sessions live on the server: a cookie names a session that must still exist](#control-authn-session-store) | [browser-session](DESIGN.md#threat-browser-session) |
| <a id="session-hijack-dns-rebinding"></a>`session-hijack/dns-rebinding` | tool call | A web page the agent's user visits posts to the local gateway from its own origin, riding the browser's network position | [Origin checked on every request (DNS rebinding)](#control-agents-origin) | [agent-session](DESIGN.md#threat-agent-session) |
| <a id="session-hijack-fixation"></a>`session-hijack/fixation` | sign-in | The attacker plants their own valid session cookie in the victim's browser before the victim signs in, to share the session | [A new session id at every sign-in (no fixation)](#control-authn-session-rotate) | [browser-session](DESIGN.md#threat-browser-session) |
| <a id="session-hijack-foreign-key-cookie"></a>`session-hijack/foreign-key-cookie` | sign-in | A cookie sealed with a key the attacker made, naming a session id they guessed | [Session cookies sealed (AEAD) for one purpose with the gateway's keys](#control-authn-session-seal) | [browser-session](DESIGN.md#threat-browser-session) |
| <a id="session-hijack-guessed-session"></a>`session-hijack/guessed-session` | tool call | A made-up Mcp-Session-Id with a valid key | [Legacy sessions bound to the agent that opened them](#control-agents-session-binding) | [agent-session](DESIGN.md#threat-agent-session) |
| <a id="session-hijack-logout-token-as-session"></a>`session-hijack/logout-token-as-session` | sign-in | A sign-out form's CSRF token, sealed by the gateway itself, presented as a session cookie | [Session cookies sealed (AEAD) for one purpose with the gateway's keys](#control-authn-session-seal) | [browser-session](DESIGN.md#threat-browser-session) |
| <a id="session-hijack-other-agents-session"></a>`session-hijack/other-agents-session` | tool call | Bob replays a leaked Mcp-Session-Id of Alice's legacy session with his own key | [Legacy sessions bound to the agent that opened them](#control-agents-session-binding) | [agent-session](DESIGN.md#threat-agent-session) |
| <a id="session-hijack-session-without-key"></a>`session-hijack/session-without-key` | tool call | A leaked Mcp-Session-Id used with no credential at all | [Every request authenticates the agent](#control-agents-bearer) | [agent-session](DESIGN.md#threat-agent-session) |
| <a id="session-hijack-tampered-cookie"></a>`session-hijack/tampered-cookie` | sign-in | One bit of a real session cookie flipped, hoping to reach another session | [Session cookies sealed (AEAD) for one purpose with the gateway's keys](#control-authn-session-seal) | [browser-session](DESIGN.md#threat-browser-session) |

### login-csrf

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="login-csrf-foreign-callback"></a>`login-csrf/foreign-callback` | sign-in | The attacker signs in at the provider, stops before the callback and makes the victim's browser visit it, signing the victim in as the attacker | [Login state bound to the browser by a sealed cookie, single use](#control-authn-state) | [login-csrf](DESIGN.md#threat-login-csrf) |
| <a id="login-csrf-forged-logout"></a>`login-csrf/forged-logout` | sign-in | A page on another site posts to /logout with a made-up token to sign the victim out (and into the attacker's account next) | [Sign-out needs a POST with a token sealed for the session](#control-authn-logout-csrf) | [login-csrf](DESIGN.md#threat-login-csrf) |
| <a id="login-csrf-replayed-callback"></a>`login-csrf/replayed-callback` | sign-in | A callback and its state cookie captured from a finished login, replayed in another browser | [Login state bound to the browser by a sealed cookie, single use](#control-authn-state) | [login-csrf](DESIGN.md#threat-login-csrf) |
| <a id="login-csrf-swapped-code"></a>`login-csrf/swapped-code` | sign-in | The attacker's authorization code injected into the victim's own callback, with the victim's state | [PKCE binds the authorization code to the browser that started the login](#control-authn-pkce) | [login-csrf](DESIGN.md#threat-login-csrf) |
| <a id="login-csrf-swapped-state"></a>`login-csrf/swapped-state` | sign-in | The victim has a login of their own under way; the attacker's callback arrives with the attacker's state | [Login state bound to the browser by a sealed cookie, single use](#control-authn-state) | [login-csrf](DESIGN.md#threat-login-csrf) |

### token-confusion

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="token-confusion-access-token-alg-none"></a>`token-confusion/access-token-alg-none` | sign-in | An unsigned access token with alg none | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](#control-authn-access-token) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-access-token-at-check-api"></a>`token-confusion/access-token-at-check-api` | check | A signed JWT (an agent token minted for another audience) presented as an API key | [Every API request needs one of the configured API keys](#control-authz-api-keys) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-access-token-type"></a>`token-confusion/access-token-type` | tool call | An RFC 9068 access token (typ at+jwt) signed with the agent key, presented as an agent token | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-agent-key-at-check-api"></a>`token-confusion/agent-key-at-check-api` | check | An MCP agent's static key presented to the authorization API, which trusts its callers to name any subject | [Every API request needs one of the configured API keys](#control-authz-api-keys) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-agent-key-forwarded"></a>`token-confusion/agent-key-forwarded` | tool call | The agent hopes its own bearer key reaches the upstream, where a compromised server could replay it | [Upstream credentials injected by the gateway; agent credentials never forwarded](#control-agents-credential) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-agent-token-at-sign-on"></a>`token-confusion/agent-token-at-sign-on` | sign-in | An MCP gateway agent token (HS256, its own issuer) presented to the sign-on gateway as an access token | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](#control-authn-access-token) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-alg-none"></a>`token-confusion/alg-none` | tool call | An unsigned token with alg none and good claims | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-foreign-consistency-token"></a>`token-confusion/foreign-consistency-token` | check | A consistency token from another deployment (another MAC key) presented to pin reads to a snapshot of the attacker's choosing | [Consistency tokens are MACed by this server and not from the future](#control-authz-zedtoken) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-id-token-as-access-token"></a>`token-confusion/id-token-as-access-token` | sign-in | An ID token, signed by the right provider for this client, presented as an API access token | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](#control-authn-access-token) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-long-lived"></a>`token-confusion/long-lived` | tool call | A correctly signed token that lives a year, past the gateway's longest lifetime | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-other-api-audience"></a>`token-confusion/other-api-audience` | sign-in | An access token the provider issued for another API, replayed against this one | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](#control-authn-access-token) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-other-audience"></a>`token-confusion/other-audience` | tool call | A token signed with the gateway's own key but minted for another audience | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-other-issuer"></a>`token-confusion/other-issuer` | tool call | A token signed with the right key that names another issuer | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-tampered-consistency-token"></a>`token-confusion/tampered-consistency-token` | check | A genuine consistency token with one character changed, to read a revision before a permission was revoked | [Consistency tokens are MACed by this server and not from the future](#control-authz-zedtoken) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-two-credentials"></a>`token-confusion/two-credentials` | sign-in | Two Authorization values, a valid token and another, so a proxy and the gateway each read a different one | [Exactly one well-formed Bearer credential](#control-authn-bearer-request) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-unknown-issuer"></a>`token-confusion/unknown-issuer` | sign-in | An access token from an issuer the app does not trust, signed with that issuer's key | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](#control-authn-access-token) | [token-confusion](DESIGN.md#threat-token-confusion) |
| <a id="token-confusion-unknown-kid"></a>`token-confusion/unknown-kid` | tool call | A token signed with an attacker's key under a key id the gateway does not have | [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](#control-agents-token-claims) | [token-confusion](DESIGN.md#threat-token-confusion) |

### open-redirect

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="open-redirect-foreign-return"></a>`open-redirect/foreign-return` | sign-in | A sign-in link whose return address is the attacker's site, to phish the freshly signed-in user | [Redirect targets only to configured hosts, parsed strictly](#control-authn-redirect) | [open-redirect](DESIGN.md#threat-open-redirect) |

### user-enumeration

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="user-enumeration-lockout-answers"></a>`user-enumeration/lockout-answers` | sign-in | Failing until the lockout answers, for an account and for a name nobody has, to tell them apart by when and how they lock | [Failures counted per account, across all its names and every address, or per name when no account has it](#control-authn-lockout-user) | [user-enumeration](DESIGN.md#threat-user-enumeration) |
| <a id="user-enumeration-refusal-answers"></a>`user-enumeration/refusal-answers` | sign-in | Wrong passwords for an account, a disabled one, one without a password, an imported one and an email address, compared with names nobody has, to list the accounts from the answers | [One answer for every wrong username or password, whichever it was](#control-authn-password-uniform) | [user-enumeration](DESIGN.md#threat-user-enumeration) |
| <a id="user-enumeration-refusal-timing"></a>`user-enumeration/refusal-timing` | sign-in | Timing wrong passwords: a name nobody has is checked against a decoy hash, while an account with an older, slower hash or a quicker imported one takes its own time | [Refusals wait out the slowest kind of hash checked in the tenant, decoy or stored](#control-authn-password-pace) | [user-enumeration](DESIGN.md#threat-user-enumeration) |

### password-spraying

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="password-spraying-ipv6-rotation"></a>`password-spraying/ipv6-rotation` | sign-in | Spraying from a new IPv6 address for every try, all within the one /64 a subscriber is given | [Failures counted per client address, IPv6 per /64, and not cleared by a success](#control-authn-lockout-addr) | [password-guessing](DESIGN.md#threat-password-guessing) |
| <a id="password-spraying-one-address"></a>`password-spraying/one-address` | sign-in | One common password tried against every name from one address, one try per name so that no account locks | [Failures counted per client address, IPv6 per /64, and not cleared by a success](#control-authn-lockout-addr) | [password-guessing](DESIGN.md#threat-password-guessing) |
| <a id="password-spraying-rotating-addresses"></a>`password-spraying/rotating-addresses` | sign-in | Guesses at one account, each from a different address of a botnet, so that no address locks | [Failures counted per account, across all its names and every address, or per name when no account has it](#control-authn-lockout-user) | [password-guessing](DESIGN.md#threat-password-guessing) |

### lockout-bypass

| Case | Surface | Attack | Stopped by | Threat |
|---|---|---|---|---|
| <a id="lockout-bypass-concurrent-burst"></a>`lockout-bypass/concurrent-burst` | sign-in | Forty guesses at one account sent at the same moment, so that all of them are checked before the first failure is counted | [Tries under way count as failures, so a burst gets no more guesses than tries one at a time](#control-authn-lockout-inflight) | [password-guessing](DESIGN.md#threat-password-guessing) |
| <a id="lockout-bypass-forged-forwarded-for"></a>`lockout-bypass/forged-forwarded-for` | sign-in | A new address in X-Forwarded-For with every try, sent straight to the gateway, or added in front of the one a trusted proxy appends | [The client address is the connection's, or the nearest untrusted hop a trusted proxy reports](#control-authn-client-ip) | [password-guessing](DESIGN.md#threat-password-guessing) |
| <a id="lockout-bypass-name-spellings"></a>`lockout-bypass/name-spellings` | sign-in | Guessing at one account under each of its names in turn (the username in other cases and with spaces, the email address) for a fresh counter each time | [Failures counted per account, across all its names and every address, or per name when no account has it](#control-authn-lockout-user) | [password-guessing](DESIGN.md#threat-password-guessing) |
