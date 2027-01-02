# authz

One identity and access platform in Go: it signs people and agents in, decides what they may do, and governs what AI agents do with their tools. It brings three projects together in one repository and, during November 2026, one module and one binary:

| Part | Started as | Today |
|---|---|---|
| Authorization | grantd | Zanzibar-style relationships, a schema language, consistent snapshots and a crash-safe write-ahead log (this directory) |
| Sign-on | wicket | OIDC and SAML single sign-on in front of any app through nginx, Traefik or Envoy forward-auth: `authz gateway` ([wicket/](wicket/), [docs/proxies.md](docs/proxies.md), identity providers in [docs/PROVIDERS.md](docs/PROVIDERS.md), tenants and organizations in [docs/TENANCY.md](docs/TENANCY.md)) |
| Agent gateway | toolgate | A security gateway for AI agent tool calls over MCP: default-deny policy, approvals, rate limits and a tamper-evident audit log: `authz mcp` ([toolgate/](toolgate/)) |

All three keep their full history. The plan for the next year, three tracks in parallel, is in [ROADMAP.md](ROADMAP.md) and the issues labelled `roadmap`.

## Authorization (formerly grantd)

An authorization service in the style of Google's
[Zanzibar](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/):
you describe who can do what in a small schema, store relationships
("alice is a member of eng", "eng can edit this doc"), and ask
"can this user do this?". Answers are consistent with the writes you made,
fast, and explainable from the data.

Written in Go with the standard library only (no third-party dependencies).

```text
definition user {}

definition group {
  relation member: user | group#member         // groups can contain groups
}

definition folder {
  relation parent: folder
  relation viewer: user | user:* | group#member
  permission view = viewer + parent->view       // inherit from the parent folder
}

definition doc {
  relation parent: folder
  relation owner: user
  relation editor: user | group#member
  relation banned: user
  permission edit = owner + editor
  permission view = (edit + parent->view) - banned
}
```

```console
$ curl -s localhost:8080/v1/check -H "$AUTH" -H 'Content-Type: application/json' \
    -d '{"resource":"doc:design","permission":"view","subject":"user:alice"}'
{"allowed":true,"checked_at":"AQAAAAAAAAAD..."}
```

## Checking a permission

The schema above uses every operator the language has: relations, computed
permissions, union `+`, intersection `&`, exclusion `-`, arrows such as
`parent->view`, nested groups through `group#member`, and public access through
`user:*`. A schema is validated before it is accepted. Unknown names, unsafe
arrows and permissions that depend on themselves are rejected with a line and
column.

With a schema and some relationships in place, you can ask whether alice can
view `doc:plan`, send up to 100 such questions at once, or ask which docs alice
can view and page through the answer. A watch call long-polls for every
relationship change after a token, which is how a cache or search index stays
in sync.

Every write gets a revision and returns a signed consistency token. A read can
ask to be at least as fresh as a token, so a user who was just removed can't
see the next change. Zanzibar calls this the new enemy problem.

Writes go to a checksummed write-ahead log, and every write is fsynced before
it is acknowledged. Concurrent writes share fsyncs through group commit, so
throughput grows with the writers. On the disk store, 256 writers do about
20,000 writes per second over HTTP where one fsync at a time allowed 6,000
(bench/README.md, "Write throughput"). The log is checkpointed online while
writes continue. A write that carries an `Idempotency-Key` can be retried
safely. When too many writes are waiting, new ones are refused with
`resource_exhausted` and `Retry-After`. Recovery is tested by cutting the log
at every byte, including through group writes and checkpoints.
Around that sit API keys checked in constant time, limits on request size
and work, deadlines, structured JSON logs with request IDs, Prometheus metrics
and graceful shutdown.

### Relationship webhooks

Instead of polling watch, a consumer can be pushed every change. With a
configuration file, `events` in the serve section lists webhook
subscriptions; each change goes to every subscription that selects it,
signed with that subscription's secret, in order and at least once, with
its consistency token:

```json
{"version": 1, "serve": {"data_dir": "/var/lib/authz", "token_key": {"file": "/run/secrets/token-key"},
  "api_keys": {"file": "/run/secrets/api-keys"},
  "events": {"ca_file": "/etc/authz/index-ca.pem", "private_networks": ["10.20.0.0/16"],
    "subscriptions": [{"id": "search", "tracks": ["authz"], "types": ["relationship.*"],
      "endpoint": "https://index.internal/hooks/authz", "secret": {"file": "/run/secrets/search-hook"}}]}}}
```

A delivery is a POST of `{"subscription", "sequence", "event"}` with
`webhook-id`, `webhook-timestamp` and `webhook-signature` headers (the
Standard Webhooks scheme, HMAC-SHA256 over the raw body). Events are
`relationship.written` and `relationship.deleted`, whose data carries the
relationship, its parts and the change's token, and `relationship.resync`
when changes were lost to the feed: the consumer then reads what it mirrors
at the event's token and carries on. The queue and the place in the change
feed are kept in `data_dir/events`, so a restart, or a crash, delivers what
was left. A filter in CEL narrows a subscription, such as
`data.relation == "owner"`. Requests go through the egress guard, and a
receiver that refuses an event for good, or keeps failing, gets it set
aside as a dead letter. `authz_events_deliveries_total`,
`authz_events_pending` and `authz_events_lag_seconds` show how each
subscription keeps up.

### Conditions and expiry

Access can depend on the request and on time. A schema declares **caveats**,
small typed CEL expressions, and a relation type can require one; each
relationship that uses it stores part of the context, and the check supplies
the rest. A relationship can also carry **`expires_at`** and stops granting
at the first revision committed after it.

```text
caveat ip_allowed(allowed cidr, client_ip ipaddress) {
  allowed.containsIP(client_ip)
}

definition doc {
  relation editor: user | group#member | group#member with ip_allowed
  relation viewer: user
  ...
}
```

```console
$ J='Content-Type: application/json'
$ curl -s localhost:8080/v1/relationships/write -H "$AUTH" -H "$J" -d '{"updates":[
    {"op":"touch","relationship":"doc:design#editor@group:eng#member",
     "caveat":{"name":"ip_allowed","context":{"allowed":"10.0.0.0/8"}}},
    {"op":"touch","relationship":"doc:design#viewer@user:bob","expires_at":"2026-12-01T00:00:00Z"}]}'
$ curl -s localhost:8080/v1/check -H "$AUTH" -H "$J" \
    -d '{"resource":"doc:design","permission":"edit","subject":"user:alice"}'
{"allowed":false,"checked_at":"...","conditional":true,"missing":["client_ip"]}
$ curl -s localhost:8080/v1/check -H "$AUTH" -H "$J" \
    -d '{"resource":"doc:design","permission":"edit","subject":"user:alice","context":{"client_ip":"10.1.2.3"}}'
{"allowed":true,"checked_at":"..."}
```

An answer is allowed, denied or **conditional** on the parameters nobody
supplied; `allowed` is false unless the answer is allowed, so a client that
reads only `allowed` fails closed. Resource and subject lookups return
conditional answers apart from the definite ones, and reads, expand and
watch show each relationship's caveat and expiry.
[examples/caveats/demo.sh](examples/caveats/demo.sh) walks through
IP-restricted editing and a viewer link that runs out against a running
server; CI compares its output with
[a recording](internal/authz/golden/testdata/caveats-demo.golden). How
caveats are evaluated, cached and tested is in
[docs/DESIGN.md](docs/DESIGN.md#caveats-on-relationships-and-in-checks).

## Running authz

Everything is one binary, `authz`, with a subcommand per part
(`authz help` lists them). `authz serve` is the authorization API that used
to be the grantd command, with the same `GRANTD_*` environment variables.

```console
$ export GRANTD_API_KEYS=local-dev-key-0123456
$ go run ./cmd/authz check -serve -schema examples/docs.schema   # validate without starting
$ go run ./cmd/authz serve                     # in memory; add GRANTD_DATA_DIR and GRANTD_KEYS_FILE to persist
$ ./examples/demo.sh                           # writes a schema and data, then runs checks
```

With `GRANTD_DATA_DIR` alone, the data is a write-ahead log replayed into
memory at start. `GRANTD_STORAGE=disk` keeps it instead in a disk store of
sorted segments that is read in place, so the relationships can outgrow
memory and a restart does not replay them: a 100-million-relationship store
is listed below under "On disk". Each kind refuses a directory the other
wrote.

A disk-store server can have read-only followers. Give the leader
`GRANTD_REPLICATION_KEYS` (comma-separated, each at least 16 characters)
and it serves its committed batches at `/v1/replication`. A follower is
`authz serve` with `GRANTD_FOLLOW` set to the leader's base URL, one of
those keys in `GRANTD_REPLICATION_KEYS` and the leader's
`GRANTD_TOKEN_KEY`. It copies the leader's store into memory, starting
from a checkpoint if it is behind the leader's retention window, and then
streams every write. It answers checks, lookups, reads and watch from the
copy at any revision it has applied, and accepts the leader's consistency
tokens. A read whose token is newer than the follower's revision waits up
to `GRANTD_FOLLOW_WAIT` (default 500ms, `0s` to skip the wait) for the
stream to bring it. If the stream does not, the read is answered `307`
with code `follower_behind` and `Location` set to the same path on the
leader. A `fully_consistent` read goes to the leader at once. Every write is answered `307` with `Location` set to the same path
on the leader. `/readyz` reports `"role": "follower"`, the leader, the
revision the follower has applied, and how far behind the leader it is:
`lag_revisions`, and `lag_seconds`, which is how long ago the leader was
last known to be at a revision the follower holds. The same figures are
in `grantd_replication_lag_revisions` and
`grantd_replication_lag_seconds`. Set `GRANTD_FOLLOW_MAX_LAG` (for
example `30s`; at least `2s`) and `/readyz` answers `503` while the
follower is further behind than that. `/healthz` stays `200`. The
default, `0s`, never fails readiness for lag. The follower starts listening once it
has caught up with the leader's head. It stops if the leader refuses its
key. With `GRANTD_STORAGE=disk` and a `GRANTD_DATA_DIR` of its own, the
follower keeps its copy there instead of in memory, so a restart streams
on from where the copy stopped and downloads a checkpoint only if the
leader has moved past its retention window in the meantime. In the
configuration file these are `follow`, `follow_wait`, `follow_max_lag` and `replication_keys` in `serve`.

```console
$ GRANTD_STORAGE=disk GRANTD_DATA_DIR=/var/lib/authz GRANTD_TOKEN_KEY=$TK \
  GRANTD_REPLICATION_KEYS=$RK authz serve                        # leader
$ GRANTD_ADDR=:8081 GRANTD_FOLLOW=http://leader:8080 GRANTD_TOKEN_KEY=$TK \
  GRANTD_REPLICATION_KEYS=$RK authz serve                        # follower
$ GRANTD_ADDR=:8082 GRANTD_FOLLOW=http://leader:8080 GRANTD_TOKEN_KEY=$TK \
  GRANTD_REPLICATION_KEYS=$RK GRANTD_STORAGE=disk GRANTD_DATA_DIR=/var/lib/authz-follower \
  authz serve                                                    # follower on disk
```

A follower on disk can be promoted when its leader is lost. Stop it, then
run `authz serve promote` with its configuration. That commits a new epoch
to the copy, marks the directory with `PROMOTED`, and sends the epoch to the
old leader in a fence request. Start `authz serve` on the same data
directory without `GRANTD_FOLLOW` and it leads from the copy. A fenced
leader answers writes with `503` and code `fenced`. Its `/readyz` answers
`503` with status `fenced` and gives the newer epoch as `fenced_by`. Both
stay that way after a restart. If the old leader cannot be reached,
promote exits 3. Then the old leader is fenced when the first follower of
the new epoch reaches it, or when promote is run again. Repoint the other
followers' `GRANTD_FOLLOW` at the new leader. A follower that streamed
writes the new leader never had downloads a checkpoint.

```console
$ GRANTD_FOLLOW=http://leader:8080 GRANTD_REPLICATION_KEYS=$RK GRANTD_TOKEN_KEY=$TK   GRANTD_STORAGE=disk GRANTD_DATA_DIR=/var/lib/authz-follower authz serve promote
{
  "data_dir": "/var/lib/authz-follower",
  "epoch": 1,
  "base": 4821,
  "already_promoted": false,
  "old_leader": "http://leader:8080",
  "old_leader_fenced": true,
  "old_leader_fenced_by": 1
}
```

`authzdisk replicas` runs all of this end to end against a built binary:
a leader and two followers under load, one follower stopped and caught up
again, a promotion, and the old leader coming back fenced
(docs/DESIGN.md, "End to end, with catch-up times"). In a 30 s run on 4
vCPUs, the leader took 5,200 fsynced writes per second. Followers answered
366,000 reads at the tokens of the newest writes, at p99 3.7 ms. Every
read saw its write, and none was redirected. A follower stopped for 10 s
streamed the 71,107 revisions it had missed in 0.65 s. A follower that
had diverged from the promoted leader restored its checkpoint in 0.11 s.
Promotion took 0.30 s. The numbers are in `bench/replicas.json`.

The gateway has forward-auth followers too. A gateway with
`WICKET_DATA_DIR` and `WICKET_REPLICATION_KEYS` is a leader. A gateway with
`WICKET_FOLLOW` set to the leader's public URL, one of the keys and the
leader's `WICKET_COOKIE_KEYS` and `WICKET_SIGNING_KEYS` answers `/auth` and
`/auth/envoy/` from a copy of the leader's sessions in memory. It sends its
lookups' touches to the leader and redirects sign-in, logout and every
other write there with a `307`. Point the proxy's forward-auth at a
follower beside it and the login routes at the leader. A follower given
the leader's `tenancy` section serves every tenant and organization,
`/t/acme/auth` included, and picks up a tenant's own providers and apps
as soon as the leader stores them. Its admin `/readyz` reports
`lag_revisions` and `lag_seconds`, as `authz serve`'s does, and so do
the `wicket_replication_lag_seconds` and `_lag_revisions` gauges. With
`WICKET_FOLLOW_MAX_LAG` (`follow_max_lag`; at least `2s`, default `0s`
for no limit) it answers `503` while it is further behind than that.

```console
$ WICKET_DATA_DIR=/var/lib/gateway WICKET_REPLICATION_KEYS=$RK authz gateway          # leader
$ WICKET_FOLLOW=https://auth.example.com WICKET_REPLICATION_KEYS=$RK authz gateway   # follower
```

A gateway follower given `WICKET_DATA_DIR` keeps its copy on disk, so a
restart streams on from where it stopped, and it can be promoted as
`authz serve`'s followers can. Stop it and run `authz gateway promote`
with its configuration, then start `authz gateway` on the same data
directory without `WICKET_FOLLOW`. The old leader, once fenced, still
answers forward-auth from the sessions it holds. It answers sign-in,
logout, touches and admin writes with `503` and code `fenced`, and its
admin `/readyz` answers `503` with status `fenced`, also after a restart.

```console
$ WICKET_FOLLOW=https://auth.example.com WICKET_REPLICATION_KEYS=$RK \
  WICKET_DATA_DIR=/var/lib/gateway-follower authz gateway promote
```

The MCP gateway keeps its tool pins and approval requests in a disk store
when given `AUTHZ_MCP_DATA_DIR` (`data_dir` in the `mcp` section). The
first start moves `pins.json` and `approvals.wal` from the state directory
into it and renames them with `.imported` added; static keys stay in the
state directory. With `AUTHZ_MCP_REPLICATION_KEYS` as well, it serves that
store at `/v1/replication` on its agent listener. A follower, given
`AUTHZ_MCP_FOLLOW` (the leader's agent base URL) and the same key, keeps a
copy of the leader's pins and approvals in memory and serves agents from
it: a definition it has not seen, a call needing approval and the use of
a grant go to the leader, so a request opened on one gateway is decided
once, on the leader's admin API, and its grant runs one call wherever it
lands. Rate limits and daily quotas (the agents' and the tool rules') are
counted on the leader, so a limit holds across every gateway; a follower
whose leader does not answer counts in its own memory until it does.
The follower's admin `/readyz` adds its lag to the breakers, as
`toolgate_replication_lag_seconds` does on `/metrics`, and
`AUTHZ_MCP_FOLLOW_MAX_LAG` (`follow_max_lag`) makes it answer `503`
while the follower is further behind than that.

```console
$ AUTHZ_MCP_DATA_DIR=/var/lib/mcp AUTHZ_MCP_REPLICATION_KEYS=$RK authz mcp            # leader
$ AUTHZ_MCP_FOLLOW=https://mcp.example.com AUTHZ_MCP_REPLICATION_KEYS=$RK authz mcp   # follower
```

An MCP follower given `AUTHZ_MCP_DATA_DIR` keeps its copy on disk, so a
restart streams on from where it stopped, and it can be promoted as the
other followers can. Stop it and run `authz mcp promote` with its
configuration, then start `authz mcp` on the same data directory without
`AUTHZ_MCP_FOLLOW`: it leads with every pin, quarantine, approval request
and unused grant its copy held. The old leader, once fenced, answers
agents, approval decisions, definition approvals and its followers' writes
with `503` and code `fenced`, ends the approval waits it holds so agents
retry elsewhere, and its admin `/readyz` answers `503` with status
`fenced`, also after a restart.

```console
$ AUTHZ_MCP_FOLLOW=https://mcp.example.com AUTHZ_MCP_REPLICATION_KEYS=$RK \
  AUTHZ_MCP_DATA_DIR=/var/lib/mcp-follower authz mcp promote
```

`authz ctl` talks to a running server, with the key in `AUTHZ_API_KEY` (or
a file named by `AUTHZ_API_KEY_FILE`, as a mounted secret is) and the
address in `AUTHZ_URL` (default `http://localhost:8080`):

```console
$ export AUTHZ_API_KEY=local-dev-key-0123456
$ authz ctl schema write examples/docs.schema
$ tok=$(authz ctl write group:eng#member@user:alice doc:design#editor@group:eng#member)
$ authz ctl check -token "$tok" doc:design edit user:alice
allowed
$ authz ctl read doc:design                # pages through every match at one snapshot
$ authz ctl lookup doc view user:alice
$ authz ctl subjects doc:design edit user
$ authz ctl expand -recursive doc:design edit   # who holds it, as a userset tree
$ authz ctl watch                          # changes as they commit, until ^C
```

`authz ctl test` needs no server: it runs schema test files in process. One
YAML file holds a schema (or `schemaFile`), relationships, `assertTrue`,
`assertFalse` and `assertCaveated` checks, the exact subjects expected to
hold a permission (`validation`), and tool policies with their cases in
toolgate's case format, read by the same code as `authz mcp policy test`,
so a schema change and a tool policy change are tested in the same pull
request. It exits 1 when any result fails, naming the line and, under
each wrong answer, the explain trace of how the engine reached it:

```console
$ authz ctl test internal/authz/schematest/testdata/docs.yaml
internal/authz/schematest/testdata/docs.yaml: 35 passed, 0 failed
```

The keys follow SpiceDB's validation files; the format and the
differences are in
[docs/DESIGN.md](docs/DESIGN.md#schema-test-files-internalauthzschematest).

`write -` takes one relationship per line on stdin, each optionally led by
`touch`, `create` or `delete`, and applies them all as one revision. With
`AUTHZ_TOKEN_FILE` (or `-token-file`) set, every write keeps its
consistency token in that file and every read without `-token` or `-full`
reads at least as fresh as it, so a script reads its own writes without
passing tokens around; `authz ctl token head|save|show|clear` manages it.
`check` exits 0 when allowed and 3 when denied; every subcommand exits 2 for
a usage error. `authz check -relationships file -schema file` validates a
file of relationships against a schema before you load it, and
`authz check -config authz.json` validates the platform configuration file
(its `serve`, `gateway` and `mcp` sections, see
[docs/DESIGN.md](docs/DESIGN.md#one-configuration-file-internalplatformconfig)),
`authz serve -config authz.json` starts from its serve section, applying
API key and log level changes while it runs, and `authz gateway -config
authz.json` from its gateway section, applying cookie key, provider, app and
log level changes while it runs, and `authz mcp serve -config authz.json`
from its mcp section, applying agent, upstream, signing key, policy and log
level changes while it runs. `authz check -agents agents.json -policy
policy.json` validates the gateway's agents config and tool policy on their
own.

`authz run` starts `serve`, `gateway` and `mcp serve` in one process. Each
part reads the configuration its own subcommand reads (the `GRANTD_`,
`WICKET_` and `TOOLGATE_` variables, or the serve and gateway sections of
`-config authz.json`), and they share one listener group and one metrics
registry: every listener is bound together or not at all, `/metrics` on any
part shows the metrics of all three, SIGTERM flips every `/readyz` at once
and drains every listener within one bound, and each log line says which
part wrote it. TLS and draining are set once for every listener with
`AUTHZ_TLS_CERT`, `AUTHZ_TLS_KEY`, `AUTHZ_TLS_CLIENT_CA`, `AUTHZ_DRAIN_DELAY`
and `AUTHZ_DRAIN_TIMEOUT`; a part's own TLS or drain setting is refused.
`-parts serve,gateway` runs a subset. If a part cannot start, nothing is
bound and the command exits 1 naming that part.

Traces and metrics go to any OpenTelemetry collector when
`OTEL_EXPORTER_OTLP_ENDPOINT` is set, over OTLP/HTTP JSON and with the
standard `OTEL_` variables for headers, sampling, intervals and the service
name, from `authz run` or any subcommand alone. A trace follows a request
from the server span through forward-auth, the in-process check and the MCP
call to its upstream; spans are queued without blocking and dropped, and
counted, when the collector falls behind. See
[OTLP export](docs/DESIGN.md#otlp-export).

Every stage of those traces is also timed for all traffic, sampled or not,
in `authz_stage_duration_seconds{stage,outcome}` on `/metrics`, and
[deploy/monitoring](deploy/monitoring) has Grafana dashboards for sign-in,
checks and MCP and Prometheus alert rules written against those names. See
[Stage timing](docs/DESIGN.md#stage-timing-and-the-metric-name-golden-file).

Each upstream of `authz mcp` has a circuit breaker: after
`breaker.failure_threshold` failures in a row its calls are refused at once
with 503 `-31013` and `Retry-After` instead of waiting on a server that is
down, and one probe after `breaker.open_seconds` closes it again. The admin
`/readyz` shows every breaker without taking the replica out of the load
balancer. Agents and upstreams change while the gateway runs: `authz mcp
serve -config` applies an edited agents config on its next poll or on
SIGHUP, keeping the connections of upstreams that did not change and
letting calls in flight on a removed one finish, and `authz check -agents
-policy` validates a change before it is written. `TestMainMCPObservabilityAcrossReplicas`
runs all three through the binary: one traced call through two chained
`authz mcp serve` replicas to an MCP server is one trace at the collector,
with each replica's client span the parent of the next hop's server span and
both audit logs under its trace ID; a failing upstream trips its breaker
after two failures, and is not called again until the probe closes it; and
a new upstream and its policy rule apply on SIGHUP while an agent keeps
calling, with no call failing and no restart. See
[Circuit breakers](toolgate/docs/DESIGN.md#circuit-breakers).

Under `authz run` there is one grantd engine. The gateway and mcp parts ask
serve's engine in process (`part.Host.Engine` hands it to them): no network
hop, the same check cache, and the same consistency tokens as the HTTP API,
so a token from a `/v1/relationships/write` is good for an in-process check
and the other way round. In-process checks show in
`grantd_check_duration_seconds` on every `/metrics`. Gateway path rules
make such checks ([#82](https://github.com/laiwf94/authz/issues/82); see
[the wiki example](#a-wiki-end-to-end)), and MCP tool rules come with the
agent roadmap week ([#87](https://github.com/laiwf94/authz/issues/87)).

```console
$ authz run -config authz.json
$ authz run -parts serve,mcp
```

Nothing changes for an existing grantd deployment: the same variables, data
directory (`grantd.wal`), tokens, endpoints, error codes, metric names and
logs. CI holds that to a recording made from the grantd binary before the
move: every request of the demo above plus every endpoint and error code,
then a restart on the same data directory, must produce the same status,
headers, body and startup log byte for byte through `authz serve`, and
`authz serve` must start on a data directory grantd wrote
([internal/authz/golden](internal/authz/golden)):

```console
$ go build -o /tmp/authz ./cmd/authz
$ go run scripts/serve-golden.go -- /tmp/authz serve
internal/authz/golden/testdata/serve.golden: matches (28701 bytes)
internal/authz/golden/testdata/demo.golden: matches (448 bytes)
```

Or with Docker:

```console
$ docker build -t authz .
$ docker run -p 8080:8080 -e GRANTD_API_KEYS=local-dev-key-0123456 authz
```

## Sign-on gateway (formerly wicket)

`authz gateway` puts OIDC and SAML single sign-on in front of any app as the
forward-auth backend of nginx, Traefik or Envoy. It is the wicket command
moved into the one binary, and nothing changes for an operator: the same
config file, the same `WICKET_*` variables, endpoints, cookies, session file,
logs, SIGHUP reload and exit codes. Both images keep `/wicket` as a link to
`/authz`, so `wicket check` and `wicket genkey` still work.

```console
$ go build -o authz ./cmd/authz
$ export WICKET_COOKIE_KEYS=$(./authz gateway genkey)
$ ./authz gateway check -online wicket.json    # your config: file checks, then each provider
$ WICKET_CONFIG=wicket.json ./authz gateway     # :4180, admin API on 127.0.0.1:4181
$ ./wicket/examples/demo.sh                     # nginx in Docker, OIDC and SAML logins, end to end
$ ./wicket/examples/proxies.sh                  # public paths and path rules through nginx, Traefik and Envoy
$ ./examples/wiki/demo.sh                       # a wiki: public pages, a relationship rule, step-up, explain
```

`WICKET_KEYS_FILE` (or `keys_file` in the gateway section) moves the cookie
keys and the upstream signing key onto rotating key rings in one file, which
the first start fills from `WICKET_COOKIE_KEYS` and `WICKET_SIGNING_KEYS` so
nobody is signed out; the published JWKS follows every rotation (see
[docs/DESIGN.md](docs/DESIGN.md#key-rings-in-the-gateway)).

An app can open some paths to everyone and guard others more tightly than
its `allow`: `"public": ["/static"]` needs no sign-in, and each entry of
`"paths"` (`path`, optional `exact` and `methods`, then `public`, `deny` or
an `allow` like the app's) decides the requests under its pattern, where a
`{name}` segment matches any one segment. The most specific rule wins:
more segments, then exact over prefix, then a literal over a `{name}`, then
a rule listing the method over one that lists none; the app's `allow`
decides the rest. Paths are decoded and `.`/`..` resolved before matching,
and a path servers could read differently (an encoded `/` or `\`, a `;`) is
refused with 403 `bad_path`; an app without `public` or `paths` never
looks at the path. Matching order and checks are in
[internal/authn/policy](internal/authn/policy/paths.go). Public paths still
go through forward-auth, so the gateway can name a signed-in user and strip
a client's own `X-Auth-*` headers; what each proxy must send (the method
and the raw path) is in
[docs/proxies.md](docs/proxies.md#public-paths-and-path-rules).

An `allow` (the app's or a path rule's) can also hold claim conditions on
the sign-in's OpenID Connect claims or SAML attributes:
`"allow": {"groups": ["staff"], "claims": [{"claim": "department", "in": ["it", "sec"]}, {"claim": "clearance", "matches": "level-?"}]}`.
Each condition has one of `equals`, `in` or `matches` (a glob: `*`, `?`,
and `\` before a literal one); every condition must hold, together with
the lists, and an `allow` with conditions and no lists lets through every
user of the app's providers who meets them. A multi-valued claim passes
when any value does, and a number or boolean claim compares as its JSON
text (`"42"`, `"true"`). `sub`, `idp`, `email`, `name` and `groups` read
the identity the gateway verified, never a raw claim. A sign-in keeps in
its session only the claims that the conditions of the apps accepting its
provider name (at most 64, 16 KiB together), so a reload that names a new
claim denies with `claims_not_matched` until the user signs in again
([internal/authn/policy](internal/authn/policy/claims.go)).

A path rule can ask the authorization engine instead:
`{"path": "/docs/{id}", "methods": ["PUT"], "check": {"resource": "doc:{path.id}", "permission": "edit"}}`
lets a user through when `user:{claims.sub}` (or the rule's `subject`,
built from `{path.<name>}`, `{claims.sub}` and `{claims.idp}`) has `edit`
on that doc. Under `authz run` the gateway asks serve's engine in process,
with no network hop; each session keeps the consistency token of its last
check, so its next one reads a snapshot at least as fresh. A denial is 403
`check_denied`, a value that is not an object ID 403 `check_bad_input`, and
an engine that cannot answer (or a gateway running without serve) 503
`check_unavailable`
([internal/authn/policy](internal/authn/policy/check.go)).

A sensitive path rule can ask for a recent or stronger sign-in:
`"step_up": {"max_age": "10m", "acr_values": ["urn:mfa"]}`. A user the
rule lets through whose sign-in is older than `max_age` (at least `1m`), or
whose `acr` is not listed, is sent back to the same provider with `max_age`
and `acr_values` (SAML: `ForceAuthn` and a `RequestedAuthnContext`), then
returned to the original URL: a browser navigation through
`/auth?redirect=1` is redirected, anything else gets 401
`step_up_required` with an `insufficient_user_authentication` challenge
and the login URL in `X-Auth-Redirect`. The provider's `auth_time` and
`acr` (SAML `AuthnInstant` and `AuthnContextClassRef`) are checked before
the new session is made, so a provider that ignores the request gets a
403 page, not a redirect loop
([internal/authn/policy](internal/authn/policy/stepup.go)).

For APIs, an app with `bearer.audiences` takes access tokens: JWTs
(RFC 9068), opaque tokens through introspection, and tokens bound to a
DPoP key or a client certificate. `authz login` gives a developer such a
token on the command line, through the browser or, over SSH, a device
code, and keeps it in the system keychain where there is one
([docs/DESIGN.md](docs/DESIGN.md#developer-tokens-authz-login-85)).
[docs/API.md](docs/API.md) protects one API for browsers and services at
once:

```console
$ authz login -issuer https://idp.example -client-id authz-cli
$ curl -H "Authorization: Bearer $(authz login token)" https://api.example/
```

`POST /admin/explain` on the gateway's admin listener says why a request
would be allowed or denied, without making it:
`{"url": "https://wiki.example.com/docs/plan", "method": "PUT", "session": "<id>"}`
(or an `identity` such as `{"provider": "corp", "sub": "alice", "groups": ["eng"], "claims": {"department": ["sec"]}}`
with an optional `auth` sign-in time and `acr`, an `access_token` verified
as forward-auth verifies a Bearer token, or none of them for a signed-out
user) returns the status forward-auth would answer, its decision and
reason, every rule whose pattern matches in the order they are tried with
the one that decided and each rule's claim conditions with whether they
hold, the step-up requirement and whether the sign-in meets
it, the `WWW-Authenticate` challenge a token caller would get, and for a relationship rule the check sent with the engine's explain
trace (at most `trace_nodes`, default 1000). It touches no session, writes
no audit record and counts no metric
([internal/authn/server](internal/authn/server/explain.go)).

### A wiki end to end

[examples/wiki](examples/wiki) puts these rules together for a wiki
([gateway.json](examples/wiki/gateway.json),
[wiki.schema](examples/wiki/wiki.schema)): `/static` and `GET /pages` are
public, `PUT` and `DELETE /pages/{id}` need `edit` on `page:{id}` in the
engine, `/admin` needs the `admins` group and a sign-in with a one-time
code, `DELETE /admin/audit` is refused to everyone, and any signed-in user
may open the rest:

```json
"public": ["/static"],
"paths": [
  {"path": "/pages", "methods": ["GET"], "public": true},
  {"path": "/pages/{id}", "methods": ["PUT", "DELETE"],
   "check": {"resource": "page:{path.id}", "permission": "edit"}},
  {"path": "/admin", "allow": {"groups": ["admins"]},
   "step_up": {"max_age": "15m", "acr_values": ["urn:fakeidp:acr:mfa"]}},
  {"path": "/admin/audit", "methods": ["DELETE"], "deny": true}
]
```

`demo.sh` builds the binary, starts `authz fakeidp` and
`authz run -parts serve,gateway` over TLS, loads the schema and three
relationships with `authz ctl`, and plays the browser and Traefik's
ForwardAuth with curl. It runs in CI on every push:

```console
$ ./examples/wiki/demo.sh
== A signed-out visitor
   ok: public pages are answered with no identity
   ok: writing a page is not public (401 to an API client), private pages go to the login page
...
== alice: signed in with a password, then stepping up for /admin
   ok: an API client gets 401 step_up_required with the RFC 9470 challenge
   ok: the browser is sent to sign in again, the IdP asks for the one-time code, and alice is back at /admin/users?sort=name
...
== POST /admin/explain: the same answers, and why
   ok: bob's PUT /pages/roadmap: 403 check_denied by paths[1], chain /pages/{id} (selected) > GET /pages > the app's allow, the engine said no to page:roadmap#edit@user:bob
   ok: carol's PUT: 200, the engine's trace goes through group:eng#member
   ok: a synthetic alice signed in with a password: 401 step_up_acr, with the login URL forward-auth would send
...
All wiki checks passed.
```

To ask the running gateway yourself:

```console
$ curl -s --cacert certs/ca.pem -H "Authorization: Bearer $WICKET_ADMIN_TOKEN" \
    -H 'Content-Type: application/json' https://localhost:4181/admin/explain \
    -d '{"url": "https://localhost:8443/pages/roadmap", "method": "PUT", "identity": {"provider": "corp", "sub": "bob"}}'
{"app":"wiki","method":"PUT","path":"/pages/roadmap","status":403,"decision":"forbidden","reason":"check_denied","rule":"paths[1]","rules":[...],"identity":{"provider":"corp","sub":"bob"},"check":{"resource":"page:roadmap","permission":"edit","subject":"user:bob","consistency":"minimize_latency","result":"denied","revision":2,"trace":{...}}}
```

`"revalidate": {"interval": "5m"}` on an OpenID provider confirms every
session with its refresh token at that interval and ends it when the
provider refuses (a disabled user), or by `on_failure` (`end` or `grace`)
when the provider can't be asked. Registering
`<public_url>/backchannel-logout/<provider>` as the client's back-channel
logout URI at an OpenID provider ends a user's sessions the moment the
provider says their session there ended. A SAML provider with an SP key whose
IdP lists a SingleLogoutService gets SAML single logout at
`<public_url>/saml/<provider>/slo`, started by either side, over the
HTTP-Redirect and HTTP-POST bindings. Signed-in users see their own
sessions at `<public_url>/sessions` (device, address, sign-in time and last
use) and can end any of them, or all but the current one. Both logout
protocols and revalidation are tested against a real Keycloak on every
push: a logout there ends the gateway session within 2 s, and disabling a
user there ends their gateway sessions at the next revalidation, within one
interval and 10 s (`.github/workflows/interop.yml`; the Keycloak client
settings are in
[wicket/docs/DESIGN.md](wicket/docs/DESIGN.md#logout-interop-with-keycloak)).

Disabling a user at the provider, end to end, with the interop script
(Keycloak in Docker, or `KEYCLOAK_HOME` for an unpacked distribution):

```console
$ ./scripts/interop-keycloak.sh -run TestKeycloakDisabledUser
=== RUN   TestKeycloakDisabledUser
    keycloak_test.go:852: alice's laptop signed out 39.946s after alice was disabled
    keycloak_test.go:852: alice's phone signed out 39.947s after alice was disabled
--- PASS: TestKeycloakDisabledUser (151.34s)
```

The gateway's provider there has `"revalidate": {"interval": "30s",
"on_failure": "grace", "grace": "15m"}`: Keycloak answers the disabled
user's refresh with `invalid_grant`, which ends the session at once
(`authn.session_ended`, reason `refresh_refused`); the grace only covers a
provider that can't be asked.

The same workflow runs an interop matrix against Keycloak and SimpleSAMLphp
(#88): the code flow with S256 PKCE, `private_key_jwt` with Keycloak
fetching the gateway's `/jwks/client`, a pushed authorization request that
Keycloak requires, signed and encrypted SAML assertions from both, signed
SimpleSAMLphp metadata refreshed on its schedule, and a key rotation in the
middle of each run that needs no restart: a new Keycloak realm key with the
old one disabled while the gateway's client key ring rotates, and a
SimpleSAMLphp signing key announced in signed metadata before it is used
(`./scripts/interop-keycloak.sh -run TestKeycloakMatrix`,
`./scripts/interop-simplesamlphp.sh`).

The end-to-end responses are pinned byte for byte in golden transcripts
recorded from wicket before the move, and CI replays them through
`authz gateway` started from a wicket config file. Proxy snippets and the
move from wicket are in [docs/proxies.md](docs/proxies.md); the gateway's
design and tests are in [wicket/README.md](wicket/README.md) and
[wicket/docs/DESIGN.md](wicket/docs/DESIGN.md).

## Agent gateway (formerly toolgate)

`authz mcp` sits between AI agents and the MCP servers whose tools they
call. Every call is authenticated, checked against a default-deny policy,
rate limited, optionally held for a human's approval and written to a
hash-chained audit log before it reaches the upstream. It is the toolgate
command moved into the one binary, and a deployment changes nothing: the same
config and policy files, the same `TOOLGATE_*` variables (each may also be
spelled `AUTHZ_MCP_*`), endpoints, audit format, tool pins, SIGHUP reload and
exit codes. Audit logs written by toolgate verify under `authz mcp` and are
continued. The toolgate image keeps `/toolgate` and `/mcpfake` as links to
`/authz`.

```console
$ go build -o authz ./cmd/authz
$ ./authz mcp policy test toolgate/examples/policy.json toolgate/examples/policy_cases.json
PASS 17 cases: 17 passed, 0 failed
$ ./authz mcp policy explain toolgate/examples/policy.json call.json   # every rule a call reaches and what each found
$ ./authz mcp audit verify audit.jsonl          # names the first line that was changed, removed or reordered
$ ./toolgate/examples/demo.sh                   # authz mcpfake and authz mcp, every scenario end to end
```

The demo's decisions and audit records are pinned in
`toolgate/examples/demo_decisions.jsonl`, recorded from the toolgate binary
before the move, and every run through `authz mcp` must match them. Its
second part runs `toolgate/examples/rules.json`: a deploy allowed only in
Berlin office hours, a search capped at four calls a day, and a search
result withheld because it holds an agent key, each shown with
`POST /admin/explain`, with `GET /admin/limits` after the cap is reached,
and pinned in `toolgate/examples/rules_decisions.jsonl`. The
policy language, approvals, pinning, both MCP eras and the move from the
toolgate binary are in [toolgate/README.md](toolgate/README.md) and
[toolgate/docs/DESIGN.md](toolgate/docs/DESIGN.md).

A rule can hold a call for human approval: approvers named in the rule or
found through the authorization engine (the repository's owners, the
on-call group), each with their own admin credential and role, and with
`approvals_required` more than one of them, any denial winning. Requests,
partial approvals and grants live in the state directory, so a gateway
restarted or killed while a call waits keeps them, and a grant runs once.
Each event is posted to webhooks signed the Standard Webhooks way;
[examples/approvalhook](examples/approvalhook) is a receiver that checks
the signatures with the standard library only. A production deploy that
needs two approvers across a gateway restart, with every event verified by
a receiver, is `TestMCPDeployNeedsTwoApproversAcrossRestart`.

Resources and prompts pass through as tools do. Rules match resource URIs
(exact, or a prefix ending in `*`) and prompt names, with the same output
rules and size caps, and prompts are pinned: a changed prompt is hidden and
refused until an operator approves its new hash. An upstream can be a local
command speaking MCP over its standard input and output, started on first
use with only the environment variables its config allows and restarted
with backoff when it exits, hangs or breaks the protocol. When an upstream
announces that a list changed, the gateway fetches it at once, so a changed
definition is quarantined before an agent next asks.
`TestMCPResourcesPromptsAndStdioEndToEnd` runs all of it through the binary
in one agent session: reports read, a secrets URI refused, a prompt
quarantined on the server's announcement and approved again, and a stdio
server killed with SIGKILL between two calls and replaced by a new process.

`TOOLGATE_KEYS_FILE` (or `keys_file` in the mcp section) moves the agent
token signing keys onto a rotating `agent` key ring in the process's key
ring file, which the first start fills from `TOOLGATE_SIGNING_KEYS` so no
token is refused; `authz mcp token mint` signs with its current key (see
[docs/DESIGN.md](docs/DESIGN.md#key-rings-in-the-agent-gateway)).

Running in production, rotating keys, retiring a compromised one and how
configuration changes reach a running process are covered in
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## One audit chain

Every part of the platform writes to one hash-chained audit log: `authz
serve` its writes, schema changes and (with `GRANTD_AUDIT_CHECKS=true`)
every check decision; `authz gateway` sign-ins, logouts, admin actions and
denials; `authz mcp` tool calls, approvals and quarantines. So a sign-in, a
permission change and an agent's tool call are links of the same chain, and
one signed checkpoint covers them all. Run as three processes on a host,
the three subcommands may share one file: each append locks it, reads what
the others wrote since and chains its record after them. Every record is
checked against its event's typed schema before it is written, and carries
the request's correlation ID, the trace ID of its `traceparent` or a new
one, which is also on the request's log lines and is passed on to
upstreams.

A log nobody but the operator can check proves little, so the log is built
for an auditor who trusts only a public key:

| Piece | What it gives | Files beside `audit.jsonl` |
|---|---|---|
| Hash chain | no record changed, removed or reordered, except at the end | |
| Segments | the file rotates by size or age; the chain runs on across segments, and a missing one is named | `audit.jsonl.<first record>` |
| Signed checkpoints | the record count, the RFC 6962 tree head and the last record's hash, signed with Ed25519 in the signed note format: records cut from the end are caught | `.checkpoint`, `.tree` |
| Proofs | one record is in the log, or today's log extends an earlier checkpoint, in about log2(N) hashes, checked without the log | |
| Query | records by track, tenant, actor, agent, tool, rule, decision, payload field and time, read with the chain checked; a sparse time index skips the rest | `.<first record>.idx` |
| Retention | old segments go once an exported checkpoint covers them; the tree head and the proofs of what is left are unchanged | `.exported`, `.base` |

### Setting it up

```console
$ ./authz audit keygen -out /etc/authz/audit.key audit.example.com     # the auditor gets the public key it prints
audit.example.com+1d9f0a3c+AaW...
$ export AUTHZ_AUDIT_SIGNING_KEY_FILE=/etc/authz/audit.key             # every subcommand signs checkpoints with it
$ export GRANTD_AUDIT_LOG=/var/lib/authz/audit.jsonl GRANTD_AUDIT_CHECKS=true
$ export WICKET_AUDIT_LOG=/var/lib/authz/audit.jsonl
$ export AUTHZ_MCP_AUDIT_LOG=/var/lib/authz/audit.jsonl
$ export GRANTD_AUDIT_ROTATE_BYTES=67108864 WICKET_AUDIT_ROTATE_BYTES=67108864 AUTHZ_MCP_AUDIT_ROTATE_BYTES=67108864
$ export AUTHZ_AUDIT_RETAIN_BYTES=1073741824                           # optional: keep about 1 GiB of old segments
```

`*_AUDIT_ROTATE_BYTES` and `*_AUDIT_ROTATE_AGE` (or `audit_rotate_bytes`
and `audit_rotate_age` in a section of the configuration file) cut the
file into segments; older ones sit beside it named for their first record,
each linked to the one before. Every process writing the file must set the
same limits, and one that does not is refused at start. With the signing
key, each subcommand writes a checkpoint to `audit.jsonl.checkpoint` on
start, every `AUTHZ_AUDIT_CHECKPOINT_INTERVAL` (default `1m`) when records
were added, after each rotation and on shutdown. The key, the interval and
the retention limits are platform-wide variables, read by all three
subcommands; `authz check` reports a malformed or missing one before
anything starts.

Every record is fsynced before the request it describes is answered. A
tool call has two, so `authz mcp` can be told to answer before the second
one's fsync: with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer` (or
`audit_result_sync` in the mcp section; the default is `before_answer`),
the record that ends a call is written before the answer and fsynced just
after it. The `started` record is still on disk before the tool's server
is contacted, and a crash of the process loses nothing; a power loss can
lose the result records of the last moment's calls. docs/DESIGN.md ("When
the result record is fsynced") has the full table.

`AUTHZ_MCP_AUDIT_PREALLOCATE` (or `audit_preallocate` in the mcp section)
makes each of those fsyncs cheaper: with `on`, or a step in bytes from
65536 to 67108864 (`on` is 1048576), the audit log grows its active
segment a step ahead of its records, so a record's fsync commits its data
alone and not the file's new size too. The default is `off`. While the
gateway runs, the file ends in zeros after the last record, which tools
such as `tail` show; a clean stop cuts them off, and after a crash the next
start takes them up again. Every reader of the log, `authz audit verify`
included, ends the records at the first NUL byte. A change needs a
restart. It pays when records arrive under a millisecond apart; at 200
tool calls per second it measured no gain (BENCHMARKS.md, "MCP path, steps
3 and 4"), which is why it is off by default. docs/DESIGN.md
("Preallocating the active segment") says how it works.

### Checking it

`authz audit verify` checks every segment as one chain and every record
against its schema; with `-key` it also checks the newest checkpoint, or
one the auditor saved, against the log. A segment that was removed,
renamed, reordered or replaced is named:

```console
$ ./authz audit verify -key audit.example.com+1d9f0a3c+AaW... /var/lib/authz/audit.jsonl
OK /var/lib/authz/audit.jsonl: 829 records in 27 segments, head ac8735bc...
OK /var/lib/authz/audit.jsonl: checkpoint signed by audit.example.com at 2026-11-20T10:05:00Z covers 807 of the 829 records
$ rm /var/lib/authz/audit.jsonl.00000000000000000372                     # someone removes a middle segment
$ ./authz audit verify /var/lib/authz/audit.jsonl
FAIL /var/lib/authz/audit.jsonl: /var/lib/authz/audit.jsonl.00000000000000000404: records 372 to 403 are missing between audit.jsonl.00000000000000000343 and this segment; a segment (audit.jsonl.00000000000000000372) was removed
```

`authz audit query FILE TERM...` prints the records every term matches, as
the JSON lines they are, checking the chain as it reads. Terms filter on
`track`, `event`, `tenant`, `actor`, `subject`, `action`, `decision` and
`correlation`, on an agent's `agent`, `tool` and `rule`, on any payload
field (`data.NAME`), and on time (`since`, `until`). A query bounded in
time skips the segments, and the parts of segments, that hold nothing in
its window, using the time index the first query writes beside each
rotated-out segment:

```console
$ ./authz audit query /var/lib/authz/audit.jsonl track=agents agent=report-bot decision=deny since=-24h
{"seq":977,"time":"2026-11-20T10:04:11.52Z",...,"event":"tool_call",...,"data":{"agent":"report-bot",...,"decision":"deny","rule_id":"default-deny",...}}
authz audit query: 1 of 1204 records matched; 310 read with the chain checked, 894 outside the times skipped by the time index (authz audit verify reads them)
$ ./authz audit query -count /var/lib/authz/audit.jsonl track=authn decision=deny subject=app:wiki,app:crm
```

### Proving it to an auditor

The auditor keeps the public key and the checkpoints they were given, and
never needs the log or the admin token. The mcp admin API serves the newest
checkpoint at `GET /admin/audit/checkpoint`, an RFC 6962 inclusion proof of
record N at `GET /admin/audit/proof?record=N`, and a proof that the log
extends an earlier checkpoint of M records at `?from=M` (both with
`&size=S` for a checkpoint of S records); `authz audit prove -record N|-from
M FILE` makes the same proofs from the files. `authz audit prove -check`
checks one with the public key alone, and with query terms also checks that
the record proved is what the auditor was told it is:

```console
$ curl -H "Authorization: Bearer $ADMIN" localhost:8081/admin/audit/checkpoint > evidence/checkpoint
$ curl -H "Authorization: Bearer $ADMIN" "localhost:8081/admin/audit/proof?record=977&size=1204" > evidence/record.proof
$ curl -H "Authorization: Bearer $ADMIN" "localhost:8081/admin/audit/proof?from=512&size=1204" > evidence/grew.proof
$ examples/audit/auditor.sh audit.example.com+1d9f0a3c+AaW... saved.checkpoint evidence \
    track=agents agent=report-bot tool=http_get decision=deny
OK evidence/grew.proof: the 1204 records signed by audit.example.com at 2026-11-20T10:05:00Z extend the 512 signed at 2026-11-19T17:00:00Z
OK evidence/record.proof: record 977 (tool_call at 2026-11-20T10:04:11.52Z) is in the 1204 records signed by audit.example.com at 2026-11-20T10:05:00Z and matches track=agents agent=report-bot tool=http_get decision=deny
{"seq":977,...}
```

[examples/audit/auditor.sh](examples/audit/auditor.sh) is the auditor's
side in full: the consistency proof shows the log shown now extends the one
the auditor saw last time (nothing they were shown was dropped or
rewritten since, and there is no second log), the inclusion proof shows the
record is in it byte for byte, and the terms that it is a denial of that
call. A claim the record does not back, such as `decision=allow`, fails.
Then the newer checkpoint becomes the one they keep.
[examples/audit/demo.sh](examples/audit/demo.sh), which CI runs, does the
whole thing: three processes rotating one busy log, verify with the public
key, the auditor's proof of an agent's denied call, a false claim refused,
and a removed middle segment named by verify and query.

### Retention

With `AUTHZ_AUDIT_RETAIN_BYTES` or `AUTHZ_AUDIT_RETAIN_AGE` (and the
signing key), the oldest rotated-out segments are removed once they are
past the limit, but only those an exported checkpoint covers: one handed
out by `POST /admin/audit/export` or `authz audit export`, which records it
as `audit.jsonl.exported`. `audit.jsonl.base` keeps the removed records'
count, last hash and Merkle range, so the auditor's checkpoints still
verify and proofs of the records left are unchanged:

```console
$ ./authz audit export -key audit.example.com+1d9f0a3c+AaW... -out saved.checkpoint /var/lib/authz/audit.jsonl
OK /var/lib/authz/audit.jsonl: checkpoint of 977 records signed by audit.example.com at 2026-11-20T10:05:00Z recorded as exported in /var/lib/authz/audit.jsonl.exported
```

### Shipping to a SIEM

Each of serve, the gateway and mcp copies its audit log, in order and in
batches, to a remote append-only sink when `audit_ship` is set beside
`audit_log` (or `GRANTD_AUDIT_SHIP_URL`, `WICKET_AUDIT_SHIP_URL` and
`AUTHZ_MCP_AUDIT_SHIP_URL` with their `_LOG` and `_SECRET`). The sink
refuses a gap, a repeat or a record that does not link to the ones it
holds; `authz-sink` is a reference one that stores each log as the very
lines the chain hashes:

```console
$ authz-sink -dir /var/lib/siem -secrets /run/secrets/audit-sink -listen 10.20.0.5:8470 -tls-cert siem.pem -tls-key siem-key.pem
$ GRANTD_AUDIT_LOG=/var/lib/authz/audit.jsonl GRANTD_AUDIT_SHIP_URL=https://10.20.0.5:8470 \
  GRANTD_AUDIT_SHIP_LOG=node-1 GRANTD_AUDIT_SHIP_SECRET_FILE=/run/secrets/audit-sink \
  GRANTD_AUDIT_SHIP_CA_FILE=siem-ca.pem GRANTD_AUDIT_SHIP_PRIVATE_NETWORKS=10.20.0.0/16 ./authz serve
$ ./authz audit verify /var/lib/siem/node-1/audit.jsonl
```

Requests are signed and go through the egress guard, which reaches a
private address only when `private_networks` lists it. The position the
sink acknowledged is kept beside the log, so a restart ships on from it,
and SIGTERM ships what is left before the process exits. Parts of
`authz run` that write one file ship it once.
`authz_audit_shipped_position` and `authz_audit_ship_failures_total` show
how far the sink is and whether it refuses.

A sign-in, the check it leads to and the tool call that check allows
follow one another in one verified chain under one correlation ID; CI runs
exactly that across the three processes. The format, the locking, the
segment, checkpoint and index formats, and what each check does and does
not prove are in [docs/DESIGN.md](docs/DESIGN.md#one-audit-log-internalplatformaudit).

## HTTP API

The authorization API (`authz serve`). All `/v1` endpoints take `Authorization: Bearer <key>` and JSON bodies.

| Endpoint | Purpose |
|---|---|
| `PUT /v1/schema` | Replace the schema. Refused if existing data would break it. With `?dry_run=true` it writes nothing and lists the `changes`, the `affected_permissions` and the `breaking_relationships` (up to `limit`, at most 1,000, with `breaking_count` for all). |
| `GET /v1/schema` | Current schema in canonical form. |
| `POST /v1/relationships/write` | Atomic batch of `touch` / `create` / `delete`, with optional preconditions. A touch or create may set `expires_at` (RFC 3339) and a `caveat` (`{"name":...,"context":{...}}`) the schema declares. Returns `written_at`. Takes an `Idempotency-Key` (see below). |
| `POST /v1/relationships/read` | Filtered, paged read at a snapshot; `caveats` and `expires_at` give each listed relationship's caveat and expiry, when any has one. |
| `POST /v1/relationships/delete` | Delete everything matching a filter in one revision, up to `limit` (at most 1,000), with optional preconditions; `allow_partial` deletes the first `limit` in text order and answers `partial: true`. Returns `deleted` and `deleted_at`. Takes an `Idempotency-Key`. |
| `POST /v1/check` | One permission check, with an optional caveat `context`. An answer that depends on caveat parameters nobody supplied is `{"allowed":false,"conditional":true,"missing":[...]}`. |
| `POST /v1/check/bulk` | Up to 100 checks at one snapshot, each with its own `context`. |
| `POST /v1/lookup/resources` | Objects of a type the subject can access, paged; with caveats, a `context`, and the objects that depend on missing parameters under `conditional`. |
| `POST /v1/lookup/subjects` | Subjects of a type (or `group#member` usersets) that hold a permission on one object, paged; a wildcard comes back as `user:*` with the IDs it `excluded`; takes a caveat `context`, and a subject that depends on missing parameters is `conditional` with them. |
| `POST /v1/expand` | Who holds a permission on one object, as a userset tree; `recursive` follows usersets, `max_nodes` bounds it; caveated edges name their `caveat`. |
| `POST /v1/watch` | Changes after a token, with the `expires_at` and `caveat` each touch set; waits up to 30 s for new ones. |
| `GET /healthz`, `GET /metrics` | Health (no auth) and Prometheus metrics. |

Every read takes an optional `consistency`:

| Mode | Snapshot used |
|---|---|
| `minimize_latency` (default) | A recent snapshot shared for 100 ms, so repeated checks hit the cache. |
| `at_least_as_fresh` + `token` | No older than the token. Use the token from your own write. |
| `at_exact_snapshot` + `token` | Exactly the token's snapshot, e.g. to page consistently. |
| `fully_consistent` | The newest committed write. |

A write or delete sent with an `Idempotency-Key` header (1 to 256 printable
ASCII bytes, no spaces) commits at most once per key. A retry with the same
key and body, after a timeout or a dropped connection, gets the first
attempt's answer with `Idempotent-Replayed: true` and writes nothing; if
the first attempt is still waiting for the disk, the retry waits for it.
A keyed write always commits a revision, even when it changes nothing, so
its answer can be replayed; refused writes are not recorded. Keys last for
the retention window (`GRANTD_RETENTION` revisions) and survive restarts on
both storage kinds. The same key with another body is refused with
`idempotency_key_reused` 422.

Errors look like `{"error":{"code":"invalid_argument","message":"...","request_id":"..."}}`
with stable codes: `invalid_argument` 400, `unauthenticated` 401, `already_exists` 409,
`snapshot_expired` 410, `failed_precondition` 412, `idempotency_key_reused` 422, `resource_exhausted` 422 (429 with
`Retry-After` when an API key's rate limit or the write queue, `GRANTD_MAX_PENDING_WRITES`,
is full), `no_schema` 424, `unavailable` 503, `deadline_exceeded` 504. A follower answers
writes `307` with code `follower`, and reads it cannot serve `307` with code `follower_behind`.

## Correctness

| What | How |
|---|---|
| Permission logic | Random graphs of nested groups, folder trees (with cycles), bans and intersections are checked against an independent reference that computes memberships by fixpoint iteration over whole sets. Deliberately broken versions of the engine fail this test. |
| Crash safety | The log is truncated at every byte offset; recovery must always produce exactly the state after some prefix of acknowledged writes. Corruption in the middle of the log stops startup instead of silently losing data. |
| Parsers | Go fuzzing of the schema and relationship parsers: anything that parses must round-trip through its canonical form. |
| API | Every endpoint and error code over real HTTP, including read-your-writes under concurrent writers, auth, body limits and the watch long-poll. |
| Concurrency | The whole suite runs under the race detector in CI. |
| Attacks | An attack corpus (SSRF, path traversal, encoding, Unicode, tool poisoning, rug pulls, session hijack, login CSRF, token confusion, open redirects) runs against sign-in, checks and tool calls over HTTP in CI, each naming the control that stops it: [docs/ATTACKS.md](docs/ATTACKS.md), linked from the [threat model](docs/DESIGN.md#threat-model). Path and host decisions are fuzzed against independent canonicalisers. |
| Releases | Builds are reproducible byte for byte, `SHA256SUMS` is signed, and every change's release is verified on clean Linux, macOS and Windows machines by the binary for each ([docs/OPERATIONS.md](docs/OPERATIONS.md#releases)). |
| Compatibility | `authz serve` replays grantd's recorded end-to-end transcript and restarts on grantd's data directory; every grantd test moved with only its imports and package clause changed (`scripts/testbody-diff.sh`). |

```console
$ go test -race ./...                 # full suite
$ go test -run=^$ -bench=. ./internal/authz/check/
```

## Check latency

Engine benchmarks on an Apple M4 Max, a document inheriting access through a
chain of folders, each folder holding 20 unrelated viewers:

| Case | Time per check |
|---|---|
| Folder chain depth 1 | 5.6 µs |
| Folder chain depth 10 | 42 µs |
| Folder chain depth 40 | 167 µs |
| Depth 40, cached at the snapshot | 0.23 µs |

Cached results never go stale: the cache key includes the snapshot revision, and a
snapshot never changes.

### On disk

With `GRANTD_STORAGE=disk`, on a 4-vCPU container, `authz serve` over a
store of 100 million relationships (3.1 GiB on disk) starts listening in
0.35 s, holds 533 MiB resident and answers checks over HTTP at p50 13 ms
and p99 107 ms. Each check reads the member lists of the largest groups in
full. A write survives SIGTERM and a restart. `authzdisk serve` measures
this ([docs/DESIGN.md](docs/DESIGN.md#serving-from-disk-grantd_storagedisk)),
and CI runs it at 10 million on every push.

## Benchmarks

[BENCHMARKS.md](BENCHMARKS.md) is the published run: authz against SpiceDB
and OpenFGA on permission checks, authz gateway against oauth2-proxy,
Keycloak and Zitadel on forward-auth and sign-in, and authz mcp against
agentgateway and Kong on MCP tool calls. Every product runs in a container
limited to 2 vCPUs and 4 GB, with the same seeded dataset of a million
relationships, under open-loop load corrected for coordinated omission.
The tables give p50, p99, throughput per vCPU, memory, cold start and
image size, and the method section has the commands to measure them
again.

```console
$ make bench-publish   # every product up, proved, measured and torn down; writes bench/results and BENCHMARKS.md
$ make bench-check     # BENCHMARKS.md is what bench/results gives (CI runs this)
```

The first run (5 December 2026) meets one of the six roadmap targets for
authz, the image size. Its 1m-relationship checks hold 823 MB idle and
take 13 s to start, because the store is in memory and rebuilt from the
log; its checks cost a few milliseconds of CPU each at that size, so 500 a second
on 2 vCPUs reaches a 1 s p99 (SpiceDB and OpenFGA did not keep up with
that rate at all). The disk store (week 6), checkpoints (week 7) and the
reverse index and faster engine (week 11) are the plan's answers;
[bench/README.md](bench/README.md) has the harness and the CI regression
gate that holds the gains.

authz is built with profile-guided optimisation from `cmd/authz/default.pgo`,
a CPU profile of `authz mcp` under the MCP scenario. BENCHMARKS.md's
"Profile-guided build" section compares the builds with and without it, and
`go run ./bench/cmd/authzpgo run` records the profile and measures the
builds again. On the first measurement the gain was within the noise of
the machine: the gateway spends most of its CPU in system calls.

BENCHMARKS.md's "MCP path, before and after" section measures the gateway
before and after week 11's hot path work (#105) on the same machine, five
rounds alternating: CPU per call fell from 887 to 777 µs and the rate it
sustains within a 10 ms p99 rose from 1,687 to 2,500 calls a second per
vCPU, at 0.9 MB more peak memory. The added p99 at 200 calls a second moved
from 1.49 to 1.40 ms, within the noise between rounds, so the 1 ms target is
not met yet: the call waits in series on two fsynced audit records and a
second HTTP exchange, and that work is scheduled next.
`go run ./bench/cmd/authzpgo compare -before=REV` measures it again.

## Code map

The design notes in [docs/DESIGN.md](docs/DESIGN.md) cover the data model, the
log format and recovery, how consistency tokens work, how cycles are handled,
the trade-offs taken and what would change to run this across many machines.

```text
cmd/authz                   the one binary: subcommand dispatcher and version
cmd/authz/internal/serve    authz serve (formerly grantd): configuration and startup
cmd/authz/internal/ctl      authz ctl: HTTP client for schema, relationships, checks, lookups, expand, watch and tokens; test runs schema test files
cmd/authz/internal/checkcmd authz check: validate the config file, environment, agents config, tool policy, schema and relationship files
cmd/authz/internal/runcmd   authz run: serve, gateway and mcp in one process, one listener group and one registry
cmd/authz/internal/part     what a serving subcommand takes from its process: listeners, registry, log name, the engine
cmd/authz-release           builds the release archives, SPDX bills of materials and SHA256SUMS, twice, byte for byte, and signs SHA256SUMS; keygen makes the signing key
cmd/authz/internal/verifyrelease authz verify-release: a download's signature, every file's digest and each binary against its bill of materials
test/attacks                the attack corpus: every case run against the real component, the report in docs/ATTACKS.md and the threat model's links
scripts/verify-release-clean.sh checks a downloaded release as a new user would, on a machine with nothing from the build
internal/platform/release   reproducible archives, SPDX 2.3 from Go build information, checksums, minisign-format Ed25519 signatures (with BLAKE2b) and release verification
internal/authz/schema       schema language: lexer, parser, validation, canonical printer
internal/authz/store        multi-version relationship store and write-ahead log
internal/authz/check        check engine, result cache, lookups
internal/authz/token        signed consistency tokens
internal/authz/api          HTTP API, auth, errors, logging, metrics wiring
internal/authz/golden       end-to-end transcript of the API, recorded from grantd
internal/authz/schematest   schema test files: YAML subset parser, assertions, expected subjects, tool policy cases
cmd/authz/internal/gateway  authz gateway (formerly wicket): environment, startup, check
cmd/authz/internal/fakeidp  authz fakeidp: test OIDC and SAML identity provider
cmd/authz/internal/login    authz login: developer sign-in, tokens for CLI use, keychain storage
internal/authn/...          sign-on: forward-auth server, OIDC, SAML, sessions, policy
internal/authn/golden/e2e   the gateway's end-to-end golden transcripts
cmd/authz/internal/mcp      authz mcp (formerly toolgate): config, serve, audit verify, policy test and explain, tokens
cmd/authz/internal/auditcmd authz audit verify, prove, query, export and keygen: the platform's audit log across its segments, with schemas and signed checkpoints
cmd/authz/internal/mcpfake  authz mcpfake: a small MCP server with a file sandbox, to try the gateway
internal/agents/...         agent traffic: MCP and JSON-RPC, policy, approvals, pins, limits, audit chain
internal/platform/keys      key rings with rotation, JWKS and the old key files
internal/platform/jose      JWS/JWK/JWT: verification, ES256 signing, HS256 agent tokens
internal/platform/seal      AES-256-GCM cookie sealing with key rotation
internal/platform/metrics   one metrics registry: counters, gauges, histograms, series caps, stage timing
internal/platform/trace     W3C trace context, spans and stage spans
internal/platform/telemetry OTLP/HTTP JSON export of spans and metrics, batched, with drop counters
internal/platform/httpserver one HTTP server setup: listeners, TLS, limits, readiness, drain, shared groups
internal/platform/storage/wal one append log: typed record streams, CRC32C, fsync policy, recovery
```

## License

MIT
