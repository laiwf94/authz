# Changelog

Changes that operators and users can see, newest first. Each week's entries
link the roadmap issue they come from.

## Unreleased

### Authorization (authz)

- **One module and one binary** ([#74](https://github.com/laiwf94/authz/issues/74)).
  The module is `github.com/laiwf94/authz` (it was `github.com/laiwf94/grantd`),
  and wicket's and toolgate's modules are folded into it. `authz` is the one
  binary, with a subcommand per part: `serve`, `check`, `ctl`, `gateway`,
  `mcp` and `version` (`authz help` lists them). Each subcommand has its own
  `-h`, and a usage error exits 2.
- **grantd is now `authz serve`.** Its packages live at `internal/authz/*`.
  The `GRANTD_*` variables, the data directory and its `grantd.wal`, issued
  consistency tokens, endpoints, headers, error codes and messages, `grantd_*`
  metric names and log lines are unchanged, so an existing deployment
  upgrades in place. The one difference is that `authz serve` rejects
  command-line arguments (exit 2) where grantd ignored them.
- `authz check [-serve] [-schema file] [-relationships file]` validates the
  serve environment, a schema file and a relationships file against that
  schema, and reports every problem with `file:line:col`.
- `authz ctl` is a client for a running server: `schema read|write`,
  `rel touch|create|delete|read`, `check` (exits 3 when denied) and
  `lookup`, with the key in `AUTHZ_API_KEY` and the address in `AUTHZ_URL`.
- `authz version [-json]` prints the stamped version, or the module and VCS
  build information.
- The image is built from base images pinned by digest, runs as nonroot,
  has a `/data` directory for `GRANTD_DATA_DIR`, and takes
  `--build-arg VERSION=`. It is 15.19 MB uncompressed (5.68 MB compressed),
  and CI fails above 25 MB (`bench/image-baseline.json`).
- One CI workflow for the whole module: build, gofmt, vet, staticcheck,
  race tests with a 93.5% coverage floor, every fuzz target, the test-body
  and test-count checks of the move, govulncheck, and a golden replay of
  grantd's recorded end-to-end transcript and README demo through
  `authz serve`, including a restart on a data directory grantd wrote.
- **One HTTP server setup for every subcommand**
  ([#77](https://github.com/laiwf94/authz/issues/77)). `authz serve`,
  `authz gateway` and `authz mcp` share listener setup, timeouts, header
  limits and shutdown. New optional variables, under each subcommand's
  prefix (`GRANTD_`, `WICKET_`, `TOOLGATE_`/`AUTHZ_MCP_`): `TLS_CERT` and
  `TLS_KEY` serve TLS 1.2+ and HTTP/2 with certificate renewal picked up
  without a restart, `TLS_CLIENT_CA` requires client certificates,
  `DRAIN_DELAY` keeps accepting after SIGTERM while `/readyz` answers 503,
  and `DRAIN_TIMEOUT` (default 20s) bounds the drain. Both gateways now
  answer `/readyz` on their admin listener.
- **`authz run`: serve, gateway and mcp in one process**
  ([#77](https://github.com/laiwf94/authz/issues/77)). Each part reads the
  configuration its own subcommand reads. They share one listener group
  (bound all or none, one readiness flip and one drain on SIGTERM) and one
  metrics registry (`/metrics` on any part shows all three tracks'
  metrics), and each log line has a `subcommand` attribute. TLS and drain
  settings come from `AUTHZ_TLS_CERT`, `AUTHZ_TLS_KEY`, `AUTHZ_TLS_CLIENT_CA`,
  `AUTHZ_DRAIN_DELAY` and `AUTHZ_DRAIN_TIMEOUT`; a part's own TLS or drain
  setting is refused (exit 2). `-parts` runs a subset. A part that cannot
  start stops the others before anything is bound (exit 1). Killed with
  SIGKILL while all three parts write and restarted, no acknowledged
  relationship, session or approval decision is lost.
- **In-process checks for every track**
  ([#80](https://github.com/laiwf94/authz/issues/80)). `internal/authz/engine`
  is the one Go interface for `Check`, `CheckBulk`, `LookupResources`,
  `LookupSubjects`, `Expand`, `ReadRelationships`, `Write` and
  `DeleteRelationships`, with every consistency mode and token; the HTTP
  handlers answer through it with unchanged responses. Under `authz run`
  the gateway and mcp parts get serve's engine in process from
  `part.Host.Engine`, sharing its cache, snapshots, tokens and metrics; an
  in-process check costs under 2 µs over the raw engine.
- **`POST /v1/expand`** ([#80](https://github.com/laiwf94/authz/issues/80))
  returns who holds a permission on one object as a userset tree (union,
  intersection, exclusion and arrow nodes); `recursive` follows usersets
  and arrows, `max_nodes` (default 1,000, at most 100,000) bounds it.
- **`POST /v1/lookup/subjects`**
  ([#80](https://github.com/laiwf94/authz/issues/80)) pages through the
  subjects (or `group#member` usersets) holding a permission on one
  object; a wildcard comes back as `user:*` with the IDs it `excluded`.
  Cycles are solved exactly.
- **`POST /v1/relationships/delete`**
  ([#80](https://github.com/laiwf94/authz/issues/80)) deletes everything
  matching a filter in one revision and one log record, up to `limit`
  (at most 1,000), with preconditions; over the limit it answers 412
  unless `allow_partial` is set.
- **Schema dry runs** ([#80](https://github.com/laiwf94/authz/issues/80)).
  `PUT /v1/schema?dry_run=true` writes nothing and lists the changes, the
  permissions whose answers can change and the stored relationships the
  schema would break; `authz ctl schema write -dry-run` prints the same and
  exits 1 when something would break.
- **`internal/authz/enginetest`**
  ([#80](https://github.com/laiwf94/authz/issues/80)): the engine contract
  as a test suite, and a deterministic in-memory fake engine for the
  sign-on and agent tests.
- **Expiring relationships** ([#83](https://github.com/laiwf94/authz/issues/83)).
  A touch or create in `POST /v1/relationships/write` may set `expires_at`
  (RFC 3339). Every revision now has a commit time, and a relationship
  stops granting at the first revision committed at or after its expiry,
  so every reader of a revision agrees and a snapshot never changes with
  the clock. An expired relationship can be created again; garbage
  collection and the startup checkpoint drop it. Reads, watch and the
  checkpoint carry the expiry. A store that never holds an expiry writes
  the same log as before, byte for byte.
- **Caveats** ([#83](https://github.com/laiwf94/authz/issues/83)). Schemas
  declare caveats in SpiceDB's syntax,
  `caveat ip_allowed(allowed cidr, client_ip ipaddress) { allowed.containsIP(client_ip) }`,
  in a CEL subset with typed parameters (bool, int, uint, double, string,
  timestamp, duration, IP address and range, lists and maps), checked
  when the schema is written and evaluated under a cost limit. Relation
  types name them (`group#member with ip_allowed`), and relationships
  attach them with a stored context of at most 4 KiB; stored values win
  over the request's. Schema changes that would strand a stored caveat
  are refused, and dry runs list them.
- **Conditional answers** ([#83](https://github.com/laiwf94/authz/issues/83)).
  `/v1/check`, each `/v1/check/bulk` item, `/v1/lookup/resources` and
  `/v1/lookup/subjects` take a caveat `context`. An answer that depends on
  parameters nobody supplied is `{"allowed":false,"conditional":true,"missing":[...]}`,
  so clients that read only `allowed` keep failing closed; resource lookups
  list such objects under `conditional`, and subject lookups mark such
  subjects `conditional` with their `missing` names. Exclusions of a
  conditional subject are never allowed. Expand names the caveat and stored
  context on caveated edges, reads add `caveats` and `expires_at`, and watch
  reports both. Conditional decisions are `authz.check_decided` denies with
  `conditional` and `missing` in the audit chain, and
  `grantd_check_caveats_total` counts evaluations. Cached answers that no
  caveat touched are shared across contexts; the rest are keyed by a hash
  of the context. A server without caveats answers and logs exactly as
  grantd did.
- **One expression language for the platform**
  ([#83](https://github.com/laiwf94/authz/issues/83)). `internal/platform/cel`
  parses, type-checks and evaluates the CEL subset with three-valued
  results for missing variables, per-expression cost limits and a fuzz
  target per entry point. Relationship caveats use it now and tool policy
  conditions will from agents week 5.
- **Conditional access example** ([#83](https://github.com/laiwf94/authz/issues/83)).
  [examples/caveats](examples/caveats) restricts a group's edit access to
  an office network and gives a contractor a viewer link that runs out,
  against a running `authz serve`. CI runs it on a fresh server and on a
  data directory it then restarts on, and compares its output with a
  recording.
- **Published benchmark** ([#86](https://github.com/laiwf94/authz/issues/86)).
  [BENCHMARKS.md](BENCHMARKS.md) is the first full run of `make bench-publish`
  from a clean clone, at 1m relationships with every product limited to
  2 vCPUs: authz, SpiceDB and OpenFGA on checks; authz gateway, oauth2-proxy,
  Keycloak and Zitadel on forward-auth and sign-in; authz mcp, agentgateway
  and Kong on MCP tool calls. Its results are committed in `bench/results`,
  and CI's `make bench-check` fails if the report and its results drift.
  authz meets one of its six targets (image size) in this run. A product
  that does not keep up with a scenario's rate is now published as not
  keeping up rather than stopping the run, `make bench-publish` starts from a
  clean clone (the benchmark's CA is read only for https waits), and
  `verify.sh` proves lookups at 4/s at sizes other than 10k and 100k.
- **The benchmark regression gate runs on its own runners' numbers**
  ([#86](https://github.com/laiwf94/authz/issues/86)). `bench/thresholds.json`
  is now the 20-run baseline recorded on `github-ubuntu-latest` (a push to
  main records one whenever the committed baseline comes from another runner
  class). Every band sits at its floor: 10% for times, 2% for bytes, 1% for
  allocations, 10% and 25% for the load run's p50 and p99.
  `bench/gate/demo.sh` shows the gate working. It must pass a tree
  compared with itself, and fail a copy whose check engine was slowed on
  purpose, on the check timings and nothing else. On a GitHub runner the
  A/A run moved at most 1.8%. A 44% to 70% slower check failed all five
  check timings at p 0.00047. The bench workflow's `demo` job runs it when
  the gate, its thresholds or the check engine change.
- **Relationships on disk** ([#89](https://github.com/laiwf94/authz/issues/89)).
  `GRANTD_STORAGE=disk` (`$.serve.storage`) makes `authz serve` keep
  relationships, schema and history in a disk store in `GRANTD_DATA_DIR`
  (`internal/platform/diskstore`). The store holds sorted segments with
  block indexes and bloom filters, levelled compaction and a crash-safe
  manifest. Reads happen in place, so the data can outgrow memory, and a
  restart opens the store without replaying it. Every commit is fsynced
  before it is acknowledged, and `GRANTD_RETENTION` applies across
  restarts. `log`, the write-ahead log, stays the default. Each kind
  refuses a directory the other wrote, both when starting and in
  `authz check`. At 100M relationships (3.1 GiB on disk, 4 vCPUs) the
  server listens 0.35 s after it starts, holds 533 MiB resident and
  answers checks over HTTP at p50 13 ms and p99 107 ms. `authzdisk serve`
  checks a loaded store end to end across a write and a restart. The
  bench workflow runs it, and `authzgate limits` holds 10M check latency,
  RSS, size and open time to limits.
- **Concurrent writes share fsyncs**
  ([#92](https://github.com/laiwf94/authz/issues/92)). Relationship writes,
  filter deletes, sign-in sessions and the agents gateway's records go
  through a group commit. Writers that arrive while an fsync is in progress
  are written by the next one together, and they leave the store lock
  before waiting for the disk. A write is still acknowledged only once it
  is on disk. A failed group fails every write in it and leaves no gap in
  the revisions. Over HTTP on the disk store, 256 writers went from 5,900
  to 20,900 writes per second, and from 43 ms to 11 ms at the median. On the
  log store, 64 writers went from 6,300 to 8,300 writes per second. The
  log store's figures at high revision counts are held back by
  [#288](https://github.com/laiwf94/authz/issues/288).
  `authzdisk writes` runs the comparison (bench/README.md).
- **Read replicas for the whole platform**
  ([#95](https://github.com/laiwf94/authz/issues/95)). A leader on a disk
  store with `GRANTD_REPLICATION_KEYS` serves its committed writes at
  `/v1/replication`, as a chunked stream with heartbeats, and a checkpoint
  for followers behind its retention window. `authz serve` with
  `GRANTD_FOLLOW` is a read-only follower: it serves reads at any revision
  it has applied and redirects writes to the leader with 307. A read whose
  consistency token is newer than the follower's revision waits up to
  `GRANTD_FOLLOW_WAIT` (default 500ms), then is redirected. `/readyz` and
  the `grantd_replication_*` gauges report the lag, and
  `GRANTD_FOLLOW_MAX_LAG` fails readiness beyond a limit. With
  `GRANTD_STORAGE=disk` a follower keeps its copy on disk and streams on
  from it after a restart. `authz serve promote` promotes a stopped
  follower's copy to a new epoch and fences the old leader, which refuses
  writes with 503 `fenced` from then on, also after a restart. The gateway
  (`WICKET_FOLLOW`, tenancy included) and the MCP gateway
  (`AUTHZ_MCP_FOLLOW`) have followers too: sessions, pins, approvals and
  rate limits come from the leader's stream, writes go to the leader, and
  `authz gateway promote` and `authz mcp promote` promote them the same
  way. `authzdisk replicas` checks a leader and two followers end to end
  through load, a promotion and the old leader returning. In a 30 s run
  on 4 vCPUs, followers answered every read at the newest write's token
  without a redirect. A follower 71,107 revisions behind caught up in
  0.65 s, and promotion took 0.30 s (`bench/replicas.json`).
- **Online checkpoints.** With `GRANTD_STORAGE=log`, the write-ahead log is
  checkpointed into a new file while writes continue, and then switched in
  atomically. This starts once the log reaches 64 MiB, or twice its size
  after the last checkpoint if that is larger. The log no longer grows
  without bound until the next restart.
- **Write backpressure.** `GRANTD_MAX_PENDING_WRITES` (default 1024, or -1
  for no limit) bounds the writes waiting for the store. Beyond it, writes
  are refused at once with `resource_exhausted` (429) and a `Retry-After`
  taken from recent write times. They are counted in
  `grantd_write_rejected_total`.
- **Idempotency keys on relationship writes**
  ([#92](https://github.com/laiwf94/authz/issues/92)).
  `POST /v1/relationships/write` and `POST /v1/relationships/delete` take an
  `Idempotency-Key` header. A retry with the same key and body gets the
  first attempt's answer with `Idempotent-Replayed: true` and writes
  nothing, waiting for the first attempt if it is still on its way to disk;
  the same key with another body is `idempotency_key_reused` (422). Keys
  last for `GRANTD_RETENTION` revisions and survive restarts and
  checkpoints with `GRANTD_STORAGE=log` and `disk`.
- The authorization store, the agents gateway's approvals and pins, and
  sign-in sessions sit on one storage interface (`storage.MVCC`), with a
  conformance suite run against the memory and disk stores. The disk store
  passes crash tests cut at every byte of a flush and a compaction.
- Known difference, [#257](https://github.com/laiwf94/authz/issues/257): on
  a cycle that carries a caveat, a subject lookup can name more missing
  parameters than a check for the same subject. The permissionship agrees.
- The authorization API refuses a request body that names an object member
  twice, at any depth, with 400 `invalid_argument` ("duplicate object key").
  It used to keep the last copy, which a proxy or SDK that reads the first
  would see differently ([#280](https://github.com/laiwf94/authz/issues/280)).

### Sign-on (authn)

- **wicket is now `authz gateway`** ([#73](https://github.com/laiwf94/authz/issues/73)).
  The wicket packages live at `internal/authn/*` in the root module, and
  `cmd/wicket` and `cmd/fakeidp` are the `authz gateway` and `authz fakeidp`
  subcommands. The config file, the `WICKET_*` variables, the endpoints, the
  `__Host-wicket` cookies, the session file, the logs, SIGHUP reload and the
  exit codes are unchanged, so existing sessions survive the upgrade.
- Both images ship `/wicket` as a link to `/authz`. Run under that name, the
  binary is `authz gateway`, so `wicket check`, `wicket genkey` and a
  `/wicket` entrypoint keep working. The gateway image's entrypoint is
  `/authz gateway`.
- `authz gateway -h` prints the full environment reference.
- `authz fakeidp`: an undefined flag now exits 2 instead of 1, like every
  other subcommand.
- Proxy configurations and a "Moving from wicket" guide are in
  [docs/proxies.md](docs/proxies.md).
- CI holds the move to the old behaviour: golden transcripts of every
  end-to-end response, recorded from wicket before the move, are replayed
  through `authz gateway` started from a wicket config file; every wicket
  test, subtest and fuzz seed must still pass (338 cases); moved test files
  may change only their imports and package clause; and the nginx demo runs
  through the new binary.
- **Consistency token keys rotate** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `GRANTD_TOKEN_KEY` takes a comma-separated list, newest first: the first
  key signs new tokens and the rest still verify, so a restart with a new key
  in front keeps every outstanding token valid until its key leaves the list.
  The token format and a single key's tokens are unchanged. The keys sit on
  an HS256 ring from `internal/platform/keys`, and pooled HMAC states make
  issuing and verifying a token about twice as fast (Encode 790 to 330 ns,
  Decode 730 to 310 ns, 9 and 7 allocations down to 4 and 2).
- **`authz serve` rotates its consistency token keys on its own** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `keys_file` in the serve section (or `GRANTD_KEYS_FILE`) names the
  process's key ring file, in place of `token_key`. Tokens are MACed from its
  `consistency` ring, which is created when the file lacks it, rotates every
  `token_rotate_every` (default 24h, `GRANTD_TOKEN_ROTATE_EVERY`) and keeps
  retired keys verifying for `token_overlap` (default 168h,
  `GRANTD_TOKEN_OVERLAP`). The file is saved, mode 0600, after every
  rotation, so a restart keeps verifying the tokens issued before it. A
  file that changed under the process (another process using it) is not
  overwritten: the failure is logged and the running keys are kept.
  `authz check` checks the file and the policy. Under `authz run`, parts
  naming the same file share its rings. `token_key` and `GRANTD_TOKEN_KEY`
  work as before; setting both is an error.
- **Cookie keys and agent token keys can sit on key rings** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `seal.FromRing` seals with an A256GCM ring's current key and opens with its
  next key and its retired keys inside their overlap; `identity.Config.Ring`
  does the same for HS256 agent tokens. A cookie key or a `kid=` signing key
  moved from its list onto a ring keeps its id, so values and tokens issued
  before the move still open and verify. A test rotates the session,
  upstream, consistency and agent rings every second under load, with a
  replica reloading the ring file and refusing broken versions of it, and no
  credential younger than the overlap is ever refused. The subcommands still
  read their key lists; they move onto rings in a later task.
- **One configuration file schema** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `internal/platform/config` reads a versioned JSON document
  (`{"version": 1, "serve": {...}, "gateway": {...}, "mcp": {...}}`) with a
  section per subcommand. Every problem is reported at once with its JSON
  path and line and column; a document for a newer version is refused.
  Any member outside arrays and maps can be overridden from the environment
  (`$.serve.addr` is `AUTHZ_SERVE_ADDR`), and misspelt variables are warned
  about. Secrets are never written in the file: they are `{"file": ...}` or
  `{"env": ...}` references, or `AUTHZ_..._FILE` variables. A watcher
  reloads the file and every secret file it references within a second of
  a change, refuses an invalid version and keeps the configuration it has.
- **`authz check -config file [-online] [-timeout 10s]`** ([#76](https://github.com/laiwf94/authz/issues/76))
  validates the serve, gateway and mcp sections of that document, with the
  `AUTHZ_*` overrides and the secrets it references, and prints every
  problem as `file:line:col: severity: path: message` (or
  `VARIABLE: severity: path: message` for an override). The serve and mcp
  sections hold the `GRANTD_*` and `TOOLGATE_*` settings under their
  `AUTHZ_SERVE_*` and `AUTHZ_MCP_*` names; the `AUTHZ_MCP_*` variables the
  MCP gateway already reads are the same overrides. The gateway section holds
  the `WICKET_*` settings and, inline, the members of a wicket file
  (`public_url`, `session`, `providers`, `apps`…), checked by wicket's own
  rules, and `-online` runs `authz gateway check -online`'s metadata checks
  with paths under `$.gateway`.
- **`authz serve -config file`** ([#76](https://github.com/laiwf94/authz/issues/76)),
  or `AUTHZ_CONFIG=file`, starts the server from the serve section, which
  gains `key_rate`, `key_burst` and the TLS and drain settings. The file
  may hold the gateway and mcp sections too; serve reads past them. The file and the secret files it
  names are watched: a change to `api_keys` or `log_level` applies within
  about a second with no failed requests, an invalid change is logged and
  refused, and other members are logged as applying on restart. Without a
  file the `GRANTD_*` variables work as before; with one they are ignored,
  and the log names them.
- **`authz gateway -config file`** ([#76](https://github.com/laiwf94/authz/issues/76)),
  or `AUTHZ_CONFIG=file`, starts the sign-on gateway from the gateway
  section, which gains the TLS and drain settings, with the serve and mcp
  sections skipped. While it runs, a change to `cookie_keys` (new key first
  to rotate, then drop the old one) or `log_level` applies within about a
  second, providers, apps and the other wicket members are rebuilt, and
  SIGHUP or `POST /admin/reload` read the file at once. An invalid change
  is logged and refused with no failed requests; members such as the
  listeners and signing keys are logged as applying on restart. Without a
  file the `WICKET_*` variables and wicket files work as before; with one
  they are ignored, and the log names them.
- **`authz mcp serve -config file`** ([#76](https://github.com/laiwf94/authz/issues/76)),
  or `AUTHZ_CONFIG=file`, starts the MCP gateway from the mcp section, with
  the serve and gateway sections skipped. The file, its secret files, the
  agents config and the policy are watched: changes to the agents, token
  settings and limits in the agents config, to `signing_keys` (a token from
  a removed key stops verifying), to the policy and to `log_level` apply
  within about a second with no failed requests, and SIGHUP reads them at
  once. An invalid change, a broken policy included, is logged and refused
  and the running configuration kept; upstreams, approvals, the listeners
  and the other members are logged as applying on restart. Without a file
  the `TOOLGATE_*` and `AUTHZ_MCP_*` variables work as before; with one the
  `TOOLGATE_*` names are ignored, the log names them, and the `AUTHZ_MCP_*`
  names override the section's members.
- `config.Checker.ReadFile`: a file a section's check reads (the mcp
  section's agents config and policy) becomes one of the configuration's
  watched sources.
- **`authz gateway` rotates its cookie and upstream signing keys on its own** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `keys_file` in the gateway section (or `WICKET_KEYS_FILE`) names the
  process's key ring file. Cookies are sealed from its A256GCM `session`
  ring (`cookie_rotate_every`, default 24h; `cookie_overlap`, default 48h)
  and upstream tokens signed from its ES256 `upstream` ring
  (`signing_rotate_every` and `signing_overlap`, both 24h by default; the
  `WICKET_COOKIE_*` and `WICKET_SIGNING_*` variables set the same).
  `/.well-known/jwks.json` publishes the next signing key a period before it
  signs and retired keys until their overlap ends, and is rebuilt after
  every rotation. On the first start with a keys file, `cookie_keys` and
  `signing_keys` seed the new rings, so nobody is signed out and upstreams
  keep the keys they cached; once the file holds the rings the lists are
  ignored, with a warning. `authz check` checks the file and warns about an
  overlap shorter than the absolute session lifetime or the upstream token
  lifetime. Under `authz run`, the gateway and serve can share one file.
  Without a keys file, `WICKET_COOKIE_KEYS` and `WICKET_SIGNING_KEYS` work as
  before, the signing keys as a configured ring, and `WICKET_COOKIE_KEYS` is
  no longer required when `WICKET_KEYS_FILE` is set. A cached upstream token
  is re-signed once its key stops signing.
- **`authz mcp` rotates its agent token signing keys on its own** ([#76](https://github.com/laiwf94/authz/issues/76)).
  `keys_file` in the mcp section (or `TOOLGATE_KEYS_FILE`, also
  `AUTHZ_MCP_KEYS_FILE`) names the process's key ring file, and signed agent
  tokens are minted and verified on its HS256 `agent` ring through
  `identity.Config.Ring` (`signing_rotate_every` and `signing_overlap`, both
  24h by default, or `TOOLGATE_SIGNING_ROTATE_EVERY` and
  `TOOLGATE_SIGNING_OVERLAP`). On the first start with a keys file
  `signing_keys` seeds the ring under its key ids, so tokens already issued
  keep verifying; once the file holds the ring the keys are ignored, with a
  warning, and a change to them applies on restart. `authz mcp token mint`
  signs with the file's current key without writing the file. `authz check`
  checks the file and the agents config's tokens section and warns about an
  overlap shorter than the longest token lifetime. Under `authz run` the
  parts share one file. Without a keys file, `TOOLGATE_SIGNING_KEYS` works as
  before, as a configured ring.

- **Every key rotates in one running process with nothing refused** ([#76](https://github.com/laiwf94/authz/issues/76)).
  Under `authz run` with serve, the gateway and mcp on one keys file, the
  consistency, session, upstream and agent rings all rotate on schedule
  while people sign in, apps check relationships and agents call tools:
  credentials issued under a key that has since stopped signing keep
  working until its overlap ends, and the published JWKS always holds the
  key that signs. CI holds this to a test that rotates every ring each
  second under load and allows no failed request
  (`TestRunRotatesEveryKey`). [docs/OPERATIONS.md](docs/OPERATIONS.md) is
  the operator's guide: the rings and their settings, choosing overlaps,
  moving from configured keys to a keys file, one file per process,
  what to alert on, retiring a compromised key, and how configuration and
  secret files reload.
- **SAML metadata keeps the sign-in URL it checked** ([#230](https://github.com/laiwf94/authz/issues/230)).
  An IdP whose metadata writes the HTTP-Redirect `SingleSignOnService`
  location with a mixed-case scheme (`httPs://`) passed the https check,
  which compares the lower-cased scheme, but logins were sent to the URL as
  written. The gateway now keeps the parsed form (`https://`). Found once the
  SAML fuzz targets, which had spent their CI time minimizing inputs, fuzzed
  for their whole time.
- **Logout interop with Keycloak** ([#79](https://github.com/laiwf94/authz/issues/79)).
  A new workflow, `.github/workflows/interop.yml`, runs
  `scripts/interop-keycloak.sh`: Keycloak 26.4.2 with throwaway TLS
  certificates, against `authz gateway`. OpenID Connect back-channel logout
  is tested three ways: an administrator ending one Keycloak session, the
  user signing out on Keycloak's end-session page, and an administrator
  signing a user out everywhere. SAML single logout is tested IdP-initiated
  (Keycloak's signed back-channel LogoutRequest naming one SessionIndex) and
  SP-initiated (the gateway's signed LogoutRequest, then Keycloak's signed
  LogoutResponse). Each logout at Keycloak must end the matching gateway
  session within 2 s, and no other. The Keycloak client settings are listed
  in wicket/docs/DESIGN.md. No gateway behaviour changed.
- **A user disabled in Keycloak is signed out of the gateway** ([#79](https://github.com/laiwf94/authz/issues/79)).
  The interop workflow now also disables a user in Keycloak, which sends no
  logout, and requires each of the user's gateway sessions to end at its
  next revalidation (interval 30 s, so within 45 s; about 40 s in practice)
  as `authn.session_ended` with reason `refresh_refused`, even with
  `on_failure` `grace`, while another user is confirmed again on rotated,
  single-use refresh tokens. The README shows the run. No gateway behaviour
  changed.
- **Users see and end their own sessions** ([#79](https://github.com/laiwf94/authz/issues/79)).
  `GET /sessions` lists the signed-in user's live sessions at their
  provider, most recently used first: a device label such as "Firefox on
  Linux" (from a fixed list of User-Agent tokens, never the raw header), the
  address it signed in from (after the trusted-proxy rules), and when it
  signed in, was last used and ends. Each has a form to end it, and one ends
  every session but the current one; `POST /sessions/end` needs the page's
  CSRF token (bound to the viewing session, and not interchangeable with the
  logout token), refuses another origin, is rate limited like logins, and
  only ends sessions of the same provider and subject. Ending the current
  session signs the browser out here. Each ended session is audited as
  `authn.session_revoked` with `by: "user"`; a bad token as
  `authn.logout_rejected` with action `session.revoke`. Sessions created
  before this release show "Unknown device" and an unknown address. The
  admin API's session JSON is unchanged.
- **SAML single logout** ([#79](https://github.com/laiwf94/authz/issues/79)).
  `/saml/{provider}/slo` is the SingleLogoutService for the HTTP-Redirect
  (GET) and HTTP-POST (POST) bindings, on for a SAML provider with an SP key
  whose IdP metadata lists a SingleLogoutService; the SP metadata then lists
  it too. An IdP's LogoutRequest ends the sessions of its NameID carrying
  its SessionIndexes (all of the NameID's sessions at that provider when it
  names none), each audited as `authn.session_ended` with reason
  `saml_logout`, and gets a signed LogoutResponse on the same binding.
  `POST /logout` on a SAML session now ends it here and then sends a signed
  LogoutRequest for its SessionIndex to the IdP; the answer must come back
  with the sealed, single-use cookie that names that request, and the
  browser goes on to the return URL. Messages must be signed both ways
  (query signatures with RSA or ECDSA and SHA-2, or enveloped XML
  signatures), addressed to the endpoint, from the IdP, at most 10 minutes
  old, and are used once; anything else answers 400 and is audited as
  `authn.logout_rejected`. Each login's SessionIndex is now kept with its
  session (as an OpenID Connect `sid` is), and one that is not 1-255
  visible ASCII characters fails the login with `malformed_response`. New
  metric: `wicket_saml_logouts_total{provider,initiator,result}`. The test
  identity provider (`internal/authn/fakeidp`) does single logout on either
  binding.
- **OpenID Connect back-channel logout** ([#79](https://github.com/laiwf94/authz/issues/79)).
  `POST /backchannel-logout/{provider}` takes logout tokens (OpenID Connect
  Back-Channel Logout 1.0): register `<public_url>/backchannel-logout/<id>`
  as the client's `backchannel_logout_uri`. A valid token ends the sessions
  with its `sid`, only those of its `sub` if it names one too, or every
  session of its `sub` at that provider, and answers 200; each is audited as
  `authn.session_ended` with reason `backchannel_logout`. The token must be
  signed by the provider, for this client, current (`iat` at most 10
  minutes old), carry the back-channel logout event, a `jti` and a `sub` or
  `sid`, and no `nonce`; each `jti` is used once. Anything else answers 400
  `invalid_request` and is audited as `authn.logout_rejected` with its
  reason. The ID token's `sid` is now kept with the session (in the session
  log, not in the admin API), and a malformed `sid` fails the login with
  `claims_invalid`. New metric:
  `wicket_backchannel_logouts_total{provider,result}`. `authz fakeidp` puts
  a `sid` in its ID tokens and can send back-channel logouts.
- **Sessions revalidate with the identity provider** ([#79](https://github.com/laiwf94/authz/issues/79)).
  `"revalidate": {"interval": "5m"}` on an OpenID provider makes the gateway
  redeem each session's refresh token every interval (RFC 6749 section 6;
  a new ID token must be for the same subject, OpenID Connect Core 12.2). A
  provider that answers `invalid_grant` (the user was disabled, or their
  provider session ended) ends the session within one interval plus 10
  seconds, audited as `authn.session_ended` with reason `refresh_refused`.
  When the provider can't be asked, `on_failure` decides: `end` (the
  default) ends the session at once, `grace` with `"grace": "15m"` keeps it
  until the grace has passed since its due time and ends it then unless the
  provider answers. Refresh tokens are kept only for providers that
  revalidate, sealed with the session key ring and bound to their provider
  and subject, in the session log; they never appear in logs or the admin
  API. A rotated token is fsynced before it is used. Revalidations are
  counted in `wicket_revalidations_total{provider,result}` and ended
  sessions in `wicket_sessions_ended_total{reason}`. The interval is 30s to
  24h, the grace at most 24h, and `revalidate` on a SAML provider is an
  error. `authz fakeidp` now issues rotating refresh tokens.

- **Route rules backed by relationship checks, with step-up** ([#82](https://github.com/laiwf94/authz/issues/82)).
  - An app can list `public` path prefixes and `paths` rules (`path`,
    optional `exact` and `methods`, then `public`, `deny` or an `allow`),
    where a `{name}` segment matches any one segment. The most specific
    rule that covers the method decides, and rules that would tie are
    refused at load. Paths are decoded and resolved before matching, and
    an ambiguous path (an encoded `/` or `\`, a `;`) is refused with 403
    `bad_path`. An app without `public` or `paths` behaves as before.
    Forward-auth reads the method from `X-Forwarded-Method`, then
    `X-Original-Method`, then the request's own (Envoy).
  - `allow.claims` holds conditions on OpenID Connect claims and SAML
    attributes with `equals`, `in` or `matches` (a glob). Sessions keep the
    claims the conditions name, across restarts. New reason
    `claims_not_matched`.
  - A path rule's `check` asks the authorization engine
    (`{"resource": "doc:{path.id}", "permission": "edit"}`). Under
    `authz run` the check is in process and each session carries its
    consistency token. New reasons `check_denied`, `check_bad_input`,
    `check_conditional` and 503 `check_unavailable`; new metric
    `wicket_relationship_checks_total{result}`. A gateway without a serve
    part warns at startup for each app with check rules.
  - A path rule's `step_up` (`max_age`, `acr_values`) sends users back to
    their provider and returns them to the original URL; API clients get
    401 `step_up_required` with an RFC 9470 challenge. A provider that
    ignores the request gets 403 `step_up_not_satisfied`, and a step-up
    that cannot succeed 403 `step_up_loop`. New metric
    `wicket_step_ups_total{reason}`. `authz fakeidp` issues `auth_time`
    and `acr` and asks for a one-time code for `urn:fakeidp:acr:mfa`.
  - `POST /admin/explain` on the admin listener says what forward-auth
    would answer for a URL and method, for a live session, a synthetic
    identity or a signed-out user: the rule chain, claim conditions,
    step-up and the engine's check trace, with no side effects.
  - docs/proxies.md explains public paths and path rules for nginx,
    Traefik and Envoy. The nginx snippet now strips `X-Auth-Provider`, and
    the Envoy snippet sets `normalize_path` and `merge_slashes`. Envoy
    forward-auth requests with `.` or `..` in the path are now decided
    instead of redirected ([#264](https://github.com/laiwf94/authz/issues/264)).
  - `examples/wiki/demo.sh` runs a wiki with all of this end to end under
    `authz run`, and `wicket/examples/proxies.sh` runs the proxy
    configurations live; both run in CI.

- **APIs: bearer tokens, introspection, DPoP and mTLS** ([#85](https://github.com/laiwf94/authz/issues/85)).
  An app with `bearer.audiences` takes OAuth access tokens as well as
  browser sessions, under the same rules. [docs/API.md](docs/API.md) walks
  through an API protected for browsers and services at once.
  - RFC 9068 JWT access tokens are verified with the provider (chosen by
    `iss`): `typ`, an allowed asymmetric `alg` before any key lookup, the
    signature, an `aud` naming one of the app's audiences, the time claims
    and `bearer.max_lifetime` (24h by default). An `allow` takes `scopes`
    and `audiences`, which hold for tokens only; with no user lists the
    rule is token-only.
  - Answers follow RFC 6750: 401 `invalid_token` with the reason in
    `error_description`, 403 `insufficient_scope`, 503 when the provider's
    keys or introspection endpoint are down, never a sign-in redirect for
    a token. A request with no credentials gets the `Cookie`, `Bearer` and
    `DPoP` challenges. New metric `wicket_bearer_tokens_total{result}`.
  - `bearer.introspect` names a provider whose introspection endpoint
    (RFC 7662) answers for opaque tokens, cached for at most
    `introspection.cache_ttl` and never past `exp`, with a negative cache
    (`negative_ttl`) and coalesced lookups.
  - DPoP-bound tokens (RFC 9449) with one proof per request: htm and
    normalized htu, `ath`, a bounded replay cache, optional stateless
    nonces (`bearer.dpop.nonce`) and `bearer.dpop.required`.
  - Certificate-bound tokens (RFC 8705, `cnf.x5t#S256`) with the client
    certificate forwarded by a trusted proxy in `bearer.mtls.format`
    (`rfc9440`, `escaped-pem`, `base64-der` or `xfcc`).
  - `authz login` signs a developer in from the terminal (loopback with
    PKCE, or the device flow over SSH), keeps the tokens in the system
    keychain or a 0600 file, and prints a fresh access token with
    `authz login token`. `-resource` asks for an API's audience, and
    `AUTHZ_LOGIN_SCOPE` sets the default scopes.
  - `POST /admin/explain` takes an `access_token` and returns the
    challenge a token caller would get.
  - `authz fakeidp` issues RFC 9068 JWTs with the client credentials
    grant to clients with `scopes`, bound to a DPoP key or the TLS client
    certificate when the client presents one, and makes the access tokens
    of its other grants introspectable, for the resources the client
    asked for.
  - An attack suite refuses 42 known attacks on a protected API (algorithm
    confusion, audience mix-up, DPoP replay, htu mismatch, stolen
    certificate thumbprints, an expired introspection cache), each with its
    exact status, challenge and reason. `TestAPIForBrowsersAndServices`
    runs a browser, a developer with `authz login`, and services with JWT,
    DPoP-bound and certificate-bound tokens against one API through the
    built binaries.

- **Provider breadth: private_key_jwt, PAR, multi-tenant issuers and signed metadata refresh** ([#88](https://github.com/laiwf94/authz/issues/88)).
  [docs/PROVIDERS.md](docs/PROVIDERS.md) covers each setting with configurations the tests load.
  - `client_auth` `private_key_jwt` authenticates the gateway to a
    provider with one-minute JWTs signed by a rotating client key ring
    (`client_key_alg` `ES256`, `RS256` or `EdDSA`;
    `client_assertion_audience` `token_endpoint` or `issuer`). The public
    keys are published at `/jwks/client`, the next key a whole rotation
    period before it signs. Rotation is set with
    `WICKET_CLIENT_ROTATE_EVERY` (default 168h) and `WICKET_CLIENT_OVERLAP`
    (default 1h).
  - Pushed authorization requests (RFC 9126). `par` is `auto` (the
    default: when discovery requires it), `always` or `never`.
    `par_fallback` is `refuse` (the default: 502 `par_failed`) or
    `redirect` when a push gets no answer.
  - Multi-tenant providers such as Entra ID's `organizations` endpoint.
    `issuer_template` (`.../{tenantid}/v2.0`), an allow-list in `tenants`,
    and `tenant_claim` (default `tid`).
    - Every ID, logout and access token and every introspection answer
      must name an allowed tenant, and its issuer must be that tenant's.
      Otherwise it is refused as `<token>_tenant_missing`,
      `<token>_tenant_not_allowed` or `<token>_wrong_issuer`.
    - Users are named `<tenant>/<sub>`.
    - Removing a tenant on reload refuses its next sign-in and signs its
      users' existing sessions out at their next request, ending them as
      `tenant_not_allowed`
      ([#274](https://github.com/laiwf94/authz/issues/274)).
  - Signed SAML metadata. `idp_metadata_signing_cert_file` makes a
    signature mandatory, and `idp_metadata_refresh` (1m to 168h) fetches
    `idp_metadata_url` again on a schedule, honouring `validUntil` and
    `cacheDuration`.
    - A copy that is unsigned, wrongly signed, expired, older than the one
      in use, for another entity or incompatible is refused with its reason
      (`metadata_unsigned`, `metadata_signature_invalid`, and so on), and
      the last good copy stays in use.
    - Expired metadata stops sign-ins with 502 `metadata_expired`.
    - New metric `wicket_saml_metadata_refreshes_total{provider,result}`.
  - `authz fakeidp` verifies `private_key_jwt` clients against their JWKS
    URI, answers pushed requests, serves signed metadata with `validUntil`
    and `cacheDuration`, and with `issuer_template` and `user_tenants`
    becomes a multi-tenant provider whose users' tokens each come from
    their tenant.
  - An interop workflow runs a matrix against Keycloak and SimpleSAMLphp:
    code flow with PKCE, `private_key_jwt`, PAR, signed and encrypted
    assertions and metadata refresh, with a key rotation mid-run.
  - Provider attack suites refuse issuer confusion across tenants,
    metadata signed by the wrong key, expired or rolled-back metadata and
    PAR `request_uri` replay, each with its exact reason.
    `TestGatewayMultiTenantEndToEnd` runs a multi-tenant setup through the
    binary: three tenants, two of them allowed, with reloads that add and
    drop a tenant.

- **Tenants and organizations for the whole platform** ([#91](https://github.com/laiwf94/authz/issues/91)).
  [docs/TENANCY.md](docs/TENANCY.md) covers setup, addresses, invitations
  and moving a single-tenant gateway.
  - `internal/platform/tenant` scopes every stored row by tenant and
    organization. Sessions, the authorization store's relationships and
    schemas, MCP approvals and pins, tenant configuration objects and
    organization members are read and written through a transaction that
    cannot reach another tenant's rows. Rows written before tenancy move
    into the `default` tenant, in batches, the first time a store opens.
  - A `tenancy` section in the gateway's configuration turns it on:
    `host_suffix`, `hosts`, `path_prefix` and `login_hint_domains` name a
    request's tenant or organization, `default_tenant` and
    `require_tenant` decide requests that name none, and `tenants`
    registers tenants and organizations at start-up. `data_dir`
    (`WICKET_DATA_DIR`) keeps the registry and every scope's sessions on
    disk; `authz gateway check` checks the section.
  - Each scope has its own address, cookie (`__Host-wicket.<tenant>[.<org>]`),
    sessions, OIDC callbacks and SAML service provider. A missing scope
    is 404 `tenant_not_found` and a disabled one 403 `tenant_disabled`.
  - Each tenant can have its own providers and apps, seeded from
    `tenancy.tenants[].providers` and `apps` or written through
    `/admin/tenants/{tenant}/config`, `/providers` and `/apps`. Every
    write is checked against the running file (400 `invalid_config` with
    the problems), and the next request uses it.
  - Organizations hold members with roles and invitations with signed,
    single-use links that expire (7 days by default, 30 at most), under
    `/admin/tenants/{tenant}/orgs/{org}/`. The accept page at the
    organization's address signs the user in with the tenant's providers.
  - `allow.org` with `roles` or `any_roles`, on an app or a path rule,
    admits members of the request's organization (403 `org_required`,
    `org_not_member`, `org_role_missing`). `/admin/explain` shows the
    membership.
  - The admin session API and `/admin/explain` take a `tenant`.
  - Audit records carry the tenant. New events: `tenant_config_written`,
    `tenant_config_rejected`, `org_member_written`,
    `org_invitation_written`, `org_invitation_accepted` and
    `org_request_rejected`. New metrics:
    `wicket_org_invitations_accepted_total` and
    `wicket_org_membership_errors_total`.
  - 10,000 tenants on one node: tenant routing adds 0.6 µs to a request
    and an idle tenant costs 2.2 KB of resident memory. CI fails above
    1 µs and 4 KB.
  - Isolation fuzz tests for the gateway, the authorization API and the
    MCP admin API check from the stored rows that no call reads or
    changes another tenant's rows. `TestGatewayTenancyEndToEnd` runs two
    tenants with separate providers and an organization invitation
    through the binary, across a restart.
- **A user directory with passwords** ([#94](https://github.com/laiwf94/authz/issues/94)).
  The gateway can sign in users of its own, without an upstream identity
  provider. [docs/DIRECTORY.md](docs/DIRECTORY.md) covers it.
  - `internal/authn/directory` keeps each tenant's users, groups (nested,
    with cycles and chains deeper than 8 refused) and custom attributes,
    checked against a per-tenant attribute schema. Usernames and email
    addresses are unique per tenant.
  - `internal/authn/password` hashes with argon2id, by default 64 MiB,
    7 passes and 1 lane: tuned to 250 ms on the CI runner class.
    `passwords.argon2id` changes them, and `passwords.max_concurrent_hashes`
    bounds the memory used for hashing. Hashes from other systems
    (argon2id, argon2i, bcrypt, scrypt and PBKDF2 in PHC, passlib or
    Django form) are checked as they are and replaced with argon2id at the
    user's next sign-in. So is any hash made with older parameters.
    `authz gateway tune-passwords [-target 250ms]` finds the passes for
    a machine.
  - A provider of type `password` shows a username and password form on
    the hosted sign-in page and starts a normal session, with the user's
    groups (nested ones included). A gateway needs a data directory, or
    tenancy, to keep the directory.
  - Every refusal reads the same and takes as long as the others, whatever
    hash the user has, or if there is no such user. Failed sign-ins lock
    an account and a client address, for times that double
    (`passwords.lockout`). The counts are kept in the store, and a burst of
    concurrent guesses gets no more tries than guesses sent one at a time.
  - `internal/authn/breach` checks a password against breached-password
    data by k-anonymity: a local Pwned Passwords file or range directory,
    or an HTTPS range API. `passwords.breach` configures it, off by
    default.
  - A password policy, following NIST SP 800-63B, holds every password
    the admin API sets: a length of 8 to 128 code points by default
    (`passwords.policy.min_length`, `max_length`), no composition rules,
    refusal of the user's username and email address, of passwords in
    the breached-password data, and of the user's last N passwords
    (`history`, off by default). Each refusal answers with its reason
    (`password_too_short`, `password_too_long`, `password_matches_user`,
    `password_breached`, `password_reused`, or 503
    `breach_check_unavailable` when the check fails closed) and is
    audited with it. A tenant can have its own policy through
    `/admin/tenants/{tenant}/password-policy`. Registration and reset
    in week 9 call the same `password.Store.Change`.
  - The directory admin API, under `/admin/tenants/{tenant}/users` and
    `/groups`, creates, reads, changes, lists and deletes users and
    groups. It manages group members, and sets, imports or removes a
    user's password. A user's record says how its password is stored
    (algorithm, imported, current), never the hash. New audit events:
    `directory_written` and `directory_request_rejected`.
  - The attack corpus gains user enumeration (refusal answers, timing,
    the lockout as an oracle), password spraying and lockout bypass.
    `BenchmarkPasswordLogin` holds a sign-in under 500 ms in CI.
    `TestDirectoryEndToEnd` runs users, nested groups, a password
    sign-in and the rehash of an imported bcrypt hash through the
    binary, across a restart and a change of parameters, and the
    password policy with a local breach file.

### Agent gateway (agents)

- **MCP hot path performance** ([#105](https://github.com/laiwf94/authz/issues/105)).
  The gateway reads JSON-RPC in one pass with a streaming decoder (fuzzed
  against the encoding/json one it replaced) and builds canonical
  arguments, argument previews and tool call audit records on pooled
  buffers: an allowed call costs 183 allocations in the gateway, down from
  387, and a denied one 103, down from 249. Every request path has an
  allocation budget that CI holds exactly. Policies may hold 10,000 rules
  and 4 MiB; rules are indexed by upstream, tool and subject, so a decision
  at 10,000 rules takes under 1 µs, and agents' tools/list filters are
  precomputed. `./cmd/authz` is built with profile-guided optimisation from
  `cmd/authz/default.pgo` (`AUTHZ_CPU_PROFILE` profiles any run). The
  regression gate in `bench/thresholds.json` covers the MCP allowed,
  denied, approval and streaming paths. A member name now matches only in
  its exact case, and whitespace JSON does not allow is refused (#302).
  `go run ./bench/cmd/authzpgo compare -before=REV` measures the gateway at
  two commits, and BENCHMARKS.md has a new "MCP path, before and after"
  section: against the tree before the week, CPU per call fell 12% and the
  sustained rate per vCPU rose 48%, while the added p99 at 200 calls a
  second (1.49 to 1.40 ms) is within the noise and the 1 ms target is not
  met yet.
- **The attack corpus is published, with a threat model linked to every
  case, and releases are verified on clean machines** ([#102](https://github.com/laiwf94/authz/issues/102)).
  [docs/ATTACKS.md](docs/ATTACKS.md) lists all 90 cases by class with the
  surface, the attack, the control that stops it (and the file that
  implements it) and its threat; docs/DESIGN.md has one threat model for
  the product, 13 threats each linking to their cases. Both are written
  from `test/attacks` and checked in CI, which also holds every case to
  exactly one threat. `scripts/verify-release-clean.sh` checks a downloaded
  release as a new user would: digests with the system's tool, the
  signature with minisign, the machine's own binary running
  `authz verify-release` from an empty directory, and damaged copies
  refused. The release workflow runs it on fresh Linux, macOS and Windows
  runners on every change, and a tag is published only after all three
  pass. See docs/OPERATIONS.md, "Checking a release on a clean machine".
- **Resource deny rules hold for every spelling of a URI** ([#299](https://github.com/laiwf94/authz/issues/299)).
  A deny on `file:///secrets/*` used to let through other spellings of the
  same file that an upstream listed: `file:///secrets%2Fkey`,
  `file:///%73ecrets/key`, `file://localhost/secrets/key`,
  `file:////secrets/key`, `file:/secrets/key`. Resource URIs, in matchers,
  listings and reads, now refuse an encoded `/` or `%` in the path, empty
  path segments after the authority, and file URIs not written
  `file:///path`. Such a URI is left out of `resources/list`, a read of it
  is `-32602`, and a policy with such a matcher no longer loads. Other
  spellings are matched as one: escapes of characters a path may carry raw
  are decoded, other escapes compare in upper case, and non-ASCII bytes
  compare escaped. The URI sent upstream is unchanged.
- **The audit argument key has an id, and digests are checked across its
  rotations** ([#102](https://github.com/laiwf94/authz/issues/102)).
  `TOOLGATE_AUDIT_KEY_ID` (or `AUTHZ_MCP_AUDIT_KEY_ID`, `$.mcp.audit_key_id`)
  names `TOOLGATE_AUDIT_KEY`, and every record with an `args_hmac`
  (`tool_call`, `prompt_get`, `approval_requested`) then also carries
  `args_key`, the key it is under. Without an id the records are unchanged.
  `TOOLGATE_AUDIT_PREVIOUS_KEYS` (`id:<64 hex>[,...]`, or `_FILE`,
  `$.mcp.audit_previous_keys`) keeps the keys it replaced, checked at start.
  `authz mcp audit args ARGUMENTS FILE` prints the records whose digest is
  of the given call arguments under the current key or a previous one,
  checking the chain as it reads, so the calls made with given arguments
  are found across a log written under several keys. Records written
  before keys had ids are tried under every key. Records under a key that
  is not given are counted and named, not checked. See docs/OPERATIONS.md,
  "The audit argument key".
- **Admin tokens and the audit signing key rotate with an overlap** ([#102](https://github.com/laiwf94/authz/issues/102)).
  `TOOLGATE_ADMIN_PREVIOUS_TOKEN` (or `_FILE`, `AUTHZ_MCP_` names,
  `$.mcp.admin_previous_token`) with `TOOLGATE_ADMIN_PREVIOUS_UNTIL` keeps
  the old break-glass token working until an RFC 3339 time; an
  administrator in the agents config does the same with
  `previous_token_sha256` and `previous_until`, applied on reload. Uses of
  an old token are counted in `toolgate_admin_previous_token_total{admin}`
  and logged; after the end it is a 401, counted in
  `toolgate_admin_expired_token_total{admin}`. `AUTHZ_AUDIT_PREVIOUS_KEY`
  with `AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL` keeps the old checkpoint key's
  checkpoints counting until the end: a log cut at its end is still
  refused at start after the key changes, and retention still relies on the
  last export made under the old key. See docs/OPERATIONS.md, "Admin tokens
  and the audit signing key".
- **Secrets from files, and only from files other users cannot read** ([#102](https://github.com/laiwf94/authz/issues/102)).
  Every secret variable of the earlier binaries can now be read from a
  file named by the same variable with `_FILE` added, as a mounted secret
  is: `TOOLGATE_ADMIN_TOKEN_FILE`, `TOOLGATE_AUDIT_KEY_FILE` and
  `TOOLGATE_SIGNING_KEYS_FILE` (or their `AUTHZ_MCP_` names),
  `GRANTD_API_KEYS_FILE`, `GRANTD_TOKEN_KEY_FILE`,
  `GRANTD_REPLICATION_KEYS_FILE`, `WICKET_ADMIN_TOKEN_FILE`,
  `WICKET_COOKIE_KEYS_FILE` and `WICKET_REPLICATION_KEYS_FILE`; setting both spellings is an error. Every
  secret file, including `{"file": ...}` secrets in the configuration file,
  the `AUTHZ_*_FILE` overrides, `AUTHZ_AUDIT_SIGNING_KEY_FILE` and the audit
  shipping secrets, must now be a regular file that only its owner can
  change and other users cannot read (0600, or 0640 for the service's
  group); a looser mode stops the start with an error naming the file, its
  mode and the `chmod` that fixes it. **Upgrade note:** a secret file
  mounted world-readable (Kubernetes' default `defaultMode` is 0644) must
  be mounted with `defaultMode: 0440` (and `fsGroup`) or `0400`. See
  docs/OPERATIONS.md, "Secrets in files".
- **Security assurance: stricter path and host allow-lists, checked against independent oracles** ([#102](https://github.com/laiwf94/authz/issues/102)).
  `x-path-prefix` and `x-allowed-hosts` are fuzzed in CI against a POSIX
  path resolver and an RFC 3986 parser written only for the tests. What the
  comparison found changes what a policy accepts:
  - `x-path-prefix` refuses a lone `.` and a `//` start, in arguments and
    entries; `//` used to compile as `/`.
  - `x-allowed-hosts` refuses hosts whose last label is a number
    (`2852039166`, `a.0x7f`, `*.1.2.3`, `169.254.169.254.`), which WHATWG
    parsers read as IPv4 addresses, and labels over 63 bytes. Such an entry
    is now a compile error, so a policy listing one no longer loads.
  - URLs outside the RFC 3986 grammar are refused (`<`, `{`, `|` and the
    like, a `%` that starts no escape, a second `#`, `[` or `]` outside the
    host).
  - Entries take `[IPv6]` without a port and refuse an IPv4 address in
    brackets, and addresses compare as addresses: `[0:0::1]` matches `::1`
    and `[::ffff:10.0.0.1]` matches `10.0.0.1`.
  - The attack corpus had 88 cases then; the decimal and octal metadata
    addresses are now stopped as invalid hosts, before the allow-list.
  - A longer campaign found no further disagreement: each fuzzer for
    6 minutes (15 and 17 million inputs) and each generated test over 20 million
    inputs. The generators now also produce bracketed entries, zones,
    IPvFuture hosts, escaped dots, signed and doubled ports and trailing dots
    after addresses. `TestDifferentialEdges` checks every length and count
    limit. A mutation check showed the generated tests missed three wrong
    rules before this change and miss none now.
- **Signed release checksums and `authz verify-release`** ([#102](https://github.com/laiwf94/authz/issues/102)).
  A release's `SHA256SUMS` is signed with Ed25519 in minisign's format
  (`SHA256SUMS.minisig`, over the file's BLAKE2b-512 digest), with a
  trusted comment naming the release and the commit's time, so
  `minisign -Vm SHA256SUMS -P <key>` checks a download on a machine without
  authz. `authz verify-release [-version V] [FILE...]` checks the signature
  against the release keys built into the binary (or `-key`), refuses
  another release's checksums and any listed file of another version, then
  every file's digest and each archived binary against the digest its bill
  of materials gives. `authz-release keygen` makes a signing key and
  `authz-release -sign-key FILE` signs after the reproducibility check;
  the release workflow signs every change with a key made for the run and
  a tag with the `AUTHZ_RELEASE_SIGNING_KEY` secret, and the released
  binary checks its own release. See docs/OPERATIONS.md, "Releases".
- **Reproducible, attested releases** ([#102](https://github.com/laiwf94/authz/issues/102)).
  A tag `v*` publishes binaries for Linux, macOS and Windows on amd64 and
  arm64, an SPDX 2.3 bill of materials for each, `SHA256SUMS`, and a
  multi-arch image `ghcr.io/laiwf94/authz` that runs the archived binary
  unchanged. Every file and the image carry SLSA build provenance
  attestations (`gh attestation verify`), and each archive an SPDX
  attestation. `go run ./cmd/authz-release -version vX.Y.Z -reproduce`
  builds them with `-trimpath`, dated by the commit, then again from a
  separate worktree with an empty build cache, and fails unless the two are
  identical byte for byte; the release workflow runs this, and builds and
  checks the image, on every change. Every workflow action is pinned to a
  commit SHA, checked in CI. See docs/OPERATIONS.md, "Releases".
- **Event stream for the platform: webhooks, SIEM shipping and the relationship change feed** ([#99](https://github.com/laiwf94/authz/issues/99)).
  Week 9 has one task left: the dead-letter console page, which waits on
  the console shell (#121).
  - `internal/platform/events`: subscriptions that select events by track,
    tenant, type and a CEL filter, each with a durable, ordered queue in the
    shared storage, delivered as signed webhooks (the Standard Webhooks
    scheme, HMAC over the raw body with a timestamp) with backoff, through
    the egress guard and without redirects. An event the receiver refuses
    for good, or that runs out of tries, becomes a dead letter that can be
    replayed or discarded. `authz_events_*` metrics report deliveries,
    pending events and lag, with a per-subscription lag bound.
  - Relationship changes as events: `relationship.written`,
    `relationship.deleted` and `relationship.resync`, each with the
    consistency token of its revision, queued exactly once through a
    producer cursor kept in the bus.
  - `authz serve` runs it from `$.serve.events`: the file's subscriptions,
    each with its own signing secret, the bus in `data_dir/events`, the
    bridge, the sender and the monitor. A restart or a crash delivers what
    was left. On the log store a crash costs consumers one resync, because
    the store keeps no history across a restart (#289).
  - Audit shipping from `authz serve`, `gateway` and `mcp` (`audit_ship`)
    to an append-only sink such as `authz-sink`, which refuses gaps and
    checks the chain's head hash. The acknowledged position survives
    restarts.
  - End to end: a SIEM fed by audit batches through `authz run` across
    SIGTERM, an outage and SIGKILL, and a search index fed by relationship
    webhooks through `authz serve` across SIGTERM, an outage and SIGKILL, on
    both storages.
- **Observability for the whole platform: tracing, stage metrics, upstream health and live reload** ([#96](https://github.com/laiwf94/authz/issues/96)).
  Week 8 is complete.
  - W3C trace context on every listener: `traceparent` and `tracestate`
    are validated (a malformed `tracestate` is dropped, the `traceparent`
    kept), the trace ID is the request's correlation ID in logs and audit
    records, and outbound requests (MCP upstreams, JWKS fetches, approval
    webhooks, the OIDC back channel, the forward-auth answer) carry it with
    the current span as parent. Stage spans cover forward-auth, the engine's
    checks, lookups and writes, and each MCP call's policy, approval and
    upstream stages.
  - OTLP/HTTP JSON export of spans and metrics written with the standard
    library, configured by the standard `OTEL_` variables, from `authz run`
    or any subcommand alone. Spans are queued without blocking and dropped,
    and counted, when the collector falls behind; a malformed or unsupported
    variable stops the process at start.
  - `authz_stage_duration_seconds{stage,outcome}` times every stage for all
    traffic, with a cap on its series and a golden file of every metric name
    checked against the source. Grafana dashboards for sign-in, checks and
    MCP and Prometheus alert rules are in `deploy/monitoring`.
  - `authz check -agents file -policy file` validates an agents config and
    tool policy without starting, and `authz mcp serve -config` applies
    changed upstreams while it runs: unchanged upstreams keep their
    connections and caches, and calls in flight on a removed one finish.
  - A circuit breaker per upstream (`upstreams[].breaker`): after
    `failure_threshold` failures calls get 503 `-31013` with `Retry-After`
    at once, a probe after `open_seconds` closes it, and failed probes back
    off to `max_open_seconds`. The admin `/readyz` shows each breaker
    without making the replica unready, with
    `toolgate_upstream_breaker_state` and
    `toolgate_upstream_breaker_transitions_total` on `/metrics`.
  - `TestMainMCPObservabilityAcrossReplicas` runs it through the binary:
    one call traced across two chained replicas and an MCP server, a
    failing upstream tripping its breaker and recovering, and a new
    upstream applied on SIGHUP under traffic with no call failing.
- **Resources, prompts, stdio upstreams and list changes** ([#93](https://github.com/laiwf94/authz/issues/93)).
  Week 7 is complete. The gateway now passes on more than tools:
  - `resources/list` and `resources/read` in both eras, under rules that
    name `resources` (exact URIs or a prefix ending in `*`), with output
    rules and size caps on the contents; URIs that could climb out of a
    prefix are refused with `-32602`, and an unlisted or invisible URI is
    "Resource not found" (`-32002`). Reads are audited as `resource_read`.
  - `prompts/list` and `prompts/get` in both eras, under rules that name
    `prompts`. Prompts are namespaced and pinned like tools (pins are now
    keyed by kind); a changed prompt is hidden and refused with `-31006`
    until `POST /admin/prompts/{name}/approve` trusts its reviewed hash.
    `GET /admin/prompts` lists them. Gets are audited as `prompt_get` with
    the arguments only as an HMAC.
  - An upstream can be a local `command` (absolute path, `args`,
    `env_allow`) speaking newline-framed JSON-RPC on standard input and
    output: started on first use, restarted with a backoff from 250 ms to
    30 s, killed with its process group when it hangs, floods or breaks
    framing, and stopped on shutdown; `toolgate_stdio_exits_total` counts
    exits. `TOOLGATE_` and `AUTHZ_` variables are never passed on.
  - `notifications/tools/list_changed` (and the prompts and resources
    ones) from a stdio server, an answering event stream, or the `GET`
    stream a handshake-era session keeps open, refresh that list at once,
    coalesced to one fetch per list per upstream per second.
  - `authz mcpfake` serves resources (`MCPFAKE_RESOURCES=1`), prompts
    (`MCPFAKE_PROMPTS=1`), stdio (`MCPFAKE_STDIO=1`) and misbehaves on
    demand (`MCPFAKE_MISBEHAVE=crash|hang|flood`).
  - Every new method is tested in both eras over Streamable HTTP,
    handshake-only HTTP and stdio, behaving and misbehaving, and
    `TestMCPResourcesPromptsAndStdioEndToEnd` runs an agent session
    through the binary: allowed reports read, a secrets URI refused, a
    prompt quarantined at its server's announcement and approved, and a
    stdio server killed with SIGKILL and replaced mid-session.

- **Tool rules that ask the engine** ([#87](https://github.com/laiwf94/authz/issues/87)).
  Week 5 is complete. A policy rule can now say more than who may call
  which tool with which arguments:
  - `check` asks the authorization engine in process under `authz run`
    (`project:{args.project}#edit@user:{owner}`), once per distinct check
    per call; a deny rule's check fails closed, and an engine that cannot
    answer gets 503 `-31012`. Audit records list each check.
  - `windows` (weekdays and `[from, to)` in an IANA zone, overnight
    included, wall-clock across clock changes) and `when` (a CEL
    expression over `now`, `args`, `agent`, `owner`, `scopes`, `session`
    and more) decide at the gateway's clock; case files take `now`.
  - `limits` give a rule a `rate`, `burst` and `daily` quota in a zone, per
    agent; refusals are 429 `-31002` (`"scope": "rule"`) or `-31003` with a
    `Retry-After` to local midnight, and counts carry across reloads while
    a rule's limits are unchanged.
  - `output.deny` and `output.deny_patterns` withhold a whole result (text,
    structured content and keys) that matches a credential shape or RE2
    pattern, with `-31011` naming the pattern, never the match; completed
    audit records carry `result` and `result_pattern`.
  - `POST /admin/explain` and `authz mcp policy explain` list every rule a
    call reaches and what each found, from the same evaluation that
    decides; the untraced path keeps its allocations and speed.
  - `GET /admin/limits` shows each rule's buckets and daily counts per
    agent, and `toolgate_rule_limit_*` metrics are labelled only by rule
    and limit.
  - Property tests run random policies with windows, limits and result
    rules through a real gateway on a fake clock across the 2026 clock
    changes against a naive model, and nine deliberate breakages must fail.
  - `authz mcpfake` takes `MCPFAKE_OPS=1` for a `deploy` and a `search`
    tool, and `toolgate/examples/demo.sh` gains a second part over
    `examples/rules.json`: an office-hours deploy, a search capped at four
    calls a Berlin day and a search result refused for holding an agent
    key, each shown with explain output, `/admin/limits` after the cap, and
    a recording of its decisions (`examples/rules_decisions.jsonl`).

- **Agent tokens from authorization servers** ([#84](https://github.com/laiwf94/authz/issues/84)).
  Week 4 is complete. Agents can call with EdDSA, ES256 or RS256 access
  tokens from external issuers, listed in a new `issuers` section of the
  agents config (and `$.mcp.issuers` of the platform file): each pins its
  `iss`, `audience`, `jwks_uri`, accepted algorithms, claim names for the
  agent id, owner and scopes, a maximum lifetime, and the private networks
  and CA its keys may be fetched with. Keys come only from that URL,
  through an egress guard that refuses private and metadata addresses at
  connect time; a JWKS client per key set caps documents at 64 KiB,
  follows no redirects, caches by ETag, refreshes on `max-age` (5 minutes
  to 24 hours) and fetches at most once a minute for an unknown kid, so an
  issuer rotates its key without a failed call. Each key verifies only its
  own algorithm and issuer. A new `resource` section makes the gateway an
  OAuth protected resource: it serves RFC 9728 metadata at
  `/.well-known/oauth-protected-resource`, every 401 carries
  `WWW-Authenticate` with `resource_metadata` in both protocol eras, and
  tokens whose audience is not the resource are refused (RFC 8707). Static
  agent keys are issued, rotated (with an overlap of up to 7 days) and
  revoked on the admin API under `/admin/keys` without a restart, with
  compare-and-set on the key set version, saved to `static-keys.json`
  before they take effect, and audited as `static_key_created`,
  `static_key_rotated` and `static_key_revoked`. Verification costs 51 to
  56 µs for EdDSA, 77 to 82 µs for ES256 and 36 to 38 µs for RS256-2048 on
  one CPU (toolgate/README.md). `TestMCPIssuerEndToEnd` runs discovery
  from the 401, a rotation under load and a live revocation through the
  built binary.

- **TestRunRestartAndReload no longer flakes on a restart that quarantines** ([#247](https://github.com/laiwf94/authz/issues/247)).
  The restarted gateway can write `tool_quarantined` for the tool the test
  changed while it was down before the test reads the audit head. The test
  now accepts a head that equals the old one or a longer chain whose next
  record links to it, which is what continuing across a restart means.

- **A policy reload is audited before it takes effect** ([#242](https://github.com/laiwf94/authz/issues/242)).
  `policy_applied` is now written just before the new policy goes into
  force, not just after, so no decision made under a policy can precede its
  record in the audit chain, and `GET /admin/policy` never shows a policy
  whose record is not yet written. This also fixes a flaky
  `TestRunRestartAndReload`, which read the audit head as soon as the new
  hash showed.

- **One audit chain, end to end** ([#81](https://github.com/laiwf94/authz/issues/81)).
  Week 3 is complete: the platform's audit log rotates into segments that
  verify as one chain, signs Ed25519 checkpoints in the signed note format,
  proves records and growth with RFC 6962 proofs, answers queries through a
  sparse time index and prunes only what an exported checkpoint covers.
  New: `authz audit prove -check PROOF -key KEY ... TERM...` also requires
  the proved record to match the query terms, so a claim such as
  `decision=deny agent=report-bot` is checked, not read by eye.
  `examples/audit/auditor.sh` is an auditor's script that holds only the
  public key. It checks a consistency proof from the auditor's last
  checkpoint and an inclusion proof of the claimed record, then keeps the
  newer checkpoint. `examples/audit/demo.sh` (the new "Demo (audit)" CI
  step) runs serve, gateway and mcp rotating one busy signed log, proves
  an agent's denied call to the auditor, refuses a false claim about it,
  and shows verify and query naming a removed middle segment. The README
  audit section and the DESIGN audit section are rewritten around what
  each layer proves and leaves open, with a table of the files beside the
  log and a new "What an auditor can check".
- **Fix: audit query on the records authz mcp writes for a request**
  ([#241](https://github.com/laiwf94/authz/issues/241)). They carry an
  envelope with only the correlation ID, and `actor`, `subject`, `action`
  and `decision` terms matched none of them; a query for an agent's denied
  calls found nothing. Those fields now come from the payload whenever the
  envelope leaves them empty.
- **Audit retention** ([#81](https://github.com/laiwf94/authz/issues/81)).
  `AUTHZ_AUDIT_RETAIN_BYTES` (at least 4096) and `AUTHZ_AUDIT_RETAIN_AGE`
  (at least 1h) remove the oldest rotated-out segments of a signed audit
  log once they are past either limit, in authz serve, gateway and mcp
  alike. Both need `AUTHZ_AUDIT_SIGNING_KEY`. A segment is only removed
  when the last exported checkpoint covers every record in it, and the
  active segment never is. `POST /admin/audit/export` (mcp admin API) and
  `authz audit export -key KEY [-out FILE] FILE` hand out the newest
  checkpoint and record it as `FILE.exported`. What was removed is
  described by `FILE.base`: the record count, the last removed record's
  hash, the Merkle compact range and the checkpoint that allowed it.
  Verify, query and proofs start from it, so tree heads, inclusion proofs
  of the records left and consistency proofs from the exported checkpoint
  are unchanged. `authz audit verify` prints `(records 1 to K removed by
  retention)`. A removal that crashes leaves either nothing changed or
  segments the base already covers, which readers skip and the next open
  deletes. A SIGKILL harness rotates and prunes `authz mcp serve`'s log
  under load and kills it ten rounds over; CI runs it three more times.
- **Audit query** ([#81](https://github.com/laiwf94/authz/issues/81)).
  `authz audit query [-full] [-limit N] [-count] [-read-only] FILE TERM...`
  prints the records of every segment that all terms match, as their JSON
  lines, checking the chain as it reads and failing with `FAIL FILE: reason`
  (exit 1) where it breaks. Terms are `KEY=VALUE` or `KEY!=VALUE` over
  `track`, `event`, `tenant`, `actor`, `subject`, `action`, `decision`,
  `correlation`, an agent's `agent`, `tool` and `rule`, any payload field
  as `data.NAME`, and `since`/`until` (RFC 3339, a date or `-24h`); values
  take comma lists, quotes and a trailing `*`. toolgate's records, which
  have no envelope, are read from their payload (actor the agent, subject
  `tool:NAME`). The first query to read a rotated-out segment writes a sparse
  time index beside it (`FILE.<first record>.idx`, an entry every 64 KiB),
  and later queries bounded in time skip what lies outside their window:
  16 ms instead of 176 ms for the last tenth of 50,000 records. The summary
  on standard error says how many records were skipped unread.
- **Inclusion and consistency proofs over the audit log** ([#81](https://github.com/laiwf94/authz/issues/81)).
  `internal/platform/merkle` makes and checks RFC 6962 inclusion and
  consistency proofs (RFC 9162 verification), checked against the published
  test vectors and the RFC's recursion, in one pass over the leaves with
  O(log n) memory. `GET /admin/audit/proof?record=N` (or `?from=M`, with an
  optional `&size=S`) on the mcp admin API serves a JSON proof against the
  newest signed checkpoint, which it carries; `authz audit prove -record
  N|-from M [-size S] FILE` makes the same from the files, and `authz audit
  prove -check PROOF -key KEY [-checkpoint NOTE] [-old NOTE]` checks one with
  only the public key.
- **A Merkle tree over the audit log** ([#81](https://github.com/laiwf94/authz/issues/81)).
  `internal/platform/merkle` is the RFC 6962 tree (leaf and node hashing
  with the 0x00 and 0x01 prefixes, checked against the published test
  vectors) kept as a compact range of at most 64 hashes. With a signing key
  every record, across all segments, is a leaf, and every checkpoint now
  carries the tree head: the third line is the base64 tree head as in a
  transparency log's checkpoint, followed by `chain <base64 last record
  hash>` and `time ...`. Checkpoints in the four-line form of the previous
  entry no longer open; a log replaces its own on open. The range is saved
  to `FILE.tree` before each checkpoint, so a restart reads only the active
  segment; a missing, damaged or stale one is rebuilt from every segment.
  `authz audit verify -key` also checks that the checkpoint's tree head is
  the root of the records it counts, and a subcommand refuses to open a log
  whose own checkpoint carries a tree head its records do not have.
- **Signed audit checkpoints** ([#81](https://github.com/laiwf94/authz/issues/81)).
  With `AUTHZ_AUDIT_SIGNING_KEY` (or `AUTHZ_AUDIT_SIGNING_KEY_FILE`), an
  Ed25519 key in signed-note form that the new `authz audit keygen -out FILE
  NAME` makes, `authz serve`, `authz gateway` and `authz mcp` sign the audit
  log's state (record count and last record's hash) as a checkpoint in the
  signed note format of the Go checksum database and transparency logs. One
  is written to `FILE.checkpoint` on open, every
  `AUTHZ_AUDIT_CHECKPOINT_INTERVAL` (default 1m, at least 1s) when records
  were added, after each rotation and on shutdown, and covers only records
  already on disk. `GET /admin/audit/checkpoint` on the mcp admin API serves
  the newest one. `authz audit verify -key PUBLIC_KEY [-checkpoint NOTE]
  FILE` checks that the log still holds every record a checkpoint covers,
  unchanged, so records cut from the end are caught with only the public
  key; a subcommand with the key refuses to open a log shorter than its own
  checkpoint. A malformed key or interval stops every subcommand at start
  and is reported by `authz check`. Log lines that carry a note signing key
  now fail the secret scan.
- **Audit rotation in the binary and `authz audit verify`**
  ([#81](https://github.com/laiwf94/authz/issues/81)). `audit_rotate_bytes`
  and `audit_rotate_age` in the serve, gateway and mcp sections, and
  `GRANTD_AUDIT_ROTATE_BYTES`/`_AGE`, `WICKET_AUDIT_ROTATE_BYTES`/`_AGE` and
  `AUTHZ_MCP_AUDIT_ROTATE_BYTES`/`_AGE`, rotate the audit log by size (at
  least 4096 bytes) or age (at least 1m); malformed limits, or limits
  without an audit log, are refused at start and by `authz check`. Segment
  start records carry the limits they were cut under, and a subcommand set
  to other limits than the file's active segment was cut under refuses to
  start; `authz check -config` refuses sections that share a file with
  different limits. The new `authz audit verify [-head HASH] FILE` checks
  every segment as one chain and every record against its schema;
  `authz mcp audit verify` is unchanged.
- **Audit log segments** ([#81](https://github.com/laiwf94/authz/issues/81)).
  `internal/platform/audit` can cut the log into segments by size or age
  (`Options.Rotation`; off unless set). The configured path stays the
  newest segment; older ones sit beside it as `FILE.<first record number>`,
  and each later segment opens with an `audit.segment_started` record that
  continues the chain and names the segment before it. Rotation runs under
  the append lock and fsyncs the old file, the new file and the directory;
  other processes sharing the file follow it into the new segment, and a
  crashed rotation is cleaned up on open. `authz mcp audit verify` checks a
  rotated log across all its segments and names a segment that was removed,
  renamed, reordered or replaced; a log that was never rotated prints as
  before.
- **One audit chain for the platform** ([#78](https://github.com/laiwf94/authz/issues/78)).
  toolgate's hash-chained log is now `internal/platform/audit`, and
  `authz serve` (`GRANTD_AUDIT_LOG`), `authz gateway` (`WICKET_AUDIT_LOG`) and
  `authz mcp` (`TOOLGATE_AUDIT_LOG`) all write it. They may point at the same
  file: appends lock it, read what the other processes wrote and chain after
  it, so one host keeps one chain. Records may carry an envelope (tenant,
  actor, subject, action, decision, correlation ID) and each event type has
  a typed payload schema, which all three enforce before writing and
  `VerifyWith` checks afterwards. Logs written by toolgate keep their bytes
  and head and are continued.
  - serve records schema changes (hash and size, never the text) and
    relationship writes, with the API key's `api_key:` ID as the actor.
  - `GRANTD_AUDIT_CHECKS=true` (section: `audit_checks`) also records every
    answered check as an `authz.check_decided` decision record before
    answering; a check whose record cannot be written gets 503.
  - The gateway records sign-ins, failed and refused sign-ins, logouts,
    admin revocations, forward-auth denials and config loads, and keeps its
    log lines as wicket wrote them.
  - A failed append after a committed write is counted
    (`grantd_audit_failures_total`, `wicket_audit_failures_total`) and turns
    `/healthz` to 503.
- **Correlation IDs across serve, gateway and mcp.** Each request's ID is the
  trace ID of its `traceparent`, or a new one. It is on the request's log
  lines and in its audit records, `authz mcp` sends it upstream as a
  `traceparent` with its own parent ID, and the gateway's allowed
  forward-auth answer returns one when the proxy sent one (docs/proxies.md
  shows the nginx, Traefik and Envoy settings to pass it on).
- **One log handler** (`internal/platform/logging`): JSON lines with the
  correlation ID and tenant from the request, live level changes, and
  redaction of secret values, secret-named keys and struct fields tagged
  `log:"secret"`. With no request values its output is the same as before,
  so no existing log line changed.
- **One rate limiter** (`internal/platform/ratelimit`): GCRA with bounded
  memory, now behind wicket's login limit and toolgate's per-agent and
  per-tool buckets, with their old tests passing against it. `authz serve`
  gains an optional per-API-key limit (`GRANTD_KEY_RATE`,
  `GRANTD_KEY_BURST`): over it a request gets 429 `resource_exhausted` with
  `Retry-After`, counted in `grantd_rate_limited_total`.
- **Secret scan in CI.** Every suite runs again with every log line and
  audit record scanned for keys, tokens and passwords; a finding fails the
  test that wrote it.

- **toolgate is now `authz mcp`** ([#75](https://github.com/laiwf94/authz/issues/75)).
  The toolgate packages live at `internal/agents/*` in the root module, and
  `cmd/toolgate` and `cmd/mcpfake` are the `authz mcp` and `authz mcpfake`
  subcommands. The config and policy files, the `TOOLGATE_*` and `MCPFAKE_*`
  variables, both listeners and their endpoints, the audit record format,
  the tool pins, SIGHUP reload and the exit codes are unchanged. Audit logs
  written by toolgate verify under `authz mcp audit verify` and are
  continued on start.
- Every `TOOLGATE_*` variable may also be spelled `AUTHZ_MCP_*`, and every
  `MCPFAKE_*` one `AUTHZ_MCPFAKE_*`. Setting both spellings of one variable
  to different values stops the command at start with exit 2.
- A binary run as `toolgate` or `mcpfake` is `authz mcp` or
  `authz mcpfake` and names itself the old way in its messages. The toolgate
  image ships `/toolgate` and `/mcpfake` as links to `/authz`, and its
  entrypoint is `/authz mcp`.
- `authz mcp -h` and `authz mcpfake -h` print help and exit 0; a flag before
  the subcommand is a usage error with exit 2.
- A "Moving from the toolgate binary" guide is in
  [toolgate/README.md](toolgate/README.md#moving-from-the-toolgate-binary).
- CI holds the move to the old behaviour: the demo's 23 decisions, recorded
  from toolgate before the move, must come out identical through
  `authz mcp`; every toolgate test, subtest and fuzz seed must still pass
  under the race detector (133 cases); moved test files may change only
  their imports and package clause; `authz mcp serve` is killed with SIGKILL
  under load and must lose no acknowledged audit record; and the README's
  two-container example runs through the image's old entry points.
