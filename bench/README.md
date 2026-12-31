# bench

The benchmark harness for the whole product (#86). This directory grows
over week 5: the load runner first, then seeded datasets, pinned competitor
setups, resource collection, the CI regression gate and the BENCHMARKS.md
report.

| Path | What it is |
| --- | --- |
| `cmd/authzbench` | Open-loop load runner for a mix of operations |
| `cmd/authzcollect` | Memory from a cgroup, cold start from exec to the first 200, image size from the registry manifest |
| `collect` | What `authzcollect` measures, as a package |
| `cmd/authzdata` | Writes the seeded datasets, loads them into authz, SpiceDB or OpenFGA, and cross-checks their answers |
| `products` | The competitors at pinned versions with their production settings, and `verify.sh`, which proves the setups give authz's answers |
| `datasets` | Seeded generators: relationship graphs, the sign-in population, MCP tool catalogs |
| `load` | The open-loop scheduler and its coordinated-omission correction |
| `hdr` | High dynamic range latency histogram (standard library only) |
| `ops` | The operations: checks, bulk checks, lookups, writes, forward-auth, OIDC login, MCP `tools/call` |
| `cmd/authzgate`, `gate` | The regression gate: measures the gated numbers on a base and a head tree and fails on a significant regression, and holds the store on disk at scale to absolute limits |
| `cmd/authzdisk`, `disk` | Loads a dataset into the authorization store on disk, restarts it in a fresh process and measures checks, memory and size on disk (#89); measures write throughput through an authz binary (#92); runs a leader and two followers through load, a promotion and a stale leader returning, and measures catch-up into `replicas.json` (#95) |
| `cmd/authzreport`, `report` | Writes BENCHMARKS.md and its SVG charts from a run's result files, and checks a committed report against them |
| `cmd/authzpublish`, `publish`, `publish.json` | The whole run from one plan: `make bench-publish` |
| `cmd/authzpgo`, `pgo` | Records `cmd/authz/default.pgo`, the profile every authz build is optimised with, from the gateway under the MCP scenario, and measures the build with and without it into `pgo.json`; `compare` measures the MCP path at two commits into `mcp-path.json` (#105) |
| `thresholds.json` | The gated numbers, their noise bands from 20 baseline runs, and absolute limits |
| `image-baseline.json` | Image size baseline for the CI image gate (week 1) |

## Datasets

Every product is loaded with the same data, generated from a size and a
seed (default 1) by `bench/datasets`. Each user, group, folder and document
draws from its own random stream seeded from the dataset seed and its
number, so a dataset is identical on every machine and in every format,
any range of it can be generated on its own, and nothing is held in memory.

```
go build -o authzdata ./bench/cmd/authzdata
./authzdata manifest -size 10m                     # counts and the authzbench flags for them
./authzdata schema > dataset.schema                # -format openfga for the OpenFGA model
./authzdata graph -size 10m -o rels.txt            # type:id#relation@subject per line
./authzdata graph -size 10m -format openfga -o rels.jsonl   # {"user","relation","object"} per line
AUTHZBENCH_API_KEY=... ./authzdata load -size 10m -api http://127.0.0.1:8080 -schema
./authzdata users -size 10m -n 10000 -format credentials -o creds.txt   # authzbench -login-credentials @creds.txt
./authzdata users -size 10m -n 10000 -o users.jsonl                     # for provider imports
./authzdata tools -n 200 -o catalog.json           # a tools/list result
./authzdata tools -n 200 -calls 1000 -o calls.json # authzbench -mcp-tools @calls.json
```

**The graph** is document sharing: users in nested groups, folder trees
with inherited viewers, documents with an owner, editors and bans
(`datasets.Schema`; the OpenFGA model has the same relations and meaning).
For every ten documents there is one user, for every fifty users one group,
for every fifty documents one folder. Each user is a direct member of two
groups drawn Zipf (s 1.1, v 10), so a few groups are large (the first holds
about 6% of the users) and most are small; three groups in four nest in a
lower-numbered group, two levels deep at most. Folders form one tree per
thousand folders with eight subfolders each, four levels deep; each folder
has one viewer: a group, one in ten a user, one in a thousand `user:*`.
Each document has a parent folder, an owner, a user editor and a group
editor; one in fifty bans a user.

| Size | Relationships | Users | Groups | Folders | Documents |
| --- | ---: | ---: | ---: | ---: | ---: |
| `1m` | 999,999 | 23,466 | 469 | 4,693 | 234,660 |
| `10m` | 9,999,998 | 234,660 | 4,693 | 46,932 | 2,346,602 |
| `100m` | 99,999,998 | 2,346,602 | 46,932 | 469,320 | 23,466,026 |

IDs follow authzbench's naming (`doc:d<n>`, `user:u<n>`, `group:g<n>`,
`folder:f<n>`), so the manifest's `authzbench_flags` draw checks from
exactly the objects that exist. A test pins the digest of the 100k seed 1
dataset: a change to the generator that changes the data must change it on
purpose. Another loads a graph into the real API and compares 600 sampled
checks with an oracle that applies the schema's rules by hand to the
generated tuples.

**The sign-in population** is the graph's users: `u<n>` with the email
`u<n>@bench.example`, a password derived from the seed (public by design:
it exists so every provider signs in the same accounts) and the groups the
user is a direct member of in the graph, so group claims and relationships
agree. `authzdata users` writes it as JSON lines or as authzbench
credentials, and `authzdata import -target keycloak` imports it into
Keycloak through its admin API (`bench/products` says how).

**The MCP tool catalog** has `verb_noun` tools with one to six arguments
(strings with lengths, IDs with a pattern, bounded integers, booleans,
enums, string lists), closed object schemas and descriptions of ten to
forty words. Calls pick tools Zipf (s 1.2) and give every required
argument and about half the optional ones; a test checks every call with
the gateway's own schema validator.

Generating is cheap: 100M relationships stream out in 8.8 s at 7.8 MB peak
RSS (about 14M relationships per second on one core), 3.5 GB as tuples.
`authzdata load` wrote the 1m graph into `authz serve` (in memory, same
4 vCPU container) in 4.7 s, 215k relationships per second, in batches of
1,000 with four writes in flight; touches are idempotent, so a load can be
repeated or resumed with `-from`.

## authzbench

```
go build -o authzbench ./bench/cmd/authzbench
AUTHZBENCH_API_KEY=... ./authzbench -api http://127.0.0.1:8080 \
  -mix check=70,bulk_check=10,lookup=10,write=10 \
  -rate 2000 -warmup 5s -duration 30s -workers 64 \
  -resources 1000 -subjects 1000 -out result.json
```

Operations and what each one checks in the answer:

| Name | Request | Counted as a success when |
| --- | --- | --- |
| `check` | `POST /v1/check` of `-permission` on a drawn resource for a drawn subject | 200 with a boolean `allowed` |
| `bulk_check` | `POST /v1/check/bulk` of `-bulk-items` drawn checks (1 to 100) | 200, every item answered in order, no item error |
| `lookup` | `POST /v1/lookup/resources` for a drawn subject, up to `-lookup-limit` | 200 with `resource_ids` |
| `write` | `POST /v1/relationships/write`, one `touch` of `-relation` | 200 with `written_at` |
| `forward_auth` | `GET -forward-url` with `X-Forwarded-Host/Uri/Method/Proto` and a session cookie | status `-forward-expect` (default 200) |
| `oidc_login` | a browser sign-in from `-login-start`: follow redirects, fill the first form with a password field, submit, follow redirects | the answers set `-login-cookie` |
| `mcp_call` | JSON-RPC `tools/call` of a drawn tool from `-mcp-tools` on `-mcp-url` | 200, a result for the request's id, not `isError`; JSON or event stream |

Resources are `-resource-type:-resource-prefix<n>` for n below `-resources`,
subjects `-subject-type:-subject-prefix<n>` for n below `-subjects`, drawn
uniformly or, with `-zipf s` (s above 1), so that low numbers are hot.
Forward-auth sessions come from `-sessions-file` (one `NAME=VALUE` per line),
from `-sessions N` sign-ins run before the load starts, or both. MCP calls
speak the 2026-07-28 revision with no session by default; `-mcp-protocol
2025-06-18` opens a session per worker with `initialize`, for gateways that
do not speak the newer revision. Before the load starts, `mcp_call` lists
the server's tools, as a client does: a tool in `-mcp-tools` that is not
listed stops the run, and in the 2026-07-28 revision every argument a
tool's schema marks with `x-mcp-header` is also sent in its `Mcp-Param-*`
header, as that revision requires. The MCP key goes as `Authorization:
Bearer`, or as it is in the header `-mcp-key-header` names (`apikey` for
Kong's key-auth). Keys come from the environment only
(`AUTHZBENCH_API_KEY`, `AUTHZBENCH_MCP_KEY`), so they never appear in a
process list or in the result file, which records the arguments.

**SpiceDB and OpenFGA.** `-target spicedb` or `-target openfga` sends the
four authorization operations to that product's own API instead, asking
the same questions, so one mix and one keyspace measure all three products
(`bench/products` sets them up):

| Name | SpiceDB (HTTP gateway) | OpenFGA | Counted as a success when |
| --- | --- | --- | --- |
| `check` | `POST /v1/permissions/check` | `POST /stores/{id}/check` | a has or has-not permissionship; a boolean `allowed` |
| `bulk_check` | `POST /v1/permissions/checkbulk` | `POST /stores/{id}/batch-check`, at most 50 items (its default limit) | every item answered (SpiceDB: in order, for the resource asked; OpenFGA: every correlation ID), none with an error |
| `lookup` | `POST /v1/permissions/resources` with `optionalLimit`, a stream of one result a line | `POST /stores/{id}/list-objects` | every result a has-permission answer of `-resource-type`, no error in the stream, at most `-lookup-limit` |
| `write` | `POST /v1/relationships/write`, one `OPERATION_TOUCH` | `POST /stores/{id}/write`, one tuple with `on_duplicate: ignore` | a `writtenAt` token; 200 with an object |

`-consistency` takes `minimize_latency` (SpiceDB `minimizeLatency`, OpenFGA
`MINIMIZE_LATENCY`) or `fully_consistent` (`fullyConsistent`,
`HIGHER_CONSISTENCY`) for them. OpenFGA's requests name the store
`-openfga-store` (default `authz-bench`) and its newest model, found before
the run without writing anything; a store that is missing or whose model
is not the dataset's stops the run. ListObjects takes no limit in the
request, so `compose.yaml` sets the server's to 100 and an answer over
`-lookup-limit` fails rather than being compared with smaller ones. The
keys are `AUTHZBENCH_SPICEDB_KEY` and `AUTHZBENCH_OPENFGA_KEY`, as for
`authzdata`.

```
export AUTHZBENCH_SPICEDB_KEY=bench-spicedb-key-0123456789 AUTHZBENCH_OPENFGA_KEY=bench-openfga-key-0123456789
flags=$(./authzdata manifest -size 1m | jq -r '.authzbench_flags | join(" ")')
./authzbench -target spicedb -api http://127.0.0.1:18443 $flags -mix check=70,bulk_check=10,lookup=10,write=10 -rate 500
./authzbench -target openfga -api http://127.0.0.1:18081 $flags -mix check=70,bulk_check=10,lookup=10,write=10 -rate 500
```

### Method

The load is open loop. Send times are fixed before the run from `-rate`
(evenly spaced, or `-arrival poisson`) and `-seed`, and do not wait for
earlier answers, so a slow server cannot lower the load it is offered. Up
to `-workers` requests are in flight; due requests wait in a backlog of
`-backlog` (default four per worker) and then hold the scheduler.

Latency is measured from the time a request was **due**, not from when a
worker sent it. When the server stalls, every request due during the stall
is charged for its wait, which is the coordinated-omission correction of
wrk2 and HdrHistogram applied by construction. The time from the actual
send is reported as service time; the gap between the two is queueing in
the generator. A run that cannot keep up says so: the largest send lag is
printed, requests not sent within `-drain` of the end are `unsent`, and
requests still running then are cancelled and counted as errors.

Each worker records into its own histograms (three significant digits, 1 ns
to one minute, no allocation per record), merged when the run ends. The
result file holds p50, p90, p99, p99.9, max and mean per operation and for
the whole mix, both for latency and service time, with every histogram's
non-zero buckets, so runs can be merged or re-read by the report later.

The exit status is 0 when nothing was left unsent and failures stayed
within `-max-error-rate` (default 0.1%), 1 otherwise, and 2 for bad flags
or a failed setup.

### A first run

`authz serve` in memory with 1,000 documents shared through 50 groups of 20
users, the client and server on one 4 vCPU container, 2,000 requests per
second for 15 s after a 3 s warmup (the measured figures will come from the
pinned setups and datasets later this week):

```
   operation  requests  errors   per s  p50 ms  p90 ms  p99 ms  p99.9 ms   max ms  service p99 ms
       check     21044       0  1401.3   0.969   3.332   7.864    14.131   21.915           6.156
  bulk_check      3060       0   203.8   1.391   4.301   9.298    16.204   16.979           7.819
      lookup      2910       0   193.8  15.172  34.767  64.127    96.469  100.099          63.996
       write      2986       0   198.8   0.976   3.508   7.905    13.607   16.933           6.648
         all     30000       0  1997.7   1.159   7.377  34.439    63.308  100.099          33.686
offered 2000.0/s, achieved 1997.7/s; 30000 due, 30000 sent, 0 unsent; largest send lag 8.610324ms
```

## authzcollect

What the benchmark publishes beside latency, measured the same way for
every product.

```
go build -o authzcollect ./bench/cmd/authzcollect
./authzcollect memory -container products-authz-1 -interval 100ms -duration 30s -o memory.json
./authzcollect coldstart -url http://127.0.0.1:18080/healthz -runs 20 -o cold.json -- ./authz serve
./authzcollect image -o images.json localhost:5000/authz:bench \
  authzed/spicedb:v1.57.1@sha256:9ea6df2d3cca23ed63aa7205639cf6babaaf1dc9a264ffb1f50c6455658fd6ba
```

**Memory** is read from the product's cgroup, not from one process's RSS,
because a product can be several processes (Keycloak's JVM, Kong's nginx
workers, a shell entrypoint) and the kernel charges all of them to its
container. `-container` asks `docker inspect` for the container's PID and
reads `/proc/<pid>/cgroup` for its cgroup; `-pid` and `-cgroup` skip
steps. Each reading takes `memory.current` (cgroup v2: anonymous memory,
page cache and kernel memory) and `memory.stat`'s `anon`, the part that
cannot be reclaimed; on a host with the memory controller on a v1
hierarchy, `memory.usage_in_bytes` and `total_rss`. The report has every
sample and the min, median, mean, max and last of both. Idle memory is a
run with no load offered after the product has started and loaded its
data; memory under load is a run beside authzbench. A reading that fails,
as when the container exits, fails the run.

**Cold start** is the time from just before exec to the first 200 from
`-url`, polled every `-poll` (1 ms) on a new connection each time, so a
refused connection costs one round trip and a 503 from a product still
starting does not count. Each of `-runs` starts is stopped with SIGTERM
(SIGKILL after `-grace`) and has exited before the next, and nothing may
answer at `-url` before a start, so a product left running never passes
for a fast one. For a container the command is `docker run --rm ...`,
which counts docker's own start too; the binary's own figure is the
command run directly. An https `-url` is checked against the system's CAs, or with
`-cacert` against a CA of the benchmark's own, such as the one authz
gateway's admin port serves a certificate of; a certificate that does not
verify counts as not up yet.

**Image size** is read from the registry manifest, anonymously, with the
bearer token a registry asks for (Docker Hub, ghcr.io). From an index the
`-platform` manifest (linux/amd64) is picked; the size is its config plus
its layers, the compressed bytes a pull downloads. Every manifest fetched
by digest must hash to it, and one fetched by tag to the registry's
`Docker-Content-Digest`. A locally built image is pushed to a local
`registry:2` first (`localhost` is reached over plain HTTP). This is the
compressed figure; `scripts/image-size.go` measures the uncompressed one
from `docker save` for the CI image gate.

On one 4 vCPU container (Intel Xeon, cgroup v1, docker 29.9.3), the binary
from this commit: `authz serve` in memory started in 5.5 ms median over 20
runs (5.2 to 6.9 ms); idle in a container it held 5.1 MB (`docker stats`
said 4.9 MiB), 4.2 MB of it anonymous. Image sizes from the registries,
linux/amd64: SpiceDB v1.57.1 31.4 MB, OpenFGA v1.23.0 28.0 MB,
agentgateway v1.7.0 41.4 MB, Zitadel v4.20.6 54.1 MB. The published
figures, authz's image among them, come from the pinned setups in the
week's end-to-end run.

## The regression gate

`.github/workflows/bench.yml` runs on every pull request and every push to
main. It checks out the commit the change starts from (a pull request's
base, or where main was before a push) next to the change and runs

```
go run ./bench/cmd/authzgate compare -base ../base -head . -o gate.json
```

which fails the job if the change makes any number in `thresholds.json`
significantly worse than the base by more than that number's band.

**What is gated.** Thirty-nine numbers, for each of the three paths:

| Path | Numbers |
| --- | --- |
| check | `BenchmarkInProcessCheck` raw, engine and engine with a token, `BenchmarkCheckDeepFolders/depth=10`, `BenchmarkCheckCached`: ns/op, B/op and allocs/op each |
| forward-auth | `BenchmarkDecide` (1,000 path and claim rules) and `BenchmarkForwardAuth` (the `/auth` handler with a session): ns/op, B/op, allocs/op |
| MCP | `BenchmarkToolCall` (an allowed call end to end, audit records and upstream round trip included), `BenchmarkToolCallDenied`, `BenchmarkToolCallApproval/pending` (a call joining a request that waits for approval, answered -31004), `BenchmarkToolCallApproval/approved` (the whole approval: the call that opens the request, the approval through the admin API and the call that uses the grant) and `BenchmarkToolCallStreaming` (an allowed call whose upstream answers as an event stream of eight progress events and the result): ns/op, B/op, allocs/op |
| check under load | `authz serve` in memory with the 100k dataset, `check=90,bulk_check=10` open loop at 500/s for 8 s after a 2 s warmup, Zipf 1.1: check p50 and p99, bulk check p99, corrected for coordinated omission |

Each Go benchmark runs from its package's test binary, built once per tree
(`go test -c`), for `benchtime` (200 ms) per run. The load run starts the
tree's own `authz serve` on a free port, loads the dataset with `authzdata`
and offers the load with `authzbench`; both tools are built from the head,
so the two trees are measured by the same client. A run that falls behind
or has an error fails the gate rather than being measured.

**Same runner, alternating.** Base and head are measured on one runner,
`compare_rounds` (10) times each, in the order base, head, head, base, and
so on, so slow drift in the machine falls on both sides. Comparing against
numbers stored from another machine would gate the runner, not the change:
GitHub's runners of one label differ in CPU model from job to job.

**Noise bands from 20 baseline runs.** `authzgate baseline` measures one
tree `baseline_runs` (20) times on the runner class and stores every run in
`thresholds.json`. A metric's spread is its robust coefficient of
variation, CV = 1.4826 MAD / median, an estimate of one run's relative
standard deviation that one wild run does not move. The gate compares
medians: the difference between a median of n1 runs and one of n2 runs
varies by about sigma = 1.2533 CV sqrt(1/n1 + 1/n2), and the band is
`band_k` (3) sigma, never less than the metric's `floor` (10% for times,
2% for bytes, 1% for allocations, 10% and 25% for the load run's p50 and
p99). The floors for times are wider than a quiet baseline needs: a
runner's noise comes in bursts, which the median absolute deviation
discounts by design, and in an A/A comparison of two identical trees on
the dev container `BenchmarkDecide` moved 9% (p 0.013) and
`BenchmarkCheckDeepFolders` 14% (p 0.04) on bursts alone. `slack` adds an
absolute amount: allocations move by whole numbers, so theirs is 0.5.

**A regression is significant and beyond the band.** A metric fails when
the head's median is over the base's median times one plus the band, plus
the slack, **and** a one-sided Mann-Whitney U test over the two sides' runs
finds the head larger at `alpha` 0.01. The first keeps a real but
negligible change from failing; the second keeps a run or two on a noisy
neighbour from failing. A metric the head no longer produces fails too (a
gated benchmark is removed by editing `thresholds.json`, not by deleting
it); one the base does not have yet is reported as new. A large
significant improvement is reported as `improved`, a hint to record a new
baseline so the gain is held.

**Absolute limits** hold whatever the base does (the store on disk at
scale has its own, in "On disk at scale" below): `BenchmarkDecide` at most
2,000 ns/op (the median) and no allocation in any run, the roadmap's bar
for a gateway decision (#82). ci.yml's "Benchmark limits" step holds the
same limit as a cheap floor on every job, and the roadmap's two bars for
10,000 tenants on one node (#91): `BenchmarkTenantRouting` at most 1,000
ns/op (the median of five) and `BenchmarkTenantMemory` at most 4,096
bytes of resident memory per idle tenant (`rss-B/tenant`, the median of
three); docs/DESIGN.md, "10,000 tenants on one node", says what they
measure.

**Recording a baseline.** Run the bench workflow by hand with `baseline`
set: it measures main 20 times on `ubuntu-latest` and uploads the new
`thresholds.json` as an artifact (and prints it), to be committed with the
reason. A push to main records one the same way whenever the committed
baseline's runner label is not `github-ubuntu-latest`, so a baseline
measured anywhere else is replaced by the runners' own on the next push,
once its artifact is committed. Locally, `go run ./bench/cmd/authzgate baseline` rewrites
`bench/thresholds.json` from the working tree, and `authzgate check`
measures a tree against the stored runs, which is only meaningful on the
baseline's own runner class: it refuses another CPU model or count unless
given `-any-runner`.

The exit status is 0 when no metric fails, 1 when one does, and 2 when a
tree does not build or a run cannot be made.

**The gate, shown failing.** `bench/gate/demo.sh` copies the tree three
times and slows one copy's check engine on purpose: every node a check
visits spins through `SPIN` (1,000) multiply-adds first, which allocates
nothing. Over the gate's fifteen `check/` numbers at 8 rounds a side, it
requires the unchanged copy against the base to pass (an A/A run), and the
slowed copy to fail with `check/raw`, `check/engine` and
`check/engine/token` ns/op as regressions and no B/op or allocs/op
failing. The bench workflow's `demo` job runs it when the gate, its
thresholds, the check engine or the workflow change. On the dev container
(4 vCPUs) it took a minute:

| SPIN | A/A | check/raw | check/engine | check/engine/token | deep-folders-10 | cached |
| ---: | --- | --- | --- | --- | --- | --- |
| 500 | pass (largest move +4.7%) | +31.4% | +28.6% | +27.5% | +24.4% | +25.0% |
| 1000 (default) | pass (largest move +3.3%) | +40.3% | +40.1% | +28.2% | +49.6% | +41.7% |
| 1500 | pass | +69.3% | +57.9% | +61.8% | +61.4% | +90.3% |

Each slowed number was a regression, at p 0.00047 (0.00097 for cached at
500), and every B/op and allocs/op passed.
On a GitHub `ubuntu-latest` runner (4 vCPUs, Xeon Platinum 8573C) at the
default 1000, the A/A run moved at most 1.8%. The slowed check failed raw
+52.3%, engine +48.6%, engine/token +46.7%, deep-folders-10 +43.7% and
cached +69.8%, each at p 0.00047.

The committed baseline is the bench workflow's 20 runs on
`github-ubuntu-latest` (AMD EPYC 9V45, 4 vCPUs) of 5 December 2026. The
largest robust CV was 9.4% (`serve/bulk_check` p99), and every band is
at its floor.

## On disk at scale

`authzdisk` measures the authorization store on the disk store
(`store.Options.Storage` over `internal/platform/diskstore`) at the
dataset sizes, which is how relationships can outgrow memory (#89).

```
go build -o authzdisk ./bench/cmd/authzdisk
./authzdisk run -dir /data/d10m -size 10m -o result.json     # load, then measure in a child process
./authzdisk load -dir /data/d100m -size 100m                 # load only
./authzdisk measure -dir /data/d100m -checks 20000 -workers 4 -cpuprofile cpu.out
```

**Load** streams the seeded graph into `store.Write` in batches of 1,000
touches (the most a write takes), one revision each, with the log fsynced
in the background (`wal.SyncInterval`) as a bulk import would, then
flushes the memtable and closes the store. While it streams it samples,
from the generated relationships themselves, checks whose answers the
dataset fixes: the owner of every n-th document can edit it (edit has no
exclusion) and every user the first 500 banning documents ban cannot view
them. They go in `authzdisk.json` beside the store with the counts and the
last revision.

**Measure** is a fresh process: `run` starts it as a child, so the memory
it reports is a process that opened the store and served checks, not one
that loaded it. It opens the store with the disk store's defaults (every
commit fsynced) and fails unless the store opens at the load's last
revision and every sampled check gives the dataset's answer. Then it runs
`-warmup` and `-checks` checks of `doc view` through the engine, as `authz
serve`'s handlers do (serve's check cache of 100,000, `minimize_latency`),
on `-workers` goroutines, documents and users drawn Zipf 1.1 as
`authzbench -zipf` does, each check timed on its own into an HDR
histogram. It reports the latency quantiles, checks per second, the time
to open, the bytes on disk, the levels, and `VmRSS` (after the checks) and
`VmHWM` (the whole process) from `/proc/self/status`, with the Go heap.

**Figures** on the dev container (4 vCPUs, Intel Xeon @ 2.30GHz, 15 GB,
go1.27.5), seed 1, 4 workers:

| Dataset | Load | On disk | Open | Checks/s | p50 | p90 | p99 | p99.9 | RSS | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `10m` (50,000 checks) | 28 s, 353k/s | 305 MiB | 0.035 s | 1,050 | 1.4 ms | 11.7 ms | 21.7 ms | 43.9 ms | 118 MiB | 154 MiB |
| `100m` (20,000 checks) | 315 s, 318k/s | 3.1 GiB | 0.33 s | 176 | 11.3 ms | 63.9 ms | 102 ms | 143 ms | 561 MiB | 870 MiB |

At 100m the store holds 154 segments over four levels (3, 12, 122 and 17)
and opens in a third of a second: only the segments' indexes and bloom
filters are read, and data blocks are read with `pread` when a check needs
them, so the page cache, not the process, holds the hot data. The
resident set is mostly the Go heap a check leaves behind, not the store:
the dataset's largest groups have about 6% of the users (140,000 members
at 100m), and a check that reaches one reads its whole member list, so
check latency grows with the graph, not with the store's depth (a CPU
profile at 1m spends 70% of the time in `check.(*state).direct` and the
allocations and garbage collection of those reads). Materialized
membership and compiled plans (weeks 11 and 12) take that cost out; these
figures and the limits below are the starting point they are measured
against. The loading process peaked at 475 MiB (10m) and 838 MiB (100m),
mostly memtables waiting to be flushed.

**The limits.** `bench/thresholds.json` holds disk metrics (source
`disk`): check p50 and p99, `rss`, `peak_rss`, `disk_bytes` and `open` at
10m and at 100m, each an absolute limit about three times the figure
above (2.5 times for the 10m resident set), and `settings.disk` has the
run for each size. A load at that scale is too slow to repeat for every
round of a comparison, so these metrics take no part in baselines or
comparisons; instead

```
go run ./bench/cmd/authzgate limits -size 10m [-work DIR] [-o report.json]
```

builds `authzdisk` from the tree, loads the dataset under `-work` (a
temporary directory by default), measures it once and fails (exit 1) if a
number is over its limit or was not measured (no `/proc`, say). The bench
workflow's `disk` job runs it at 10m on every push and pull request, in
about two minutes; dispatched by hand with `disk_100m`, it runs at 100m
instead (about 3.3 GB on disk, a quarter of an hour).

## Write throughput

`authzdisk writes` measures relationship writes end to end through an
`authz` binary, so two builds can be compared on the same disk (#92):

```
go build -o authzdisk ./bench/cmd/authzdisk
git worktree add /tmp/before 92941a1 && (cd /tmp/before && go build -o /tmp/authz-before ./cmd/authz)
go build -o /tmp/authz-after ./cmd/authz
for b in before after; do
  ./authzdisk writes -dir /data/writes -authz /tmp/authz-$b -label $b -o $b.json
done
```

For each storage (`-storage log,disk`) and each number of writers
(`-writers 1,4,16,64,256`) it starts `authz serve` over a new directory
under `-dir`, writes the dataset schema, and runs that many clients in a
closed loop for `-warmup` (2 s, not timed) and then `-duration` (10 s).
Each client sends `POST /v1/relationships/write` with one `touch` of a
relationship no other client writes, and waits for the answer before it
sends the next. The server fsyncs every commit, which is its default, so
one writer pays at least one fsync per write. More writers gain only as
far as the server lets concurrent writes share fsyncs. Writes per second
count the writes that began and ended inside the timed window.

Each step also checks durability. The head must have moved by exactly the
writes acknowledged, warmup included. Then `authz serve` is stopped with
SIGTERM, which must exit 0, and a restarted server must open at the same
head. Any failed write fails the run. The step's directory is removed
afterwards.

**Figures**, before group commit (92941a1) and after (#92), alternated
twice on the dev container, with the client and server on the same 4 vCPUs
(Intel Xeon @ 2.30GHz, go1.27.5, the same virtual disk, where one fsync
takes about 0.3 ms). Each figure is the mean of the two runs:

| storage | writers | writes/s before | writes/s after | p50 ms before → after | p99 ms before → after |
| --- | ---: | ---: | ---: | --- | --- |
| log | 1 | 2,524 | 2,590 | 0.40 → 0.37 | 0.7 → 0.7 |
| log | 4 | 4,984 | 5,564 | 0.77 → 0.68 | 2.0 → 1.7 |
| log | 16 | 6,445 | 7,832 | 2.42 → 1.96 | 4.8 → 4.6 |
| log | 64 | 6,342 | 8,332 | 9.98 → 4.24 | 16.1 → 63.1 |
| log | 256 | 6,487 | 7,627 | 39.5 → 11.9 | 59.9 → 148 |
| disk | 1 | 2,650 | 2,666 | 0.36 → 0.36 | 0.7 → 0.8 |
| disk | 4 | 5,144 | 7,278 | 0.75 → 0.50 | 1.9 → 1.5 |
| disk | 16 | 6,121 | 15,097 | 2.53 → 0.89 | 5.5 → 5.1 |
| disk | 64 | 6,297 | 17,873 | 9.92 → 3.07 | 17.1 → 12.3 |
| disk | 256 | 5,856 | 20,887 | 43.5 → 11.2 | 60.2 → 30.3 |

Before, throughput stops growing at about 6,400 writes per second from 16
writers on, the rate at which one fsync follows another. On the disk
store, after, 256 writers reach 3.6 times that, at a quarter of the median
latency. One writer gains nothing, as expected: it has nobody to share an
fsync with.

On the log store, the steps from 64 writers on cross 100,000 revisions
during the window (heads of about 108,000 to 122,000 after). That is
`GRANTD_RETENTION`'s default. Past it, the log store's history collection
walks the whole index under the write lock every 128 revisions. That bug
predates group commit and is
[#288](https://github.com/laiwf94/authz/issues/288). The before binary
does not reach the window in 10 s (heads below 81,000). Given 20 s to get
there, it drops from 6,440 to 5,009 writes per second with a p99 of 61 ms.
The after binary, timed for 5 s at 64 writers and ending at revision
85,653, inside the window, does 14,368 writes per second at p50 4.2 ms and
p99 10.5 ms. The log store's p99 and throughput at 64 and 256 writers
should be read again once #288 is fixed.

## The report

`authzreport` writes BENCHMARKS.md and its charts from the result files
of one run, and nothing else: every number in the report is read from a
file authzbench or authzcollect wrote, so the report cannot say more than
was measured.

```
go run ./bench/cmd/authzreport -run bench/results/run.json -o BENCHMARKS.md -charts bench/results/charts
go run ./bench/cmd/authzreport -run bench/results/run.json -check   # fails if BENCHMARKS.md or a chart is stale
```

**The manifest**, `run.json`, describes the run and names its files
(paths relative to the manifest):

| Field | What it holds |
| --- | --- |
| `title`, `date`, `commit` | What was compared, the day, and the authz commit measured |
| `hardware` | `machine`, `cpu`, `vcpus`, `memory`, `os`, `kernel`, `cgroup`, `docker`, `go` |
| `limits` | The `cpus` and `memory` each product's containers got (compose.yaml's `BENCH_CPUS`, `BENCH_MEMORY`) |
| `dataset` | The `authzdata` `size` and `seed`, and its `relationships` and `users` |
| `setup` | The commands that brought the products up and loaded the dataset, printed in the method section |
| `images` | `authzcollect image` output for every product's image |
| `scenarios` | One per path compared: `key` (names its charts), `title`, `about`, the headline `op`, the throughput SLO `slo_p99_ms`, an optional `baseline` product for added latency, and `products` |
| `scenarios[].products[]` | `name`, `version`, `image` (a reference in the images file), `cpus` (if not the limit), `load` (authzbench at the rate every product got), `sweep` (authzbench at rising rates), `memory_idle`, `memory_load`, `cold_start` |
| `targets` | Roadmap goals: `name`, `scenario`, `product`, a `metric` (`p50`, `p99`, `added_p50`, `added_p99`, `throughput_per_vcpu`, `memory_idle`, `memory_load`, `cold_start`, `image`) and a `max` (ms or MB) or `min` (requests/s per vCPU) |

**What it publishes.** For each scenario, a table of every product's
p50 and p99 of the headline operation, added p50 and p99 over the
baseline, throughput per vCPU, idle memory, memory under load, cold start
and image size, and a table of every operation with its service time.
Throughput per vCPU is the highest achieved rate among the product's
sweep runs that passed with the headline p99 within the SLO, divided by
its CPUs; a sweep with no such run says so. Idle memory is the median of
`memory.current`, memory under load the largest reading. A load run that
did not pass is a product that did not keep up with the scenario's rate
(requests left unsent, or more errors than authzbench allows): its p50,
p99 and added latencies read "did not keep up", a sentence under the
table gives the rate it achieved, its unsent requests and its errors, its
latency bars are marked and it has no percentile line, since the requests
it never sent are not in its histograms. Its memory, cold start and image
are published as for any product, and the every-operation table gives the
requests it did send. A load run in which not one request of the headline
operation succeeded is refused instead, as a broken setup rather than a
slow product. Targets are checked and marked met or not met; a latency
target on a product that did not keep up is not met.

**The charts** are SVG written with the standard library: p50 and p99
bars, latency by percentile drawn from the histograms in the result
files (log scale to 99.99%, as far as the run's count supports), throughput
per vCPU, memory, cold start and image size. They carry no script and no
external reference, and a style sheet with a dark variant keeps them
legible on a light or a dark page.

**The method section** is written from the files too: the hardware and
limits, every product's version and image digest, how each kind of number
is measured, the setup commands, and the exact authzbench and authzcollect
command lines each result file records (keys come from the environment
and never appear). The output depends on the files alone, byte for byte,
so `-check` holds a committed BENCHMARKS.md to its results.
`bench/report/testdata` has a complete example run and the report it
gives.

## Publishing a run

```
make bench-publish                                   # the plan in publish.json, as published
make bench-publish BENCH_FLAGS='-size 100k -duration 10s -sweep-duration 5s -cold-runs 3'   # a trial
make bench-check                                     # BENCHMARKS.md is what bench/results gives
```

`make bench-publish` runs `authzpublish` with `publish.json`, the plan of
the published run, and is the one command for the quarterly re-runs. It
needs docker with compose, jq, curl and go, and ports 5000, 13000, 14180,
14181, 14182, 18000, 18080, 18081, 18180, 18280, 18380, 18443, 19000 and
19100 on 127.0.0.1. In order, it:

1. builds `authzbench` and `authzcollect` from the checkout;
2. runs the plan's setup: a local registry, then `products/verify.sh`
   (authz, SpiceDB and OpenFGA up on fresh volumes with the dataset loaded
   into each and their answers cross-checked), `products/verify-mcp.sh`
   (the MCP fake and the three gateways up and checked) and
   `products/verify-identity.sh` (Keycloak, oauth2-proxy, authz gateway
   and Zitadel up with the sign-in population imported, and sign-ins and
   forward-auth proved on each), all with `KEEP=1` so the proved setups
   stay up to be measured; reads the URL of a sign-in straight at Zitadel,
   which names the client ID Zitadel assigned, from the state
   verify-identity.sh keeps; and pushes `authz:bench` and the optimized
   Keycloak image to the local registry so their sizes are read from a
   manifest like every other image's;
3. measures each scenario's products one at a time, every product at the
   same rate and with the same authzbench flags: idle memory, a load run
   at the scenario's `rate` with memory sampled from the product's
   container beside it, a sweep at the rising `sweep` rates that stops at
   the first run that fails or misses `slo_p99_ms` (none for a product
   whose load run did not keep up, which is published as such rather than
   stopping the run), and cold starts
   (stop the service, then `authzcollect coldstart` of `docker compose up`
   in the foreground until the health URL answers, `cold_runs` times, then
   bring it back up). The scenarios are checks (authz, SpiceDB, OpenFGA),
   forward-auth decisions (authz gateway, oauth2-proxy), OIDC sign-ins
   (authz gateway and oauth2-proxy through Keycloak, Keycloak and Zitadel
   on their own) and MCP tool calls (agentgateway, Kong and authz against
   the upstream alone);
4. measures every image from its registry;
5. writes `bench/results/run.json` with the machine (CPU, vCPUs, memory,
   OS, kernel, cgroup version, docker and go, read from `/proc`,
   `/etc/os-release` and the tools; `-machine` or `BENCH_MACHINE` names the
   runner), the commit (`-dirty` when the tree has changes), the dataset
   and the setup commands, then renders BENCHMARKS.md and the charts from
   it, as `authzreport` does;
6. tears the products down (not with `-keep`), whether the run succeeded
   or not.

A run first removes the previous `bench/results` and charts, so nothing
stale is published beside it. Every measurement is a separate authzbench
or authzcollect process, so each result file records the exact command
that made it and the report's method section prints it. The plan names
everything a run measures: scenarios, products, their flags and keys,
containers and cold start commands, images and the roadmap targets;
variables `${SIZE}`, `${SEED}`, `${COMMIT}`, `${BENCH_CPUS}`,
`${BENCH_MEMORY}` and `${CA}` are filled in, `${KEYSPACE}` stands for the
dataset's authzbench keyspace flags, and an unknown variable is an error
rather than an empty string. A setup step with `capture` keeps its
command's trimmed output (which must not be empty) in a variable of that
name for the steps and scenarios after it, and the method section shows
it as `NAME=$(command)`. `ca` names the PEM file of the CA Keycloak and
authz gateway serve certificates of (`products/tls/ca.pem`, made by
verify-identity.sh): every wait for an https URL checks it against the CA,
read at that wait, so the http waits before verify-identity.sh has made it
(the registry's, from a clean clone) do not need it; every cold
start passes it to `authzcollect coldstart -cacert`, and the scenarios
give it to authzbench as `-cacert ${CA}`. A cold start's `timeout`
bounds one start (30 s if not set), two minutes for Keycloak and
Zitadel. A test checks that every image in the plan is the one
`products/compose.yaml` runs (a locally built one pushed by a setup step)
and every container a compose service, and another runs the whole plan
with commands faked, so a variable it names but never sets fails the
build.

`-size`, `-only`, `-warmup`, `-duration`, `-sweep-duration`, `-idle` and
`-cold-runs` change a run for a trial; the published numbers come from
the plan's own settings. The exit status is 0 when the report was
written, 1 when a step failed and 2 for bad flags or a bad plan.

**Memory and cold start compare containers.** Memory is the product's
server container: SpiceDB's and OpenFGA's PostgreSQL are not counted,
while authz holds its store in its own process, so the comparison is in
the competitors' favour. A cold start is `docker compose up` of an
existing, stopped container to its first 200, so it includes docker's own
start and, for authz, replaying its write-ahead log with the dataset in
it; it is the same for every product.

## The profile-guided build

```
go run ./bench/cmd/authzpgo run       # record cmd/authz/default.pgo, then measure both builds into bench/pgo.json
go run ./bench/cmd/authzpgo measure   # measure again with the committed profile
make bench-report                     # BENCHMARKS.md's "Profile-guided build" section from bench/pgo.json
```

`go build ./cmd/authz` uses `cmd/authz/default.pgo` for profile-guided
optimisation by default (`-pgo=auto`), and so do the Dockerfile and the
release builds, which build that package. `authzpgo` makes and checks that
profile. It needs Linux, `taskset` and four CPUs; `-gateway-cpus=
-load-cpus=` runs unpinned where there are fewer.

**Recording** (`run`) builds the tree with `-pgo=off` and starts
`authz mcpfake` and `authz mcp` in front of it with the published MCP
scenario's configuration (`products/mcp/authz-mcp.json`, its upstream
pointed at the local fake, `products/mcp/authz-mcp-policy.json`, and a
signed audit log) and `AUTHZ_CPU_PROFILE` set, which makes the binary
profile itself from start to a clean stop. authzbench offers it the
scenario's calls, `fake.echo` and `fake.translate` in the 2026-07-28
revision with the benchmark's agent key, at `-record-rate` (500 a second,
what the gateway sustained per two vCPUs in the published sweep) for
`-record-duration` (a minute) after the warmup; then SIGTERM, and the
profile becomes `-profile`. A recording that falls behind is refused, and
so is a profile without samples.

**Measuring** builds the tree twice, with `-pgo=off` and with the profile,
and runs `-rounds` rounds (5), the two builds alternating which goes first
so drift on the machine falls on both. In a round a build gets a fresh
stack and:

- a fixed-rate run at `-rate` (200 a second, the published scenario's)
  for `-duration` after a separate warmup run, giving p50 and p99
  (corrected for coordinated omission, as everywhere here) and the
  gateway's user and system CPU time per call, read from
  `/proc/<pid>/stat` around the run;
- a throughput search: from `-search-start` the rate doubles until a run
  fails or misses `-slo` (10 ms p99), then the gap is halved until it is
  within `-resolution` (5%) of the highest rate that kept it. Each run is
  `-search-warmup` then `-search-duration`.

The gateway runs on `-gateway-cpus` (0 and 1) and the fake and authzbench
on `-load-cpus` (2 and 3), so the client never takes CPU from what it
measures. The fake is always the `-pgo=off` build's, so both gateways call
the same upstream. Before the rounds the same search runs straight at the
fake: the rate the load side sustains on its own is the ceiling of what a
gateway can be measured at, and the report says when a build comes within
10% of it.

`pgo.json` keeps every round, the profile's digest, size, sample count
and how it was recorded, both binaries' sizes, the machine and the
commit; `measure` refuses a profile whose digest is not the one
recorded. It lives beside `thresholds.json` rather than in `results/`,
which a published run empties first: `publish.json` names it, so every
run's `run.json` carries it and BENCHMARKS.md reports the medians, the
change and every round.

## The MCP path, before and after

```
go run ./bench/cmd/authzpgo compare -before=329021d7e0c7   # the gateway at that commit against the tree, into bench/mcp-path.json
make bench-report                                          # BENCHMARKS.md's "MCP path, before and after" section
```

`compare` answers what a piece of work on the gateway bought, end to end.
It checks `-before` out into a git worktree in its scratch directory, builds
`./cmd/authz` there and in the tree, each with its own plain `go build` (so
each with its own `default.pgo`, if it has one), and measures both in
`-rounds` rounds (5), alternating which goes first, with the same settings
and method as the profile-guided measurement above: the gateway pinned to
`-gateway-cpus`, a fixed-rate run giving p50, p99 and CPU per call, then the
throughput search. Two things are added:

- Each round starts with the fake alone at the same rate, and the latency a
  gateway adds is its p50 or p99 minus the fake's in the same round, so drift
  on the machine between rounds is not counted as the gateway's.
- After the fixed-rate run, the gateway's peak resident memory (`VmHWM` from
  `/proc/<pid>/status`) is read, before the search pushes it further.

Both gateways get the tree's scenario configuration and policy, and the fake
and the load generator are the tree's, so the gateway is the only thing that
differs. `-target-added-p99` (1 ms, the roadmap's) is the goal the report
checks the added p99 against. `mcp-path.json` keeps every round; its `notes`
are written by hand, say what the figures show and what is left, and survive
a new measurement. `publish.json` names it like `pgo.json`, so every run's
`run.json` carries it.
