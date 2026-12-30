# Benchmarks

<!-- Written by `go run ./bench/cmd/authzreport` from bench/results/run.json. Change the results, not this file. -->

authz against SpiceDB and OpenFGA, and authz mcp in front of an MCP upstream. Measured on 2026-12-01 at commit `0123abc` on GitHub ubuntu-latest, 4 vCPUs (AMD EPYC 7763), each product limited to 2 vCPUs and 2 GB of memory. Every product was loaded with the same seeded dataset: `authzdata -size 1m` seed 1, 999,999 relationships, 23,466 users.

Latencies are corrected for coordinated omission: each request is timed from when it was due, not from when it was sent. [Method](#method) says how every number was measured and gives the commands to measure it again.

## Targets

The roadmap's goals for authz, checked against this run.

| Target | Measured | Limit | |
| --- | ---: | ---: | --- |
| check p99 | 2.36 ms | at most 5 ms | met |
| check p50 | 1.00 ms | at most 1 ms | **not met** |
| MCP added p99 | 1.62 ms | at most 1 ms | **not met** |
| MCP added p50 | 0.690 ms | at most 1 ms | met |
| check throughput | 500 requests/s per vCPU | at least 400 requests/s per vCPU | met |
| idle memory | 9.40 MB | at most 30 MB | met |
| memory under load | 32.2 MB | at most 30 MB | **not met** |
| cold start | 5.50 ms | at most 100 ms | met |
| image | 5.68 MB | at most 25 MB | met |

## Permission checks

Checks and bulk checks | over the document-sharing graph.

Each product was offered 500 requests per second of `check=90,bulk_check=10` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `check`.

| Product | Version | p50 | p99 | throughput per vCPU | memory idle | memory under load | cold start | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz | 0123abc | 1.00 ms | 2.36 ms | 500/s | 9.40 MB | 32.2 MB | 5.50 ms | 5.68 MB |
| SpiceDB | v1.57.1 | 2.51 ms | 5.90 ms | none within the SLO | 61.0 MB |  | 410 ms | 31.4 MB |
| OpenFGA | v1.23.0 | 3.77 ms | 8.86 ms |  |  |  |  | 28.0 MB |

Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `check` p99 within 10 ms, divided by its vCPUs.

![Permission checks latency, p50 and p99](charts/check-latency.svg)

![Permission checks latency by percentile](charts/check-percentiles.svg)

![Permission checks throughput per vCPU](charts/check-throughput.svg)

![Permission checks memory](charts/check-memory.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz | check | 13,500 | 0 | 450 | 1.00 | 1.17 | 2.36 | 5.60 | 8.00 | 2.13 |
| authz | bulk_check | 1,500 | 0 | 50.0 | 3.01 | 3.52 | 7.08 | 14.4 | 21.6 | 6.37 |
| authz | all | 15,000 | 0 | 500 | 1.03 | 2.41 | 3.54 | 7.08 | 21.6 | 2.36 |
| SpiceDB | check | 13,500 | 0 | 450 | 2.51 | 2.93 | 5.90 | 14.0 | 20.0 | 5.31 |
| SpiceDB | bulk_check | 1,500 | 0 | 50.0 | 7.53 | 8.79 | 17.7 | 36.0 | 54.0 | 15.9 |
| SpiceDB | all | 15,000 | 0 | 500 | 2.57 | 6.03 | 8.86 | 17.7 | 54.0 | 5.90 |
| OpenFGA | check | 13,500 | 0 | 450 | 3.77 | 4.40 | 8.86 | 21.0 | 30.0 | 7.97 |
| OpenFGA | bulk_check | 1,500 | 0 | 50.0 | 11.3 | 13.2 | 26.6 | 54.0 | 81.0 | 23.9 |
| OpenFGA | all | 15,000 | 0 | 500 | 3.86 | 9.05 | 13.3 | 26.6 | 81.0 | 8.85 |

</details>

## MCP tool calls

Each product was offered 200 requests per second of `mcp_call=1` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `mcp_call`.

| Product | Version | p50 | p99 | added p50 over upstream alone | added p99 | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| upstream alone | 0123abc | 1.19 ms | 2.80 ms |  |  |  |
| authz | 0123abc | 1.88 ms | 4.43 ms | 0.690 ms | 1.62 ms | 5.68 MB |

![MCP tool calls latency, p50 and p99](charts/mcp-latency.svg)

![MCP tool calls latency by percentile](charts/mcp-percentiles.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | mcp_call | 6,000 | 0 | 200 | 1.19 | 1.39 | 2.80 | 5.70 | 9.50 | 2.52 |
| upstream alone | all | 6,000 | 0 | 200 | 1.19 | 1.39 | 2.80 | 5.70 | 9.50 | 2.80 |
| authz | mcp_call | 6,000 | 0 | 200 | 1.88 | 2.20 | 4.43 | 9.00 | 15.0 | 3.98 |
| authz | all | 6,000 | 0 | 200 | 1.88 | 2.20 | 4.43 | 9.00 | 15.0 | 4.42 |

</details>

## MCP path, before and after

authz mcp before (commit `329021d7e0c7`) against after (commit `347bed540c2b`), each built with `go build ./cmd/authz` from its own tree and measured on local, 4 vCPUs (AMD EPYC 7763), built with go1.27.5, on 2026-12-30. The scenario is the published MCP one. Both serve the same configuration in front of the same MCP fake. The gateway is pinned to 2 vCPUs, the fake and the load generator to the others.

Latency, CPU per call and peak memory come from 200 calls per second for 30s after a 5s warmup; the added latency is the gateway's minus the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 3 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 6000/s in the same search: no build can be measured above that.

| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | | | 0.850 ms | 1.50 ms | | | | | |
| before | `329021d7e0c7` | 27.0 MB | 2.00 ms | 3.60 ms | 1.20 ms | 2.10 ms | 800 µs | 1000/s | 24.0 MB |
| after | `347bed540c2b` | 27.5 MB | 1.60 ms | 2.90 ms | 0.750 ms | 1.30 ms | 610 µs | 1500/s | 22.0 MB |
| change | | +2.0% | -20.0% | -19.4% | -37.5% | -38.1% | -23.8% | +50.0% | -8.3% |

The roadmap's target, MCP added p99 under 1 ms: 2.10 ms before (not met), 1.30 ms after (**not met**).

The rest of the added p99 is the audit log's fsync.

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | upstream alone | 0.800 | 1.40 | | | | |
| 1 | before | 2.00 | 3.40 | 2.00 | 800 | 2000 | 24.0 MB |
| 1 | after | 1.50 | 2.30 | 0.900 | 600 | 3000 | 22.0 MB |
| 2 | upstream alone | 0.900 | 1.60 | | | | |
| 2 | before | 2.10 | 3.70 | 2.10 | 820 | 1900 | 25.0 MB |
| 2 | after | 1.70 | 2.90 | 1.30 | 640 | 2800 | 22.5 MB |
| 3 | upstream alone | 0.850 | 1.50 | | | | |
| 3 | before | 1.95 | 3.60 | 2.10 | 790 | 2100 | 23.0 MB |
| 3 | after | 1.60 | 3.80 | 2.30 | 610 | 3200 | 21.0 MB |

</details>

The builds were measured with:

```
go run ./bench/cmd/authzpgo compare -before=329021d7e0c7
```

## Profile-guided build

authz is built with profile-guided optimisation: `go build ./cmd/authz` picks up `cmd/authz/default.pgo`, a CPU profile of `authz mcp` recorded at 500 calls per second for 1m0s (2,345 samples, at commit `4567def`), and the compiler inlines and lays out the hot paths it shows. Here the same tree, at commit `4567def`, is built with and without it and measured on local, 4 vCPUs (AMD EPYC 7763), built with go1.27.4, on 2026-12-02. The scenario is the published MCP one. The gateway is pinned to 2 vCPUs, the MCP fake and the load generator to the others.

Latency and CPU per call come from 200 calls per second for 30s after a 5s warmup; sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 3 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 6000/s in the same search: no build can be measured above that.

| Build | binary | p50 | p99 | CPU per call | sustained per vCPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| without the profile (`-pgo=off`) | 12.0 MB | 2.00 ms | 5.00 ms | 400 µs | 1000/s |
| with the profile (`-pgo=cmd/authz/default.pgo`) | 12.5 MB | 1.80 ms | 4.50 ms | 360 µs | 1150/s |
| change | +4.0% | -10.0% | -10.0% | -10.0% | +15.0% |

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | CPU per call µs | sustained /s |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | without the profile | 2.00 | 5.00 | 400 | 2000 |
| 1 | with the profile | 1.80 | 4.50 | 360 | 2300 |
| 2 | without the profile | 2.10 | 5.50 | 410 | 2100 |
| 2 | with the profile | 2.20 | 5.60 | 420 | 2000 |
| 3 | without the profile | 1.90 | 4.80 | 390 | 1900 |
| 3 | with the profile | 1.70 | 4.40 | 350 | 2400 |

</details>

The profile was recorded and the builds measured with:

```
go run ./bench/cmd/authzpgo run -rounds=3
```

## Footprint

Cold start is the median time from exec to the first 200; image size is what a pull downloads for linux/amd64.

![Cold start](charts/coldstart.svg)

![Image size](charts/images.svg)

## Method

### Hardware

| | |
| --- | --- |
| Machine | GitHub ubuntu-latest |
| CPU | AMD EPYC 7763 |
| vCPUs | 4 |
| Memory | 16 GB |
| OS | Ubuntu 24.04 |
| Kernel | 6.8 |
| cgroup | v2 |
| Docker | 29.9.3 |
| Go | go1.27.4 |
| Per product | 2 vCPUs, 2 GB |

### Versions

| Product | Version | Image |
| --- | --- | --- |
| authz | 0123abc | `localhost:5000/authz:bench` (linux/amd64 manifest `sha256:aa11`) |
| SpiceDB | v1.57.1 | `authzed/spicedb:v1.57.1@sha256:9ea6` (linux/amd64 manifest `sha256:bb22`) |
| OpenFGA | v1.23.0 | `openfga/openfga:v1.23.0` (linux/amd64 manifest `sha256:cc33`) |
| upstream alone | 0123abc |  |

### How the numbers are measured

**Load** comes from `authzbench`, an open-loop generator. Send times
are fixed before a run from the rate and a seed and do not wait for earlier
answers, so a slow product cannot lower the load it is offered. Latency is
measured from the time a request was due, not from when it was sent: when a
product stalls, every request due during the stall is charged for its wait,
which is the coordinated-omission correction of wrk2 and HdrHistogram.
Service time, from the actual send, is in the table of every operation; the
gap between the two is queueing. Each answer's content is checked, not just
its status. A run that leaves a request unsent or has more errors than
authzbench allows (0.1% by default) does not pass, and a load run that did
not pass is refused by this report.

Latencies are kept in HDR histograms at three significant digits, 1 ns to
one minute, and the result files keep every non-zero bucket, so the
percentile charts are drawn from the histograms themselves.

**Throughput per vCPU** comes from a sweep of runs at rising rates: the
highest rate that passed with the scenario's p99 within its SLO, divided by
the vCPUs the product was given. A product that falls behind is not
credited with the rate it was offered.

**Added latency** is a product's percentile minus the same percentile of
the scenario's baseline, such as the upstream alone: a difference of
percentiles, which is what a caller sees added at that rank.

**Memory** is read from the product's cgroup with `authzcollect memory`,
so every process of a product counts: `memory.current` on cgroup v2,
`memory.usage_in_bytes` on v1. Idle memory is the median of a run with
no load after the product started and loaded the dataset; memory under load
is the largest reading during the load run.

**Cold start** is `authzcollect coldstart`: the time from just before
exec to the first 200, polled every millisecond on a new connection, each
start stopped and gone before the next. For a container the command is
`docker run`, so docker's own start is counted too.

**Image size** is `authzcollect image`: the config and layer sizes in the
registry manifest for linux/amd64, what a pull downloads. Manifests are
checked against their digests.

### Commands

From a clean clone at `0123abc`, the products were set up and loaded with:

```
docker compose -f bench/products/compose.yaml --profile authz --profile spicedb --profile openfga up -d
./authzdata load -size 1m -api http://127.0.0.1:18080 -schema
```

**Permission checks.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# authz
authzbench -api http://127.0.0.1:18080 -mix check=90,bulk_check=10 -rate 500 -duration 30s -warmup 5s -workers 64 -label 'run one'
authzbench -api http://127.0.0.1:18080 -mix check=90,bulk_check=10 -rate 1000 -duration 30s -warmup 5s -workers 64 -label 'run one'
authzbench -api http://127.0.0.1:18080 -mix check=90,bulk_check=10 -rate 2000 -duration 30s -warmup 5s -workers 64 -label 'run one'
authzcollect coldstart -url http://127.0.0.1:18080/healthz -runs 3 -- ./authz serve
authzcollect memory -cgroup /sys/fs/cgroup/docker/a1 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/docker/a1 -interval 100ms -duration 10s
# SpiceDB
authzbench -target spicedb -api http://127.0.0.1:18443 -mix check=90,bulk_check=10 -rate 500 -duration 30s -warmup 5s -workers 64 -label 'run one'
authzbench -target spicedb -api http://127.0.0.1:18443 -mix check=90,bulk_check=10 -rate 1000 -duration 30s -warmup 5s -workers 64 -label 'run one'
authzcollect coldstart -url http://127.0.0.1:18443/healthz -runs 1 -- docker run --rm -p 18443:8443 authzed/spicedb:v1.57.1 serve --grpc-preshared-key 'it'\''s a key'
authzcollect memory -cgroup /sys/fs/cgroup/docker/s1 -interval 100ms -duration 10s
# OpenFGA
authzbench -target openfga -api http://127.0.0.1:18081 -mix check=90,bulk_check=10 -rate 500 -duration 30s -warmup 5s -workers 64 -label 'run one'
```

**MCP tool calls.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# upstream alone
authzbench -mix mcp_call=1 -mcp-url http://127.0.0.1:18090/mcp -rate 200 -duration 30s -warmup 5s
# authz
authzbench -mix mcp_call=1 -mcp-url http://127.0.0.1:18091/mcp -rate 200 -duration 30s -warmup 5s
```

This file and its charts are written from the results by

```
go run ./bench/cmd/authzreport -run bench/results/run.json
```

and `-check` fails if they differ from what the results give.
