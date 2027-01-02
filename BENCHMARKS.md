# Benchmarks

<!-- Written by `go run ./bench/cmd/authzreport` from bench/results/run.json. Change the results, not this file. -->

authz against SpiceDB and OpenFGA on checks, authz gateway against oauth2-proxy, Keycloak and Zitadel on forward-auth and sign-in, and authz mcp against agentgateway and Kong on MCP tool calls. Measured on 2026-12-05 at commit `8ca7b53ac779` on local, 4 vCPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), each product limited to 2 vCPUs and 4 GB of memory. Every product was loaded with the same seeded dataset: `authzdata -size 1m` seed 1, 999,999 relationships, 23,466 users.

Latencies are corrected for coordinated omission: each request is timed from when it was due, not from when it was sent. [Method](#method) says how every number was measured and gives the commands to measure it again.

## Targets

The roadmap's goals for authz, checked against this run.

| Target | Measured | Limit | |
| --- | ---: | ---: | --- |
| check p99 under 5 ms | 1045 ms | at most 5 ms | **not met** |
| forward-auth p99 under 1 ms | 2.40 ms | at most 1 ms | **not met** |
| MCP added p99 under 1 ms | 2.92 ms | at most 1 ms | **not met** |
| idle memory under 30 MB | 823 MB | at most 30 MB | **not met** |
| cold start under 100 ms | 13259 ms | at most 100 ms | **not met** |
| image under 25 MB | 6.99 MB | at most 25 MB | met |

## Permission checks

Nine checks to one bulk check of ten over the document-sharing graph, keys drawn Zipf 1.1 so a few documents and users are hot, each product asked through its own API at minimize-latency consistency. The memory figures are the server's container: SpiceDB's and OpenFGA's PostgreSQL is not counted, while authz holds its store in its own process.

Each product was offered 500 requests per second of `check=90,bulk_check=10` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `check`.

| Product | Version | p50 | p99 | throughput per vCPU | memory idle | memory under load | cold start | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz | 8ca7b53ac779 | 4.54 ms | 1045 ms | none within the SLO | 823 MB | 1661 MB | 13259 ms | 6.99 MB |
| SpiceDB | v1.57.1 | did not keep up | did not keep up | none within the SLO | 83.8 MB | 212 MB | 1452 ms | 31.4 MB |
| OpenFGA | v1.23.0 | did not keep up | did not keep up | none within the SLO | 42.7 MB | 160 MB | 1402 ms | 28.0 MB |

SpiceDB did not keep up with 500 requests per second: it answered 78.7/s, with 11,853 of 15,000 requests never sent and 320 errors, so it has no latency at that rate and was not swept to higher rates. Every operation below gives the requests it did send.

OpenFGA did not keep up with 500 requests per second: it answered 232/s, with 5,719 of 15,000 requests never sent and 320 errors, so it has no latency at that rate and was not swept to higher rates. Every operation below gives the requests it did send.

Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `check` p99 within 10 ms, divided by its vCPUs.

![Permission checks latency, p50 and p99](bench/results/charts/check-latency.svg)

![Permission checks latency by percentile](bench/results/charts/check-percentiles.svg)

![Permission checks throughput per vCPU](bench/results/charts/check-throughput.svg)

![Permission checks memory](bench/results/charts/check-memory.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz | check | 13,519 | 0 | 451 | 4.54 | 595 | 1045 | 1168 | 1281 | 334 |
| authz | bulk_check | 1,481 | 0 | 49.4 | 16.3 | 735 | 1258 | 1599 | 1620 | 891 |
| authz | all | 15,000 | 0 | 500 | 6.74 | 609 | 1081 | 1262 | 1620 | 422 |
| SpiceDB | check | 2,838 | 291 | 70.9 | 26894 | 33974 | 34343 | 34393 | 34401 | 972 |
| SpiceDB | bulk_check | 309 | 29 | 7.72 | 26894 | 33924 | 34309 | 34391 | 34391 | 1073 |
| SpiceDB | all | 3,147 | 320 | 78.7 | 26894 | 33974 | 34343 | 34393 | 34401 | 1008 |
| OpenFGA | check | 8,363 | 284 | 209 | 14076 | 21274 | 22012 | 22129 | 22181 | 598 |
| OpenFGA | bulk_check | 918 | 36 | 22.9 | 14219 | 21458 | 22096 | 22187 | 22187 | 845 |
| OpenFGA | all | 9,281 | 320 | 232 | 14093 | 21290 | 22012 | 22146 | 22187 | 656 |

</details>

## Forward-auth decisions

The question a reverse proxy asks before passing a request on, for app.bench.example with the session cookie of one of twenty users signed in through Keycloak before the run: authz gateway answers 200 with the user's identity headers and a signed token, oauth2-proxy 202 with its X-Auth-Request headers. Both keep their sessions as in production, the gateway in its own log and oauth2-proxy in Redis, whose memory is not counted.

Each product was offered 1000 requests per second of `forward_auth=1` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `forward_auth`.

| Product | Version | p50 | p99 | throughput per vCPU | memory idle | memory under load | cold start | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz gateway | 8ca7b53ac779 | 0.816 ms | 2.40 ms | 2000/s | 6.94 MB | 11.0 MB | 525 ms | 6.99 MB |
| oauth2-proxy | v7.15.6 | 1.18 ms | 3.70 ms | 1000/s | 7.23 MB | 11.4 MB | 1417 ms | 21.2 MB |

Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `forward_auth` p99 within 10 ms, divided by its vCPUs.

![Forward-auth decisions latency, p50 and p99](bench/results/charts/forward-auth-latency.svg)

![Forward-auth decisions latency by percentile](bench/results/charts/forward-auth-percentiles.svg)

![Forward-auth decisions throughput per vCPU](bench/results/charts/forward-auth-throughput.svg)

![Forward-auth decisions memory](bench/results/charts/forward-auth-memory.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz gateway | forward_auth | 30,000 | 0 | 1000 | 0.816 | 1.39 | 2.40 | 10.8 | 35.1 | 1.29 |
| authz gateway | all | 30,000 | 0 | 1000 | 0.816 | 1.39 | 2.40 | 10.8 | 35.1 | 1.29 |
| oauth2-proxy | forward_auth | 30,000 | 0 | 1000 | 1.18 | 1.81 | 3.70 | 7.05 | 15.5 | 2.75 |
| oauth2-proxy | all | 30,000 | 0 | 1000 | 1.18 | 1.81 | 3.70 | 7.05 | 15.5 | 2.75 |

</details>

## OIDC sign-ins

A whole browser sign-in with a user's name and password, from the first request to the session cookie, users drawn from the imported sign-in population. Through authz gateway and oauth2-proxy it includes Keycloak's login and the code exchange; straight at Keycloak and at Zitadel it ends at the redirect with the code. Each product's memory is its own container's: Keycloak's in the sign-ins through the gateway and oauth2-proxy is not counted, nor any product's PostgreSQL.

Each product was offered 10 requests per second of `oidc_login=1` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `oidc_login`.

| Product | Version | p50 | p99 | throughput per vCPU | memory idle | memory under load | cold start | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz gateway | 8ca7b53ac779 | 56.4 ms | 90.2 ms | 19.8/s | 6.82 MB | 10.3 MB |  | 6.99 MB |
| oauth2-proxy | v7.15.6 | 47.0 ms | 85.6 ms | 19.9/s | 3.73 MB | 9.30 MB |  | 21.2 MB |
| Keycloak | 26.8.2 | 40.2 ms | 71.4 ms | 20.0/s | 868 MB | 869 MB | 10083 ms | 268 MB |
| Zitadel | v4.20.6 | 138 ms | 216 ms | none within the SLO | 122 MB | 255 MB | 1946 ms | 54.1 MB |

Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `oidc_login` p99 within 1000 ms, divided by its vCPUs.

![OIDC sign-ins latency, p50 and p99](bench/results/charts/login-latency.svg)

![OIDC sign-ins latency by percentile](bench/results/charts/login-percentiles.svg)

![OIDC sign-ins throughput per vCPU](bench/results/charts/login-throughput.svg)

![OIDC sign-ins memory](bench/results/charts/login-memory.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| authz gateway | oidc_login | 300 | 0 | 10.0 | 56.4 | 70.1 | 90.2 | 176 | 176 | 89.3 |
| authz gateway | all | 300 | 0 | 10.0 | 56.4 | 70.1 | 90.2 | 176 | 176 | 89.3 |
| oauth2-proxy | oidc_login | 300 | 0 | 10.0 | 47.0 | 63.8 | 85.6 | 115 | 115 | 84.9 |
| oauth2-proxy | all | 300 | 0 | 10.0 | 47.0 | 63.8 | 85.6 | 115 | 115 | 84.9 |
| Keycloak | oidc_login | 300 | 0 | 10.0 | 40.2 | 56.8 | 71.4 | 91.7 | 91.7 | 70.4 |
| Keycloak | all | 300 | 0 | 10.0 | 40.2 | 56.8 | 71.4 | 91.7 | 91.7 | 70.4 |
| Zitadel | oidc_login | 300 | 0 | 9.99 | 138 | 176 | 216 | 260 | 260 | 215 |
| Zitadel | all | 300 | 0 | 9.99 | 138 | 176 | 216 | 260 | 260 | 215 |

</details>

## MCP tool calls

tools/call of echo and translate in the 2026-07-28 revision, with the agent's key, through each gateway to the same MCP fake, and straight at the fake for the baseline the added latency is taken from. Each gateway checks the key and its tool rule on every call.

Each product was offered 200 requests per second of `mcp_call=1` for 30s after a 5s warmup (uniform arrivals, 64 workers); the table gives `mcp_call`.

| Product | Version | p50 | p99 | added p50 over upstream alone | added p99 | throughput per vCPU | memory idle | memory under load | image |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | 8ca7b53ac779 | 1.24 ms | 3.21 ms |  |  | 1000/s |  |  |  |
| authz | 8ca7b53ac779 | 2.65 ms | 6.13 ms | 1.41 ms | 2.92 ms | 250/s | 11.8 MB | 23.9 MB | 6.99 MB |
| agentgateway | v1.7.0 | 1.68 ms | 4.40 ms | 0.442 ms | 1.20 ms | 500/s | 11.0 MB | 13.0 MB | 41.4 MB |
| Kong | 3.15.0.9 | 1.57 ms | 3.78 ms | 0.327 ms | 0.573 ms | 500/s | 570 MB | 666 MB | 138 MB |

Throughput per vCPU is the highest rate a product sustained in its sweep with no request left unsent, errors within authzbench's limit and `mcp_call` p99 within 10 ms, divided by its vCPUs.

![MCP tool calls latency, p50 and p99](bench/results/charts/mcp-latency.svg)

![MCP tool calls latency by percentile](bench/results/charts/mcp-percentiles.svg)

![MCP tool calls throughput per vCPU](bench/results/charts/mcp-throughput.svg)

![MCP tool calls memory](bench/results/charts/mcp-memory.svg)

<details><summary>Every operation</summary>

| Product | Operation | Requests | Errors | per s | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | service p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | mcp_call | 6,000 | 0 | 200 | 1.24 | 1.69 | 3.21 | 6.21 | 10.2 | 2.05 |
| upstream alone | all | 6,000 | 0 | 200 | 1.24 | 1.69 | 3.21 | 6.21 | 10.2 | 2.05 |
| authz | mcp_call | 6,000 | 0 | 200 | 2.65 | 3.39 | 6.13 | 11.3 | 24.1 | 5.28 |
| authz | all | 6,000 | 0 | 200 | 2.65 | 3.39 | 6.13 | 11.3 | 24.1 | 5.28 |
| agentgateway | mcp_call | 6,000 | 0 | 200 | 1.68 | 2.18 | 4.40 | 10.8 | 25.9 | 3.33 |
| agentgateway | all | 6,000 | 0 | 200 | 1.68 | 2.18 | 4.40 | 10.8 | 25.9 | 3.33 |
| Kong | mcp_call | 6,000 | 0 | 200 | 1.57 | 2.02 | 3.78 | 6.03 | 8.33 | 3.04 |
| Kong | all | 6,000 | 0 | 200 | 1.57 | 2.02 | 3.78 | 6.03 | 8.33 | 3.04 |

</details>

## MCP path, before and after

authz mcp before (commit `329021d7e0c7`) against after (commit `347bed540c2b`), each built with `go build ./cmd/authz` from its own tree and measured on local, 4 vCPUs (Intel(R) Xeon(R) Processor @ 2.30GHz), built with go1.27.5, on 2026-12-30. The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, 64 workers. Both serve the same configuration in front of the same MCP fake. The gateway is pinned to 2 vCPUs, the fake and the load generator to the others.

Latency, CPU per call and peak memory come from 200 calls per second for 30s after a 5s warmup; the added latency is the gateway's minus the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 5 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 13500/s in the same search: no build can be measured above that.

| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | | | 0.967 ms | 1.57 ms | | | | | |
| before | `329021d7e0c7` | 26.5 MB | 1.95 ms | 3.07 ms | 0.986 ms | 1.49 ms | 887 µs | 1687/s | 25.2 MB |
| after | `347bed540c2b` | 28.0 MB | 1.82 ms | 2.98 ms | 0.850 ms | 1.40 ms | 777 µs | 2500/s | 26.1 MB |
| change | | +5.9% | -6.7% | -3.1% | -13.8% | -6.0% | -12.4% | +48.1% | +3.5% |

The roadmap's target, MCP added p99 under 1 ms: 1.49 ms before (not met), 1.40 ms after (**not met**).

Before is the tree just ahead of week 11 (#105); after has the week's work: the streaming JSON-RPC decoder, canonical arguments and audit records on pooled buffers, the allocation budgets, the profile-guided build and the indexed policy. Its gains are in the work per call: CPU per call fell by about an eighth, lower in four rounds of five, and the rate the gateway sustains within a 10 ms p99 rose by about half, higher in every round. At 200 calls a second the gateway is far from busy, so its latency is set by waiting, not by its CPU, and there the builds overlap: after's added p99 was lower in three rounds of five and the medians differ by less than the spread between rounds. Peak memory rose by about 0.9 MB, the buffer pools and the larger binary.

The roadmap's target, an added p99 under 1 ms, is not met. A call waits in series on two fsynced audit records (the started record must be durable before the upstream is contacted, and the result record before the agent is answered), on a second HTTP exchange to the upstream and on the scheduler between them. A synchronous 512-byte write on this machine's disk takes about 0.12 ms (`dd oflag=dsync`), so the fsyncs explain only part of the gap. The fix is scheduled in #105: break the added latency down by stage with the gateway's stage metrics at this rate, measure what answering the agent before the result record's fsync would save (the started record stays durable first), and cut the largest remaining serial wait, measuring each step with `authzpgo compare`.

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | upstream alone | 0.921 | 1.48 | | | | |
| 1 | before | 1.60 | 2.57 | 1.10 | 717 | 4250 | 25.2 MB |
| 1 | after | 1.89 | 3.11 | 1.64 | 808 | 5250 | 26.1 MB |
| 2 | upstream alone | 0.884 | 1.50 | | | | |
| 2 | before | 1.95 | 3.10 | 1.60 | 887 | 3375 | 25.1 MB |
| 2 | after | 1.70 | 2.80 | 1.30 | 712 | 5250 | 25.8 MB |
| 3 | upstream alone | 0.981 | 1.59 | | | | |
| 3 | before | 2.02 | 3.15 | 1.55 | 922 | 4250 | 25.3 MB |
| 3 | after | 1.77 | 2.70 | 1.10 | 742 | 5000 | 26.2 MB |
| 4 | upstream alone | 0.967 | 1.57 | | | | |
| 4 | before | 1.87 | 3.02 | 1.44 | 845 | 2875 | 25.0 MB |
| 4 | after | 1.82 | 2.98 | 1.40 | 777 | 3875 | 25.9 MB |
| 5 | upstream alone | 0.969 | 1.58 | | | | |
| 5 | before | 1.95 | 3.07 | 1.49 | 887 | 3125 | 25.5 MB |
| 5 | after | 2.07 | 3.38 | 1.79 | 912 | 4250 | 26.3 MB |

</details>

The builds were measured with:

```
go run ./bench/cmd/authzpgo compare -before=329021d7e0c7
```

## MCP path, step 1: where the added time goes

authz mcp before (commit `d8b053262022`) against after (commit `0217c2e5eedd`), each built with `go build ./cmd/authz` from its own tree and measured on local, 4 vCPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), built with go1.27.5, on 2026-12-31. The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, 64 workers. Both serve the same configuration in front of the same MCP fake. The gateway is pinned to 2 vCPUs, the fake and the load generator to the others.

Latency, CPU per call and peak memory come from 200 calls per second for 30s after a 5s warmup; the added latency is the gateway's minus the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 5 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 7750/s in the same search: no build can be measured above that.

| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | | | 1.03 ms | 1.61 ms | | | | | |
| before | `d8b053262022` | 28.2 MB | 2.29 ms | 3.74 ms | 1.21 ms | 2.12 ms | 952 µs | 1937/s | 26.2 MB |
| after | `0217c2e5eedd` | 28.2 MB | 2.26 ms | 3.92 ms | 1.24 ms | 2.26 ms | 950 µs | 1687/s | 26.2 MB |
| change | | -0.0% | -1.5% | +5.0% | +1.7% | +6.6% | -0.2% | -12.9% | +0.2% |

The roadmap's target, MCP added p99 under 1 ms: 2.12 ms before (not met), 2.26 ms after (**not met**).

### Where the added time goes

The gateway's own stage timings (`authz_stage_duration_seconds`) over the same fixed-rate run, read from its metrics before and after it. `mcp.call_tool` is the whole tool call inside the gateway, and the stages below it are parts of it; `mcp.authenticate` runs before it, and the HTTP exchange and JSON-RPC framing around both are not timed. Means are exact; p50 and p99 are estimated from the histogram's buckets (0.25, 0.5, 1 and 2.5 ms around these figures), so they show which bucket a stage's tail falls in, not its exact value. Each figure is the median over the rounds; a build that did not time a stage shows —.

| Stage | runs per round | before mean | before p50 | before p99 | after mean | after p50 | after p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mcp.authenticate` | 6001 | — | — | — | 0.005 ms | 0.005 ms | 0.018 ms |
| `mcp.call_tool` | 6000 | 1.30 ms | 1.59 ms | 2.50 ms | 1.28 ms | 1.57 ms | 2.50 ms |
| `mcp.list_tools` | 1 | 0.488 ms | 0.375 ms | 0.497 ms | 0.474 ms | 0.375 ms | 0.497 ms |
| `mcp.policy` | 6000 | 0.002 ms | 0.005 ms | 0.010 ms | 0.002 ms | 0.005 ms | 0.010 ms |
| `mcp.audit_started` | 6000 | — | — | — | 0.447 ms | 0.407 ms | 1.44 ms |
| `mcp.upstream` | 6000 | 0.432 ms | 0.401 ms | 0.977 ms | 0.426 ms | 0.396 ms | 0.986 ms |
| `mcp.audit_result` | 6000 | — | — | — | 0.351 ms | 0.342 ms | 0.992 ms |
| call less upstream | | 0.871 ms | | | 0.851 ms | | |

**What this step changes.** Before is d8b0532, the tree after week 11's before-and-after measurement. After times three more stages of every tool call: `mcp.authenticate`, and `mcp.audit_started` and `mcp.audit_result`, the call's two audit records, each written and fsynced while the call waits. Nothing else on the path changed, so the two builds' figures differ by the noise between rounds: CPU per call is the same (952 and 950 µs), and the added p99 moved within its spread (1.58 to 6.32 ms after, 1.69 to 5.94 ms before; one round of each had a stall of several milliseconds). Sustained throughput is as noisy: 2,437 to 4,250/s before and 1,937 to 4,125/s after, and after was lower in four rounds of five, higher in one. The timers cost nothing measurable, and the allocation budgets did not change. After was measured as 4e055e1, the same change before it was rebased onto 791bba3. The commits in between change nothing under internal/agents or cmd/authz/internal/mcp; under internal/platform they add audit payload schemas and metric names for directory email, which a tool call does not use.

**Where the time goes.** Inside the gateway a tool call took 1.28 ms on average. 0.80 ms of it (63%) is the two audit records: 0.45 ms for the started record and 0.35 ms for the result record. The upstream exchange is 0.43 ms, and authentication (5 µs) and the policy decision (2 µs) are negligible. The p99s agree, as far as the buckets show: the started record's tail reaches into the 1 to 2.5 ms bucket, the result record's and the upstream's stay under 1 ms.

**What follows.** A synchronous 512-byte write on this machine's disk takes about 0.09 ms (`dd bs=512 oflag=dsync`, 2,000 writes), yet each record waits four to five times that. The records of concurrent calls share one log and one fsync lock, so the likely cause is queueing: a call's record that arrives while an fsync for other calls' records is under way waits for it to finish, then for one of its own. So the largest serial wait is the audit log's fsyncs, not the upstream or the gateway's own work. The next step measures answering the agent before the result record's fsync (the started record stays durable before the upstream is contacted), and then cuts the queueing between the two records' fsyncs; each is measured against this commit with `authzpgo compare`.

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | upstream alone | 1.03 | 1.63 | | | | |
| 1 | before | 2.45 | 4.06 | 2.43 | 1022 | 2437 | 26.2 MB |
| 1 | after | 2.32 | 3.73 | 2.10 | 987 | 1937 | 26.2 MB |
| 2 | upstream alone | 1.08 | 1.72 | | | | |
| 2 | before | 2.29 | 3.55 | 1.83 | 952 | 4250 | 26.2 MB |
| 2 | after | 2.42 | 3.99 | 2.26 | 1048 | 3375 | 26.1 MB |
| 3 | upstream alone | 1.01 | 1.59 | | | | |
| 3 | before | 2.17 | 7.52 | 5.94 | 895 | 3375 | 26.5 MB |
| 3 | after | 2.25 | 3.92 | 2.33 | 927 | 3625 | 26.4 MB |
| 4 | upstream alone | 1.02 | 1.61 | | | | |
| 4 | before | 2.39 | 3.74 | 2.12 | 988 | 3875 | 26.3 MB |
| 4 | after | 2.16 | 3.19 | 1.58 | 887 | 3125 | 26.2 MB |
| 5 | upstream alone | 1.03 | 1.60 | | | | |
| 5 | before | 2.21 | 3.29 | 1.69 | 907 | 4250 | 26.0 MB |
| 5 | after | 2.26 | 7.92 | 6.32 | 950 | 4125 | 26.4 MB |

</details>

The builds were measured with:

```
go run ./bench/cmd/authzpgo compare -before=d8b0532 -o=bench/mcp-steps/1-stage-timings.json -title=MCP path, step 1: where the added time goes
```

## MCP path, step 2: answering before the result record's fsync

authz mcp before (commit `5f10ba0465b1`) against after (commit `2f7b9e6a4925`), each built with `go build ./cmd/authz` from its own tree and measured on local, 4 vCPUs (Intel(R) Xeon(R) Processor @ 2.30GHz), built with go1.27.5, on 2027-01-01. The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, 64 workers. Both serve the same configuration in front of the same MCP fake, except that after runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer`. The gateway is pinned to 2 vCPUs, the fake and the load generator to the others.

Latency, CPU per call and peak memory come from 200 calls per second for 30s after a 5s warmup; the added latency is the gateway's minus the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 5 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 13500/s in the same search: no build can be measured above that.

| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | | | 0.914 ms | 1.47 ms | | | | | |
| before | `5f10ba0465b1` | 28.5 MB | 1.62 ms | 2.52 ms | 0.709 ms | 1.02 ms | 672 µs | 3375/s | 26.6 MB |
| after | `2f7b9e6a4925` | 28.5 MB | 1.55 ms | 2.36 ms | 0.596 ms | 0.807 ms | 702 µs | 3250/s | 26.3 MB |
| change | | +0.0% | -4.1% | -6.3% | -15.9% | -20.8% | +4.5% | -3.7% | -1.2% |

The roadmap's target, MCP added p99 under 1 ms: 1.02 ms before (not met), 0.807 ms after (**met**).

### Where the added time goes

The gateway's own stage timings (`authz_stage_duration_seconds`) over the same fixed-rate run, read from its metrics before and after it. `mcp.call_tool` is the whole tool call inside the gateway, and the stages below it are parts of it; `mcp.authenticate` runs before it, and the HTTP exchange and JSON-RPC framing around both are not timed. Means are exact; p50 and p99 are estimated from the histogram's buckets (0.25, 0.5, 1 and 2.5 ms around these figures), so they show which bucket a stage's tail falls in, not its exact value. Each figure is the median over the rounds; a build that did not time a stage shows —.

| Stage | runs per round | before mean | before p50 | before p99 | after mean | after p50 | after p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mcp.authenticate` | 6001 | 0.004 ms | 0.005 ms | 0.010 ms | 0.004 ms | 0.005 ms | 0.010 ms |
| `mcp.call_tool` | 6000 | 0.748 ms | 0.770 ms | 2.31 ms | 0.641 ms | 0.732 ms | 1.60 ms |
| `mcp.list_tools` | 1 | 0.308 ms | 0.375 ms | 0.497 ms | 0.286 ms | 0.375 ms | 0.497 ms |
| `mcp.policy` | 6000 | 0.002 ms | 0.005 ms | 0.010 ms | 0.002 ms | 0.005 ms | 0.010 ms |
| `mcp.audit_started` | 6000 | 0.232 ms | 0.205 ms | 0.583 ms | 0.243 ms | 0.214 ms | 0.527 ms |
| `mcp.upstream` | 6000 | 0.289 ms | 0.340 ms | 0.669 ms | 0.307 ms | 0.361 ms | 0.590 ms |
| `mcp.audit_result` | 6000 | 0.203 ms | 0.193 ms | 0.499 ms | 0.059 ms | 0.062 ms | 0.157 ms |
| call less upstream | | 0.459 ms | | | 0.334 ms | | |

**What this step changes.** Before is 5f10ba0, main with step 1 and the other tracks' work since. After is 2f7b9e6, which adds `audit_result_sync` to authz mcp, and it runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer`: the record that ends a tool call is written to the audit log before the agent is answered, and the log's flusher fsyncs it just after (docs/DESIGN.md, "When the result record is fsynced", says what a power loss then loses). The started record is still fsynced before the upstream is contacted. The default, `before_answer`, is unchanged, so a deployment that sets nothing gets the before figures. After was measured as 2f7b9e6 and is on main as 91779ff, the same change rebased onto 7282e0b. 7282e0b adds the authn track's password reset, and under internal/platform only an audit payload schema for it, which a tool call does not use.

**What it saves.** The median added p99 fell from 1.02 to 0.81 ms, under the 1 ms target; after was lower in four rounds of five, and the fifth (round 4, 1.46 ms) had a stall of the kind both builds showed in step 1. Inside the gateway, `mcp.audit_result` is now the write alone: 0.059 ms on average instead of 0.203 ms with its fsync, and a tool call takes 0.641 ms instead of 0.748 ms (medians of the rounds' means). The call's p99 moved down a bucket (2.5 to under 2.5 ms, estimated 2.31 to 1.60 ms). CPU per call and peak memory did not change beyond the spread between rounds (573 to 717 µs for both builds). Sustained throughput is the same within its spread (3,125 to 3,750/s per vCPU for both builds in four rounds of five); in round 5 after's search run at 4,000/s had a p99 of 13.5 ms, over the 10 ms bound, and the search settled at 3,875/s (1,938/s per vCPU), which pulls after's median down a step.

**Against step 1.** This run's before build added 1.02 ms at p99 where step 1's after build added 2.26 ms, on the same kind of machine. The upstream alone was also faster here (p50 0.86 to 0.96 ms against 1.01 to 1.08 ms), and the stage means are lower across the board (the started record 0.232 against 0.447 ms, the upstream 0.289 against 0.426 ms), so the host was less loaded; that is why each step is measured against its own before in the same alternating rounds, and why the step's figures, not the gap between sections, are what it changed.

**What is left.** The started record's write and fsync is now the largest wait a call makes for the gateway's own sake: 0.243 ms on average, against 0.307 ms for the upstream exchange. It cannot move after the upstream, so the next step makes the fsync itself cheaper: an appended record's fsync also commits the file's new size and blocks (a 512-byte synchronous append takes 0.094 ms on this disk, an overwrite of already allocated blocks 0.053 ms), which preallocating the active segment would avoid. Whether `after_answer` becomes the default is decided with that step's figures.

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | upstream alone | 0.863 | 1.42 | | | | |
| 1 | before | 1.52 | 2.44 | 1.02 | 608 | 6750 | 26.7 MB |
| 1 | after | 1.36 | 2.06 | 0.634 | 578 | 7500 | 26.2 MB |
| 2 | upstream alone | 0.937 | 1.51 | | | | |
| 2 | before | 1.68 | 2.60 | 1.09 | 712 | 6250 | 26.6 MB |
| 2 | after | 1.55 | 2.36 | 0.848 | 702 | 6750 | 26.3 MB |
| 3 | upstream alone | 0.955 | 1.56 | | | | |
| 3 | before | 1.66 | 2.52 | 0.961 | 713 | 6500 | 26.7 MB |
| 3 | after | 1.55 | 2.36 | 0.807 | 712 | 6500 | 26.1 MB |
| 4 | upstream alone | 0.914 | 1.47 | | | | |
| 4 | before | 1.62 | 2.49 | 1.02 | 672 | 6750 | 26.5 MB |
| 4 | after | 1.55 | 2.93 | 1.46 | 717 | 6250 | 26.4 MB |
| 5 | upstream alone | 0.862 | 1.43 | | | | |
| 5 | before | 1.61 | 2.63 | 1.20 | 660 | 6750 | 26.6 MB |
| 5 | after | 1.33 | 2.13 | 0.698 | 573 | 3875 | 26.3 MB |

</details>

The builds were measured with:

```
go run ./bench/cmd/authzpgo compare -after-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer -before=5f10ba0 -o=bench/mcp-steps/2-result-after-answer.json -title=MCP path, step 2: answering before the result record's fsync
```

## MCP path, steps 3 and 4: preallocating the audit log's active segment

authz mcp before (commit `7d0bd864fa84`) against after (commit `8aaf1b98861a`), each built with `go build ./cmd/authz` from its own tree and measured on local, 4 vCPUs (Intel(R) Xeon(R) Processor), built with go1.27.5, on 2027-01-02. The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, 64 workers. Both serve the same configuration in front of the same MCP fake, except that before runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer`, and after runs with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer` and `AUTHZ_MCP_AUDIT_PREALLOCATE=on`. The gateway is pinned to 2 vCPUs, the fake and the load generator to the others.

Latency, CPU per call and peak memory come from 200 calls per second for 30s after a 5s warmup; the added latency is the gateway's minus the upstream alone's at the same rate in the same round. Sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 5 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 13500/s in the same search: no build can be measured above that.

| Build | commit | binary | p50 | p99 | added p50 | added p99 | CPU per call | sustained per vCPU | peak memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| upstream alone | | | 0.812 ms | 1.35 ms | | | | | |
| before | `7d0bd864fa84` | 29.0 MB | 1.27 ms | 1.93 ms | 0.465 ms | 0.582 ms | 540 µs | 4375/s | 26.3 MB |
| after | `8aaf1b98861a` | 29.0 MB | 1.32 ms | 1.95 ms | 0.498 ms | 0.595 ms | 542 µs | 4375/s | 26.6 MB |
| change | | -0.0% | +3.9% | +0.8% | +7.2% | +2.3% | +0.3% | +0.0% | +1.0% |

The roadmap's target, MCP added p99 under 1 ms: 0.582 ms before (met), 0.595 ms after (**met**).

### Where the added time goes

The gateway's own stage timings (`authz_stage_duration_seconds`) over the same fixed-rate run, read from its metrics before and after it. `mcp.call_tool` is the whole tool call inside the gateway, and the stages below it are parts of it; `mcp.authenticate` runs before it, and the HTTP exchange and JSON-RPC framing around both are not timed. Means are exact; p50 and p99 are estimated from the histogram's buckets (0.25, 0.5, 1 and 2.5 ms around these figures), so they show which bucket a stage's tail falls in, not its exact value. Each figure is the median over the rounds; a build that did not time a stage shows —.

| Stage | runs per round | before mean | before p50 | before p99 | after mean | after p50 | after p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mcp.authenticate` | 6001 | 0.003 ms | 0.005 ms | 0.010 ms | 0.003 ms | 0.005 ms | 0.010 ms |
| `mcp.call_tool` | 6000 | 0.484 ms | 0.436 ms | 0.991 ms | 0.499 ms | 0.463 ms | 0.995 ms |
| `mcp.list_tools` | 1 | 0.274 ms | 0.375 ms | 0.497 ms | 0.307 ms | 0.375 ms | 0.497 ms |
| `mcp.policy` | 6000 | 0.001 ms | 0.005 ms | 0.010 ms | 0.001 ms | 0.005 ms | 0.010 ms |
| `mcp.audit_started` | 6000 | 0.189 ms | 0.186 ms | 0.485 ms | 0.195 ms | 0.184 ms | 0.480 ms |
| `mcp.upstream` | 6000 | 0.226 ms | 0.190 ms | 0.492 ms | 0.238 ms | 0.205 ms | 0.496 ms |
| `mcp.audit_result` | 6000 | 0.041 ms | 0.040 ms | 0.099 ms | 0.044 ms | 0.041 ms | 0.099 ms |
| call less upstream | | 0.257 ms | | | 0.261 ms | | |

**What this step changes.** Before is 7d0bd86, main with the audit log's preallocation (`audit.Options.Preallocate`) and its `statx` size and inode checks, which `authz mcp` does not yet turn on. After is 8aaf1b9, which adds `audit_preallocate` to authz mcp, and it runs with `AUTHZ_MCP_AUDIT_PREALLOCATE=on` (a 1 MiB step). Both run with `AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer`, so the step is measured on top of step 2's setting and the started record's fsync is the only one a call waits for. While after ran, the gateway's audit file grew by fallocate twice in 5 seconds of load, and its per-append size and inode checks asked for neither time (checked with strace): the preallocation was in effect. After was measured as 8aaf1b9 and is on main as a975b67, the same change rebased onto abd70a5, which adds the authz track's explanations to `authz ctl test` and the authn track's email templates, neither on a tool call's path.

**What it saves: nothing measurable at this rate.** The median added p99 was 0.582 ms before and 0.595 ms after, within the spread between rounds (0.56 to 0.63 ms before, 0.53 to 0.71 ms after); `mcp.audit_started` took 0.189 ms on average before and 0.195 ms after, and CPU per call (540 against 542 µs), peak memory (26.3 against 26.6 MB) and sustained throughput (4,375/s per vCPU for both, in every round but one of before's) did not change either. Both builds added well under the 1 ms target.

**Why.** Step 3's microbenchmark appends back to back: a durable append there went from about 105 to 63 µs. At 200 calls per second the log is idle for about 5 ms between records, and on this machine's virtual disk the idle gap itself makes the next flush slow. A probe on the same disk wrote a 600-byte record and fsynced it, with a pause between appends (medians of 1,000): with no pause 82 µs without preallocation and 38 µs with it; with 1 ms, 102 and 81 µs; with 5 ms, 143 and 135 µs, the same when the probe spun on the CPU instead of sleeping, so it is not the CPU waking up, and the same with `fdatasync`, so it is not the file's times either. The saving preallocation makes, the file system's metadata, is still there, but at this rate it is 10 to 25 µs of a flush that the device's own latency after an idle gap sets at about 140 µs.

**The defaults.** `audit_preallocate` stays `off` by default: at the benchmark's rate it saves nothing measurable, and while the gateway runs it leaves the file ending in zeros, which tools that read the live file see. It is there for deployments whose log is written at sustained high rates, where appends arrive under a millisecond apart and the probe's figures show 20 to 40 µs saved per flush. `audit_result_sync` stays `before_answer` by default: it is the log's promise that every answer an agent was given has both its records on disk, and trading that for step 2's 0.2 ms at p99 is a deployment's choice, not one to make for it. With both defaults the added p99 was 1.02 ms in step 2 on a busier host; the quarter's re-run against agentgateway and Kong measures the defaults and `after_answer` again on one host.

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | added p99 ms | CPU per call µs | sustained /s | peak memory |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | upstream alone | 0.822 | 1.35 | | | | |
| 1 | before | 1.30 | 1.97 | 0.620 | 555 | 8750 | 26.5 MB |
| 1 | after | 1.32 | 1.98 | 0.629 | 542 | 8750 | 26.6 MB |
| 2 | upstream alone | 0.799 | 1.35 | | | | |
| 2 | before | 1.27 | 1.93 | 0.586 | 538 | 8750 | 26.4 MB |
| 2 | after | 1.25 | 1.87 | 0.526 | 507 | 8750 | 26.6 MB |
| 3 | upstream alone | 0.806 | 1.35 | | | | |
| 3 | before | 1.27 | 1.92 | 0.566 | 540 | 8750 | 26.3 MB |
| 3 | after | 1.30 | 1.95 | 0.595 | 528 | 8750 | 26.9 MB |
| 4 | upstream alone | 0.828 | 1.36 | | | | |
| 4 | before | 1.27 | 1.94 | 0.582 | 545 | 8500 | 26.2 MB |
| 4 | after | 1.33 | 1.95 | 0.587 | 547 | 8750 | 26.6 MB |
| 5 | upstream alone | 0.812 | 1.35 | | | | |
| 5 | before | 1.26 | 1.92 | 0.578 | 525 | 8750 | 26.3 MB |
| 5 | after | 1.34 | 2.05 | 0.705 | 570 | 8750 | 26.9 MB |

</details>

The builds were measured with:

```
go run ./bench/cmd/authzpgo compare -after-env=AUTHZ_MCP_AUDIT_PREALLOCATE=on -after-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer -before-env=AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer -before=7d0bd86 -o=bench/mcp-steps/3-preallocated-segment.json -title=MCP path, steps 3 and 4: preallocating the audit log's active segment
```

## Profile-guided build

authz is built with profile-guided optimisation: `go build ./cmd/authz` picks up `cmd/authz/default.pgo`, a CPU profile of `authz mcp` recorded at 500 calls per second for 1m0s (1,916 samples, at commit `51b0bd644e17`), and the compiler inlines and lays out the hot paths it shows. Here the same tree, at commit `51b0bd644e17`, is built with and without it and measured on local, 4 vCPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), built with go1.27.5, on 2026-12-29. The scenario is the published MCP one: tools/call of echo and translate in the 2026-07-28 revision with the agent's key, through authz mcp with bench/products/mcp's configuration (its tool rule and signed audit log on every call) to authz mcpfake, 64 workers. The gateway is pinned to 2 vCPUs, the MCP fake and the load generator to the others.

Latency and CPU per call come from 200 calls per second for 30s after a 5s warmup; sustained throughput is the highest rate a search found with nothing left unsent, errors within authzbench's limit and p99 within 10 ms, divided by the gateway's vCPUs. Each figure is the median of 5 rounds, the two builds alternating in each. The fake alone, beside the load generator, sustained 6750/s in the same search: no build can be measured above that.

| Build | binary | p50 | p99 | CPU per call | sustained per vCPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| without the profile (`-pgo=off`) | 27.4 MB | 1.98 ms | 3.68 ms | 798 µs | 2062/s |
| with the profile (`-pgo=cmd/authz/default.pgo`) | 27.7 MB | 1.95 ms | 3.19 ms | 775 µs | 1687/s |
| change | +1.0% | -1.7% | -13.2% | -2.9% | -18.2% |

<details><summary>Every round</summary>

| Round | Build | p50 ms | p99 ms | CPU per call µs | sustained /s |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | without the profile | 1.87 | 3.03 | 758 | 4125 |
| 1 | with the profile | 1.89 | 3.01 | 773 | 4000 |
| 2 | without the profile | 1.97 | 4.92 | 798 | 4250 |
| 2 | with the profile | 1.88 | 2.91 | 770 | 3375 |
| 3 | without the profile | 1.98 | 3.08 | 798 | 4250 |
| 3 | with the profile | 1.95 | 3.19 | 775 | 4250 |
| 4 | without the profile | 2.29 | 29.5 | 955 | 242 |
| 4 | with the profile | 2.09 | 3.48 | 873 | 1812 |
| 5 | without the profile | 2.28 | 3.68 | 995 | 906 |
| 5 | with the profile | 2.27 | 3.72 | 960 | 3375 |

</details>

The profile was recorded and the builds measured with:

```
go run ./bench/cmd/authzpgo run
```

## Footprint

Cold start is the median time from exec to the first 200; image size is what a pull downloads for linux/amd64.

![Cold start](bench/results/charts/coldstart.svg)

![Image size](bench/results/charts/images.svg)

## Method

### Hardware

| | |
| --- | --- |
| Machine | local |
| CPU | Intel(R) Xeon(R) Processor @ 2.10GHz |
| vCPUs | 4 |
| Memory | 16 GB |
| OS | Ubuntu 24.04.5 LTS |
| Kernel | 6.18.44-fc-v1252 |
| cgroup | v1 |
| Docker | 29.9.3 |
| Go | go1.27.4 |
| Per product | 2 vCPUs, 4 GB |

### Versions

| Product | Version | Image |
| --- | --- | --- |
| authz | 8ca7b53ac779 | `localhost:5000/authz:bench` (linux/amd64 manifest `sha256:aad5ffd4adf8c87ba1cd2799c0e80bedb58e8bd5e526e00fc565a258c8e9f823`) |
| SpiceDB | v1.57.1 | `docker.io/authzed/spicedb:v1.57.1@sha256:9ea6df2d3cca23ed63aa7205639cf6babaaf1dc9a264ffb1f50c6455658fd6ba` (linux/amd64 manifest `sha256:4338427719bc947abc803f1fe44d74c7b9b727126ef4ff97b0ef389a13935945`) |
| OpenFGA | v1.23.0 | `docker.io/openfga/openfga:v1.23.0@sha256:2a1b4ef95f2f27e6d420f11cf14390b4f537e699de8d18b6a07d8b355e11cf02` (linux/amd64 manifest `sha256:21a374b87008f7af6b76db416415d27f67e5e91767a80909fb2ec4634e154fc2`) |
| authz gateway | 8ca7b53ac779 | `localhost:5000/authz:bench` (linux/amd64 manifest `sha256:aad5ffd4adf8c87ba1cd2799c0e80bedb58e8bd5e526e00fc565a258c8e9f823`) |
| oauth2-proxy | v7.15.6 | `quay.io/oauth2-proxy/oauth2-proxy:v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048` (linux/amd64 manifest `sha256:01da265f8e371e6d3043b97829e171f3e4d53f9dc3817be15fb4fc29c92fe2a6`) |
| Keycloak | 26.8.2 | `localhost:5000/authz-bench-keycloak:26.8.2` (linux/amd64 manifest `sha256:f356e37eb7dfba87e1e8977d548cce0d4c0658a9b8014df0db0c66869b192f10`) |
| Zitadel | v4.20.6 | `ghcr.io/zitadel/zitadel:v4.20.6@sha256:169179455987c52d89c6c719bcd2871d6797e8a8df7c44396cd96d34eec56363` (linux/amd64 manifest `sha256:c6070aa39fe6eeafd4f46ccb5ce0728c7945c2703b9099d38ed078050bb4e9f9`) |
| upstream alone | 8ca7b53ac779 |  |
| agentgateway | v1.7.0 | `ghcr.io/agentgateway/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b` (linux/amd64 manifest `sha256:460dda874be2dfa95fa5713c1f46f26079dce78df576008df704e54a59d5780d`) |
| Kong | 3.15.0.9 | `docker.io/kong/kong-gateway:3.15.0.9@sha256:7380dd7a4d77d636af849c5637bda571854ec0fa346428056735c661525bb466` (linux/amd64 manifest `sha256:c1452f67ef08c799aacb2a3122f70921812a1389f16cbec9f48aec40b27d2ca6`) |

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

From a clean clone at `8ca7b53ac779`, the products were set up and loaded with:

```
docker compose -f bench/products/compose.yaml --profile registry up -d --quiet-pull registry
KEEP=1 N=2000 SIZE=1m bench/products/verify.sh
KEEP=1 NO_BUILD=1 bench/products/verify-mcp.sh
KEEP=1 SIZE=1m USERS=500 bench/products/verify-identity.sh
ZITADEL_LOGIN_START=$(cat bench/products/state/zitadel-login-start)
docker tag authz:bench localhost:5000/authz:bench
docker push -q localhost:5000/authz:bench
docker tag authz-bench-keycloak:26.8.2 localhost:5000/authz-bench-keycloak:26.8.2
docker push -q localhost:5000/authz-bench-keycloak:26.8.2
```

**Permission checks.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# authz
authzbench -resource-type doc -resource-prefix d -resources 234660 -subject-type user -subject-prefix u -subjects 23466 -permission view -relation editor -zipf 1.1 -mix check=90,bulk_check=10 -workers 64 -api http://127.0.0.1:18080 -rate 500 -warmup 5s -duration 30s -label check-authz-500 -out bench/results/check/authz.json
authzbench -resource-type doc -resource-prefix d -resources 234660 -subject-type user -subject-prefix u -subjects 23466 -permission view -relation editor -zipf 1.1 -mix check=90,bulk_check=10 -workers 64 -api http://127.0.0.1:18080 -rate 1000 -warmup 5s -duration 15s -label check-authz-1000 -out bench/results/check/authz-1000.json
authzcollect coldstart -url http://127.0.0.1:18080/readyz -runs 10 -- docker compose -f bench/products/compose.yaml --profile authz up --no-deps --no-log-prefix authz
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/657bee1d62815bdb41e4656c95b88c0e43112676beae484e02b01756037d8f33 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/657bee1d62815bdb41e4656c95b88c0e43112676beae484e02b01756037d8f33 -interval 100ms -duration 35s
# SpiceDB
authzbench -resource-type doc -resource-prefix d -resources 234660 -subject-type user -subject-prefix u -subjects 23466 -permission view -relation editor -zipf 1.1 -mix check=90,bulk_check=10 -workers 64 -target spicedb -api http://127.0.0.1:18443 -rate 500 -warmup 5s -duration 30s -label check-spicedb-500 -out bench/results/check/spicedb.json
authzcollect coldstart -url http://127.0.0.1:18443/healthz -runs 10 -- docker compose -f bench/products/compose.yaml --profile spicedb up --no-deps --no-log-prefix spicedb
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/edea646b02d816ec2a713fc9388080bed09049d86a2dc2680a46daa85fa263e2 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/edea646b02d816ec2a713fc9388080bed09049d86a2dc2680a46daa85fa263e2 -interval 100ms -duration 35s
# OpenFGA
authzbench -resource-type doc -resource-prefix d -resources 234660 -subject-type user -subject-prefix u -subjects 23466 -permission view -relation editor -zipf 1.1 -mix check=90,bulk_check=10 -workers 64 -target openfga -api http://127.0.0.1:18081 -openfga-store authz-bench -rate 500 -warmup 5s -duration 30s -label check-openfga-500 -out bench/results/check/openfga.json
authzcollect coldstart -url http://127.0.0.1:18081/healthz -runs 10 -- docker compose -f bench/products/compose.yaml --profile openfga up --no-deps --no-log-prefix openfga
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/352a94674bcd7df5dca1db9d425bd2ef6770c5a95c4b9a9ac5cfddf39738cc0b -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/352a94674bcd7df5dca1db9d425bd2ef6770c5a95c4b9a9ac5cfddf39738cc0b -interval 100ms -duration 35s
```

**Forward-auth decisions.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# authz gateway
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url https://127.0.0.1:14181/auth -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 1000 -warmup 5s -duration 30s -label forward-auth-authz-1000 -out bench/results/forward-auth/authz.json
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url https://127.0.0.1:14181/auth -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 2000 -warmup 5s -duration 15s -label forward-auth-authz-2000 -out bench/results/forward-auth/authz-2000.json
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url https://127.0.0.1:14181/auth -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 4000 -warmup 5s -duration 15s -label forward-auth-authz-4000 -out bench/results/forward-auth/authz-4000.json
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url https://127.0.0.1:14181/auth -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 8000 -warmup 5s -duration 15s -label forward-auth-authz-8000 -out bench/results/forward-auth/authz-8000.json
authzcollect coldstart -url https://127.0.0.1:14182/readyz -runs 10 -- docker compose -f bench/products/compose.yaml --profile keycloak up --no-deps --no-log-prefix authz-gateway
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/0b11692dec6139910095eeb8b7551ca8a0f03e3560f0d7162aac6b796748359c -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/0b11692dec6139910095eeb8b7551ca8a0f03e3560f0d7162aac6b796748359c -interval 100ms -duration 35s
# oauth2-proxy
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url http://127.0.0.1:14180/oauth2/auth -forward-expect 202 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 1000 -warmup 5s -duration 30s -label forward-auth-oauth2-proxy-1000 -out bench/results/forward-auth/oauth2-proxy.json
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url http://127.0.0.1:14180/oauth2/auth -forward-expect 202 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 2000 -warmup 5s -duration 15s -label forward-auth-oauth2-proxy-2000 -out bench/results/forward-auth/oauth2-proxy-2000.json
authzbench -mix forward_auth=1 -forward-host app.bench.example -sessions 20 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -forward-url http://127.0.0.1:14180/oauth2/auth -forward-expect 202 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 4000 -warmup 5s -duration 15s -label forward-auth-oauth2-proxy-4000 -out bench/results/forward-auth/oauth2-proxy-4000.json
authzcollect coldstart -url http://127.0.0.1:14180/ping -runs 10 -- docker compose -f bench/products/compose.yaml --profile keycloak up --no-deps --no-log-prefix oauth2-proxy
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/2ece34d0c081240b21ced2feabf54f431d9395ab46c99bff86dbd82a9629090a -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/2ece34d0c081240b21ced2feabf54f431d9395ab46c99bff86dbd82a9629090a -interval 100ms -duration 35s
```

**OIDC sign-ins.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# authz gateway
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 10 -warmup 5s -duration 30s -label login-authz-10 -out bench/results/login/authz.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 20 -warmup 5s -duration 15s -label login-authz-20 -out bench/results/login/authz-20.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 40 -warmup 5s -duration 15s -label login-authz-40 -out bench/results/login/authz-40.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:14181/login?app=bench&provider=keycloak' -rate 80 -warmup 5s -duration 15s -label login-authz-80 -out bench/results/login/authz-80.json
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/0b11692dec6139910095eeb8b7551ca8a0f03e3560f0d7162aac6b796748359c -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/0b11692dec6139910095eeb8b7551ca8a0f03e3560f0d7162aac6b796748359c -interval 100ms -duration 35s
# oauth2-proxy
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 10 -warmup 5s -duration 30s -label login-oauth2-proxy-10 -out bench/results/login/oauth2-proxy.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 20 -warmup 5s -duration 15s -label login-oauth2-proxy-20 -out bench/results/login/oauth2-proxy-20.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 40 -warmup 5s -duration 15s -label login-oauth2-proxy-40 -out bench/results/login/oauth2-proxy-40.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://127.0.0.1:14180/oauth2/start?rd=%2F' -login-cookie _oauth2_proxy -rate 80 -warmup 5s -duration 15s -label login-oauth2-proxy-80 -out bench/results/login/oauth2-proxy-80.json
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/2ece34d0c081240b21ced2feabf54f431d9395ab46c99bff86dbd82a9629090a -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/2ece34d0c081240b21ced2feabf54f431d9395ab46c99bff86dbd82a9629090a -interval 100ms -duration 35s
# Keycloak
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:18180/realms/bench/protocol/openid-connect/auth?client_id=bench-proxy&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2F127.0.0.1%3A18180%2Frealms%2Fbench%2Faccount%2F' -login-cookie KEYCLOAK_IDENTITY -rate 10 -warmup 5s -duration 30s -label login-keycloak-10 -out bench/results/login/keycloak.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:18180/realms/bench/protocol/openid-connect/auth?client_id=bench-proxy&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2F127.0.0.1%3A18180%2Frealms%2Fbench%2Faccount%2F' -login-cookie KEYCLOAK_IDENTITY -rate 20 -warmup 5s -duration 15s -label login-keycloak-20 -out bench/results/login/keycloak-20.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:18180/realms/bench/protocol/openid-connect/auth?client_id=bench-proxy&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2F127.0.0.1%3A18180%2Frealms%2Fbench%2Faccount%2F' -login-cookie KEYCLOAK_IDENTITY -rate 40 -warmup 5s -duration 15s -label login-keycloak-40 -out bench/results/login/keycloak-40.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'https://127.0.0.1:18180/realms/bench/protocol/openid-connect/auth?client_id=bench-proxy&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2F127.0.0.1%3A18180%2Frealms%2Fbench%2Faccount%2F' -login-cookie KEYCLOAK_IDENTITY -rate 80 -warmup 5s -duration 15s -label login-keycloak-80 -out bench/results/login/keycloak-80.json
authzcollect coldstart -url http://127.0.0.1:19000/health/ready -runs 10 -- docker compose -f bench/products/compose.yaml --profile keycloak up --no-deps --no-log-prefix keycloak
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/104c7a7a2644525af841772ef4e4638f3d6abf7f2547ce05f403d0cf425c5aac -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/104c7a7a2644525af841772ef4e4638f3d6abf7f2547ce05f403d0cf425c5aac -interval 100ms -duration 35s
# Zitadel
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://localhost:18280/oauth/v2/authorize?client_id=402560561352605713&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A18089%2Fcallback' -login-user-field loginName -login-done http://127.0.0.1:18089/callback -rate 10 -warmup 5s -duration 30s -label login-zitadel-10 -out bench/results/login/zitadel.json
authzbench -mix oidc_login=1 -cacert bench/products/tls/ca.pem -login-credentials @bench/products/state/credentials -workers 64 -login-start 'http://localhost:18280/oauth/v2/authorize?client_id=402560561352605713&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=http%3A%2F%2F127.0.0.1%3A18089%2Fcallback' -login-user-field loginName -login-done http://127.0.0.1:18089/callback -rate 20 -warmup 5s -duration 15s -label login-zitadel-20 -out bench/results/login/zitadel-20.json
authzcollect coldstart -url http://localhost:18280/.well-known/openid-configuration -runs 10 -- docker compose -f bench/products/compose.yaml --profile zitadel up --no-deps --no-log-prefix zitadel
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/43dc2bf16e6faa166e7e1ae5454d267dbc01e4bf28e67abbf83f791b5c7fa8f1 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/43dc2bf16e6faa166e7e1ae5454d267dbc01e4bf28e67abbf83f791b5c7fa8f1 -interval 100ms -duration 35s
```

**MCP tool calls.** The runs, as their result files record them (keys come from the environment and are never recorded):

```
# upstream alone
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:19100/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 200 -warmup 5s -duration 30s -label mcp-fake-200 -out bench/results/mcp/fake.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:19100/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 500 -warmup 5s -duration 15s -label mcp-fake-500 -out bench/results/mcp/fake-500.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:19100/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 1000 -warmup 5s -duration 15s -label mcp-fake-1000 -out bench/results/mcp/fake-1000.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:19100/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 2000 -warmup 5s -duration 15s -label mcp-fake-2000 -out bench/results/mcp/fake-2000.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:19100/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 4000 -warmup 5s -duration 15s -label mcp-fake-4000 -out bench/results/mcp/fake-4000.json
# authz
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18380/mcp -mcp-tools '[{"name":"fake.echo","arguments":{"text":"hello"}},{"name":"fake.translate","arguments":{"text":"hello","language":"de"}}]' -rate 200 -warmup 5s -duration 30s -label mcp-authz-200 -out bench/results/mcp/authz.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18380/mcp -mcp-tools '[{"name":"fake.echo","arguments":{"text":"hello"}},{"name":"fake.translate","arguments":{"text":"hello","language":"de"}}]' -rate 500 -warmup 5s -duration 15s -label mcp-authz-500 -out bench/results/mcp/authz-500.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18380/mcp -mcp-tools '[{"name":"fake.echo","arguments":{"text":"hello"}},{"name":"fake.translate","arguments":{"text":"hello","language":"de"}}]' -rate 1000 -warmup 5s -duration 15s -label mcp-authz-1000 -out bench/results/mcp/authz-1000.json
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/933c40d8db99ce2a97316df15526214abf7a4e847f71d80b4ebe2e4b24f35203 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/933c40d8db99ce2a97316df15526214abf7a4e847f71d80b4ebe2e4b24f35203 -interval 100ms -duration 35s
# agentgateway
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:13000/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 200 -warmup 5s -duration 30s -label mcp-agentgateway-200 -out bench/results/mcp/agentgateway.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:13000/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 500 -warmup 5s -duration 15s -label mcp-agentgateway-500 -out bench/results/mcp/agentgateway-500.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:13000/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 1000 -warmup 5s -duration 15s -label mcp-agentgateway-1000 -out bench/results/mcp/agentgateway-1000.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:13000/mcp -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 2000 -warmup 5s -duration 15s -label mcp-agentgateway-2000 -out bench/results/mcp/agentgateway-2000.json
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/28b65d4bf10f87f222dd64867464570d5e68988e9bc3915891dcd6fb3d5547b4 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/28b65d4bf10f87f222dd64867464570d5e68988e9bc3915891dcd6fb3d5547b4 -interval 100ms -duration 35s
# Kong
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18000/mcp -mcp-key-header apikey -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 200 -warmup 5s -duration 30s -label mcp-kong-200 -out bench/results/mcp/kong.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18000/mcp -mcp-key-header apikey -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 500 -warmup 5s -duration 15s -label mcp-kong-500 -out bench/results/mcp/kong-500.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18000/mcp -mcp-key-header apikey -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 1000 -warmup 5s -duration 15s -label mcp-kong-1000 -out bench/results/mcp/kong-1000.json
authzbench -mix mcp_call=1 -mcp-protocol 2026-07-28 -workers 64 -mcp-url http://127.0.0.1:18000/mcp -mcp-key-header apikey -mcp-tools '[{"name":"echo","arguments":{"text":"hello"}},{"name":"translate","arguments":{"text":"hello","language":"de"}}]' -rate 2000 -warmup 5s -duration 15s -label mcp-kong-2000 -out bench/results/mcp/kong-2000.json
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/b2cc3248f9879d3fdc41c84f0c7a288fa36508c4bcf15d9c11b53352cedc5803 -interval 100ms -duration 10s
authzcollect memory -cgroup /sys/fs/cgroup/memory/docker/b2cc3248f9879d3fdc41c84f0c7a288fa36508c4bcf15d9c11b53352cedc5803 -interval 100ms -duration 35s
```

This file and its charts are written from the results by

```
go run ./bench/cmd/authzreport -run bench/results/run.json
```

and `-check` fails if they differ from what the results give.
