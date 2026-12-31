# Monitoring authz

Dashboards and alert rules for one authz deployment, written against the
metrics every part exposes on `/metrics` (with `authz run`, any part's
`/metrics` shows all of them).

| File | What |
|---|---|
| `dashboards/signin.json` | Sign-in and forward-auth: logins by result and reason, sessions, decisions, the time each forward-auth stage takes, checks, step-ups, server errors |
| `dashboards/checks.json` | Checks: rate, latency, cache hit ratio, dispatches per check, in-process engine stages, API routes and errors, audit |
| `dashboards/mcp.json` | MCP gateway: calls by outcome, busiest tools, the time each stage of a call takes, stage errors, upstreams and their circuit breakers, quarantined definitions, approvals, limits, audit and span export |
| `alerts.yml` | Prometheus alerting rules: groups `authz-signin`, `authz-checks`, `authz-mcp` and `authz-platform` (span export, series caps, and the event stream's lag, drops, dead letters and monitor) |

**Grafana.** Import each dashboard (Dashboards, New, Import) and pick the
Prometheus data source; the dashboards have one `datasource` variable and no
other assumptions about job or instance labels. Or provision them from this
directory with a file provider.

**Prometheus.** Add the rules file to `rule_files` and reload. The
thresholds are starting points, set for a small deployment: tune them to
your traffic. Severities are `critical` (users are refused or the audit log
is failing), `warning` and `info`.

**Stage timings.** `authz_stage_duration_seconds{stage,outcome}` times each
stage of a request for all traffic, whether its trace is sampled or not:

| Stage | Part | Error when |
|---|---|---|
| `authn.forward_auth` | gateway | never: the decision itself |
| `authn.session` | gateway | never |
| `authn.decide` | gateway | the rule's relationship check could not be made |
| `authz.check`, `authz.check_bulk`, `authz.lookup_resources`, `authz.lookup_subjects`, `authz.write`, `authz.delete` | serve, under `authz run` | the operation returned an error |
| `mcp.call_tool` | mcp | the call ended in an outage (a 5xx answer) |
| `mcp.policy` | mcp | a tool rule's relationship check could not be made |
| `mcp.approval` | mcp | the approval store failed |
| `mcp.upstream`, `mcp.list_tools` | mcp | the upstream failed |
| `mcp.authenticate` | mcp | never: a refused credential is an answer |
| `mcp.audit_started`, `mcp.audit_result` | mcp | the audit log could not take the call's record |

**Kept in step with the code.** Every query and rule here is checked by
`TestMonitoring` (internal/platform/metrics) against
`internal/platform/metrics/testdata/names.golden`, the list of every metric
family, label name and stage the platform has; renaming a metric without
updating these files fails the build.
