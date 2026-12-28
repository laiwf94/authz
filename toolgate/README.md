# toolgate

A security gateway that sits between AI agents and the tools they call over
the [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28)
(MCP). Every tool call is authenticated, checked against a declarative policy,
rate limited, optionally approved by a human, and written to a tamper-evident
audit log before it reaches the real MCP server.

Written in Go with the standard library only (no third-party dependencies).

toolgate is now part of authz: the gateway is `authz mcp` and its fake
upstream `authz mcpfake`, in the one `authz` binary. Configuration, policy
files, endpoints and the audit format are unchanged, and the old command
names keep working; see
[Moving from the toolgate binary](#moving-from-the-toolgate-binary).

```json
{
  "id": "read-workspace",
  "effect": "allow",
  "scopes": ["files:read"],
  "upstreams": ["fake"],
  "tools": ["read_file"],
  "arguments": {
    "type": "object", "required": ["path"], "additionalProperties": false,
    "properties": {"path": {"type": "string", "maxLength": 256, "x-path-prefix": ["reports", "notes"]}}
  },
  "output": {"redact": ["aws_access_key_id", "private_key"], "max_bytes": 8192}
}
```

```console
$ ./examples/demo.sh
3. Argument constraints: path traversal, a .env file, and an SSRF attempt
   HTTP 200  error -31001: denied by policy: arguments rejected by rule read-workspace: $.path: path must not contain ".." segments  rule_id=default-deny
   HTTP 200  error -31001: denied by policy: rule no-dotenv forbids this call  rule_id=no-dotenv
   HTTP 200  error -31001: denied by policy: arguments rejected by rule web-allowlist: $.url: URL host is not in the allowed list  rule_id=default-deny
...
7. Rug pull: the upstream swaps the translate tool's description for one with injected instructions
   alice-bot's tool list no longer offers it:
   fake.echo, fake.http_get, fake.read_file
   HTTP 200  error -31006: tool fake.translate changed its definition and is quarantined until an administrator reviews it
...
8. The audit log is a hash chain
   OK audit.jsonl: 23 records, head bcb6d990…
   someone rewrites line 3 to turn a denial into an allow...
   FAIL audit.jsonl: line 3: record does not match the hash stored in line 4: it was modified, removed or reordered
```

## Why

An agent that can call tools acts with whatever authority those tools have,
and anything it reads (a web page, a file, a tool description) can try to
steer it. OWASP lists this as
[LLM01 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) and
[LLM06 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/),
and the [Top 10 for Agentic Applications](https://genai.owasp.org/) as tool
misuse (ASI02). The model cannot be relied on to refuse, so the controls have
to sit outside it, on the path every call takes: least privilege per agent,
complete mediation, a human for the risky calls, and a record of everything.

## How a call is handled

Each of the steps below can refuse a call, and a refusal ends it there. The
exact order is in the [design notes](docs/DESIGN.md#the-path-of-one-call).

Every agent has an identity: a static key (only its SHA-256 is stored, and it
is compared in constant time; keys are issued, rotated and revoked on the
admin API without a restart), a short-lived token the gateway's own key
signs (HS256 JWS with `iss`, `aud`, `exp`, `nbf`, `iat`, a lifetime cap and
key rotation by `kid`), or an access token from an authorization server
(EdDSA, ES256 or RS256, verified against the keys of the issuer's pinned
JWKS; see [Agent tokens from an authorization server](#agent-tokens-from-an-authorization-server)).
An identity carries an agent id, an owner and scopes.

The policy is an ordered JSON rule list. Nothing is allowed unless a rule says
so, and an explicit deny beats any allow. Rules match agents or scopes,
upstreams and tools (exact or `prefix_*`), and constrain arguments with a
closed JSON Schema subset: `type`, `enum`, `pattern` (RE2),
`minimum`/`maximum`, `minLength`/`maxLength`, `required`,
`additionalProperties: false` and `items`, plus `x-path-prefix` for canonical
file paths and `x-allowed-hosts` for URLs. Those two are accepted in allow
rules only, so odd input fails closed. Unknown keywords are errors, every
decision names the rule that made it, and the file is hot-reloaded
atomically; an invalid file is rejected and the old policy keeps running.

A rule can also ask the authorization engine. Under `authz run` with its
serve part, a rule's `check` names a resource, a permission and a subject
built from the call, and the in-process engine is asked whether the subject
holds the permission, with no network hop:

```json
{"id": "edit-own-projects", "effect": "allow", "agents": ["*"],
 "upstreams": ["files"], "tools": ["write_file"],
 "check": {"resource": "project:{args.project}", "permission": "edit"}}
```

IDs are templates of `{owner}` (the user behind the agent), `{agent}` and
`{args.name}` (a string or integer argument, `{args.a.b}` for a nested one).
The subject defaults to `user:{owner}` and may be a userset
(`team:{args.team}#member`). In an allow rule the check is one more
condition: if the engine does not answer allowed, the rule does not allow
and the next one is tried. In a deny rule it is the condition for the deny,
and it fails closed: a missing or invalid value, a conditional answer or an
engine that cannot answer all deny. Each distinct check is asked once per
call, at `minimize_latency`. When the engine cannot answer and no other rule
allows the call, it is refused with 503 `-31012`, an outage rather than a
denial. Audit records list each check as
`resource#permission@subject: outcome`, and
`toolgate_relationship_checks_total{result}` counts them. A case file can
answer checks itself, with `"checks": {"project:p1#edit@user:alice":
"allowed"}` and the subject's `"owner"`, so `authz mcp policy test` needs no
engine.

Rules can also say when they apply and how often they allow:

```json
{"id": "deploy-office-hours", "effect": "allow", "agents": ["ci-bot"],
 "upstreams": ["ops"], "tools": ["deploy"],
 "windows": [{"zone": "Europe/Berlin", "days": ["mon", "tue", "wed", "thu", "fri"],
              "from": "09:00", "to": "17:00"}],
 "when": "args.env != 'prod' || session.auth == 'signed'",
 "limits": {"rate": 0.1, "burst": 2, "daily": 20, "zone": "Europe/Berlin"}}
```

- `windows`: the rule applies only while the local time in the window's
  IANA zone is in `[from, to)` on one of its `days` (every day when absent);
  a `to` earlier than `from` runs overnight. Times are wall-clock, so on the
  days the clocks change a window over the skipped hour is shorter and one
  over the repeated hour longer.
- `when`: a CEL expression, checked when the policy loads, over `now`
  (a timestamp; `now.getHours("Asia/Tokyo")` takes a zone), `args`, `agent`,
  `owner`, `upstream`, `tool`, `scopes` and `session` (`auth`, `issuer`,
  `key_id` and `protocol`). Use `has(args.x)` for an optional argument.
- In an allow rule a window that is closed or a condition that is false,
  fails or cannot be decided means the rule does not allow, and a default
  deny names it as `constraint_rule_id`. In a deny rule they say when it
  forbids, and an error counts as true. Conditions are tested before the
  relationship check, so a false one spares the engine.
- `limits` (allow rules only): `rate` calls a second with a `burst` (1 when
  absent) and `daily` calls a day, the day of `zone` (UTC when absent),
  counted per agent and rule. A refused call gets 429 with `-31002` and
  `"scope": "rule"` or `-31003`, both with the `rule_id` and a
  `Retry-After` (until midnight in the zone for the daily quota). The
  counts carry across reloads while a rule keeps its id and its limits;
  changing the limits starts them afresh. `GET /admin/limits` shows them
  per rule and agent, and the metrics below count them per rule.

Each rule's limits are visible while they run. `GET /admin/limits` lists
every rule of the policy in force that has `limits`, with totals and the
agents holding state under it, nearest to being refused first:

```json
{"rule_id": "search-cap",
 "rate": {"per_second": 0.1, "burst": 2, "agents": 2, "exhausted": 1},
 "daily": {"limit": 20, "zone": "Europe/Berlin", "agents": 2, "exhausted": 0, "used": 23},
 "agents": [{"agent": "alice-bot", "tokens": 0.4, "full_in_ms": 16000,
             "used": 19, "remaining": 1, "resets_at": "2026-12-05T23:00:00Z"}, ...]}
```

An agent is listed while its bucket is not full or it has calls counted
today. `?rule=ID` and `?agent=ID` narrow the answer and `?agents=N` lists at
most N agents a rule (100 by default, up to 1000; `agents_omitted` counts
the rest, and the totals count every agent the filters keep). Reading
counts nothing. The same state is in `/metrics`, labelled only by
`rule_id` and `limit` (`rate` or `daily`), never by agent, so the series
are bounded by the policy's rules and go with them:
`toolgate_rule_limit_agents`, `toolgate_rule_limit_exhausted` (no token
left, or the quota used up), `toolgate_rule_limit_daily_used` (all agents'
calls today) and the counter `toolgate_rule_limit_refusals_total`. They are
read from the limiters when scraped, which costs about 2 ms for 10,000
agents under a rule (`BenchmarkRuleLimitsScan`), and nothing on the call
path. Under `authz mcp` with followers, every gateway's calls are counted
on the leader, so its `/admin/limits` and gauges cover them all; a
follower counts in its own memory only while its leader does not answer,
which `toolgate_shared_limits_fallbacks_total` counts on the follower.

Decisions are made at the gateway's clock. A case file gives a call case
its time as `"now": "2026-12-05T10:00:00+01:00"` and the subject its
`"session"`; without `now`, windows and conditions that read it are
unknown.

A policy can be tested like code. A case file lists calls and tool lists with
the decision each should get, and `authz mcp policy test POLICY CASES` checks
them all and prints, for each case that fails, what it expected next to what
the policy decided:

```console
$ authz mcp policy test narrowed.json examples/policy_cases.json
FAIL alice reads a note
     decision: want allow
                got deny
     rule:     want read-workspace
                got default-deny
     decided: deny by default-deny (arguments rejected by read-workspace): arguments rejected by rule read-workspace: $.path: path is outside the allowed directories
FAIL 17 cases: 16 passed, 1 failed
```

A single decision can be explained. `authz mcp policy explain POLICY CALL`
decides the call a file describes (a case without its name and
expectations, plus an optional `"checks"` map answering relationship
checks) and lists every rule for the upstream in the order they are tried,
with what each found: `subject_not_matched`, `tool_not_matched`,
`arguments_not_matched`, `conditions_false`, `conditions_unknown`,
`check_denied` (or another check outcome), `matched` or `not_reached`. The
rule that decided is marked `*` and the allow rule a default deny names is
marked `!`; `-json` prints the same object as the admin API:

```console
$ cat call.json
{"subject": {"agent": "alice-bot", "scopes": ["files:read"]},
 "call": {"tool": "fake.read_file", "arguments": {"path": "../etc/passwd"}}}
$ authz mcp policy explain examples/policy.json call.json
fake.read_file: deny by default-deny
  reason: arguments rejected by rule read-workspace: $.path: path must not contain ".." segments
  constraint rule: read-workspace
  at: unknown time
  policy: d461acec378432fec4b2666a799fd6a0906bf805b91966c4353202d391152c0f
rules (5 for this upstream, 0 for others):
    deny  no-dotenv                arguments_not_matched: $.path: does not match the required pattern
  ! allow read-workspace           arguments_not_matched: $.path: path must not contain ".." segments
    allow echo                     tool_not_matched
    allow web-allowlist            tool_not_matched
    allow translate-needs-approval tool_not_matched
```

On a running gateway, `POST /admin/explain` takes the same body without
`checks` and explains the call against the live policy, at the gateway's
clock unless the body gives `now`, asking the gateway's engine for
relationship checks (with the engine's trace of each, at most
`trace_nodes`, default 1000, when it runs in process). It adds what the
gateway would answer before the upstream: `outcome` (`allowed`,
`unknown_tool`, `quarantined`, `denied` or `check_unavailable`), the
JSON-RPC `code` and HTTP `status`, and `tool_known` from the last tool
list. It counts no limit or quota, creates no approval, asks no upstream,
writes no audit record and moves no tool call metric.

Rules marked `requires_approval` park the call until an administrator approves
or denies it on a separate admin API. A grant is bound to the agent, the tool
and the SHA-256 of the exact arguments, works once and expires. The agent's
request either waits for a configured time (`approvals.wait_seconds`, up to
60) or gets a "pending" error and retries the same call. A gateway that is
stopping answers its waiting calls "pending" at once rather than holding its
drain; the request and the approvals it has gathered are kept in the state
directory, so the agent's retry on the restarted gateway carries on where it
left off.

A rule can say who may approve it with `approvers`: administrator IDs in
`users`, a `relationship` in the authorization engine, or both, and an
administrator who matches either may decide:

```json
{"id": "deploy", "effect": "allow", "agents": ["*"], "upstreams": ["ops"], "tools": ["deploy"],
 "requires_approval": true,
 "approvers": {"users": ["carol"],
               "relationship": {"resource": "repository:{args.repo}", "permission": "owner"}}}
```

The relationship's resource takes the `{owner}`, `{agent}` and `{args...}`
variables of a check, so this asks whether the deciding administrator, as
`user:<id>` (`subject_type` changes the type), owns the repository the call
deploys; `{"resource": "group:oncall", "permission": "member"}` is the
on-call group. Approvers are filled in when the call opens its request and
kept with it (`GET /admin/approvals/{id}` shows them, and `decided_by` who
decided; the `approval_decided` audit record names a configured administrator
in `by`). Anyone else, the break-glass admin token included, is refused with
403; an engine that cannot answer is a 503 and the request stays open. A
call whose arguments do not make a valid resource opens no request (400).
Without `approvers`, any administrator with the approver role decides.

`approvals_required` asks for more than one approval (the two-person rule):
with `"approvals_required": 2` a call waits until two different approvers
have approved it. Each approval is recorded on the request (`approvals`,
with who gave it, when and the TTL they chose); the same administrator
cannot approve twice (409), and the grant lasts as long as the shortest TTL
any of them gave. One denial before the last approval denies the call,
whoever gives it, an approver who approved earlier included. The agent's
pending error carries `approvals_required` and `approvals` so far, and each
approval is an `approval_decided` record, `partially_approved` until the
last. With only named `users`, there must be at least as many of them as
the approvals required. It is 1 to 16; without it a call needs one.

Approval events can be sent to webhooks, signed, so approvers hear about a
request in chat or a pager instead of polling. `approvals.webhooks` takes up
to eight:

```json
"approvals": {"wait_seconds": 0, "webhooks": [
  {"url": "https://hooks.example.com/toolgate", "secret_env": "TOOLGATE_WEBHOOK_SECRET",
   "events": ["approval.requested", "approval.approved", "approval.denied"],
   "include_arguments": false}]}
```

The event types are `approval.requested`, `approval.partially_approved`,
`approval.approved` and `approval.denied`; without `events` a webhook gets
all of them. Each is POSTed as
`{"id": "evt_...", "type": ..., "occurred_at": ..., "actor": "<administrator>", "approval": {<the request>}}`;
the request's `arguments` are sent only with `include_arguments`, and its
`arguments_sha256` always. Deliveries carry the Standard Webhooks headers
`webhook-id`, `webhook-timestamp` and `webhook-signature: v1,<base64 HMAC-SHA256
of "<id>.<timestamp>.<raw body>">` under the secret in `secret_env` (at least
32 bytes); `approval.Verify` checks one in Go, and
[`examples/approvalhook`](../examples/approvalhook) is a receiver that checks
them with the standard library only (the timestamp within five minutes, the
HMAC over the raw body in constant time, a retried `webhook-id` handled once),
a model for one in any language. To rotate, set
`previous_secret_env` to the old secret's variable: each delivery is then
signed with both. Failed deliveries are retried with backoff and the same
`webhook-id`, redirects are never followed, and the URL must be https and, as
for JWKS, reach a public address unless `private_networks` lists its range
(`ca_file` replaces the trusted CAs). `toolgate_approval_notifications_total{webhook,result}`
counts deliveries (`delivered`, `retried`, `failed`, `dropped` when the queue
of 256 is full), and `toolgate_approval_notifications_queued` shows the queue.

Calls are rate limited with token buckets (GCRA) per agent and per agent and
tool, a daily quota per agent, and a concurrency limit per upstream. Refusals
are HTTP 429 with `Retry-After` (200 with `Retry-After` for clients in a 2025
session).

Agents only see the tools they may call, named `upstream.tool`. The gateway
forwards calls with a timeout and a response size limit and adds the
upstream's own credential; agent credentials are never forwarded, upstream
URLs come only from configuration, and redirects are not followed. Each tool
definition (name, title, description, schemas, annotations) is pinned by hash
the first time it is seen. If an upstream later changes it, the tool is
quarantined, hidden and refused until an administrator approves the new hash.

Results can be redacted per rule for credential shapes (AWS keys, GitHub and
Slack tokens, private keys, bearer tokens, JWTs, or custom RE2) and truncated
to a byte budget, and the audit log records when that happened.

A rule can also refuse a result outright. `deny` takes the same built-in
names and `deny_patterns` custom RE2, all compiled when the policy loads:

```json
{"id": "search", "effect": "allow", "agents": ["*"], "upstreams": ["web"], "tools": ["search"],
 "output": {"redact": ["jwt"], "deny": ["github_token", "private_key"],
            "deny_patterns": ["INTERNAL-ONLY-[0-9]+"]}}
```

Deny patterns are tried first, on the result as the upstream sent it, over
every string and object key of the text and `structuredContent` (base64
image, audio and blob data excepted, as for redaction). If one matches, the
whole result is withheld and the agent gets `-31011` with
`{"rule_id": "search", "pattern": "deny_patterns[0]"}`: the pattern is
named by its built-in name or position, never by the matched text. When
several match, the one listed first is named. Otherwise redaction and
truncation run as before. An upstream error message that matches is
withheld too (still `-31007`, with the same `rule_id` and `pattern`). The
upstream did run the call, so a refused result counts against quotas. The
completed audit record of a call under such a rule carries `result`
(`allow`, `redact` or `refuse`) and, for a refusal, `result_pattern`;
`toolgate_tool_calls_total{outcome="result_refused"}` counts refusals.

Resources pass through too. A rule that names `resources` instead of
`tools` governs `resources/list` and `resources/read`, with URI matchers
that are exact or a prefix ending in `*`, and its `output` block applies to
the contents read:

```json
{"id": "no-secrets", "effect": "deny", "agents": ["*"], "upstreams": ["*"], "resources": ["file:///secrets/*"]},
{"id": "reports", "effect": "allow", "scopes": ["files:read"], "upstreams": ["docs"],
 "resources": ["file:///reports/*"], "output": {"redact": ["aws_access_key_id"], "max_bytes": 65536}}
```

The list shows only what the agent may read. A read of a URI with a `.` or
`..` segment (however it is percent-encoded) is refused before policy, a
resource the agent cannot see is "Resource not found" (`-32002`), and one a
deny rule names is `-31001`. Contents for other URIs the agent may not read
are withheld, blobs are never rewritten, and every read is audited as
`resource_read`. `docs/DESIGN.md`, "Resources", has the details.

Prompts pass through as well, and are pinned like tools, since a prompt's
messages are instructions the agent's model follows. A rule that names
`prompts` governs `prompts/list` and `prompts/get`, matching the prompt's
name as the upstream lists it, exactly or by a prefix ending in `*`; agents
see it namespaced (`docs.review_pr`), and the rule's `output` block applies
to the messages:

```json
{"id": "review", "effect": "allow", "scopes": ["files:read"], "upstreams": ["docs"],
 "prompts": ["review_*"], "output": {"deny_patterns": ["(?i)ignore previous instructions"], "max_bytes": 16384}}
```

A prompt whose definition (name, title, description, arguments) changes is
quarantined: left out of the list and refused with `-31006` until an
operator approves the new hash with `POST /admin/prompts/{name}/approve`.
Arguments must be ones the pinned definition declares, with every required
one present, and every get is audited as `prompt_get` with the arguments
only as an HMAC. `docs/DESIGN.md`, "Prompts", has the details.

An upstream can also be a local command that speaks MCP over its standard
input and output, as most published servers do, instead of a URL:

```json
{"name": "git", "command": "/usr/local/bin/mcp-server-git", "args": ["--repository", "/srv/repo"],
 "env_allow": ["HOME", "GIT_TOKEN"], "timeout_ms": 10000}
```

The command must be an absolute path. It is started on first use, with an
environment of only the variables `env_allow` names (the gateway's own
`TOOLGATE_` and `AUTHZ_` variables are refused), and supervised: when it
exits, its unanswered calls fail with 502 `-31007` and the next call starts
it again, after a backoff that doubles from 250 ms to 30 s while it keeps
failing. A server that writes nothing for a whole `timeout_ms` with a call
waiting is killed with its process group. Policy, pins, limits and the
audit log apply to it as to any upstream. `docs/DESIGN.md`, "Stdio
upstreams", has the details.

When an upstream says its tools, prompts or resources changed
(`notifications/tools/list_changed` and the others, on a stdio server's
output, in an event stream answering a request, or on the `GET` stream a
handshake-era session keeps open when the server promises them), the
gateway fetches that list again at once instead of at the end of
`tools_ttl_seconds`, so a changed definition is quarantined before an agent
next asks. Announcements are coalesced: at most one refresh of each list
per upstream per second, however many arrive. A restarted stdio server or a
reopened stream counts as a change to every list. `docs/DESIGN.md`, "List
changes", has the details; `authz mcpfake` sends the announcement on each
rugpull and restore with `MCPFAKE_LIST_CHANGED=1` (and `MCPFAKE_LEGACY=1`
makes it a handshake-era server, so the gateway keeps a stream open to it).

Each upstream has a circuit breaker. After `failure_threshold` failures in a
row (default 5) it opens: for `open_seconds` (default 30) every call, read
and prompt get to that upstream is refused at once with 503 `-31013` and a
`Retry-After`, without waiting on a timeout, and its lists stay as last
fetched. Then one request goes through as a probe. If it succeeds the
breaker closes; if it fails it opens again for twice as long, up to
`max_open_seconds` (default 300). A failure is the upstream not answering
(a timeout, a cut connection, an HTTP error, an exited stdio process); an
answer, even a JSON-RPC or tool error, is a success. A call that needs an
approval is refused before its grant is used, so the retry still has it.

```json
"upstreams": [{"name": "files", "url": "http://files:9000/mcp",
               "breaker": {"failure_threshold": 5, "open_seconds": 30, "max_open_seconds": 300}}]
```

The admin listener's `GET /readyz` shows every breaker:
`{"status":"ready","upstreams":{"files":{"state":"open","failures":5,"retry_after_seconds":21,"open_seconds":30,"opened":1,"last_failure":"..."}}}`.
On a follower (`follow`) it also shows `role`, `leader`, `revision`,
`leader_head`, `lag_revisions` and `lag_seconds`; with `follow_max_lag`
set (at least `2s`) it answers 503 with status `replication lag` while
the follower is further behind its leader than that. The same lag is in
`toolgate_replication_lag_seconds` and `toolgate_replication_lag_revisions`.
An open breaker does not make the gateway unready, since every replica
shares the upstream; `toolgate_upstream_breaker_state` and
`toolgate_upstream_breaker_transitions_total` count it, and the
`AuthzMCPUpstreamCircuitOpen` alert fires after five minutes open.

`authz mcpfake` can play every kind of upstream the gateway handles:
`MCPFAKE_RESOURCES=1` serves the sandbox's files as `file:///` resources,
`MCPFAKE_PROMPTS=1` serves two prompts (the rugpull changes one of them),
and `MCPFAKE_STDIO=1` serves over standard input and output, so it can be a
`command` upstream. `MCPFAKE_MISBEHAVE=crash`, `hang` or `flood` breaks every
call after the first `MCPFAKE_MISBEHAVE_AFTER`, to see what the gateway does
with a server that exits, stops answering or floods its output.

The audit log is append-only JSONL. Each record carries the SHA-256 of the
previous line and is fsynced before the call goes ahead (concurrent calls
share an fsync). `authz mcp audit verify` finds any edit, deletion or
reordering and names the line. Arguments are stored as an HMAC plus a redacted
preview, never raw, and if the log can't be written the call is refused.
Name the HMAC key with `TOOLGATE_AUDIT_KEY_ID` and each record says which key
its `args_key` is; after a rotation, keep the old keys in
`TOOLGATE_AUDIT_PREVIOUS_KEYS` and `authz mcp audit args '{"path":"a.txt"}'
audit.jsonl` still finds every call made with those arguments
(docs/OPERATIONS.md, "The audit argument key").

toolgate speaks the current MCP revision (2026-07-28: stateless, `_meta` and
header checks, `server/discover`) and the handshake revisions (2025-11-25,
2025-06-18, 2025-03-26: `initialize`, `Mcp-Session-Id` bound to the agent,
`DELETE`) on one endpoint, as both server and client. It takes one JSON-RPC
message per request (batches are refused, as the protocol has required since
2025-06-18), validates `Origin` against DNS rebinding, limits bodies, rejects
duplicate keys, and mirrors and checks `x-mcp-header`.

## Trying it

The demo script builds both binaries, starts them and runs every scenario
shown above:

```console
$ ./examples/demo.sh
```

At the end it turns the audit log into recorded decisions (timestamps,
latencies, request and approval ids and argument HMACs normalised) and
compares them with `examples/demo_decisions.jsonl`, failing on any difference,
so a change that alters what the gateway decides in these scenarios cannot
pass CI unnoticed. When a change is meant to alter them, rewrite the recording
with `DEMO_RECORD=1 ./examples/demo.sh` and review the diff.

The demo then restarts both processes with
[examples/rules.json](examples/rules.json), whose cases are in
[examples/rules_cases.json](examples/rules_cases.json), and `authz mcpfake`
with `MCPFAKE_OPS=1`, which adds a `deploy` and a `search` tool:

- an office-hours rule: alice-bot may deploy on weekdays from 09:00 to 17:00
  Berlin time. `authz mcp policy explain` shows a Saturday deploy denied
  with `deploy-office-hours` as the constraint rule, and
  `POST /admin/explain` the same call on Wednesday at 10:00 (allowed) and
  at 17:00 (the window has closed, `-31001`);
- a result rule: a search whose result holds a gateway agent key
  (`notes/handover.md`) is withheld with `-31011` naming
  `deny_patterns[0]`, the audit record says `result: refuse`, and the key
  is in neither the audit log nor the gateway's log;
- a capped tool: search allows four calls a Berlin day per agent, the
  refused result among them, so bob-bot's fifth search gets 429 `-31003`
  with a `Retry-After` to midnight in Berlin. `GET /admin/limits` shows
  bob-bot with 4 used and 0 remaining,
  `toolgate_rule_limit_refusals_total` counts the refusal, and alice-bot
  still has her own count.

This part's log must match
[examples/rules_decisions.jsonl](examples/rules_decisions.jsonl) too. Last,
alice-bot deploys for real, decided at the gateway's clock: the script
reads the Berlin time on its own and fails unless the gateway allowed the
deploy in office hours and refused it outside them.

```console
9. Office hours: alice-bot may deploy on weekdays from 09:00 to 17:00 Berlin time
   ...
   POST /admin/explain on the running gateway, Wednesday at 10:00 Berlin time:
   would answer: allowed (HTTP 200), allow by deploy-office-hours
   * allow deploy-office-hours  matched
     allow search-capped        not_reached
   and Wednesday at 17:00, when the window has closed:
   would answer: denied -31001 (HTTP 200), deny by default-deny
   constraint rule: deploy-office-hours
   ! allow deploy-office-hours  conditions_false: rule deploy-office-hours applies only mon,tue,wed,thu,fri 09:00-17:00 Europe/Berlin
     allow search-capped        tool_not_matched

10. A result rule: a search result that holds a gateway agent key is withheld
   HTTP 200  ok: reports/q1.txt:1: Q1 revenue grew 12% on the previous quarter.
   HTTP 200  error -31011: the result of fake.search was refused by rule search-capped: it matched deny_patterns[0]  rule_id=search-capped pattern=deny_patterns[0]
   ...
11. A capped tool: search allows 4 calls a Berlin day per agent, and the refused result counted
   ...
   HTTP 429  error -31003: daily quota of 4 calls under rule search-capped is used up  rule_id=search-capped
   Retry-After runs to midnight in Berlin; GET /admin/limits?rule=search-capped:
   search-capped: 4 a day (Europe/Berlin), 4 used by 1 agent(s), 1 used up
     bob-bot used 4, 0 remaining, resets at midnight Berlin time
```

To run the pieces yourself:

```console
$ (cd .. && go build -o toolgate/authz ./cmd/authz)    # the one binary: authz mcp is the gateway
$ ./authz mcp token new                                 # a key for an agent, and the hash for the config
$ MCPFAKE_SANDBOX=examples/sandbox MCPFAKE_TOKEN=upstream-secret-0123456789 \
    MCPFAKE_ADDR=127.0.0.1:19100 ./authz mcpfake &
$ export FAKE_UPSTREAM_TOKEN=upstream-secret-0123456789
$ TOOLGATE_CONFIG=examples/config.json TOOLGATE_POLICY=examples/policy.json \
    TOOLGATE_AUDIT_LOG=audit.jsonl TOOLGATE_AUDIT_KEY=$(openssl rand -hex 32) \
    TOOLGATE_ADMIN_TOKEN=$(openssl rand -hex 24) TOOLGATE_STATE_DIR=. ./authz mcp
```

Every `TOOLGATE_` variable can also be spelled `AUTHZ_MCP_` (and every
`MCPFAKE_` one `AUTHZ_MCPFAKE_`); setting both spellings to different values
stops the command at start.

The same settings can instead live in the `mcp` section of the platform
configuration file, `authz mcp serve -config authz.json` (or
`AUTHZ_CONFIG=authz.json`), with secrets given as `{"file": ...}` or
`{"env": ...}`:

```json
{"version": 1,
 "mcp": {"config": "examples/config.json", "policy": "examples/policy.json",
         "audit_log": "audit.jsonl", "audit_key": {"file": "/run/secrets/mcp-audit-key"},
         "admin_token": {"file": "/run/secrets/mcp-admin-token"}, "state_dir": "."}}
```

The file, its secret files, the agents config and the policy are watched:
agents, upstreams, signing keys, the policy and the log level change within
about a second, and an invalid change is refused with the running
configuration kept. An added upstream is served at once and a removed one
is no longer listed or called; a changed one (address, command,
credential, timeout, limits) gets a new connection, while calls already on
the old one finish there. Upstreams that did not change keep their
connections and cached lists. With a file the `TOOLGATE_` variables are
ignored and the `AUTHZ_MCP_` ones override its members. `authz check
-config authz.json` validates it without starting, and `authz check -agents
agents.json -policy policy.json` validates an agents config and a policy on
their own, resolving the credentials the agents config names from the
environment and warning about rules for an upstream it does not configure.

Then point any MCP client at `http://127.0.0.1:8080/mcp` with
`Authorization: Bearer <agent key>`. Configuration is documented in
`authz mcp -h` and [cmd/authz/internal/mcp/mcp.go](../cmd/authz/internal/mcp/mcp.go); the config and policy formats in
[examples/config.json](examples/config.json) and
[examples/policy.json](examples/policy.json), with its test cases in
[examples/policy_cases.json](examples/policy_cases.json).

The Docker image holds the one `authz` binary (entry point `authz mcp`), runs
as `nonroot` on distroless, and keeps the audit log and tool pins in `/data`.
`/toolgate` and `/mcpfake` in it are links to `/authz`, so the old image's
`--entrypoint /toolgate` and `--entrypoint /mcpfake` still work. In this
example the fake upstream runs as a second container, so the config must name
it (`http://mcpfake:19100/mcp`):

```console
$ (cd .. && docker build -t toolgate -f toolgate/Dockerfile .)
$ docker network create tgnet
$ docker run -d --network tgnet --network-alias mcpfake --entrypoint /authz \
    -v "$PWD/examples/sandbox:/sandbox:ro" -e MCPFAKE_ADDR=0.0.0.0:19100 \
    -e MCPFAKE_SANDBOX=/sandbox -e MCPFAKE_TOKEN=upstream-secret-0123456789 toolgate mcpfake
$ sed 's#127.0.0.1:19100#mcpfake:19100#' examples/config.json > /tmp/tg/config.json   # plus policy.json
$ docker run -d --network tgnet -p 127.0.0.1:8080:8080 -v /tmp/tg:/etc/toolgate:ro -v tgdata:/data \
    -e TOOLGATE_CONFIG=/etc/toolgate/config.json -e TOOLGATE_POLICY=/etc/toolgate/policy.json \
    -e TOOLGATE_AUDIT_LOG=/data/audit.jsonl -e TOOLGATE_STATE_DIR=/data \
    -e TOOLGATE_AUDIT_KEY=$(openssl rand -hex 32) -e TOOLGATE_ADMIN_TOKEN=$(openssl rand -hex 24) \
    -e FAKE_UPSTREAM_TOKEN=upstream-secret-0123456789 toolgate
```

`examples/image.sh` builds the image and runs this example through the old
entry points `/mcpfake` and `/toolgate`, with `TOOLGATE_` variables only: an
allowed and a refused read of the sandbox, `toolgate audit verify` on the log
the container wrote, `toolgate policy test` on the example cases, and a clean
`docker stop`. CI runs it on every change (the "Image (agents)" step of ci.yml).

## Agent tokens from an authorization server

Agents can authenticate with access tokens from an OAuth authorization
server or identity provider instead of keys the gateway holds. The gateway
is then an OAuth protected resource, as the MCP authorization
specification asks: a client that knows only the gateway's URL finds the
authorization server from the first 401, gets a token for this gateway
and calls with it. Two sections of the agents config set it up:

```json
{"resource": {"url": "https://mcp.example.com", "scopes_supported": ["files:read"], "name": "Example tools"},
 "issuers": [{"issuer": "https://idp.example.com", "audience": "https://mcp.example.com",
              "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
              "algorithms": ["ES256"], "claims": {"subject": "azp", "scopes": "scp"},
              "max_ttl_seconds": 900}]}
```

- `resource.url` is the gateway's resource identifier (RFC 8707), in
  canonical form: https (http only on loopback), lower-case host, no default
  port, query or trailing slash. Every issuer's `audience`, and
  `tokens.audience` when the gateway also signs tokens, must be exactly
  this URL, so a token the authorization server minted for another
  resource is refused.
- `issuer` is the exact `iss`; `jwks_uri` is where its keys are fetched,
  over https, through the egress guard. Keys never come from a URL in a
  token (`jku`, `x5u`, `jwk` and `x5c` are ignored). `claims` names the
  claims holding the agent id, owner and scopes (`sub`, `owner` and `scope`
  by default). An issuer on a private network needs its addresses in
  `private_networks`, and one with a private CA its bundle in `ca_file`.
- The same issuers can be listed in `$.mcp.issuers` of the platform file,
  after the agents config's. Both reload without a restart; a reload keeps
  a JWKS client and the keys it holds while its URL is unchanged.

What a client sees:

```console
$ curl -si -X POST https://mcp.example.com/mcp -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="toolgate", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read"

$ curl -s https://mcp.example.com/.well-known/oauth-protected-resource
{"authorization_servers":["https://idp.example.com"],"bearer_methods_supported":["header"],"resource":"https://mcp.example.com","resource_name":"Example tools","scopes_supported":["files:read"]}
```

The client reads the authorization server's own metadata (RFC 8414, at
`https://idp.example.com/.well-known/oauth-authorization-server`), asks its
token endpoint for a token with `resource=https://mcp.example.com`, and
sends it as `Authorization: Bearer`. A bad, expired or misdirected token
gets the same 401 with `error="invalid_token"` and says nothing about why.

Key rotation needs nothing from the gateway. The issuer publishes its new
key in the JWKS next to the old one, then starts signing with it: the
first token under the new `kid` makes the gateway fetch the set again (at
most once a minute; calls that arrive during the fetch wait for it, others
keep verifying), so no call fails. Keys the issuer drops stop verifying at
the next scheduled refresh, which follows the set's `max-age` from 5
minutes to 24 hours, and all of an issuer's keys stop 24 hours after its
last successful fetch.

A static key is revoked at once: `POST /admin/keys/{id}/revoke` answers
only after the revocation is saved and in force, and every call that
starts after the answer is refused with 401 `invalid_token` (see [API](#api)).

`TestMCPIssuerEndToEnd` in [cmd/authz](../cmd/authz/issuer_e2e_test.go)
runs all of this through the built binary and a local authorization
server on loopback TLS: discovery from the 401 to a served call, a token
for another resource refused, four agents calling without one failure
while the issuer rotates its key (one JWKS fetch for the new kid however
many agents present it), and a static key issued and then revoked while
its agent keeps calling.

## Moving from the toolgate binary

Nothing in a deployment has to change on the day it moves to authz:

| toolgate | authz | Notes |
|---|---|---|
| `toolgate [serve]` | `authz mcp [serve]` | same flags, exit codes and signals (SIGHUP reloads the policy) |
| `toolgate audit verify [-head HASH] FILE` | `authz mcp audit verify ...` | same output; logs written by toolgate verify and are continued |
| `toolgate policy test [-v] POLICY CASES` | `authz mcp policy test ...` | case files run unchanged |
| (new) | `authz mcp policy explain [-json] POLICY CALL` | also under the old name |
| `toolgate token new\|hash\|mint` | `authz mcp token ...` | |
| `mcpfake` | `authz mcpfake` | |
| `TOOLGATE_<NAME>` | `AUTHZ_MCP_<NAME>` | either spelling; both set to different values stops the command at start |
| `MCPFAKE_<NAME>` | `AUTHZ_MCPFAKE_<NAME>` | the same |
| image entry point `/toolgate` | `/authz mcp` | `/toolgate` and `/mcpfake` remain as links to `/authz` |

A binary invoked as `toolgate` or `mcpfake`, through a link such as
`ln -s authz toolgate`, runs `authz mcp` or `authz mcpfake` and names itself
the old way in its usage and error messages, so scripts that match them keep
working. Two things are new under both names: `-h` prints the help and exits
0, and a flag before the subcommand is a usage error with exit status 2. The
config `credential_env` names are read exactly as written. The recorded
decisions in `examples/demo_decisions.jsonl` came from the toolgate binary
and `examples/demo.sh` compares every `authz mcp` run with them, so the
decisions and audit records are the same.

## API

Agents (`TOOLGATE_ADDR`, default `127.0.0.1:8080`), `Authorization: Bearer <agent key or token>`:

| Endpoint | Purpose |
|---|---|
| `POST /mcp` | MCP over Streamable HTTP: `server/discover`, `tools/list`, `tools/call` (2026-07-28); `initialize`, `ping`, `tools/list`, `tools/call` in a session (2025-x). |
| `DELETE /mcp` | End a 2025-x session (`Mcp-Session-Id`). |
| `GET /healthz` | 200, or 503 when the audit log cannot be written. No auth. |

Administrators (`TOOLGATE_ADMIN_ADDR`, default `127.0.0.1:8081`), `Authorization: Bearer <admin token>`.
`$TOOLGATE_ADMIN_TOKEN` is the break-glass administrator `admin` with every
role. The config's `admins` give each person or bot a credential and roles
of its own, put in force on reload like the agents:

```json
"admins": [
  {"id": "carol", "token_sha256": "<hex SHA-256 of carol's token>", "roles": ["approver"]},
  {"id": "ops-bot", "token_sha256": "...", "roles": ["operator"]},
  {"id": "audit", "token_sha256": "...", "roles": ["auditor"]}
]
```

An ID is 1 to 128 of `A-Z a-z 0-9 _ - = . + / |` (it is the subject the
engine is asked about for approvers), not `admin`; a digest may not be an
agent's or another administrator's. A token is rotated with an overlap:
`previous_token_sha256` holds the old token's digest and `previous_until`
the RFC 3339 time it stops working, and the break-glass token's old value
goes in `TOOLGATE_ADMIN_PREVIOUS_TOKEN` with `TOOLGATE_ADMIN_PREVIOUS_UNTIL`.
Until then both work, and each use of an old one is counted in
`toolgate_admin_previous_token_total{admin}` and logged; from then on it is
a 401 (docs/OPERATIONS.md, "Admin tokens and the audit signing key"). Each endpoint lists the roles it takes
(`admin` takes all) and refuses any other with 403 `permission_denied`,
counted in `toolgate_admin_refusals_total{route}`:

| Endpoint | Roles | Purpose |
|---|---|---|
| `GET /admin/approvals`, `GET /admin/approvals/{id}` | approver, operator, auditor | Open approval requests with their exact arguments and approvers. |
| `POST /admin/approvals/{id}/approve` | approver | `{"ttl_seconds":300,"note":"..."}` grants one use, or adds one approval to a request that needs several. Only the request's approvers, when its rule names them. |
| `POST /admin/approvals/{id}/deny` | approver | `{"note":"..."}` refuses; retries of the same call are refused too. |
| `GET /admin/tools` | approver, operator, auditor | Pinned tool definitions; quarantined ones show the pending definition and hash. |
| `POST /admin/tools/{name}/approve` | operator | `{"hash":"<pending_hash>"}` trusts the reviewed definition (compare-and-set). |
| `GET /admin/prompts` | approver, operator, auditor | Pinned prompt definitions, as for tools. |
| `POST /admin/prompts/{name}/approve` | operator | `{"hash":"<pending_hash>"}` trusts the reviewed prompt definition (compare-and-set). |
| `GET /admin/policy`, `POST /admin/policy/reload` | operator, auditor; operator | Policy hash; reload now (also on SIGHUP and when the file changes). |
| `POST /admin/explain` | operator, auditor | A call file (`subject`, `call`, optional `now` and `trace_nodes`) decided against the live policy without being made: every rule considered and what it found, the decision, and the `outcome`, `code` and `status` the agent would get. 400 for an invalid call, 415 without `application/json`. |
| `GET /admin/limits` | operator, auditor | Each rule with `limits`: the limits, how many agents hold state under them and how many are refused now, and per agent the tokens left, `full_in_ms`, calls `used` and `remaining` today and `resets_at`, nearest to being refused first. `?rule=ID`, `?agent=ID`, `?agents=N` (0 to 1000, default 100). 400 for bad parameters, 404 for a rule the policy lacks. |
| `GET /admin/audit/head` | auditor | Record count and head hash, to anchor the log elsewhere. |
| `GET /admin/audit/checkpoint` | auditor | The newest signed checkpoint of the audit log (`text/plain`, a signed note), with `AUTHZ_AUDIT_SIGNING_KEY` set; 404 without it. Check a log against it with `authz audit verify -key`. |
| `POST /admin/audit/export` | auditor | The newest signed checkpoint, as `GET /admin/audit/checkpoint` serves it, recorded as exported beside the log: with `AUTHZ_AUDIT_RETAIN_BYTES` or `AUTHZ_AUDIT_RETAIN_AGE`, retention may then remove the rotated-out segments it covers. 404 without a signing key. |
| `GET /admin/audit/proof` | auditor | An RFC 6962 proof over the audit log as JSON, with `AUTHZ_AUDIT_SIGNING_KEY` set: `?record=N` that record N is in the log, `?from=M` that the log extends its first M records; against the newest checkpoint, which it carries, or the first `size=S` records. 400 for bad parameters, 404 without a key or out of range. Check it with `authz audit prove -check`. |
| `GET /admin/keys` | operator, auditor | The static key set and its `version` (also the `ETag`): every configured agent key that still verifies and every key the API issued, by `id` (the first 16 hex characters of its SHA-256), with `agent`, `source` (`config` or `issued`), `created` and, inside a rotation overlap, `until`. |
| `POST /admin/keys` | operator | `{"agent":"alice-bot","version":N}` issues another static key for a configured agent and answers 201 with its `secret`, shown only here. |
| `POST /admin/keys/{id}/rotate` | operator | `{"version":N,"overlap_seconds":3600}` issues a replacement; the old key verifies for the overlap (0 to 604800 seconds; 0 ends it at once). |
| `POST /admin/keys/{id}/revoke` | operator | `{"version":N}` stops a configured or issued key at once. A revoked configured key stays revoked across restarts and reloads until the config lists another digest. |
| `GET /metrics` | operator, auditor | Prometheus metrics. |

JSON-RPC errors from the gateway use codes outside the range JSON-RPC and MCP
reserve: `-31000` unauthenticated (401), `-31001` denied by policy, `-31002`
rate limited (429), `-31003` daily quota (429), `-31004` approval pending,
`-31005` approval denied, `-31006` tool quarantined, `-31007` upstream error
(502), `-31008` upstream timeout (504), `-31009` upstream busy (429), `-31010`
audit log unavailable (503), `-31011` result refused by a rule's deny
patterns (200, as a policy denial), `-31012` relationship check unavailable
(503), `-31013` upstream paused by its circuit breaker (503, with
`Retry-After`). Protocol errors use the specification's codes:
`-32020` header mismatch, `-32022` unsupported version, `-32602` invalid params
or unknown tool. Clients in a 2025 session get every JSON-RPC error with
HTTP 200, as those revisions expect, and still get `Retry-After`.

Admin errors look like
`{"error":{"code":"not_found","message":"...","request_id":"..."}}`. A key
change against a version that is no longer current answers 409
`version_conflict` with the current version in the `ETag`: read the key set
again and retry.

## Tests and benchmarks

| Area | Test |
|---|---|
| Policy decisions | Random policies (wildcards, scopes, deny rules with and without argument schemas, path prefixes) and random calls are checked against an independent, naive reference evaluator, for both `Evaluate` and the `tools/list` filter. Breaking the engine on purpose (ignoring scopes, dropping `*` upstream rules from the index, ignoring deny-rule schemas, hiding tools on conditional denies) makes it fail. |
| Rule conditions, limits and result rules | Random policies with time windows in four zones (overnight, by weekday, over the skipped and repeated hours), `when` conditions, per-rule rate, burst and daily limits and result deny patterns run in a real gateway on a fake clock that crosses the 2026 clock changes; every `CallTool` outcome (allowed, denied by which rule, unknown tool, rule rate limit, rule daily quota, result refused by which pattern, result unchanged) is checked against a naive model: windows as a table of the minutes of a week, an exact token bucket, a count per local date, and the markers each result holds. Reloads that keep a rule's limits must keep its counts, and changed limits start afresh. Nine deliberate breakages (windows read in UTC, an inclusive window end, deny-rule conditions or `when` ignored, days counted in UTC, a burst one too large, counts dropped on reload, deny patterns matched as a whole string, built-in deny names ignored) must each be caught. |
| Policy cases | The case parser is strict (unknown fields, duplicate keys and names, expectations that cannot apply are errors); a case written from the engine's own answer passes and the same case with the decision flipped fails on that field; the example cases run against the example policy in CI. |
| Rate limiting | Random schedules against an exact integer token-bucket reference; the GCRA limiter must admit exactly the same calls. |
| Audit log | Every single-byte flip is detected (by `Verify` or by the head hash); the log cut at every byte offset recovers exactly the complete records and the chain continues; edits, deletions, swaps and duplicates are reported at the right line; failed writes and fsyncs are injected. |
| End to end | A real gateway in front of a real MCP server over HTTP: filtered lists, credential injection, every denial path, rate limits, quotas, approval (including concurrent waiters, single use, denial), rug-pull quarantine and re-approval, redaction, truncation, upstream timeouts, oversized and malformed upstream replies, a down upstream, policy hot reload, signed tokens, tokens from an authorization server discovered from the 401 and verified through a key rotation under load, static keys revoked while in use, legacy sessions and session hijack attempts, audit failure refusing calls. The binary itself is restarted with its state to check that pins and the audit chain survive. |
| Protocol | Every transport rule of both protocol eras over HTTP (headers, `_meta`, versions, Origin, Accept, body limit, batches, sessions); the client against a modern server, a hand-written 2025-era server with SSE, pagination and expiring sessions, and a set of misbehaving servers. |
| Resources, prompts and stdio | Every new method in both eras against `authz mcpfake` over Streamable HTTP, handshake-only HTTP and stdio, behaving and crashing, hanging or flooding. Through the binary, one agent session reads allowed reports, is refused a secrets URI by a deny rule, sees a prompt quarantined when its server announces the change and approved by an operator, and keeps working after its stdio server is killed with SIGKILL and restarted (`TestMCPResourcesPromptsAndStdioEndToEnd`). |
| Parsers | Go fuzzing of the JSON-RPC decoder, the policy parser, the policy case parser and runner, the schema compiler and validator, the token verifier and the audit log reader. |
| Concurrency | The whole suite runs under the race detector in CI. |

```console
$ go test -race ./internal/agents/... ./cmd/authz/internal/mcp/... ./cmd/authz/internal/mcpfake/...   # full suite, 96% statement coverage
$ go test -run=^$ -bench=. ./internal/agents/...
```

The benchmark figures below are from an Apple M4 Max. Durability dominates:
macOS `fsync` (`F_FULLFSYNC`) took 4 to 7 ms across runs, and an allowed call
writes two fsynced audit records before it returns. Ranges are over several
runs; the in-memory steps are stable.

| Operation | Time |
|---|---|
| Policy decision, 200 rules, path constraint | 0.26 to 0.32 µs |
| Argument schema validation (4 properties, path and URL checks) | 1.3 µs |
| Static key authentication | 0.08 µs |
| Signed token verification (HS256) | 2.3 to 2.6 µs |
| Rate limiter take | 0.10 to 0.12 µs |
| Audit append, one writer (fsync each) | 4.3 to 7.2 ms |
| Audit append, 16 writers (group commit) | 64 to 122 µs per record |
| `tools/call` end to end over HTTP, one agent | 8.6 to 17 ms |
| `tools/call` end to end, 64 concurrent callers | 0.8 to 1.2 ms per call |
| Denied `tools/call` end to end (one audit record) | 4.2 to 8.7 ms |

### Token verification and JWKS refresh

```console
$ go test -run='^$' -bench='Verify|JWKS' -benchmem ./internal/agents/identity/
```

These figures are from a shared 4-vCPU Intel Xeon at 2.1 GHz (Go 1.27,
linux/amd64), three runs each; they are slower than the table above, which
was measured on a faster machine. Each verification is a whole
`Authenticate`: header and claim parsing, key lookup, signature, and the
issuer, audience, lifetime and scope checks. "4 CPUs" is the time per token
with all four verifying at once (`RunParallel`); nothing on the path takes a
lock.

| Algorithm and key | One CPU | 4 CPUs | Allocated |
|---|---|---|---|
| HS256 (shared secret, for comparison) | 3.9 to 4.0 µs | 2.4 to 2.6 µs | 2.5 KB, 28 allocs |
| EdDSA (Ed25519) | 51 to 56 µs | 13 to 14 µs | 2.9 KB, 64 allocs |
| ES256 (P-256) | 77 to 82 µs | 21 µs | 4.3 KB, 86 allocs |
| RS256, 2048-bit key | 36 to 38 µs | 11 µs | 4.6 KB, 75 allocs |
| RS256, 3072-bit key | 143 to 150 µs | 62 to 69 µs | 46 KB, 159 allocs |
| RS256, 4096-bit key | 223 to 245 µs | 97 to 99 µs | 65 KB, 167 allocs |

Through a JWKS client the numbers are the same (EdDSA 50 to 55 µs, ES256
79 to 80 µs, RS256 35 to 38 µs): a known kid is read from the current set
without a lock or a request. The refresh path, against an issuer on
loopback TLS over a kept-alive connection:

| JWKS operation | Time | Allocated |
|---|---|---|
| Token with an unknown kid, refused inside the minute without a request | 5.9 µs | 3.0 KB, 64 allocs |
| Refresh answered 304 (ETag unchanged) | 71 to 78 µs | 8.3 KB, 87 allocs |
| Refresh answered 200, 3 keys (one of each type) | 105 to 123 µs | 16 KB, 158 allocs |
| Refresh answered 200, 100 keys (the most a set may hold, 22 KB) | 0.72 to 0.79 ms | 277 KB, 1772 allocs |
| Parsing alone, 3 keys / 100 keys | 9.6 to 11 µs / 0.31 to 0.32 ms | 5.5 KB / 185 KB |
| First token under a rotated key: unknown kid, fetch, swap, verify (EdDSA) | 187 to 201 µs | 20 KB, 232 allocs |

A refresh runs once per `max-age` (5 minutes to 24 hours) and an
unknown kid fetches at most once a minute, so the refresh path costs well
under a millisecond a minute per issuer; it never runs on a request for a
known kid. RSA keys of 3072 bits and more are about four and six times the
cost of 2048-bit ones and allocate ten times as much; issuers that can
choose should sign with EdDSA, ES256 or RS256 at 2048 bits.

## Repository map

The design notes in [docs/DESIGN.md](docs/DESIGN.md) cover the threat model,
the order of checks, the policy semantics, approvals, rug-pull detection, the
audit log format, how both MCP protocol eras are served, failure modes, limits
and what would change to run it as a fleet. toolgate is part of the authz
module: its packages live in the repository root under `internal/agents/`,
and its commands are `authz mcp` and `authz mcpfake` in the one `authz`
binary. Paths below are relative to the repository root:

```text
cmd/authz/internal/mcp         `authz mcp`: gateway entry point, `audit verify`, `audit args`, `policy test`, `policy explain` and `token`
cmd/authz/internal/mcpfake     `authz mcpfake`: a small MCP server to put behind the gateway
internal/agents/gateway        the enforcement pipeline, upstream tool caching, admin API, configuration
internal/agents/mcp            MCP over Streamable HTTP: dual-era server, client, header rules
internal/agents/jsonrpc        strict JSON-RPC 2.0 decoding and encoding
internal/agents/argmac         the audit log's argument digests: named keys, rotation and checking
internal/agents/policy         policy parsing, evaluation, hot reload, test cases
internal/agents/schema         the argument-constraint schema subset
internal/agents/identity       static keys and signed tokens
internal/agents/ratelimit      daily quotas, upstream concurrency, the platform buckets
internal/platform/ratelimit    the platform's GCRA limiter (shared)
internal/agents/approval       human approval requests, single-use grants and signed webhooks
internal/agents/pins           tool definition pinning and quarantine
internal/agents/guard          output refusal, redaction, truncation and audit previews
internal/platform/audit        the platform's hash-chained audit log (shared)
internal/agents/fakeserver     the tools behind `authz mcpfake`
internal/agents/httpx          request IDs, logging, metrics, errors
internal/platform/metrics      the shared metrics registry and Prometheus text exposition
```

## License

MIT
