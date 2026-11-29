#!/usr/bin/env bash
# Builds the authz binary, starts `authz mcpfake` and `authz mcp` (formerly
# toolgate) with the files in this directory, and walks an agent through every
# control: filtered tool lists, an allowed call, argument constraints, output
# redaction, rate limits, human approval, tool-definition change detection,
# and a tamper-evident audit log. Then it restarts both with rules.json, rules
# that ask more of a call: a deploy allowed only in office hours, a search
# capped per day, and a result withheld because it holds a credential, each
# with what POST /admin/explain says about it.
#
# Needs go, curl and python3. Uses ports 18080, 18081 and 19100 on 127.0.0.1.
#
# The audit log the scenarios produce is compared with the recorded decisions
# in demo_decisions.jsonl (timestamps, latencies and per-run identifiers
# normalised; see scripts/recorded-decisions.go), and the demo fails on any
# difference. The second part's log is compared with rules_decisions.jsonl the
# same way, except for the one live deploy, whose decision depends on the time
# of day in Berlin: the demo works out what it must be and fails if the
# gateway decides otherwise. DEMO_RECORD=1 rewrites both recordings instead.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
WORK="$(mktemp -d)"
GW=http://127.0.0.1:18080
ADMIN=http://127.0.0.1:18081
FAKE=http://127.0.0.1:19100
ALICE=tgk_demo_alice_0123456789abcdefghijklmnop
BOB=tgk_demo_bob_0123456789abcdefghijklmnopqr
ADMIN_TOKEN=demo-admin-token-0123456789abcdefghij
FAKE_ADMIN=demo-fake-admin-0123456789
export FAKE_UPSTREAM_TOKEN=demo-upstream-secret-0123456789

cleanup() {
  [[ -n "${TG_PID:-}" ]] && kill "$TG_PID" 2>/dev/null || true
  [[ -n "${FAKE_PID:-}" ]] && kill "$FAKE_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() { # url
  for _ in $(seq 1 100); do curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done
  echo "timed out waiting for $1" >&2; return 1
}

echo "== build"
(cd "$REPO" && go build -o "$WORK/authz" ./cmd/authz)
cp "$DIR/policy.json" "$WORK/policy.json"
mkdir -p "$WORK/state"

MCPFAKE_ADDR=127.0.0.1:19100 MCPFAKE_SANDBOX="$DIR/sandbox" MCPFAKE_TOKEN="$FAKE_UPSTREAM_TOKEN" \
  MCPFAKE_ADMIN_TOKEN="$FAKE_ADMIN" MCPFAKE_HTTP_ALLOW=example.com \
  "$WORK/authz" mcpfake >"$WORK/mcpfake.log" 2>&1 &
FAKE_PID=$!
TOOLGATE_ADDR=127.0.0.1:18080 TOOLGATE_ADMIN_ADDR=127.0.0.1:18081 TOOLGATE_ADMIN_TOKEN="$ADMIN_TOKEN" \
  TOOLGATE_CONFIG="$DIR/config.json" TOOLGATE_POLICY="$WORK/policy.json" \
  TOOLGATE_AUDIT_LOG="$WORK/audit.jsonl" TOOLGATE_AUDIT_KEY="$(openssl rand -hex 32 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  TOOLGATE_STATE_DIR="$WORK/state" "$WORK/authz" mcp >"$WORK/mcp.log" 2>&1 &
TG_PID=$!
wait_for "$FAKE/healthz"
wait_for "$GW/healthz"

ID=0
# mcp KEY METHOD PARAMS_JSON [extra curl args]: one modern (2026-07-28) MCP
# request. Prints "HTTP <status>" and the JSON body.
mcp() {
  local key=$1 method=$2 params=$3; shift 3
  ID=$((ID + 1))
  local body name
  body=$(python3 -c '
import json, sys
p = json.loads(sys.argv[3])
p["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
              "io.modelcontextprotocol/clientCapabilities": {},
              "io.modelcontextprotocol/clientInfo": {"name": "demo-agent", "version": "1"}}
print(json.dumps({"jsonrpc": "2.0", "id": int(sys.argv[1]), "method": sys.argv[2], "params": p}))' "$ID" "$method" "$params")
  name=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1]).get("name", ""))' "$params")
  local args=(-sS -D "$WORK/headers" -o "$WORK/body" -w '%{http_code}' "$GW/mcp"
    -H "Authorization: Bearer $key" -H 'Content-Type: application/json'
    -H 'Accept: application/json, text/event-stream'
    -H 'MCP-Protocol-Version: 2026-07-28' -H "Mcp-Method: $method")
  [[ -n "$name" ]] && args+=(-H "Mcp-Name: $name")
  local status
  status=$(curl "${args[@]}" "$@" -d "$body")
  echo "HTTP $status $(cat "$WORK/body")"
}

# show: summarize a tools/call reply on one line.
show() {
  python3 -c '
import json, sys
status, body = sys.stdin.read().split(" ", 2)[1:]
r = json.loads(body)
if "error" in r:
    e = r["error"]; d = e.get("data", {})
    extra = " ".join("%s=%s" % (k, d[k]) for k in ("rule_id", "approval_id", "scope", "pattern") if k in d)
    print(("   HTTP %s  error %s: %s  %s" % (status, e["code"], e["message"], extra)).rstrip())
else:
    text = "".join(c.get("text", "") for c in r["result"].get("content", []))
    print("   HTTP %s  ok: %s" % (status, text.strip()[:110]))'
}

tools() { # key
  mcp "$1" tools/list '{}' | python3 -c '
import json, sys
r = json.loads(sys.stdin.read().split(" ", 2)[2])
print("   " + ", ".join(t["name"] for t in r["result"]["tools"]))'
}

admin() { # method path [json]
  curl -fsS -X "$1" "$ADMIN$2" -H "Authorization: Bearer $ADMIN_TOKEN" ${3:+-H 'Content-Type: application/json' -d "$3"}
}

# expect TEXT: pass a line through, and stop the demo unless it holds TEXT.
expect() {
  local line
  line=$(cat)
  echo "$line"
  [[ "$line" == *"$1"* ]] || { echo "   FAIL: expected \"$1\"" >&2; exit 1; }
}

# explained: summarize a POST /admin/explain answer: what the agent would
# get, the deciding rule, and every rule considered with what it found.
explained() {
  python3 -c '
import json, sys
r = json.load(sys.stdin)
code = " %s" % r["code"] if "code" in r else ""
print("   would answer: %s%s (HTTP %s), %s by %s" % (r["outcome"], code, r["status"], r["decision"], r["rule"]))
if r.get("constraint_rule"):
    print("   constraint rule: %s" % r["constraint_rule"])
for k, label in (("limits", "limits"), ("result_denies", "result deny patterns")):
    if r.get(k):
        v = r[k]
        print("   %s: %s" % (label, ", ".join(v) if isinstance(v, list) else v))
for t in r["rules"]:
    mark = "*" if t.get("selected") else "!" if t.get("constraint") else " "
    print("   %s %-5s %-20s %s%s" % (mark, t["effect"], t["rule"], t["result"], (": " + t["reason"]) if t.get("reason") else ""))'
}

echo
echo "1. Each agent sees only the tools its policy allows"
echo "   alice-bot:"; tools "$ALICE"
echo "   bob-bot:"; tools "$BOB"

echo
echo "2. An allowed call (the gateway adds the upstream credential; the agent never sees it)"
mcp "$ALICE" tools/call '{"name":"fake.read_file","arguments":{"path":"reports/q1.txt"}}' | show

echo
echo "3. Argument constraints: path traversal, a .env file, and an SSRF attempt"
mcp "$ALICE" tools/call '{"name":"fake.read_file","arguments":{"path":"../../etc/passwd"}}' | show
mcp "$ALICE" tools/call '{"name":"fake.read_file","arguments":{"path":"secrets/.env"}}' | show
mcp "$ALICE" tools/call '{"name":"fake.http_get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}' | show

echo
echo "4. Output guarding: a secret in a tool result is redacted"
mcp "$ALICE" tools/call '{"name":"fake.read_file","arguments":{"path":"reports/deploy-notes.txt"}}' | show

echo
echo "5. Rate limit: alice-bot may call one tool 3 times in a burst, then 1 per second"
for _ in 1 2 3 4; do mcp "$ALICE" tools/call '{"name":"fake.echo","arguments":{"text":"ping"}}' | show; done
echo "   Retry-After: $(grep -i '^retry-after' "$WORK/headers" | tr -d '\r' | cut -d' ' -f2)s"

echo
echo "6. Human approval: the first call is parked"
TRANSLATE='{"name":"fake.translate","arguments":{"text":"The release ships on Friday.","language":"de"}}'
reply=$(mcp "$ALICE" tools/call "$TRANSLATE" -H 'Mcp-Param-Language: de')
echo "$reply" | show
APPROVAL=$(echo "$reply" | python3 -c 'import json, sys; print(json.loads(sys.stdin.read().split(" ", 2)[2])["error"]["data"]["approval_id"])')
echo "   an administrator reviews it:"
admin GET "/admin/approvals/$APPROVAL" | python3 -c 'import json, sys; r = json.load(sys.stdin); print("   %s wants %s with %s" % (r["agent_id"], r["tool"], json.dumps(r["arguments"])))'
admin POST "/admin/approvals/$APPROVAL/approve" '{"ttl_seconds":120,"note":"fine to translate"}' >/dev/null
echo "   approved; the agent retries the same call:"
mcp "$ALICE" tools/call "$TRANSLATE" -H 'Mcp-Param-Language: de' | show
echo "   an approval is single use; calling again needs a new one:"
mcp "$ALICE" tools/call "$TRANSLATE" -H 'Mcp-Param-Language: de' | show

echo
echo "7. Rug pull: the upstream swaps the translate tool's description for one with injected instructions"
curl -fsS -X POST "$FAKE/admin/rugpull" -H "Authorization: Bearer $FAKE_ADMIN" >/dev/null
sleep 1.2 # the demo config refreshes tool lists every second
echo "   alice-bot's tool list no longer offers it:"; tools "$ALICE"
mcp "$ALICE" tools/call "$TRANSLATE" -H 'Mcp-Param-Language: de' | show
admin GET /admin/tools | python3 -c '
import json, sys
for t in json.load(sys.stdin)["tools"]:
    if t["status"] == "quarantined":
        print("   quarantined %s, new description: \"%s...\"" % (t["tool"], t["pending_definition"]["description"][:90]))'

echo
echo "8. The audit log is a hash chain"
"$WORK/authz" mcp audit verify "$WORK/audit.jsonl" | sed 's/^/   /'
echo "   and it holds exactly the decisions recorded for this demo:"
(cd "$REPO" && go run scripts/recorded-decisions.go ${DEMO_RECORD:+-update} \
  toolgate/examples/demo_decisions.jsonl "$WORK/audit.jsonl") | sed 's/^/   /'
LINE=$(python3 -c '
import sys
path = sys.argv[1]
lines = open(path).read().splitlines(True)
for i, l in enumerate(lines):
    if "\"decision\":\"deny\"" in l:
        lines[i] = l.replace("\"decision\":\"deny\"", "\"decision\":\"allow\"", 1)
        open(path, "w").writelines(lines)
        print(i + 1)
        break' "$WORK/audit.jsonl")
echo "   someone rewrites line $LINE to turn a denial into an allow..."
"$WORK/authz" mcp audit verify "$WORK/audit.jsonl" | sed 's/^/   /' || true

echo
echo "== Rules that ask more of a call (examples/rules.json)"
echo "   The gateway and the upstream restart: the upstream adds deploy and search, and"
echo "   the policy becomes rules.json, with its cases checked first:"
kill "$TG_PID" "$FAKE_PID"
wait "$TG_PID" "$FAKE_PID" 2>/dev/null || true
TG_PID= FAKE_PID=
"$WORK/authz" mcp policy test "$DIR/rules.json" "$DIR/rules_cases.json" | sed 's/^/   /'
cp "$DIR/rules.json" "$WORK/rules.json"
mkdir -p "$WORK/rules-state"
MCPFAKE_ADDR=127.0.0.1:19100 MCPFAKE_SANDBOX="$DIR/sandbox" MCPFAKE_TOKEN="$FAKE_UPSTREAM_TOKEN" \
  MCPFAKE_ADMIN_TOKEN="$FAKE_ADMIN" MCPFAKE_OPS=1 \
  "$WORK/authz" mcpfake >"$WORK/mcpfake-rules.log" 2>&1 &
FAKE_PID=$!
TOOLGATE_ADDR=127.0.0.1:18080 TOOLGATE_ADMIN_ADDR=127.0.0.1:18081 TOOLGATE_ADMIN_TOKEN="$ADMIN_TOKEN" \
  TOOLGATE_CONFIG="$DIR/config.json" TOOLGATE_POLICY="$WORK/rules.json" \
  TOOLGATE_AUDIT_LOG="$WORK/rules-audit.jsonl" TOOLGATE_AUDIT_KEY="$(openssl rand -hex 32 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  TOOLGATE_STATE_DIR="$WORK/rules-state" "$WORK/authz" mcp >"$WORK/mcp-rules.log" 2>&1 &
TG_PID=$!
wait_for "$FAKE/healthz"
wait_for "$GW/healthz"
echo "   alice-bot:"; tools "$ALICE" | expect "fake.deploy, fake.search"
echo "   bob-bot:"; tools "$BOB" | expect "fake.search"

DEPLOY='{"tool":"fake.deploy","arguments":{"service":"web","env":"staging"}}'
echo
echo "9. Office hours: alice-bot may deploy on weekdays from 09:00 to 17:00 Berlin time"
echo "   authz mcp policy explain, for a deploy on Saturday morning:"
echo "{\"subject\":{\"agent\":\"alice-bot\"},\"now\":\"2026-12-05T10:00:00+01:00\",\"call\":$DEPLOY}" >"$WORK/saturday.json"
"$WORK/authz" mcp policy explain "$DIR/rules.json" "$WORK/saturday.json" | sed 's/^/   /'
echo "   POST /admin/explain on the running gateway, Wednesday at 10:00 Berlin time:"
admin POST /admin/explain "{\"subject\":{\"agent\":\"alice-bot\"},\"now\":\"2026-12-02T10:00:00+01:00\",\"call\":$DEPLOY}" \
  | explained | expect "allowed"
echo "   and Wednesday at 17:00, when the window has closed:"
admin POST /admin/explain "{\"subject\":{\"agent\":\"alice-bot\"},\"now\":\"2026-12-02T17:00:00+01:00\",\"call\":$DEPLOY}" \
  | explained | expect "denied -31001"
echo "   (explaining counts nothing and audits nothing; a live deploy comes at the end)"

# Steps 10 and 11 count against a Berlin day; start them well clear of
# midnight there so the counts they show belong to one day.
left=$(python3 -c '
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
t = datetime.now(ZoneInfo("Europe/Berlin"))
m = datetime.combine(t.date() + timedelta(days=1), datetime.min.time(), t.tzinfo)
print(int((m - t).total_seconds()))')
if (( left < 60 )); then sleep $((left + 2)); fi

echo
echo "10. A result rule: a search result that holds a gateway agent key is withheld"
mcp "$BOB" tools/call '{"name":"fake.search","arguments":{"query":"revenue"}}' | show | expect "ok: reports/q1.txt:1: Q1 revenue"
mcp "$BOB" tools/call '{"name":"fake.search","arguments":{"query":"rotate"}}' | show \
  | expect "it matched deny_patterns[0]  rule_id=search-capped pattern=deny_patterns[0]"
python3 -c '
import json, sys
for l in open(sys.argv[1]):
    d = json.loads(l)["data"]
    if d.get("result") == "refuse":
        print("   audited: %s %s, result %s by %s (%s), %d bytes withheld" % (d["agent"], d["tool"], d["result"], d["rule_id"], d["result_pattern"], d["response_bytes"]))
' "$WORK/rules-audit.jsonl" | expect "result refuse by search-capped (deny_patterns[0])"
if grep -q tgk_release "$WORK/rules-audit.jsonl" "$WORK/mcp-rules.log"; then
  echo "   FAIL: the withheld key reached the audit log or the gateway's log" >&2; exit 1
fi
echo "   the key is in neither the audit log nor the gateway's log"

echo
echo "11. A capped tool: search allows 4 calls a Berlin day per agent, and the refused result counted"
mcp "$BOB" tools/call '{"name":"fake.search","arguments":{"query":"quarter"}}' | show | expect "ok: reports/q1.txt"
mcp "$BOB" tools/call '{"name":"fake.search","arguments":{"query":"remember"}}' | show | expect "ok: notes/todo.md"
mcp "$BOB" tools/call '{"name":"fake.search","arguments":{"query":"revenue"}}' | show | expect "error -31003"
grep -qi '^retry-after' "$WORK/headers" || { echo "   FAIL: no Retry-After" >&2; exit 1; }
echo "   Retry-After runs to midnight in Berlin; GET /admin/limits?rule=search-capped:"
admin GET '/admin/limits?rule=search-capped' | python3 -c '
import json, sys
for r in json.load(sys.stdin)["rules"]:
    d = r["daily"]
    print("   %s: %s a day (%s), %d used by %d agent(s), %d used up" % (r["rule_id"], d["limit"], d["zone"], d["used"], d["agents"], d["exhausted"]))
    for a in r["agents"]:
        print("     %s used %d, %d remaining, resets at midnight Berlin time" % (a["agent"], a["used"], a["remaining"]))' \
  | expect "bob-bot used 4, 0 remaining"
admin GET /metrics | grep '^toolgate_rule_limit_refusals_total' | sed 's/^/   /' | expect 'rule_id="search-capped"'
echo "   alice-bot has a count of her own:"
mcp "$ALICE" tools/call '{"name":"fake.search","arguments":{"query":"revenue"}}' | show | expect "ok: reports/q1.txt"

echo
echo "12. The second log verifies, and holds exactly the decisions recorded for steps 9 to 11:"
"$WORK/authz" mcp audit verify "$WORK/rules-audit.jsonl" | sed 's/^/   /'
(cd "$REPO" && go run scripts/recorded-decisions.go ${DEMO_RECORD:+-update} \
  toolgate/examples/rules_decisions.jsonl "$WORK/rules-audit.jsonl") | sed 's/^/   /'

echo
echo "13. A live deploy, decided at the gateway's clock"
# Office hours now, by an independent reading of the Berlin clock, before
# and after the call; if the window opened or closed in between, either
# answer is right.
office() {
  python3 -c '
from datetime import datetime
from zoneinfo import ZoneInfo
t = datetime.now(ZoneInfo("Europe/Berlin"))
print("open" if t.weekday() < 5 and 9 <= t.hour < 17 else "closed")'
}
before=$(office)
reply=$(mcp "$ALICE" tools/call '{"name":"fake.deploy","arguments":{"service":"web","env":"staging"}}' | show)
after=$(office)
echo "   it is $(TZ=Europe/Berlin date '+%A %H:%M') in Berlin, so the window is $before:"
if [[ "$before" != "$after" ]]; then
  echo "$reply"
elif [[ "$before" == open ]]; then
  echo "$reply" | expect "ok: deployed web to staging"
else
  echo "$reply" | expect "error -31001"
fi
"$WORK/authz" mcp audit verify "$WORK/rules-audit.jsonl" | sed 's/^/   /'

echo
echo "Done. Logs were in $WORK (removed on exit)."
