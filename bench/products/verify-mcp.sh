#!/usr/bin/env bash
# Proves the MCP gateways' setups before anything is measured on them. It
# brings up profile mcp of compose.yaml on fresh volumes: the MCP fake
# (authz mcpfake) and, in front of it, authz mcp, agentgateway and Kong,
# each holding the same agent key and the same rule (echo and translate
# allowed, every other tool refused). For each gateway it checks with curl
# that a call without the key is refused, that tools/list lists exactly
# the two allowed tools, and that a call to read_file, a tool the fake
# serves, is refused without a result. Then it runs short authzbench
# mcp_call mixes, which must have no errors, straight at the fake and
# through each gateway, in both protocol revisions authzbench speaks:
# 2025-06-18, with a session per worker, and 2026-07-28, with none.
#
#   bench/products/verify-mcp.sh
#   BENCH_DURATION=30s MCP_RATE=500 bench/products/verify-mcp.sh
#
# KEEP=1 leaves the containers and volumes up afterwards; NO_BUILD=1 uses
# an authz:bench image already built instead of building one. Needs docker
# with compose, jq, curl and go. Uses ports 13000, 18000, 18380 and 19100
# on 127.0.0.1.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$DIR/../.." && pwd)"
WORK="$(mktemp -d)"
compose() { docker compose -f "$DIR/compose.yaml" "$@"; }
profiles=(--profile mcp)

cleanup() {
  if [[ ${KEEP:-0} != 1 ]]; then
    compose "${profiles[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

go build -o "$WORK/authzbench" "$REPO/bench/cmd/authzbench"

echo "== start ${profiles[*]}"
build=--build
[[ ${NO_BUILD:-0} == 1 ]] && build=--no-build
compose "${profiles[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
compose "${profiles[@]}" up -d "$build" --quiet-pull

# The benchmark's agent key, public on purpose; mcp/ holds it (or its
# SHA-256) in each gateway's configuration.
KEY=bench-mcp-key-0123456789abcdefghij
fake=http://127.0.0.1:19100/mcp
# name URL key-header tool-prefix
gateways=(
  "authz-mcp http://127.0.0.1:18380/mcp Authorization fake."
  "agentgateway http://127.0.0.1:13000/mcp Authorization -"
  "kong http://127.0.0.1:18000/mcp apikey -"
)

# A gateway is up once it answers /mcp, refusing a request without the
# key; the fake once its health check passes.
wait_up() { # NAME URL WANT
  local code
  for _ in $(seq 1 240); do
    code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$2" 2>/dev/null || true)
    if [[ $code == "$3" ]]; then return 0; fi
    sleep 0.5
  done
  compose "${profiles[@]}" logs >&2 || true
  fail "$1 did not answer $3 at $2 (last $code)"
}
for _ in $(seq 1 240); do curl -fsS -o /dev/null http://127.0.0.1:19100/healthz 2>/dev/null && break; sleep 0.5; done
curl -fsS -o /dev/null http://127.0.0.1:19100/healthz || fail "the MCP fake is not up"
for g in "${gateways[@]}"; do
  read -r name url _ _ <<<"$g"
  wait_up "$name" "$url" 401
done

# rpc URL HEADER SESSION BODY: sends one JSON-RPC message in the
# 2025-06-18 revision and sets STATUS to the HTTP status and ANSWER to the
# JSON answer (the last event's data, for an event stream).
rpc() {
  local out body
  out=$(curl -sS -D "$WORK/headers" -w '\n%{http_code}' "$1" -H "$2" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2025-06-18' \
    ${3:+-H "Mcp-Session-Id: $3"} -d "$4")
  STATUS=${out##*$'\n'}
  body=${out%$'\n'*}
  if grep -q '^data:' <<<"$body"; then
    ANSWER=$(sed -n 's/^data: *//p' <<<"$body" | tail -1)
  else
    ANSWER=$body
  fi
}

for g in "${gateways[@]}"; do
  read -r name url header prefix <<<"$g"
  [[ $prefix == - ]] && prefix=
  if [[ $header == Authorization ]]; then auth="Authorization: Bearer $KEY"; else auth="$header: $KEY"; fi
  echo "== $name: the key, the listing and a refused tool"
  rpc "$url" "X-No-Key: 1" "" '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  [[ $STATUS == 401 ]] || fail "$name answered $STATUS to a request without the key, want 401"
  init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify-mcp","version":"1"}}}'
  rpc "$url" "$auth" "" "$init"
  [[ $STATUS == 200 ]] || fail "$name: initialize answered $STATUS: $ANSWER"
  session=$(sed -n 's/^mcp-session-id: *//Ip' "$WORK/headers" | tr -d '\r')
  [[ -n $session ]] || fail "$name opened no session"
  rpc "$url" "$auth" "$session" '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  [[ $STATUS == 202 ]] || fail "$name: notifications/initialized answered $STATUS, want 202"
  rpc "$url" "$auth" "$session" '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  listed=$(jq -r '[.result.tools[].name] | sort | join(",")' <<<"$ANSWER")
  [[ $listed == "${prefix}echo,${prefix}translate" ]] || fail "$name lists '$listed', want ${prefix}echo,${prefix}translate"
  rpc "$url" "$auth" "$session" "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"${prefix}read_file\",\"arguments\":{\"path\":\"reports/q1.txt\"}}}"
  if jq -e '.result' >/dev/null 2>&1 <<<"$ANSWER"; then
    fail "$name ran read_file, which its rule refuses: $ANSWER"
  fi
  echo "$name: no key 401, lists $listed, read_file refused ($STATUS: $(tr -s '\n ' ' ' <<<"$ANSWER" | cut -c1-80))"
done

echo "== authzbench: tool calls straight at the fake and through each gateway"
# Short and slow, not a measurement: it proves every setup answers the
# benchmark's calls without an error. The fake alone is the baseline the
# gateways' added latency is measured against.
export AUTHZBENCH_MCP_KEY=$KEY
tools() { # PREFIX
  jq -cn --arg p "$1" '[{name: ($p + "echo"), arguments: {text: "hello"}},
    {name: ($p + "translate"), arguments: {text: "hello", language: "de"}}]'
}
bench() { # LABEL PROTOCOL [FLAGS...]
  echo "-- $1, $2"
  "$WORK/authzbench" -mix mcp_call=1 -mcp-protocol "$2" "${@:3}" -rate "${MCP_RATE:-200}" -warmup 1s \
    -duration "${BENCH_DURATION:-10s}" -workers 16 -max-error-rate 0 -label "$1-$2" -out "$WORK/bench-$1-$2.json"
}
for proto in 2025-06-18 2026-07-28; do
  AUTHZBENCH_MCP_KEY= bench mcpfake "$proto" -mcp-url "$fake" -mcp-tools "$(tools "")"
  for g in "${gateways[@]}"; do
    read -r name url header prefix <<<"$g"
    [[ $prefix == - ]] && prefix=
    flags=()
    [[ $header != Authorization ]] && flags=(-mcp-key-header "$header")
    bench "$name" "$proto" -mcp-url "$url" -mcp-tools "$(tools "$prefix")" "${flags[@]}"
  done
done

echo "== memory after the runs"
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' \
  $(compose "${profiles[@]}" ps -q) 2>/dev/null || true
echo "verify-mcp: PASS"
