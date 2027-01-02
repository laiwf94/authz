#!/usr/bin/env bash
# The CI fuzz targets, each run for its time budget. With SHARD/COUNT (such
# as 2/3) only every COUNT-th target from the SHARD-th runs, so CI spreads
# them over parallel jobs; with no argument every target runs, one after
# another, as a local gate run does. The list and the times are the gate:
# change them here, not in ci.yml.
#
# Minimization is capped at 1s per input (-fuzzminimizetime; Go's default is
# 60s). Go shrinks every new interesting input before it fuzzes on, and for
# inputs of a kilobyte or two whose every run parses XML and a certificate
# (the saml targets) that took the whole fuzz time: FuzzParseMetadata ran
# about 700 inputs in 20s, and a bug sat unfound behind it (#230). With the
# cap it runs about 30,000 a second throughout. A failing input is still
# reported and written to testdata, only less shrunk.
set -euo pipefail

TARGETS=(
  "./internal/authz/schema FuzzParse 30s"
  "./internal/authz/store FuzzParseRelationship 30s"
  "./internal/authz/schematest FuzzParseYAML 20s"
  "./internal/authz/schematest FuzzParseFile 20s"
  "./internal/authz/api FuzzAuthzTenantIsolation 20s"
  "./internal/platform/storage/wal FuzzScan 20s"
  "./internal/platform/storage FuzzTuple 10s"
  "./internal/platform/events FuzzEvent 20s"
  "./internal/platform/replication FuzzFrame 10s"
  "./internal/platform/segment FuzzOpen 20s"
  "./internal/platform/jose FuzzParse$ 20s"
  "./internal/platform/jose FuzzParseKeySet 20s"
  "./internal/platform/jose FuzzVerifyHMAC 20s"
  "./internal/platform/jose FuzzVerifyAccessToken 20s"
  "./internal/platform/jose FuzzParseIntrospection 20s"
  "./internal/platform/jose FuzzVerifyDPoPProof 20s"
  "./internal/platform/seal FuzzOpen 20s"
  "./internal/authn/redirect FuzzValidate 20s"
  "./internal/authn/saml FuzzParseResponse 30s"
  "./internal/authn/saml FuzzParseMetadata 20s"
  "./internal/authn/saml FuzzReadLogout 20s"
  "./internal/authn/saml FuzzVerifyMetadata 20s"
  "./internal/authn/saml FuzzParseDuration 10s"
  "./internal/authn/config FuzzCheck 20s"
  "./internal/authn/policy FuzzMatch 20s"
  "./internal/authn/password FuzzParse 20s"
  "./internal/authn/breach FuzzFile 20s"
  "./internal/authn/breach FuzzScanRange 10s"
  "./internal/authn/policy FuzzGlob 10s"
  "./internal/authn/server FuzzBearerCredential 10s"
  "./internal/authn/server FuzzForwardedThumbprint 10s"
  "./internal/authn/server FuzzTenantIsolation 20s"
  "./internal/platform/config FuzzCheck 20s"
  "./internal/agents/jsonrpc FuzzDecode$ 20s"
  "./internal/agents/jsonrpc FuzzDecodeMatchesReference 30s"
  "./internal/agents/jsonrpc FuzzDecodeValueMatchesReference 20s"
  "./internal/agents/jsonrpc FuzzAppendCanonicalMatchesMarshal 20s"
  "./internal/agents/guard FuzzPreviewMatchesReference 10s"
  "./internal/agents/schema FuzzCompileValidate 20s"
  "./internal/agents/schema FuzzPathPrefixDecision 20s"
  "./internal/agents/schema FuzzAllowedHostsDecision 20s"
  "./internal/agents/policy FuzzParse 20s"
  "./internal/agents/policy FuzzCases 20s"
  "./internal/agents/policy FuzzConditions 20s"
  "./internal/agents/policy FuzzIndexMatchesScan 20s"
  "./internal/agents/identity FuzzAuthenticate$ 20s"
  "./internal/agents/identity FuzzAuthenticateIssuers 20s"
  "./internal/agents/identity FuzzIssuerClaims 20s"
  "./internal/agents/identity FuzzParseJWKS 20s"
  "./internal/agents/mcp FuzzCanonicalResource 20s"
  "./internal/agents/gateway FuzzMCPTenantIsolation 20s"
  "./internal/platform/audit FuzzVerify 20s"
  "./internal/platform/audit FuzzParseFilter 20s"
  "./internal/platform/audit FuzzParseIndex 20s"
  "./internal/platform/audit FuzzDecodeBatch 20s"
  "./internal/platform/logging FuzzParseTraceparent 20s"
  "./internal/platform/logging FuzzScan 20s"
  "./internal/platform/trace FuzzTracestate 20s"
  "./internal/platform/telemetry FuzzAppendString 10s"
  "./internal/platform/merkle FuzzUnmarshal 20s"
  "./internal/platform/tenant FuzzResolve 10s"
  "./internal/platform/cel FuzzParse$ 20s"
  "./internal/platform/cel FuzzCheck 20s"
  "./internal/platform/cel FuzzParseType 10s"
  "./internal/platform/cel FuzzEval$ 20s"
  "./internal/platform/cel FuzzEvalContext 20s"
)

shard=1 count=1
if (($# > 0)); then
  if [[ ! $1 =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
    echo "usage: $0 [SHARD/COUNT]" >&2
    exit 2
  fi
  shard=${BASH_REMATCH[1]} count=${BASH_REMATCH[2]}
fi

for i in "${!TARGETS[@]}"; do
  ((i % count == shard - 1)) || continue
  read -r pkg fuzz time <<<"${TARGETS[$i]}"
  echo "== $pkg $fuzz $time"
  go test "$pkg" -run='^$' -fuzz="$fuzz" -fuzztime="$time" -fuzzminimizetime=1s
done
