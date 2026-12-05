#!/usr/bin/env bash
# Shows the regression gate failing on a deliberately slowed check (#86).
#
# It copies the working tree three times, as a base, an unchanged head and
# a head whose check engine is slowed: every node a check visits (state.check in
# internal/authz/check/check.go) first spins through SPIN steps of a
# multiply-add that touches no memory. Then it runs
#
#   authzgate compare -thresholds <check metrics> -base <copy> -head <slowed copy>
#
# over the gate's check metrics (bench/thresholds.json's "check/" entries)
# and requires that
#
#   - the gate exits 1,
#   - check/raw, check/engine and check/engine/token ns/op are regressions,
#   - no B/op or allocs/op metric fails, since the spin allocates nothing,
#
# and, as the control, that comparing the unslowed copy with itself (an A/A
# run) passes. A gate that failed both would show nothing.
#
#   bench/gate/demo.sh                    # SPIN=1000 ROUNDS=8
#   SPIN=400 ROUNDS=10 bench/gate/demo.sh # a smaller slowdown
#
# OUT names a directory to keep the two reports (aa.json, slowed.json) in.
# Needs go and jq. Takes about two minutes.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SPIN=${SPIN:-1000}
ROUNDS=${ROUNDS:-8}
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
OUT=${OUT:-$WORK/out}
mkdir -p "$OUT"
[[ $SPIN =~ ^[1-9][0-9]*$ ]] || { echo "demo: SPIN must be a positive integer" >&2; exit 2; }

copy() {
	mkdir -p "$2"
	tar -C "$1" --exclude=./.git --exclude=./bench/results -cf - . | tar -C "$2" -xf -
}
copy "$REPO" "$WORK/base"
copy "$REPO" "$WORK/same"
copy "$REPO" "$WORK/head"

# The slowdown: one call at the top of state.check, and the spin in a file
# of its own. A noinline sink keeps the loop from being removed.
eng="$WORK/head/internal/authz/check"
hook='^func (s \*state) check('
if [[ $(grep -c "$hook" "$eng/check.go") != 1 ]]; then
	echo "demo: $eng/check.go no longer has exactly one 'func (s *state) check(': update the hook in $0" >&2
	exit 2
fi
sed -i "/$hook/a\\	gateDemoSpin(uint64(len(id)))" "$eng/check.go"
cat >"$eng/gate_demo_spin.go" <<EOF
package check

// gateDemoSpin is the gate demonstration's deliberate slowdown.
func gateDemoSpin(x uint64) {
	for i := 0; i < $SPIN; i++ {
		x = x*6364136223846793005 + 1442695040888963407
	}
	gateDemoSink(x)
}

//go:noinline
func gateDemoSink(uint64) {}
EOF
(cd "$WORK/head" && go vet ./internal/authz/check)

jq '.metrics |= map(select(.name | startswith("check/")))' "$REPO/bench/thresholds.json" >"$WORK/thresholds.json"
gate() {
	(cd "$REPO" && go run ./bench/cmd/authzgate compare -thresholds "$WORK/thresholds.json" \
		-rounds "$ROUNDS" -base "$WORK/base" -head "$1" -o "$2")
}

echo "== A/A: the unslowed tree against itself must pass"
status=0
gate "$WORK/same" "$OUT/aa.json" || status=$?
if [[ $status != 0 ]]; then
	echo "demo: the A/A comparison exited $status: the gate fails an unchanged tree on this machine" >&2
	exit 1
fi

echo
echo "== the check slowed by $SPIN spin steps per node must fail"
status=0
gate "$WORK/head" "$OUT/slowed.json" || status=$?
if [[ $status != 1 ]]; then
	echo "demo: the gate exited $status on the slowed check, not 1" >&2
	exit 1
fi
for m in "check/raw ns/op" "check/engine ns/op" "check/engine/token ns/op"; do
	v=$(jq -r --arg m "$m" '.results[] | select(.name == $m) | .verdict' "$OUT/slowed.json")
	if [[ $v != regression ]]; then
		echo "demo: $m is '$v' on the slowed check, not a regression" >&2
		exit 1
	fi
done
bad=$(jq -r '.results[] | select(.stat != "ns/op" and (.verdict == "regression" or .verdict == "over_limit" or .verdict == "missing")) | .name' "$OUT/slowed.json")
if [[ -n $bad ]]; then
	echo "demo: the spin allocates nothing, yet these failed: $bad" >&2
	exit 1
fi
echo
echo "demo: the gate passed the A/A run and failed the slowed check, as it should"
