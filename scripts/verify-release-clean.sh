#!/usr/bin/env bash
# Verify a downloaded authz release the way a new user would, on a machine
# that has nothing from the build: no checkout, no Go toolchain run, no
# cache (#102). The release workflow's "clean machine" job runs it on fresh
# Linux, macOS and Windows runners against the files the build job
# uploaded.
#
#   scripts/verify-release-clean.sh DIST VERSION [KEY.pub...]
#
# 1. Every file's SHA-256 with the system's own tool (sha256sum or shasum).
# 2. The signature with minisign, by one of the KEYs, with a trusted
#    comment naming this release. Skipped when minisign is not installed,
#    unless REQUIRE_MINISIGN=1.
# 3. The authz binary for this machine, unpacked from its archive into an
#    empty directory, reports VERSION and verifies the whole release with
#    "authz verify-release": with -key for each KEY, or with the keys built
#    into it when AUTHZ_BUILTIN_KEYS=1 (a tag, whose key must be built in).
#    It runs from an empty directory with an empty HOME.
# 4. Tampering is caught: an archive with one byte more, a changed digest
#    in SHA256SUMS, the wrong -version and a missing signature each fail
#    with exit 1 and name what is wrong.
set -euo pipefail

if [[ $# -lt 2 ]]; then
	echo "usage: $0 DIST VERSION [KEY.pub...]" >&2
	exit 2
fi
dist=$(cd "$1" && pwd)
version=$2
shift 2
keys=()
for k in "$@"; do keys+=("$(cd "$(dirname "$k")" && pwd)/$(basename "$k")"); done
if [[ ${#keys[@]} -eq 0 && "${AUTHZ_BUILTIN_KEYS:-}" != 1 ]]; then
	echo "give a public key, or set AUTHZ_BUILTIN_KEYS=1 to use the keys built into authz" >&2
	exit 2
fi

step() { printf '\n== %s\n' "$*"; }
fail() {
	echo "FAIL: $*" >&2
	exit 1
}

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
MINGW* | MSYS* | CYGWIN*) os=windows ;;
*) fail "unknown system $(uname -s)" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) fail "unknown machine $(uname -m)" ;;
esac
base="authz_${version}_${os}_${arch}"
exe=authz
if [[ $os == windows ]]; then exe=authz.exe; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha256check() {
	if sha256sum --version 2>/dev/null | grep -q GNU; then
		sha256sum --strict -c SHA256SUMS
	else
		shasum -a 256 -c SHA256SUMS
	fi
}

step "1. digests"
(cd "$dist" && sha256check)
listed=$(wc -l <"$dist/SHA256SUMS" | tr -d ' ')
[[ $listed -eq 12 ]] || fail "SHA256SUMS lists $listed files, want 12 (6 archives and 6 bills of materials)"

step "2. signature (minisign)"
if command -v minisign >/dev/null; then
	[[ ${#keys[@]} -gt 0 ]] || fail "minisign needs a public key file"
	ok=
	out=
	for k in "${keys[@]}"; do
		if out=$(cd "$dist" && minisign -Vm SHA256SUMS -p "$k" 2>&1); then
			ok=$k
			break
		fi
	done
	[[ -n $ok ]] || fail "no key verifies SHA256SUMS.minisig: $out"
	echo "$out"
	grep -q "release:authz ${version}\$" <<<"$out" || fail "the trusted comment does not name authz $version"
elif [[ "${REQUIRE_MINISIGN:-}" == 1 ]]; then
	fail "minisign is not installed"
else
	echo "minisign is not installed; skipped"
fi

step "3. authz verify-release, by the $os/$arch binary"
mkdir "$work/bin" "$work/home" "$work/cwd"
tar -xzf "$dist/$base.tar.gz" -C "$work/bin"
bin="$work/bin/$base/$exe"
[[ -x $bin ]] || fail "$base.tar.gz holds no $base/$exe"
for f in LICENSE README.md; do
	[[ -f "$work/bin/$base/$f" ]] || fail "$base.tar.gz holds no $f"
done
keyargs=()
if [[ "${AUTHZ_BUILTIN_KEYS:-}" != 1 ]]; then
	for k in "${keys[@]}"; do keyargs+=(-key "$k"); done
fi
verify() { (cd "$work/cwd" && HOME="$work/home" USERPROFILE="$work/home" "$bin" verify-release "$@"); }
v=$(cd "$work/cwd" && HOME="$work/home" "$bin" version)
echo "$v"
[[ $v == "authz ${version} ("* ]] || fail "the binary reports \"$v\", want authz $version"
out=$(verify -dir "$dist" -version "$version" ${keyargs[@]+"${keyargs[@]}"})
echo "$out"
grep -q "^OK authz ${version}, .* 12 of 12 files verified, 6 binaries match their bills of materials\$" <<<"$out" ||
	fail "verify-release did not verify every file and binary"

step "4. tampering is caught"
# expect_fail NAME WANT DIR [ARGS...]: verify-release on DIR must exit 1
# and print WANT.
expect_fail() {
	local name=$1 want=$2 dir=$3
	shift 3
	local out code=0
	out=$(verify -dir "$dir" "$@" 2>&1) || code=$?
	[[ $code -eq 1 ]] || fail "$name: verify-release exited $code, want 1: $out"
	grep -qF -- "$want" <<<"$out" || fail "$name: verify-release did not say \"$want\": $out"
	echo "refused: $name"
}
fresh() {
	rm -rf "$work/t"
	cp -R "$dist" "$work/t"
}

victim=$(awk '/\.tar\.gz$/ { print $2; exit }' "$dist/SHA256SUMS")
victim=${victim#\*}
fresh
printf 'x' >>"$work/t/$victim"
expect_fail "an archive with one byte more" "FAIL $victim: sha256 " "$work/t" -version "$version" ${keyargs[@]+"${keyargs[@]}"}

fresh
awk 'NR == 1 { c = substr($0, 1, 1); $0 = (c == "0" ? "1" : "0") substr($0, 2) } { print }' "$dist/SHA256SUMS" >"$work/t/SHA256SUMS"
expect_fail "a changed digest in SHA256SUMS" "does not match the file" "$work/t" -version "$version" ${keyargs[@]+"${keyargs[@]}"}

fresh
expect_fail "the wrong version" "the signature is for authz ${version}, not v0.0.0-not-this-release" "$work/t" -version v0.0.0-not-this-release ${keyargs[@]+"${keyargs[@]}"}

fresh
rm "$work/t/SHA256SUMS.minisig"
expect_fail "no signature" "FAIL SHA256SUMS: open " "$work/t" -version "$version" ${keyargs[@]+"${keyargs[@]}"}

printf '\nOK: authz %s verified on a clean %s/%s machine\n' "$version" "$os" "$arch"
