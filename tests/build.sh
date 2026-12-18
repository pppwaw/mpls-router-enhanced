#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

src=$(dirname "$0")/../src
(cd "$src" && sha256sum -c ../tests/shared.sha256)
if [ "$#" -gt 0 ]; then
	for file in mpls_forward.c mpls_policy.c mpls_error.c; do
		cmp "$1/net/mpls/$file" "$src/$file"
	done
	base=$(awk 'NR == 1 {print $3}' "$src/../tests/shared.sha256")
	git -C "$1" diff --exit-code "$base" -- net/mpls/af_mpls.c net/mpls/internal.h
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/include/config"
config=$tmp/include/config/auto.conf
release=$tmp/include/config/kernel.release
kernel=$tmp/Module.symvers
module=$tmp/module

reject() {
	status=0
	expected=$1
	shift
	"$@" 2>"$tmp/error" || status=$?
	if [ "$status" -ne "$expected" ] || [ ! -s "$tmp/error" ]; then
		echo "Expected exit $expected with a diagnostic, got $status from $*" >&2
		exit 1
	fi
}

printf '%s\n' CONFIG_MPLS_ROUTING=m CONFIG_IPV6=y CONFIG_MODVERSIONS=y >"$config"
printf '%s\n' '0x11111111 foo net/mpls/mpls_router EXPORT_SYMBOL_GPL' \
	'0x22222222 bar net/mpls/mpls_router EXPORT_SYMBOL NS' \
	'0x33333333 baz vmlinux EXPORT_SYMBOL' >"$kernel"
for k in 6.12.107+deb13-amd64 6.18.67 7.4.0-rc7 7.4.0-rc7-g123; do
	echo "$k" >"$release"
	"$src/prepare" "$k" "$tmp"
done
reject 77 "$src/prepare" 7.4.0-rc70 "$tmp"
reject 1 "$src/prepare" 6.18.67 "$tmp"
sed -i 's/ROUTING=m/ROUTING=y/' "$config"
reject 77 "$src/prepare" "$k" "$tmp"

exports() {
	awk -f "$src/check-exports.awk" "$kernel" "$module"
}

sed '/vmlinux/d;s|net/mpls/|/build/|' "$kernel" >"$tmp/good"
sort -r "$tmp/good" >"$module"
exports
for change in '1d' '1p' 's/foo/other/' 's/11111111/deadbeef/' \
	's/EXPORT_SYMBOL_GPL/EXPORT_SYMBOL/' 's/ NS$/ OTHER/'; do
	sed "$change" "$tmp/good" >"$module"
	reject 1 exports
done
: >"$kernel"
reject 1 exports
reject 1 "$src/prepare" "$k" "$tmp"
echo 'Kernel and export checks passed'
