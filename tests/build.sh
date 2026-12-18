#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

src=$(dirname "$0")/../src
(cd "$src" && sha256sum -c ../tests/shared.sha256)
if [ "$#" -gt 0 ]; then
	for file in mpls_forward.c mpls_policy.c mpls_error.c mpls_iptunnel.c; do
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

mkdir -p "$tmp/include/net/netns"
net=$tmp/include/net
echo fib_multipath_hash_from_keys >"$net/ip_fib.h"
echo dst_rtable >"$net/route.h"
printf '%s\n' CONFIG_MPLS_ROUTING=m CONFIG_MPLS_IPTUNNEL=m CONFIG_IPV6=y CONFIG_MODVERSIONS=y >"$config"
printf '%s\n' '0x11111111 foo net/mpls/mpls_router EXPORT_SYMBOL_GPL' \
	'0x22222222 bar net/mpls/mpls_router EXPORT_SYMBOL NS' >"$kernel"
for name in baz one two three; do
	echo "0x33333333 $name net/mpls/mpls_router EXPORT_SYMBOL" >>"$kernel"
done
for name in __rtnl_register_many __rtnl_unregister_many icmp_ratelimit_skb; do
	echo "0x44444444 $name vmlinux EXPORT_SYMBOL_GPL" >>"$kernel"
done
# The same capabilities must work regardless of a vendor's release number.
for k in 6.6.0-backport 6.12.107+deb13-amd64 6.18.67 7.3.9 7.4.0-rc7-g123; do
	echo "$k" >"$release"
	"$src/prepare" "$k" "$tmp"
done
reject 1 "$src/prepare" 6.18.67 "$tmp"
for change in 's/ROUTING=m/ROUTING=y/' 's/IPTUNNEL=m/IPTUNNEL=y/' 's/IPV6=y/IPV6=m/'; do
	sed -i.bak "$change" "$config"
	reject 77 "$src/prepare" "$k" "$tmp"
	mv "$config.bak" "$config"
done
for h in ip_fib.h route.h; do
	sed -i.bak '1d' "$net/$h"
	reject 77 "$src/prepare" "$k" "$tmp"
	mv "$net/$h.bak" "$net/$h"
done
sed -i.bak '/__rtnl_register_many/d' "$kernel"
reject 77 "$src/prepare" "$k" "$tmp"
mv "$kernel.bak" "$kernel"

sed -i '/icmp_ratelimit_skb/d' "$kernel"
echo 'icmp_global_credit icmp_global_stamp sysctl_icmp_msgs_per_sec' >"$net/netns/ipv4.h"
reject 77 "$src/prepare" "$k" "$tmp"
echo sysctl_icmp_msgs_burst >>"$net/netns/ipv4.h"
"$src/prepare" "$k" "$tmp"
for name in icmp_global_allow icmp_global_consume; do
	echo "0x55555555 $name vmlinux EXPORT_SYMBOL" >>"$kernel"
	echo "$name(void);" >>"$net/ip.h"
done
reject 77 "$src/prepare" "$k" "$tmp"
sed -i 's/(void)/(struct net *net)/' "$net/ip.h"
"$src/prepare" "$k" "$tmp"

# A vendor may export just one half of the per-netns budget.
echo icmp_global_credit >"$net/netns/ipv4.h"
sed -i.bak '/icmp_global_consume/d' "$kernel"
"$src/prepare" "$k" "$tmp"
mv "$kernel.bak" "$kernel"
sed -i.bak '/icmp_global_allow/d' "$kernel"
reject 77 "$src/prepare" "$k" "$tmp"
mv "$kernel.bak" "$kernel"

exports() {
	awk -f "$src/check-exports.awk" "$kernel" "$module"
}

# The private statistics helper has a different prototype on older kernels.
sed '/vmlinux/d;s|net/mpls/|/build/|;s/ / mplse_v1_/;s/11111111/deadbeef/' "$kernel" >"$tmp/good"
sort -r "$tmp/good" >"$module"
exports
for change in '1d' '1p' 's/foo/other/' 's/mplse_v1_//' 's/mpls_router/mpls_iptunnel/' \
	's/EXPORT_SYMBOL_GPL/EXPORT_SYMBOL/' 's/ NS$/ OTHER/'; do
	sed "$change" "$tmp/good" >"$module"
	reject 1 exports
done
sed -i '/ baz /d' "$kernel"
sed '/mplse_v1_baz/d' "$tmp/good" >"$module"
reject 1 exports
: >"$kernel"
reject 1 exports
reject 1 "$src/prepare" "$k" "$tmp"
echo 'Kernel and export checks passed'
