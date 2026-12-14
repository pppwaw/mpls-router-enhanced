#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
export LC_ALL=C
cd "$(dirname "$0")"
nodes=
cleanup() {
	for n in $nodes; do ip netns del "$n"; done
}
trap cleanup EXIT
trap 'exit 1' INT TERM
a=mpls-a-$$
p=mpls-p-$$
b=mpls-b-$$
for n in "$a" "$p" "$b"; do
	ip netns add "$n"
	nodes="$n $nodes"
	ip -n "$n" link set lo up
	ip netns exec "$n" sysctl -qw net.mpls.platform_labels=1000 net.mpls.conf.lo.input=1
done

link() (
	left=$1 right=$2 i=$3
	ip -n "$left" link add "v$i" type veth peer name "v$i" netns "$right"
	for j in 1 2; do
		if [ "$j" = 1 ]; then n=$left; else n=$right; fi
		ip -n "$n" link set "v$i" address "02:00:00:00:0$i:0$j" up
		ip -n "$n" addr add "10.0.$i.$j/30" dev "v$i"
		ip -n "$n" -6 addr add "2001:db8:$i::$j/64" dev "v$i" nodad
		# Keep neighbor probes out of the packet-socket assertions.
		peer=$((3 - j))
		for address in "10.0.$i.$peer" "2001:db8:$i::$peer"; do
			ip -n "$n" neigh replace "$address" lladdr "02:00:00:00:0$i:0$peer" nud permanent dev "v$i"
		done
		ip netns exec "$n" sysctl -qw "net.mpls.conf.v$i.input=1"
	done
)
link "$a" "$p" 1
link "$p" "$b" 2
ip -n "$a" link set v1 mtu 9000
ip -n "$p" link set v1 mtu 9000
ip -n "$p" link set v2 mtu 1396
ip -n "$p" -f mpls route add 100 as 200 via inet 10.0.2.2 dev v2
ip -n "$p" -f mpls route add 101 via inet 10.0.2.2 dev v2
ip -n "$p" -f mpls route add 102 as 201/202 via inet 10.0.2.2 dev v2
ip -n "$p" -f mpls route add 103 via inet 10.0.2.2 dev v2 ttl-propagate disabled
ip -n "$p" -f mpls route add 104 dev lo
ip -n "$p" -f mpls route add 105 nexthop as 210 via inet 10.0.2.2 dev v2 \
	nexthop as 211 via inet 10.0.2.2 dev v2
ip -n "$p" -f mpls route get 105
ip -n "$p" -f mpls route add 106 as 206/7/12345 via inet 10.0.2.2 dev v2
for invalid in 206/7 206/7/0 206/15 206/15/7/100; do
	if ip -n "$p" -f mpls route add 107 as "$invalid" via inet 10.0.2.2 dev v2 2>/dev/null; then
		echo "Invalid special-purpose label stack accepted: $invalid" >&2
		exit 1
	fi
done
ip netns exec "$p" sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0

# P has no IP route to the service addresses. B returns errors over the reverse LSP.
test "$(ip netns exec "$p" sysctl -n net.mpls.conf.v1.icmp)" = 0
if ip netns exec "$p" sysctl -qw net.mpls.conf.v1.icmp=3 2>/dev/null; then
	echo 'Invalid ICMP mode accepted' >&2
	exit 1
fi
ip netns exec "$p" sysctl -qw net.mpls.conf.v1.icmp=2
ip netns exec "$b" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
	net.mpls.conf.v2.icmp=1 net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0
ip -n "$p" -f mpls route add 400 as 500 via inet 10.0.1.1 dev v1
for l in 200 300 301 302; do ip -n "$b" -f mpls route add "$l" dev lo; done
ip -n "$a" -f mpls route add 500 dev lo
ip -n "$a" addr add 192.0.2.1/32 dev lo
ip -n "$b" addr add 192.0.2.2/32 dev lo
ip -n "$a" -6 addr add 2001:db8::1/128 dev lo nodad
ip -n "$b" -6 addr add 2001:db8::2/128 dev lo nodad
ip -n "$a" route add 192.0.2.2/32 encap mpls 100/300/301/302 via 10.0.1.2 dev v1 src 192.0.2.1
ip -n "$b" route add 192.0.2.1/32 encap mpls 400 via 10.0.2.1 dev v2 src 192.0.2.2
ip -n "$a" -6 route add 2001:db8::2/128 encap mpls 100/300/301/302 via 2001:db8:1::2 dev v1 src 2001:db8::1
ip -n "$b" -6 route add 2001:db8::1/128 encap mpls 400 via 2001:db8:2::1 dev v2 src 2001:db8::2
for dst in 192.0.2.2 2001:db8::2; do
	ip netns exec "$a" ping -q -c 1 -W 3 "$dst"
	trace=$(ip netns exec "$a" traceroute -e -n -q1 -w3 -m3 "$dst")
	echo "$trace"
	echo "$trace" | grep -Fq '<MPLS:L=100,E=0,S=0,T=1/L=300,E=0,S=0,T=1/L=301,E=0,S=0,T=1/L=302,E=0,S=1,T=1>'
	echo "$trace" | grep -Fq '<MPLS:L=200,E=0,S=0,T=1/L=300,E=0,S=0,T=2/L=301,E=0,S=0,T=2/L=302,E=0,S=1,T=2>'
done
ip netns exec "$p" sysctl -qw net.mpls.conf.v1.icmp=0
ip netns exec "$p" python3 -I packets.py "$a" "$b"
ip netns exec "$a" sh -c 'test "$(wc -l </proc/net/mpls_labels)" -eq 1'
echo 'MPLS forwarding and ICMP tests passed'
