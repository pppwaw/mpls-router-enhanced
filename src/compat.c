// SPDX-License-Identifier: GPL-2.0-only
#include <linux/icmp.h>
#include <net/icmp.h>
#include <net/inetpeer.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/l3mdev.h>

#include "compat.h"

#ifdef MPLS_HAVE_ICMP_GLOBAL
#define mpls_icmp_global_allow icmp_global_allow
#define mpls_icmp_global_consume icmp_global_consume
#else
/* From Linux v7.4-rc7 net/ipv4/icmp.c (GPL-2.0-or-later).
 * The helpers are private. Use the same per-netns credit and timestamp.
 */
static bool mpls_icmp_global_allow(struct net *net)
{
	u32 delta, now, oldstamp;
	int incr, new, old;

	/* Note: many cpus could find this condition true.
	 * Then later mpls_icmp_global_consume() could consume more credits,
	 * this is an acceptable race.
	 */
	if (atomic_read(&net->ipv4.icmp_global_credit) > 0)
		return true;

	now = jiffies;
	oldstamp = READ_ONCE(net->ipv4.icmp_global_stamp);
	delta = min_t(u32, now - oldstamp, HZ);
	if (delta < HZ / 50)
		return false;

	incr = READ_ONCE(net->ipv4.sysctl_icmp_msgs_per_sec);
	incr = div_u64((u64)incr * delta, HZ);
	if (!incr)
		return false;

	if (cmpxchg(&net->ipv4.icmp_global_stamp, oldstamp, now) == oldstamp) {
		old = atomic_read(&net->ipv4.icmp_global_credit);
		do {
			new = min(old + incr, READ_ONCE(net->ipv4.sysctl_icmp_msgs_burst));
		} while (!atomic_try_cmpxchg(&net->ipv4.icmp_global_credit, &old, new));
	}
	return true;
}

static void mpls_icmp_global_consume(struct net *net)
{
	int credits = get_random_u32_below(3);

	/* Note: this might make icmp_global.credit negative. */
	if (credits)
		atomic_sub(credits, &net->ipv4.icmp_global_credit);
}
#endif

/* The old create API returns an owned reference, even on a rate-limit miss. */
#ifdef MPLS_INETPEER_CREATE
#define inet_getpeer_v4(base, ip, vif) inet_getpeer_v4(base, ip, vif, 1)
#define inet_getpeer_v6(base, ip) inet_getpeer_v6(base, ip, 1)
#endif

bool mpls_icmp_ratelimit_skb(const struct sk_buff *skb, bool per_peer)
{
	struct net *net = dev_net_rcu(skb->dev);

	if (!mpls_icmp_global_allow(net))
		return false;
#ifdef MPLS_HAVE_INETPEER
	if (per_peer) {
		bool v6 = skb->protocol == htons(ETH_P_IPV6);
		struct inet_peer *peer;
		int delay = v6 ? READ_ONCE(net->ipv6.sysctl.icmpv6_time) :
				 READ_ONCE(net->ipv4.sysctl_icmp_ratelimit);
		bool allowed;

		if (!delay)
			goto consume;
		if (v6)
			peer = inet_getpeer_v6(net->ipv6.peers, &ipv6_hdr(skb)->saddr);
		else
			peer = inet_getpeer_v4(net->ipv4.peers, ip_hdr(skb)->saddr,
					       l3mdev_master_ifindex_rcu(skb->dev));
		allowed = inet_peer_xrlim_allow(peer, delay);
#ifdef MPLS_INETPEER_CREATE
		if (peer)
			inet_putpeer(peer);
#endif
		if (!allowed)
			return false;
	}
consume:
#endif
	mpls_icmp_global_consume(net);
	return true;
}
