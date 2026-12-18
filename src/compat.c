// SPDX-License-Identifier: GPL-2.0-only
#include <linux/icmp.h>
#include <net/icmp.h>
#ifndef MPLS_LOCAL_PEERS
#include <net/inetpeer.h>
#endif
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/l3mdev.h>

#include "compat.h"

#ifdef MPLS_HAVE_ICMP_GLOBAL_ALLOW
#define mpls_icmp_global_allow icmp_global_allow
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
#endif

#ifdef MPLS_HAVE_ICMP_GLOBAL_CONSUME
#define mpls_icmp_global_consume icmp_global_consume
#else
static void mpls_icmp_global_consume(struct net *net)
{
	int credits = get_random_u32_below(3);

	/* Note: this might make icmp_global.credit negative. */
	if (credits)
		atomic_sub(credits, &net->ipv4.icmp_global_credit);
}
#endif

#ifdef MPLS_LOCAL_PEERS
/* inet_getpeer() owns a private tree and slab cache. Keep bounded MPLS
 * state per netns instead of inserting foreign objects into that tree.
 */
struct mpls_peer_limit {
	u64 hash;
	u64 credit;
	unsigned long last;
};

struct mpls_peer_bucket {
	unsigned int used;
	struct mpls_peer_limit entries[16];
};

static bool mpls_peer_allow(struct net *net, const struct sk_buff *skb,
			    bool v6, unsigned int delay)
{
	struct mpls_platform *p = mpls_platform(net);
	struct mpls_peer_limit *peer, *oldest;
	struct mpls_peer_bucket *bucket;
	unsigned int i, index;
	unsigned long now;
	bool allow = false;
	u64 hash;

	if (v6) {
		const struct in6_addr *src = &ipv6_hdr(skb)->saddr;

		hash = siphash(src, sizeof(*src), &p->peer_key);
	} else {
		hash = siphash_2u32((__force u32)ip_hdr(skb)->saddr,
				    l3mdev_master_ifindex_rcu(skb->dev),
				    &p->peer_key);
	}

	index = hash % ARRAY_SIZE(p->peers);
	spin_lock_bh(&p->peer_lock);
	bucket = p->peers[index];
	if (!bucket) {
		bucket = kzalloc(sizeof(*bucket), GFP_ATOMIC);
		if (!bucket)
			goto out;
		p->peers[index] = bucket;
	}

	now = jiffies;
	oldest = &bucket->entries[0];
	for (i = 0; i < bucket->used; i++) {
		peer = &bucket->entries[i];
		if (peer->hash == hash)
			goto found;
		if (time_before(peer->last, oldest->last))
			oldest = peer;
	}

	peer = oldest;
	if (bucket->used < ARRAY_SIZE(bucket->entries))
		peer = &bucket->entries[bucket->used++];
	peer->hash = hash;
	peer->credit = 0;
	/* Match inetpeer.c's initial credit and six-interval burst cap. */
	peer->last = now - 60 * HZ;
found:
	peer->credit = min_t(u64, peer->credit + (now - peer->last), 6ULL * delay);
	peer->last = now;
	if (peer->credit >= delay) {
		peer->credit -= delay;
		allow = true;
	}
out:
	spin_unlock_bh(&p->peer_lock);
	return allow;
}
#else
/* The old create API returns an owned reference, even on a rate-limit miss. */
#ifdef MPLS_INETPEER_CREATE
#define inet_getpeer_v4(base, ip, vif) inet_getpeer_v4(base, ip, vif, 1)
#define inet_getpeer_v6(base, ip) inet_getpeer_v6(base, ip, 1)
#endif

static bool mpls_peer_allow(struct net *net, const struct sk_buff *skb,
			    bool v6, unsigned int delay)
{
	struct inet_peer *peer;
	bool allowed;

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
	return allowed;
}
#endif

bool mpls_icmp_ratelimit_skb(const struct sk_buff *skb, bool per_peer)
{
	struct net *net = dev_net_rcu(skb->dev);

	if (!mpls_icmp_global_allow(net))
		return false;
	if (per_peer) {
		bool v6 = skb->protocol == htons(ETH_P_IPV6);
		int delay = v6 ? READ_ONCE(net->ipv6.sysctl.icmpv6_time) :
				 READ_ONCE(net->ipv4.sysctl_icmp_ratelimit);

		if (delay && !mpls_peer_allow(net, skb, v6, delay))
			return false;
	}
	mpls_icmp_global_consume(net);
	return true;
}
