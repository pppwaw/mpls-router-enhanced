/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MPLS_COMPAT_H
#define MPLS_COMPAT_H

#include <linux/random.h>
#include <linux/siphash.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <net/netns/generic.h>

#ifdef MPLS_DKMS_MODULE
MODULE_VERSION("0.3.0");
#endif

/* Stable backports add the platform lock and sequence counter separately. */
struct mpls_platform {
	struct mutex platform_mutex;
	seqcount_mutex_t platform_label_seq;
#ifdef MPLS_LOCAL_PEERS
	spinlock_t peer_lock;
	siphash_key_t peer_key;
	struct mpls_peer_bucket *peers[64];
#endif
};

extern unsigned int mpls_net_id;

static inline struct mpls_platform *mpls_platform(const struct net *net)
{
	return net_generic(net, mpls_net_id);
}

static inline void mpls_platform_init(struct net *net)
{
	struct mpls_platform *p = mpls_platform(net);

	mutex_init(&p->platform_mutex);
	seqcount_mutex_init(&p->platform_label_seq, &p->platform_mutex);
#ifdef MPLS_LOCAL_PEERS
	spin_lock_init(&p->peer_lock);
	get_random_bytes(&p->peer_key, sizeof(p->peer_key));
#endif
}

static inline void mpls_platform_exit(struct net *net)
{
#ifdef MPLS_LOCAL_PEERS
	struct mpls_platform *p = mpls_platform(net);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(p->peers); i++)
		kfree(p->peers[i]);
#endif
}

#ifdef MPLS_NO_DEV_NET_RCU
#define dev_net_rcu dev_net
#endif
#ifdef MPLS_NO_DST_DEV_RCU
#define dst_dev_rcu(dst) READ_ONCE((dst)->dev)
#endif
#ifdef MPLS_NO_SKB_DST_DEV_RCU
#define skb_dst_dev_rcu(skb) dst_dev_rcu(skb_dst(skb))
#endif

#ifndef ICMP_EXT_ORIG_DGRAM_MIN_LEN
#define ICMP_EXT_ORIG_DGRAM_MIN_LEN 128
#define ICMP_EXT_VERSION_2 2
#endif
#ifndef ICMP_EXT_OBJ_CLASS_MPLS
#define ICMP_EXT_OBJ_CLASS_MPLS 1
#define ICMP_EXT_CTYPE_MPLS_STACK 1
#endif

#ifndef MPLS_HAVE_ICMP_RATELIMIT_SKB
bool mpls_icmp_ratelimit_skb(const struct sk_buff *skb, bool per_peer);
#define icmp_ratelimit_skb mpls_icmp_ratelimit_skb
#endif

/* Older route handlers rely on rtnetlink taking the RTNL lock. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
#define MPLS_DOIT_FLAGS 0
#else
#define MPLS_DOIT_FLAGS RTNL_FLAG_DOIT_UNLOCKED
#endif
#ifndef MPLS_HAVE_IN6_DEV_RCU
#define in6_dev_rcu __in6_dev_get
#endif
#ifndef MPLS_HAVE_GSO_MAX_SEGS
#define __skb_gso_segment(skb, features, tx, flags) __skb_gso_segment(skb, features, tx)
#endif
#ifndef MPLS_HAVE_TTL_REASON
#define SKB_DROP_REASON_IP_TTL_EXCEEDED SKB_DROP_REASON_IP_INHDR
#endif
#ifndef kzalloc_obj
#define mpls_gfp(obj, flags, ...) flags
#define kzalloc_obj(obj, ...) kzalloc(sizeof(obj), mpls_gfp(obj, ##__VA_ARGS__, GFP_KERNEL))
#endif

#ifndef TYPEOF_UNQUAL
#define TYPEOF_UNQUAL(exp) __typeof__(exp)
#endif
#ifndef MPLS_HAVE_NETIF_GET_FLAGS
#define netif_get_flags dev_get_flags
#endif
#ifndef MPLS_HAVE_RTNL_AF_REGISTER_INT
#define rtnl_af_register(ops) (rtnl_af_register(ops), 0)
#endif
#ifndef MPLS_HAVE_NLMSG_PAYLOAD
static inline void *nlmsg_payload(const struct nlmsghdr *nlh, size_t len)
{
	return nlh->nlmsg_len < nlmsg_msg_size(len) ? NULL : nlmsg_data(nlh);
}
#endif

/* Bump the prefix on incompatible changes, including on !MODVERSIONS. */
#define mpls_output_possible mplse_v1_mpls_output_possible
#define mpls_dev_mtu mplse_v1_mpls_dev_mtu
#define mpls_pkt_too_big mplse_v1_mpls_pkt_too_big
#define mpls_stats_inc_outucastpkts mplse_v1_mpls_stats_inc_outucastpkts
#define nla_put_labels mplse_v1_nla_put_labels
#define nla_get_labels mplse_v1_nla_get_labels

#endif /* MPLS_COMPAT_H */
