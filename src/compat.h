/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MPLS_COMPAT_H
#define MPLS_COMPAT_H

#include <linux/version.h>
#include <net/netns/generic.h>

/* The stable backport added both platform locking and nexthop tracking. */
#ifdef MPLS_HAVE_PLATFORM_MUTEX
#define mpls_platform(net) (&(net)->mpls)
#define mpls_nh_tracker(nh) (&(nh)->nh_dev_tracker)
#else
/* Keep the writer lock and the table/size snapshot per netns on older ABIs. */
struct mpls_platform {
	struct mutex platform_mutex;
	seqcount_mutex_t platform_label_seq;
};

extern unsigned int mpls_net_id;

static inline struct mpls_platform *mpls_platform(const struct net *net)
{
	return net_generic(net, mpls_net_id);
}

#define mpls_nh_tracker(nh) NULL
#endif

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

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0)
#define MPLS_DOIT_FLAGS 0
#define in6_dev_rcu __in6_dev_get
#define __skb_gso_segment(skb, features, tx, flags) __skb_gso_segment(skb, features, tx)
#define SKB_DROP_REASON_IP_TTL_EXCEEDED SKB_DROP_REASON_IP_INHDR
#ifndef kzalloc_obj
#define mpls_gfp(obj, flags, ...) flags
#define kzalloc_obj(obj, ...) kzalloc(sizeof(obj), mpls_gfp(obj, ##__VA_ARGS__, GFP_KERNEL))
#endif
#else
#define MPLS_DOIT_FLAGS RTNL_FLAG_DOIT_UNLOCKED
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
#define TYPEOF_UNQUAL(exp) __typeof__(exp)
#define netif_get_flags dev_get_flags
#define rtnl_af_register(ops) (rtnl_af_register(ops), 0)

static inline void *nlmsg_payload(const struct nlmsghdr *nlh, size_t len)
{
	return nlh->nlmsg_len < nlmsg_msg_size(len) ? NULL : nlmsg_data(nlh);
}
#endif

#endif /* MPLS_COMPAT_H */
