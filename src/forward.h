/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MPLS_FORWARD_H
#define MPLS_FORWARD_H

#include "internal.h"

/* The public symbol CRCs depend on the original mpls_dev and mpls_route. */
struct mpls_dev_ext {
	struct mpls_dev base;
	int icmp;
	int multipath_label_only;
	int multipath_hash_policy;
	int auto_entropy;
	int accept_eli;
	int label_stats;
	int ecn;
	int use_dscp;
	int tc_map[8];
	int tc_to_dscp[8];
	int dscp_to_tc[64];
};

struct mpls_label_stats {
	atomic64_t packets;
	atomic64_t bytes;
	atomic64_t ttl_expired;
	atomic64_t mtu_exceeded;
	atomic64_t no_nexthop;
	atomic64_t drops;
};

/* Private storage after the variable-length array of nexthops. */
struct mpls_route_ext {
	u32 mtu;
	u16 live_weight;
	bool weighted;
	bool has_eli;
	struct mpls_label_stats *stats;
};

static inline size_t mpls_route_bytes(u8 count, u8 stride)
{
	return ALIGN(sizeof(struct mpls_route) + count * stride,
		     __alignof__(struct mpls_route_ext));
}

static inline struct mpls_route_ext *mpls_route_ext(const struct mpls_route *rt)
{
	return (void *)rt + mpls_route_bytes(rt->rt_nhn, rt->rt_nh_size);
}

struct mpls_path {
	struct mpls_route *rt;
	const struct mpls_nh *nh;
	struct net_device *dev;
	struct mpls_entry_decoded dec;
	unsigned int pop_bytes;
	unsigned int mtu;
	u32 entropy;
	int dscp;
	bool ecn;
};

struct mpls_label_stats *mpls_label_account(struct mpls_route_ext *info,
					    unsigned int len);
int mpls_stats_init(struct net *net);
void mpls_stats_exit(struct net *net);
u32 mpls_flow_hash(const struct sk_buff *skb, unsigned int offset, u32 fallback, int policy);
u8 mpls_output_tc(const struct sk_buff *skb, const struct mpls_dev_ext *ext,
		  struct mpls_entry_decoded top);

/* A nonzero return leaves the skb with the caller. */
enum skb_drop_reason mpls_xmit(struct sk_buff *skb, const struct mpls_path *path);
bool mpls_exception(struct sk_buff *skb, struct mpls_path *path,
		    int mode, unsigned int mtu);

#endif
