/* SPDX-License-Identifier: GPL-2.0 */
#ifndef MPLS_INTERNAL_H
#define MPLS_INTERNAL_H
#include <net/mpls.h>
#include "compat.h"

/* put a reasonable limit on the number of labels
 * we will accept from userspace
 */
#define MAX_NEW_LABELS 30

struct mpls_entry_decoded {
	u32 label;
	u8 ttl;
	u8 tc;
	u8 bos;
};

struct mpls_pcpu_stats {
	struct mpls_link_stats	stats;
	struct u64_stats_sync	syncp;
};

struct mpls_dev {
	int				input_enabled;
	struct net_device		*dev;
	struct mpls_pcpu_stats __percpu	*stats;

	struct ctl_table_header		*sysctl;
	struct rcu_head			rcu;
};

/* dev->mpls_ptr points at the native part of this allocation. */
struct mpls_dev_ext {
	struct mpls_dev		base;
	int			label_stats;
	int			icmp;
	int			ecn;
	int			use_dscp;
	int			tc_map[8];
	int			dscp_to_tc[64];
	int			tc_to_dscp[8];
	int			accept_eli;
	int			auto_entropy;
	int			multipath_label_only;
	int			multipath_hash_policy;
};

#if BITS_PER_LONG == 32

#define MPLS_INC_STATS_LEN(mdev, len, pkts_field, bytes_field)		\
	do {								\
		TYPEOF_UNQUAL(*(mdev)->stats) *ptr =			\
			raw_cpu_ptr((mdev)->stats);			\
		local_bh_disable();					\
		u64_stats_update_begin(&ptr->syncp);			\
		ptr->stats.pkts_field++;				\
		ptr->stats.bytes_field += (len);			\
		u64_stats_update_end(&ptr->syncp);			\
		local_bh_enable();					\
	} while (0)

#define MPLS_INC_STATS(mdev, field)					\
	do {								\
		TYPEOF_UNQUAL(*(mdev)->stats) *ptr =			\
			raw_cpu_ptr((mdev)->stats);			\
		local_bh_disable();					\
		u64_stats_update_begin(&ptr->syncp);			\
		ptr->stats.field++;					\
		u64_stats_update_end(&ptr->syncp);			\
		local_bh_enable();					\
	} while (0)

#else

#define MPLS_INC_STATS_LEN(mdev, len, pkts_field, bytes_field)		\
	do {								\
		this_cpu_inc((mdev)->stats->stats.pkts_field);		\
		this_cpu_add((mdev)->stats->stats.bytes_field, (len));	\
	} while (0)

#define MPLS_INC_STATS(mdev, field)			\
	this_cpu_inc((mdev)->stats->stats.field)

#endif

struct sk_buff;

#define LABEL_NOT_SPECIFIED (1 << 20)

/* This maximum ha length copied from the definition of struct neighbour */
#define VIA_ALEN_ALIGN sizeof(unsigned long)
#define MAX_VIA_ALEN (ALIGN(MAX_ADDR_LEN, VIA_ALEN_ALIGN))

enum mpls_payload_type {
	MPT_UNSPEC, /* IPv4 or IPv6 */
	MPT_IPV4 = 4,
	MPT_IPV6 = 6,

	/* Other types not implemented:
	 *  - Pseudo-wire with or without control word (RFC4385)
	 *  - GAL (RFC5586)
	 */
};

struct mpls_nh { /* next hop label forwarding entry */
	struct net_device	*nh_dev;
#ifdef MPLS_HAVE_PLATFORM_MUTEX
	netdevice_tracker	nh_dev_tracker;
#endif

	/* nh_flags is accessed under RCU in the packet path; it is
	 * modified handling netdev events with rtnl lock held
	 */
	unsigned int		nh_flags;
	u8			nh_labels;
	u8			nh_via_alen;
	u8			nh_via_table;
	u8			nh_reserved1;

	u32			nh_label[];
};

/* offset of via from beginning of mpls_nh */
#define MPLS_NH_VIA_OFF(num_labels) \
		ALIGN(sizeof(struct mpls_nh) + (num_labels) * sizeof(u32), \
		      VIA_ALEN_ALIGN)

/* all nexthops within a route have the same size based on the
 * max number of labels and max via length across all nexthops
 */
#define MPLS_NH_SIZE(num_labels, max_via_alen)		\
		(MPLS_NH_VIA_OFF((num_labels)) +	\
		ALIGN((max_via_alen), VIA_ALEN_ALIGN))

enum mpls_ttl_propagation {
	MPLS_TTL_PROP_DEFAULT,
	MPLS_TTL_PROP_ENABLED,
	MPLS_TTL_PROP_DISABLED,
};

/* The route, nexthops and vias are stored together in the same memory
 * block:
 *
 * +----------------------+
 * | mpls_route           |
 * +----------------------+
 * | mpls_nh 0            |
 * +----------------------+
 * | alignment padding    |   4 bytes for odd number of labels
 * +----------------------+
 * | via[rt_max_alen] 0   |
 * +----------------------+
 * | alignment padding    |   via's aligned on sizeof(unsigned long)
 * +----------------------+
 * | ...                  |
 * +----------------------+
 * | mpls_nh n-1          |
 * +----------------------+
 * | via[rt_max_alen] n-1 |
 * +----------------------+
 */
struct mpls_route { /* next hop label forwarding entry */
	struct rcu_head		rt_rcu;
	u8			rt_protocol;
	u8			rt_payload_type;
	u8			rt_max_alen;
	u8			rt_ttl_propagate;
	u8			rt_nhn;
	/* Native ABI slot. The router counts live weight in mpls_route_ext. */
	u8			rt_nhn_alive;
	u8			rt_nh_size;
	u8			rt_via_offset;
	u8			rt_reserved1;
	struct mpls_nh		rt_nh[];
};

/* Keep the variable-length array of nexthops last. */
struct mpls_route_ext {
	u32			mtu;
	u16			nh_sum;
	bool			weighted;
	bool			has_eli;
	struct mpls_label_stats	*stats;
	struct mpls_route	route;
};

#define mpls_route_ext(rt) container_of_const(rt, struct mpls_route_ext, route)

struct mpls_label_stats {
	atomic64_t packets;
	atomic64_t bytes;
	atomic64_t ttl_expired;
	atomic64_t mtu_exceeded;
	atomic64_t no_nexthop;
	atomic64_t drops;
};

struct mpls_path {
	struct net *net;
	const struct mpls_route *rt;
	const struct mpls_nh *nh;
	struct mpls_entry_decoded dec;
	unsigned int mtu;
	u32 entropy;
	u8 pop_bytes;
	s8 dscp;
	bool ecn;
};

#define for_nexthops(rt) {						\
	int nhsel; const struct mpls_nh *nh;				\
	for (nhsel = 0, nh = (rt)->rt_nh;				\
	     nhsel < (rt)->rt_nhn;					\
	     nh = (void *)nh + (rt)->rt_nh_size, nhsel++)

#define change_nexthops(rt) {						\
	int nhsel; struct mpls_nh *nh;					\
	for (nhsel = 0, nh = (rt)->rt_nh;				\
	     nhsel < (rt)->rt_nhn;					\
	     nh = (void *)nh + (rt)->rt_nh_size, nhsel++)

#define endfor_nexthops(rt) }

static inline struct mpls_entry_decoded mpls_entry_decode(struct mpls_shim_hdr *hdr)
{
	struct mpls_entry_decoded result;
	unsigned entry = be32_to_cpu(hdr->label_stack_entry);

	result.label = (entry & MPLS_LS_LABEL_MASK) >> MPLS_LS_LABEL_SHIFT;
	result.ttl = (entry & MPLS_LS_TTL_MASK) >> MPLS_LS_TTL_SHIFT;
	result.tc =  (entry & MPLS_LS_TC_MASK) >> MPLS_LS_TC_SHIFT;
	result.bos = (entry & MPLS_LS_S_MASK) >> MPLS_LS_S_SHIFT;

	return result;
}

#define mpls_dereference(net, p)					\
	rcu_dereference_protected(					\
		(p),							\
		lockdep_is_held(&mpls_platform(net)->platform_mutex))

static inline struct mpls_dev *mpls_dev_rcu(const struct net_device *dev)
{
	return rcu_dereference(dev->mpls_ptr);
}

static inline struct mpls_dev *mpls_dev_get(const struct net *net,
					    const struct net_device *dev)
{
	return mpls_dereference(net, dev->mpls_ptr);
}

#define MPLS_NEIGH_TABLE_UNSPEC (NEIGH_LINK_TABLE + 1)

static inline u8 *__mpls_nh_via(struct mpls_route *rt, struct mpls_nh *nh)
{
	return (u8 *)nh + rt->rt_via_offset;
}

static inline const u8 *mpls_nh_via(const struct mpls_route *rt,
				    const struct mpls_nh *nh)
{
	return __mpls_nh_via((struct mpls_route *)rt, (struct mpls_nh *)nh);
}

static inline unsigned int mpls_nh_weight(const struct mpls_route *rt,
					  const struct mpls_nh *nh)
{
	return mpls_route_ext(rt)->weighted ? nh->nh_reserved1 + 1 : 1;
}

static inline struct mpls_route __rcu **
mpls_platform_label_rcu(struct net *net, size_t *platform_labels)
{
	struct mpls_route __rcu **platform_label;
	unsigned int sequence;

	do {
		sequence = read_seqcount_begin(&mpls_platform(net)->platform_label_seq);
		platform_label = rcu_dereference(net->mpls.platform_label);
		*platform_labels = net->mpls.platform_labels;
	} while (read_seqcount_retry(&mpls_platform(net)->platform_label_seq, sequence));

	return platform_label;
}

const struct mpls_nh *mpls_select_multipath(struct mpls_route *rt,
					    struct sk_buff *skb,
					    const struct mpls_dev_ext *mdev);
int mpls_forward(struct sk_buff *skb, struct net_device *dev,
		 struct packet_type *pt, struct net_device *orig_dev);
enum skb_drop_reason mpls_forward_xmit(struct sk_buff *skb,
				       const struct mpls_path *path);
#if IS_ENABLED(CONFIG_INET)
bool mpls_exception(struct sk_buff *skb, struct mpls_path *path,
		    int mode, unsigned int mtu);
#else
static inline bool mpls_exception(struct sk_buff *skb, struct mpls_path *path,
				  int mode, unsigned int mtu)
{
	return false;
}
#endif

u8 mpls_output_tc(const struct sk_buff *skb, const struct mpls_dev_ext *mdev,
		  struct mpls_entry_decoded top);
u32 mpls_flow_hash(const struct sk_buff *skb, unsigned int offset,
		   u32 fallback, int policy);
int nla_put_labels(struct sk_buff *skb, int attrtype,  u8 labels,
		   const u32 label[]);
int nla_get_labels(const struct nlattr *nla, u8 max_labels, u8 *labels,
		   u32 label[], struct netlink_ext_ack *extack);
bool mpls_output_possible(const struct net_device *dev);
unsigned int mpls_dev_mtu(const struct net_device *dev);
bool mpls_pkt_too_big(const struct sk_buff *skb, unsigned int mtu);
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0)
void mpls_stats_inc_outucastpkts(struct net_device *dev,
				 const struct sk_buff *skb);
#define mpls_stats_inc_outucastpkts(net, dev, skb) mpls_stats_inc_outucastpkts(dev, skb)
#else
void mpls_stats_inc_outucastpkts(struct net *net,
				 struct net_device *dev,
				 const struct sk_buff *skb);
#endif

#endif /* MPLS_INTERNAL_H */
