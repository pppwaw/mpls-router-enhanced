// SPDX-License-Identifier: GPL-2.0-only
#include <linux/mpls.h>
#include <linux/netdevice.h>
#include <net/arp.h>
#include <net/inet_ecn.h>
#include <net/ip.h>
#include <net/ipv6.h>

#include "internal.h"

/* Maximum number of labels to look ahead at when selecting a path of
 * a multipath route
 */
#define MAX_MP_SELECT_LABELS 4

static struct mpls_route *mpls_route_input_rcu(struct net *net, unsigned int index)
{
	struct mpls_route __rcu **platform_label;
	size_t platform_labels;

	platform_label = mpls_platform_label_rcu(net, &platform_labels);

	if (index >= platform_labels)
		return NULL;

	return rcu_dereference(platform_label[index]);
}

static unsigned int mpls_nh_header_size(const struct mpls_nh *nh)
{
	/* The size of the layer 2.5 labels to be added for this route */
	return nh->nh_labels * sizeof(struct mpls_shim_hdr);
}

static u32 mpls_multipath_hash(struct sk_buff *skb, bool label_only, int policy)
{
	int depth = label_only || policy ? MAX_NEW_LABELS : MAX_MP_SELECT_LABELS;
	struct mpls_entry_decoded dec;
	unsigned int mpls_hdr_len = 0;
	struct mpls_shim_hdr *hdr;
	bool eli_seen = false;
	int label_index;
	u32 hash = 0;

	for (label_index = 0; label_index < depth; label_index++) {
		mpls_hdr_len += sizeof(*hdr);
		if (!pskb_may_pull(skb, mpls_hdr_len))
			break;

		/* Read and decode the current label */
		hdr = mpls_hdr(skb) + label_index;
		dec = mpls_entry_decode(hdr);

		/* RFC6790 - reserved labels MUST NOT be used as keys
		 * for the load-balancing function
		 */
		if (likely(dec.label >= MPLS_LABEL_FIRST_UNRESERVED)) {
			hash = jhash_1word(dec.label, hash);

			/* The entropy label follows the entropy label
			 * indicator, so this means that the entropy
			 * label was just added to the hash - no need to
			 * go any deeper either in the label stack or in the
			 * payload
			 */
			if (eli_seen)
				break;
		} else if (dec.label == MPLS_LABEL_ENTROPY) {
			eli_seen = true;
		}

		if (!dec.bos)
			continue;
		if (label_only)
			break;
		if (policy)
			return mpls_flow_hash(skb, mpls_hdr_len, hash, policy);

		/* found bottom label; does skb have room for a header? */
		if (pskb_may_pull(skb, mpls_hdr_len + sizeof(struct iphdr))) {
			const struct iphdr *v4hdr;

			hdr = mpls_hdr(skb) + label_index;
			v4hdr = (const struct iphdr *)(hdr + 1);
			if (v4hdr->version == 4) {
				hash = jhash_3words(ntohl(v4hdr->saddr),
						    ntohl(v4hdr->daddr),
						    v4hdr->protocol, hash);
			} else if (v4hdr->version == 6 &&
				   pskb_may_pull(skb, mpls_hdr_len +
						 sizeof(struct ipv6hdr))) {
				const struct ipv6hdr *v6hdr;

				hdr = mpls_hdr(skb) + label_index;
				v6hdr = (const struct ipv6hdr *)(hdr + 1);
				hash = __ipv6_addr_jhash(&v6hdr->saddr, hash);
				hash = __ipv6_addr_jhash(&v6hdr->daddr, hash);
				hash = jhash_1word(v6hdr->nexthdr, hash);
			}
		}

		break;
	}

	return hash;
}

static struct mpls_nh *mpls_get_nexthop(struct mpls_route *rt, u8 index)
{
	return (struct mpls_nh *)((u8 *)rt->rt_nh + index * rt->rt_nh_size);
}

const struct mpls_nh *mpls_select_multipath(struct mpls_route *rt,
					    struct sk_buff *skb,
					    const struct mpls_dev_ext *mdev)
{
	int policy, nh_index;
	bool label_only;
	u16 total;
	u32 hash;

	if (rt->rt_nhn == 1)
		return rt->rt_nh;

	total = READ_ONCE(mpls_route_ext(rt)->nh_sum);
	if (!total)
		return NULL;

	label_only = !mdev || READ_ONCE(mdev->multipath_label_only);
	policy = label_only ? 0 : READ_ONCE(mdev->multipath_hash_policy);
	hash = mpls_multipath_hash(skb, label_only, policy);
	/* Match the midpoint rounding of the IP FIB's 31-bit hash. */
	if (mpls_route_ext(rt)->weighted || policy)
		nh_index = reciprocal_scale(hash | 1, total);
	else
		nh_index = hash % total;
	if (!mpls_route_ext(rt)->weighted && total == rt->rt_nhn)
		return mpls_get_nexthop(rt, nh_index);

	for_nexthops(rt) {
		if (READ_ONCE(nh->nh_flags) & (RTNH_F_DEAD | RTNH_F_LINKDOWN))
			continue;
		nh_index -= mpls_nh_weight(rt, nh);
		if (nh_index < 0)
			return nh;
	} endfor_nexthops(rt);

	/* A concurrent link change may have invalidated the range. */
	return NULL;
}

static bool mpls_propagate_ttl(const struct mpls_path *path)
{
	u8 propagate = path->rt->rt_ttl_propagate;

	return propagate == MPLS_TTL_PROP_ENABLED ||
	       (propagate == MPLS_TTL_PROP_DEFAULT &&
		READ_ONCE(path->net->mpls.ip_ttl_propagate));
}

static enum skb_drop_reason mpls_egress(struct sk_buff *skb,
					const struct mpls_path *path)
{
	u8 type = path->rt->rt_payload_type;
	enum skb_drop_reason reason;
	struct iphdr *iph;

	reason = pskb_may_pull_reason(skb, sizeof(*iph));
	if (reason)
		return reason;

	iph = ip_hdr(skb);
	if (type != MPT_UNSPEC && type != iph->version)
		return SKB_DROP_REASON_INVALID_PROTO;

	switch (iph->version) {
	case MPT_IPV4:
		if (iph->ihl < 5)
			return SKB_DROP_REASON_IP_INHDR;
		if (iph->ihl * 4 > skb->len)
			return SKB_DROP_REASON_PKT_TOO_SMALL;
		skb->protocol = htons(ETH_P_IP);
		if (path->dscp >= 0)
			ipv4_change_dsfield(iph, INET_ECN_MASK, path->dscp << 2);
		if (mpls_propagate_ttl(path)) {
			csum_replace2(&iph->check, htons(iph->ttl << 8),
				      htons(path->dec.ttl << 8));
			iph->ttl = path->dec.ttl;
		}
		return SKB_NOT_DROPPED_YET;
	case MPT_IPV6:
		reason = pskb_may_pull_reason(skb, sizeof(struct ipv6hdr));
		if (reason)
			return reason;
		skb->protocol = htons(ETH_P_IPV6);
		if (path->dscp >= 0)
			ipv6_change_dsfield(ipv6_hdr(skb), INET_ECN_MASK, path->dscp << 2);
		if (mpls_propagate_ttl(path))
			ipv6_hdr(skb)->hop_limit = path->dec.ttl;
		return SKB_NOT_DROPPED_YET;
	default:
		return SKB_DROP_REASON_INVALID_PROTO;
	}
}

/* Only a successful handoff consumes the skb. */
enum skb_drop_reason mpls_forward_xmit(struct sk_buff *skb,
				       const struct mpls_path *path)
{
	struct mpls_entry_decoded dec = path->dec;
	struct net_device *out_dev = path->nh->nh_dev;
	const struct mpls_nh *nh = path->nh;
	const struct mpls_route *rt = path->rt;
	bool marked = path->ecn && (dec.tc & 1);
	unsigned int new_header_size;
	struct mpls_shim_hdr *hdr;
	unsigned int hh_len;
	int err;

	new_header_size = mpls_nh_header_size(nh);
	hh_len = LL_RESERVED_SPACE(out_dev);
	if (!out_dev->header_ops)
		hh_len = 0;

	/* Ensure there is enough space for the headers in the skb */
	if (skb_cow(skb, hh_len + new_header_size))
		return SKB_DROP_REASON_NOMEM;

	skb->dev = out_dev;
	skb->protocol = htons(ETH_P_MPLS_UC);

	if (!new_header_size) {
		enum skb_drop_reason reason;

		if (dec.bos) {
			reason = mpls_egress(skb, path);
			if (reason)
				return reason;
			if (marked && !INET_ECN_set_ce(skb))
				return SKB_DROP_REASON_IP_TUNNEL_ECN;
		} else {
			reason = pskb_may_pull_reason(skb, MPLS_HLEN);
			if (reason)
				return reason;
			hdr = mpls_hdr(skb);
			if (marked)
				hdr->label_stack_entry |= htonl(BIT(MPLS_LS_TC_SHIFT));
			if (mpls_propagate_ttl(path)) {
				hdr->label_stack_entry &= ~htonl(MPLS_LS_TTL_MASK);
				hdr->label_stack_entry |= htonl(dec.ttl);
			}
		}
	} else {
		bool bos;
		int i;

		skb_push(skb, new_header_size);
		skb_reset_network_header(skb);
		/* Push the new labels */
		hdr = mpls_hdr(skb);
		bos = dec.bos;
		for (i = nh->nh_labels - 1; i >= 0; i--) {
			u32 label = nh->nh_label[i];
			u8 ttl = dec.ttl;

			if (i && nh->nh_label[i - 1] == MPLS_LABEL_ENTROPY) {
				ttl = 0;
				if (path->entropy)
					label = path->entropy;
			}
			hdr[i] = mpls_entry_encode(label, ttl, dec.tc, bos);
			bos = false;
		}
	}

	mpls_stats_inc_outucastpkts(path->net, out_dev, skb);

	/* If via wasn't specified then send out using device address */
	if (nh->nh_via_table == MPLS_NEIGH_TABLE_UNSPEC)
		err = neigh_xmit(NEIGH_LINK_TABLE, out_dev,
				 out_dev->dev_addr, skb);
	else
		err = neigh_xmit(nh->nh_via_table, out_dev,
				 mpls_nh_via(rt, nh), skb);
	if (err)
		net_dbg_ratelimited("%s: packet transmission failed: %d\n",
				    __func__, err);
	return SKB_NOT_DROPPED_YET;
}

/* Select the nexthop before stripping a newly exposed ELI (RFC 6790). */
static enum skb_drop_reason mpls_pop_entropy(struct sk_buff *skb,
					     struct mpls_path *path)
{
	struct mpls_entry_decoded eli, el;
	enum skb_drop_reason reason;

	reason = pskb_may_pull_reason(skb, MPLS_HLEN);
	if (reason)
		return reason;
	eli = mpls_entry_decode(mpls_hdr(skb));
	if (eli.label != MPLS_LABEL_ENTROPY)
		return SKB_NOT_DROPPED_YET;
	if (eli.bos)
		return SKB_DROP_REASON_INVALID_PROTO;
	reason = pskb_may_pull_reason(skb, 2 * MPLS_HLEN);
	if (reason)
		return reason;
	el = mpls_entry_decode(mpls_hdr(skb) + 1);
	if (el.label < MPLS_LABEL_FIRST_UNRESERVED)
		return SKB_DROP_REASON_INVALID_PROTO;
	path->dec.bos = el.bos;
	path->pop_bytes += 2 * MPLS_HLEN;
	skb_pull(skb, 2 * MPLS_HLEN);
	skb_reset_network_header(skb);
	return SKB_NOT_DROPPED_YET;
}

static struct mpls_label_stats *mpls_label_account(struct mpls_route *rt,
						   unsigned int len)
{
	struct mpls_label_stats *stats = READ_ONCE(mpls_route_ext(rt)->stats);

	if (!stats) {
		struct mpls_label_stats *new;

		new = kzalloc_obj(*new, GFP_NOWAIT);
		if (!new)
			return NULL;
		/* Publish once. The route owns the counters until RCU free. */
		if (try_cmpxchg(&mpls_route_ext(rt)->stats, &stats, new))
			stats = new;
		else
			kfree(new);
	}
	atomic64_inc(&stats->packets);
	atomic64_add(len, &stats->bytes);
	return stats;
}

int mpls_forward(struct sk_buff *skb, struct net_device *dev,
		 struct packet_type *pt, struct net_device *orig_dev)
{
	enum skb_drop_reason reason = SKB_DROP_REASON_UNHANDLED_PROTO;
	struct mpls_label_stats *stats = NULL;
	struct mpls_dev_ext *ext;
	struct net *net = dev_net_rcu(dev);
	unsigned int new_header_size, mtu;
	struct net_device *out_dev;
	struct mpls_shim_hdr *hdr;
	const struct mpls_nh *nh;
	struct mpls_dev *out_mdev;
	struct mpls_route *rt;
	struct mpls_path path;
	struct mpls_dev *mdev;

	/* Careful this entire function runs inside of an rcu critical section */

	mdev = mpls_dev_rcu(dev);
	if (!mdev)
		goto drop;

	MPLS_INC_STATS_LEN(mdev, skb->len, rx_packets,
			   rx_bytes);

	if (!READ_ONCE(mdev->input_enabled)) {
		MPLS_INC_STATS(mdev, rx_dropped);
		goto drop;
	}

	if (skb->pkt_type != PACKET_HOST) {
		reason = SKB_DROP_REASON_OTHERHOST;
		goto err;
	}

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb) {
		reason = SKB_DROP_REASON_NOMEM;
		goto err;
	}

	reason = pskb_may_pull_reason(skb, sizeof(*hdr));
	if (reason)
		goto err;

	skb_dst_drop(skb);

	ext = container_of(mdev, struct mpls_dev_ext, base);

	/* Read and decode the label */
	hdr = mpls_hdr(skb);
	path.dec = mpls_entry_decode(hdr);
	reason = SKB_DROP_REASON_INVALID_PROTO;
	if (unlikely(path.dec.label == MPLS_LABEL_ENTROPY) &&
	    (path.dec.bos || !READ_ONCE(ext->accept_eli)))
		goto err;

	rt = mpls_route_input_rcu(net, path.dec.label);
	if (!rt) {
		reason = SKB_DROP_REASON_NO_TX_TARGET;
		MPLS_INC_STATS(mdev, rx_noroute);
		goto drop;
	}

	if (READ_ONCE(ext->label_stats))
		stats = mpls_label_account(rt, skb->len);
	nh = mpls_select_multipath(rt, skb, ext);
	if (!nh) {
		reason = SKB_DROP_REASON_NO_TX_TARGET;
		if (stats)
			atomic64_inc(&stats->no_nexthop);
		goto err;
	}

	path.dscp = READ_ONCE(ext->tc_to_dscp[path.dec.tc]);
	path.ecn = READ_ONCE(ext->ecn);
	if (nh->nh_labels) {
		u8 tc = mpls_output_tc(skb, ext, path.dec);

		if (path.ecn)
			tc = (tc & ~1) | (path.dec.tc & 1);
		path.dec.tc = tc;
	}

	path.entropy = 0;
	if (mpls_route_ext(rt)->has_eli && READ_ONCE(ext->auto_entropy)) {
		u32 hash;

		hash = mpls_multipath_hash(skb, READ_ONCE(ext->multipath_label_only), 1);
		path.entropy = MPLS_LABEL_FIRST_UNRESERVED +
			reciprocal_scale(hash, BIT(20) - MPLS_LABEL_FIRST_UNRESERVED);
	}

	/* A top-level ELI and its entropy label are consumed as a pair. */
	path.pop_bytes = path.dec.label == MPLS_LABEL_ENTROPY ? 0 : MPLS_HLEN;
	skb_pull(skb, path.pop_bytes);
	skb_reset_network_header(skb);
	if (!nh->nh_labels && !path.dec.bos) {
		reason = mpls_pop_entropy(skb, &path);
		if (reason)
			goto err;
	}

	skb_orphan(skb);

	if (skb_warn_if_lro(skb)) {
		reason = SKB_DROP_REASON_INVALID_PROTO;
		goto err;
	}

	skb_forward_csum(skb);

	path.net = net;
	path.rt = rt;
	path.nh = nh;
	out_dev = nh->nh_dev;
	path.mtu = out_dev ? min_not_zero(mpls_route_ext(rt)->mtu, mpls_dev_mtu(out_dev)) : 0;
	if (unlikely(path.dec.ttl <= 1)) {
		reason = SKB_DROP_REASON_IP_TTL_EXCEEDED;
		if (stats)
			atomic64_inc(&stats->ttl_expired);
		mpls_exception(skb, &path, READ_ONCE(ext->icmp), 0);
		goto err;
	}
	if (!mpls_output_possible(out_dev)) {
		reason = SKB_DROP_REASON_DEV_READY;
		if (stats)
			atomic64_inc(&stats->no_nexthop);
		goto tx_err;
	}

	new_header_size = mpls_nh_header_size(nh);
	/* A loopback pop continues the same hop (RFC 3443, section 3.4). */
	if (new_header_size || out_dev != net->loopback_dev)
		path.dec.ttl--;

	mtu = path.mtu > new_header_size ? path.mtu - new_header_size : 0;
	if (unlikely(!mtu || mpls_pkt_too_big(skb, mtu))) {
		reason = SKB_DROP_REASON_PKT_TOO_BIG;
		if (stats)
			atomic64_inc(&stats->mtu_exceeded);
		if (!mtu || !mpls_exception(skb, &path, READ_ONCE(ext->icmp), mtu))
			goto tx_err;
		consume_skb(skb);
		return NET_RX_SUCCESS;
	}

	reason = mpls_forward_xmit(skb, &path);
	if (reason == SKB_DROP_REASON_NOMEM)
		goto tx_err;
	if (reason != SKB_NOT_DROPPED_YET)
		goto err;
	return NET_RX_SUCCESS;

tx_err:
	out_mdev = out_dev ? mpls_dev_rcu(out_dev) : NULL;
	if (out_mdev)
		MPLS_INC_STATS(out_mdev, tx_errors);
	goto drop;
err:
	MPLS_INC_STATS(mdev, rx_errors);
drop:
	if (stats)
		atomic64_inc(&stats->drops);
	kfree_skb_reason(skb, reason);
	return NET_RX_DROP;
}
