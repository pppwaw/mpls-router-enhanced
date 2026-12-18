// SPDX-License-Identifier: GPL-2.0-only
#include <net/dsfield.h>
#include <net/ip.h>
#include <net/ip_fib.h>
#include <net/ipv6.h>

#include "internal.h"

/* Only used on interfaces explicitly configured for IP payload inspection. */
static __be16 mpls_inner_ip(const struct sk_buff *skb, unsigned int off, u8 *dscp)
{
	const struct iphdr *v4;
	struct iphdr ip4;

	v4 = skb_header_pointer(skb, off, sizeof(ip4), &ip4);

	if (!v4)
		return 0;
	if (v4->version == 4 && v4->ihl >= 5 && ntohs(v4->tot_len) >= v4->ihl * 4 &&
	    ntohs(v4->tot_len) <= skb->len - off) {
		*dscp = ipv4_get_dsfield(v4) >> 2;
		return htons(ETH_P_IP);
	}
	if (v4->version == 6) {
		const struct ipv6hdr *v6;
		struct ipv6hdr ip6;

		v6 = skb_header_pointer(skb, off, sizeof(ip6), &ip6);

		if (v6 && ntohs(v6->payload_len) <= skb->len - off - sizeof(ip6)) {
			*dscp = ipv6_get_dsfield(v6) >> 2;
			return htons(ETH_P_IPV6);
		}
	}
	return 0;
}

u32 mpls_flow_hash(const struct sk_buff *skb, unsigned int offset,
		   u32 fallback, int policy)
{
	unsigned int flags = policy == 1 ? FLOW_DISSECTOR_F_STOP_AT_ENCAP : 0;
	struct flow_keys keys = {}, hash_keys = {};
	__be16 proto;
	u8 dscp;

	proto = mpls_inner_ip(skb, offset, &dscp);

	/* Let the kernel walk extension headers. Never parse ports on first
	 * fragments, so that later fragments select the same nexthop.
	 */
	if (!proto || !__skb_flow_dissect(NULL, skb, &flow_keys_dissector, &keys,
					  skb->data, proto, offset, skb_headlen(skb), flags))
		return fallback;

	/* Match the software IP FIB keys. An skb hash may describe the outer
	 * tunnel, so it cannot stand in for the inner flow.
	 */
	if (keys.control.addr_type != FLOW_DISSECTOR_KEY_IPV4_ADDRS &&
	    keys.control.addr_type != FLOW_DISSECTOR_KEY_IPV6_ADDRS)
		return fallback;
	hash_keys.control.addr_type = keys.control.addr_type;
	hash_keys.addrs = keys.addrs;
	if (policy == 1) {
		hash_keys.ports = keys.ports;
		hash_keys.basic.ip_proto = keys.basic.ip_proto;
	} else if (keys.control.addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS) {
		hash_keys.tags.flow_label = keys.tags.flow_label;
		hash_keys.basic.ip_proto = keys.basic.ip_proto;
	}
	return fib_multipath_hash_from_keys(dev_net_rcu(skb->dev), &hash_keys);
}

u8 mpls_output_tc(const struct sk_buff *skb, const struct mpls_dev_ext *mdev,
		  struct mpls_entry_decoded top)
{
	struct mpls_entry_decoded dec = top;
	unsigned int off = MPLS_HLEN;
	u8 dscp;

	if (READ_ONCE(mdev->use_dscp)) {
		while (!dec.bos && off < MAX_NEW_LABELS * MPLS_HLEN) {
			struct mpls_shim_hdr shim, *hdr;

			hdr = skb_header_pointer(skb, off, sizeof(shim), &shim);
			if (!hdr)
				break;
			dec = mpls_entry_decode(hdr);
			off += MPLS_HLEN;
		}
		if (dec.bos && mpls_inner_ip(skb, off, &dscp))
			return READ_ONCE(mdev->dscp_to_tc[dscp]);
	}
	return READ_ONCE(mdev->tc_map[top.tc]);
}
