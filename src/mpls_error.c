// SPDX-License-Identifier: GPL-2.0-only
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/inetdevice.h>
#include <net/addrconf.h>
#include <net/gso.h>
#include <net/icmp.h>
#include <net/inetpeer.h>
#include <net/ip.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/l3mdev.h>
#include <net/ndisc.h>

#include "forward.h"

static int mpls_pull_stack(struct sk_buff *skb, struct mpls_shim_hdr *stack)
{
	bool entropy = false;
	int i;

	for (i = 0; i < MAX_NEW_LABELS; i++) {
		struct mpls_entry_decoded dec;

		if (!pskb_may_pull(skb, MPLS_HLEN))
			return 0;
		memcpy(&stack[i], skb->data, MPLS_HLEN);
		dec = mpls_entry_decode(&stack[i]);
		if (dec.label < MPLS_LABEL_FIRST_UNRESERVED &&
		    (entropy || (dec.label != MPLS_LABEL_IPV4NULL &&
				 dec.label != MPLS_LABEL_IPV6NULL &&
				 dec.label != MPLS_LABEL_ENTROPY)))
			return 0;
		entropy = dec.label == MPLS_LABEL_ENTROPY;
		skb_pull(skb, MPLS_HLEN);
		if (dec.bos) {
			skb_reset_network_header(skb);
			if (entropy || !pskb_may_pull(skb, 1))
				return 0;
			if ((dec.label == MPLS_LABEL_IPV4NULL && ip_hdr(skb)->version != 4) ||
			    (dec.label == MPLS_LABEL_IPV6NULL && ip_hdr(skb)->version != 6))
				return 0;
			return (i + 1) * MPLS_HLEN;
		}
	}
	return 0;
}

static bool mpls_ipv4_valid(struct sk_buff *skb)
{
	unsigned int hlen, len;
	const struct iphdr *ip;

	if (!pskb_may_pull(skb, sizeof(*ip)))
		return false;
	hlen = ip_hdr(skb)->ihl * 4;
	len = ntohs(ip_hdr(skb)->tot_len);
	if (hlen < sizeof(*ip) || len < hlen || len > skb->len ||
	    !pskb_may_pull(skb, hlen) || pskb_trim(skb, len))
		return false;
	ip = ip_hdr(skb);
	if (ip_fast_csum(ip, ip->ihl) || (ip->frag_off & htons(IP_CE)) ||
	    ((ip->frag_off & htons(IP_DF)) && ip_is_fragment(ip)) ||
	    ((ip->frag_off & htons(IP_MF)) && ((len - hlen) & 7)) ||
	    (ntohs(ip->frag_off) & IP_OFFSET) * 8 + len > IP_MAX_MTU)
		return false;
	skb->protocol = htons(ETH_P_IP);
	skb_set_transport_header(skb, hlen);
	return true;
}

static bool mpls_icmp4_allowed(struct sk_buff *skb)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net(dev);
	const struct iphdr *ip = ip_hdr(skb);
	u8 type;

	if (ipv4_is_zeronet(ip->saddr) || ipv4_is_loopback(ip->saddr) ||
	    inet_addr_type_dev_table(net, dev, ip->saddr) != RTN_UNICAST ||
	    inet_addr_type_dev_table(net, dev, ip->daddr) == RTN_BROADCAST ||
	    ipv4_is_multicast(ip->daddr) || ipv4_is_zeronet(ip->daddr) ||
	    ipv4_is_loopback(ip->daddr) || (ip->frag_off & htons(IP_OFFSET)))
		return false;
	if (ip->protocol != IPPROTO_ICMP)
		return true;
	return skb->len >= ip->ihl * 4 + sizeof(struct icmphdr) &&
	       !skb_copy_bits(skb, ip->ihl * 4, &type, 1) &&
	       type <= NR_ICMP_TYPES && !icmp_is_err(type);
}

static bool mpls_icmp6_allowed(struct sk_buff *skb, bool too_big)
{
	const struct ipv6hdr *ip;
	unsigned int len;
	__be16 frag_off;
	u8 next, type;
	int offset;

	if (!ipv6_mod_enabled() || !pskb_may_pull(skb, sizeof(*ip)))
		return false;
	len = sizeof(*ip) + ntohs(ipv6_hdr(skb)->payload_len);
	if (len > skb->len || pskb_trim(skb, len))
		return false;
	ip = ipv6_hdr(skb);
	if (ipv6_addr_any(&ip->saddr) || ipv6_addr_loopback(&ip->saddr) ||
	    ipv6_addr_is_multicast(&ip->saddr) || ipv6_addr_v4mapped(&ip->saddr) ||
	    ipv6_addr_any(&ip->daddr) || ipv6_addr_loopback(&ip->daddr) ||
	    (!too_big && ipv6_addr_is_multicast(&ip->daddr)))
		return false;
	skb->protocol = htons(ETH_P_IPV6);
	next = ip->nexthdr;
	offset = ipv6_skip_exthdr(skb, sizeof(*ip), &next, &frag_off);
	if (offset < 0 || offset > len || (frag_off & htons(IP6_OFFSET)))
		return false;
	if (next != IPPROTO_ICMPV6)
		return true;
	return len >= offset + sizeof(struct icmp6hdr) &&
	       !skb_copy_bits(skb, offset, &type, 1) &&
	       (type & ICMPV6_INFOMSG_MASK) && type != NDISC_REDIRECT;
}

/* Preserve option alignment but suppress non-copied options after fragment zero. */
static bool mpls_fragment_options(const struct iphdr *ip, u8 *options)
{
	int len = ip->ihl * 4 - sizeof(*ip);
	int i = 0;

	memcpy(options, ip + 1, len);
	while (i < len && options[i] != IPOPT_END) {
		int size;

		if (options[i] == IPOPT_NOOP) {
			i++;
			continue;
		}
		if (i + 1 >= len)
			return false;
		size = options[i + 1];
		if (size < 2 || size > len - i)
			return false;
		if (!IPOPT_COPIED(options[i]))
			memset(options + i, IPOPT_NOOP, size);
		i += size;
	}
	return true;
}

static bool mpls_fragment(struct sk_buff *skb, const struct mpls_path *path,
			  const struct mpls_shim_hdr *stack, int inner,
			  unsigned int mtu)
{
	unsigned int hlen = ip_hdrlen(skb);
	unsigned int optlen = hlen - sizeof(struct iphdr);
	struct ip_frag_state state;
	u8 options[MAX_IPOPTLEN];

	if (mtu < hlen + 8 || (optlen && !mpls_fragment_options(ip_hdr(skb), options)) ||
	    (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb)))
		return false;
	ip_frag_init(skb, hlen, LL_MAX_HEADER + inner +
		     path->nh->nh_labels * MPLS_HLEN, mtu - hlen, false, &state);
	while (state.left) {
		struct sk_buff *frag = ip_frag_next(skb, &state);
		enum skb_drop_reason reason;

		if (IS_ERR(frag))
			return false;
		if (optlen && (ip_hdr(frag)->frag_off & htons(IP_OFFSET))) {
			memcpy(ip_hdr(frag) + 1, options, optlen);
			ip_send_check(ip_hdr(frag));
		}
		memcpy(skb_push(frag, inner), stack + path->pop_bytes / MPLS_HLEN, inner);
		skb_reset_network_header(frag);
		reason = mpls_xmit(frag, path);
		if (reason) {
			kfree_skb_reason(frag, reason);
			return false;
		}
	}
	return true;
}

static bool mpls_rate_allow(struct sk_buff *skb, bool v6, bool too_big)
{
	struct net *net = dev_net(skb->dev);

	if (!icmp_global_allow(net))
		return false;
#ifdef MPLS_HAVE_INETPEER
	if (!too_big) {
		struct inet_peer *peer;
		int delay = v6 ? READ_ONCE(net->ipv6.sysctl.icmpv6_time) :
				 READ_ONCE(net->ipv4.sysctl_icmp_ratelimit);

		if (!delay)
			goto consume;
		if (v6)
			peer = inet_getpeer_v6(net->ipv6.peers, &ipv6_hdr(skb)->saddr);
		else
			peer = inet_getpeer_v4(net->ipv4.peers, ip_hdr(skb)->saddr,
					       l3mdev_master_ifindex_rcu(skb->dev));
		if (!inet_peer_xrlim_allow(peer, delay))
			return false;
	}
consume:
#endif
	icmp_global_consume(net);
	return true;
}

#define MPLS_ICMP_TTL 64

static bool mpls_reply4(struct sk_buff *reply, struct sk_buff *skb,
			bool via_lsp, bool too_big)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net(dev);
	struct iphdr *ip = skb_put_zero(reply, sizeof(*ip));

	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = MPLS_ICMP_TTL;
	ip->protocol = IPPROTO_ICMP;
	ip->daddr = ip_hdr(skb)->saddr;
	ip->frag_off = htons(IP_DF);
	if (via_lsp) {
		ip->saddr = inet_select_addr(dev, ip->daddr, RT_SCOPE_LINK);
	} else {
		struct flowi4 fl = {
			.flowi4_oif = l3mdev_master_ifindex_rcu(dev),
			.flowi4_proto = IPPROTO_ICMP,
			.flowi4_mark = IP4_REPLY_MARK(net, skb->mark),
			.fl4_icmp_type = too_big ? ICMP_DEST_UNREACH : ICMP_TIME_EXCEEDED,
			.fl4_icmp_code = too_big ? ICMP_FRAG_NEEDED : ICMP_EXC_TTL,
			.daddr = ip->daddr,
		};
		struct rtable *rt = ip_route_output_key(net, &fl);

		if (IS_ERR(rt))
			return false;
		skb_dst_set(reply, &rt->dst);
		if (rt->rt_type != RTN_UNICAST)
			return false;
		reply->mark = fl.flowi4_mark;
		ip->saddr = fl.saddr;
	}
	reply->protocol = htons(ETH_P_IP);
	return ip->saddr && !ipv4_is_loopback(ip->saddr);
}

static bool mpls_reply6(struct sk_buff *reply, struct sk_buff *skb,
			bool via_lsp, bool too_big)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net(dev);
	struct ipv6hdr *ip = skb_put_zero(reply, sizeof(*ip));
	bool scoped;

	ip->version = 6;
	ip->hop_limit = MPLS_ICMP_TTL;
	ip->nexthdr = IPPROTO_ICMPV6;
	ip->daddr = ipv6_hdr(skb)->saddr;
	scoped = ipv6_addr_type(&ip->daddr) & IPV6_ADDR_LINKLOCAL;
	if (via_lsp) {
		if (scoped || ipv6_dev_get_saddr(net, dev, &ip->daddr, 0, &ip->saddr))
			return false;
	} else {
		struct flowi6 fl = {
			.flowi6_oif = scoped ? dev->ifindex : l3mdev_master_ifindex_rcu(dev),
			.flowi6_proto = IPPROTO_ICMPV6,
			.flowi6_mark = IP6_REPLY_MARK(net, skb->mark),
			.fl6_icmp_type = too_big ? ICMPV6_PKT_TOOBIG : ICMPV6_TIME_EXCEED,
			.daddr = ip->daddr,
		};
		struct dst_entry *dst = ip6_dst_lookup_flow(net, NULL, &fl, NULL);

		if (IS_ERR(dst))
			return false;
		skb_dst_set(reply, dst);
		if (dst->error || dst_dev_rcu(dst) == net->loopback_dev)
			return false;
		reply->mark = fl.flowi6_mark;
		ip->saddr = fl.saddr;
	}
	reply->protocol = htons(ETH_P_IPV6);
	return !ipv6_addr_any(&ip->saddr) && !ipv6_addr_loopback(&ip->saddr) &&
	       (scoped || !(ipv6_addr_type(&ip->saddr) & IPV6_ADDR_LINKLOCAL));
}

static void mpls_add_extension(struct sk_buff *reply,
			       const struct mpls_shim_hdr *stack, int bytes)
{
	struct icmp_ext_hdr *ext = skb_put_zero(reply, sizeof(*ext));
	struct icmp_extobj_hdr *obj = skb_put(reply, sizeof(*obj));

	ext->version = 2;
	obj->length = htons(sizeof(*obj) + bytes);
	obj->class_num = 1;
	obj->class_type = 1;
	skb_put_data(reply, stack, bytes);
	ext->checksum = ip_compute_csum(ext, sizeof(*ext) + sizeof(*obj) + bytes);
}

static bool mpls_quote(struct sk_buff *reply, struct sk_buff *skb, bool v6,
		       unsigned int mtu, unsigned int limit,
		       const struct mpls_shim_hdr *stack, int bytes)
{
	unsigned int ext = sizeof(struct icmp_ext_hdr) + sizeof(struct icmp_extobj_hdr) + bytes;
	unsigned int unit = v6 ? 8 : 4;
	unsigned int room, len, quoted;
	struct icmphdr *icmp;
	void *data;

	if (limit < reply->len + sizeof(*icmp))
		return false;
	room = limit - reply->len - sizeof(*icmp);
	/* ICMPv6 Packet Too Big uses the entire length word for the MTU. */
	if ((v6 && mtu) || room < 128 + ext)
		ext = 0;
	len = ext ? round_down(room - ext, unit) : room;
	len = min(len, skb->len);
	if (len < min_t(unsigned int, skb->len, v6 ? 48 : ip_hdrlen(skb) + 8))
		return false;
	quoted = ext ? max(128U, round_up(len, unit)) : len;
	skb_reset_transport_header(reply);
	icmp = skb_put_zero(reply, sizeof(*icmp));
	data = skb_put_zero(reply, quoted);
	if (skb_copy_bits(skb, 0, data, len))
		return false;
	if (ext)
		mpls_add_extension(reply, stack, bytes);

	len = sizeof(*icmp) + quoted + ext;
	if (v6) {
		struct ipv6hdr *ip = ipv6_hdr(reply);

		icmp->type = mtu ? ICMPV6_PKT_TOOBIG : ICMPV6_TIME_EXCEED;
		icmp->un.gateway = htonl(ext ? (quoted / 8) << 24 : mtu);
		ip->payload_len = htons(len);
		icmp->checksum = csum_ipv6_magic(&ip->saddr, &ip->daddr, len,
						 IPPROTO_ICMPV6, csum_partial(icmp, len, 0));
	} else {
		struct iphdr *ip = ip_hdr(reply);

		icmp->type = mtu ? ICMP_DEST_UNREACH : ICMP_TIME_EXCEEDED;
		icmp->code = mtu ? ICMP_FRAG_NEEDED : ICMP_EXC_TTL;
		icmp->un.frag.mtu = htons(mtu);
		if (ext)
			icmp->un.reserved[1] = quoted / 4;
		icmp->checksum = ip_compute_csum(icmp, len);
		ip->tot_len = htons(reply->len);
		ip_send_check(ip);
	}
	return true;
}

static void mpls_send_error(struct sk_buff *skb, struct mpls_path *path,
			    bool via_lsp, unsigned int mtu,
			    struct mpls_shim_hdr *stack, int bytes)
{
	bool v6 = skb->protocol == htons(ETH_P_IPV6);
	int inner = bytes - path->pop_bytes;
	unsigned int limit = v6 ? IPV6_MIN_MTU : 576;
	unsigned int headroom = MAX_HEADER;
	struct net *net = dev_net(skb->dev);
	struct net_device *out;
	struct sk_buff *reply;

	if (via_lsp) {
		unsigned int labels = inner + path->nh->nh_labels * MPLS_HLEN;
		unsigned int out_mtu;

		if (!mpls_output_possible(path->dev))
			return;
		out_mtu = path->mtu;
		if (out_mtu <= labels)
			return;
		limit = min(limit, out_mtu - labels);
		headroom += labels;
	}
	if (!mpls_rate_allow(skb, v6, mtu))
		return;
	reply = alloc_skb(headroom + limit, GFP_ATOMIC);
	if (!reply)
		return;
	skb_reserve(reply, headroom);
	skb_reset_network_header(reply);
	if (v6 ? !mpls_reply6(reply, skb, via_lsp, mtu) :
		 !mpls_reply4(reply, skb, via_lsp, mtu))
		goto drop;
	out = via_lsp ? path->dev : skb_dst_dev_rcu(reply);
	if (!via_lsp) {
		if (!out ||
		    l3mdev_master_ifindex_rcu(out) != l3mdev_master_ifindex_rcu(skb->dev))
			goto drop;
		limit = min(limit, dst_mtu(skb_dst(reply)));
	}
	if (!mpls_quote(reply, skb, v6, mtu, limit, stack, bytes))
		goto drop;
	if (v6) {
		struct inet6_dev *idev = __in6_dev_get(out);

		ICMP6MSGOUT_INC_STATS(net, idev, icmp6_hdr(reply)->icmp6_type);
		ICMP6_INC_STATS(net, idev, ICMP6_MIB_OUTMSGS);
	} else {
		ICMPMSGOUT_INC_STATS(net, icmp_hdr(reply)->type);
		ICMP_INC_STATS(net, ICMP_MIB_OUTMSGS);
	}
	if (via_lsp) {
		int start = path->pop_bytes / MPLS_HLEN;
		enum skb_drop_reason reason;
		int i;

		/* Only the transport stack gets a fresh TTL, never the RFC 4950 copy. */
		for (i = start; i < bytes / MPLS_HLEN; i++) {
			struct mpls_entry_decoded dec = mpls_entry_decode(stack + i);

			if (path->ecn)
				dec.tc &= ~1;
			stack[i] = mpls_entry_encode(dec.label, MPLS_ICMP_TTL, dec.tc, dec.bos);
			if (dec.label == MPLS_LABEL_ENTROPY)
				i++;
		}
		memcpy(skb_push(reply, inner), stack + start, inner);
		skb_reset_network_header(reply);
		path->dec.ttl = MPLS_ICMP_TTL;
		/* A new ICMP packet has not experienced the original congestion. */
		if (path->ecn)
			path->dec.tc &= ~1;
		reason = mpls_xmit(reply, path);
		if (reason)
			kfree_skb_reason(reply, reason);
	} else if (v6) {
		ip6_local_out(net, NULL, reply);
	} else {
		ip_local_out(net, NULL, reply);
	}
	return;
drop:
	kfree_skb(reply);
}

static bool mpls_exception_one(struct sk_buff *skb, struct mpls_path *path,
			       int mode, unsigned int mtu)
{
	struct mpls_shim_hdr stack[MAX_NEW_LABELS];
	int bytes, inner;

	bytes = mpls_pull_stack(skb, stack);
	if (!bytes || bytes < path->pop_bytes)
		return false;
	inner = bytes - path->pop_bytes;
	if (mtu) {
		if (mtu <= inner)
			return false;
		mtu -= inner;
	}
	switch (ip_hdr(skb)->version) {
	case 4:
		if (!mpls_ipv4_valid(skb))
			return false;
		if (mtu && !(ip_hdr(skb)->frag_off & htons(IP_DF)))
			return mpls_fragment(skb, path, stack, inner, mtu);
		if (!mpls_icmp4_allowed(skb))
			return false;
		break;
	case 6:
		if (!mpls_icmp6_allowed(skb, mtu))
			return false;
		break;
	default:
		return false;
	}
	mpls_send_error(skb, path, mode == 2, mtu, stack, bytes);
	return false;
}

/* The caller owns skb. Only successful fragmentation replaces the drop. */
bool mpls_exception(struct sk_buff *skb, struct mpls_path *path,
		    int mode, unsigned int mtu)
{
	struct sk_buff *segs, *seg, *next;

	if (!mode)
		return false;
	/* Restore the received label stack for MPLS GSO and RFC 4950. */
	skb_push(skb, path->pop_bytes);
	if (!skb_is_gso(skb))
		return mpls_exception_one(skb, path, mode, mtu);

	skb_reset_network_header(skb);
	segs = __skb_gso_segment(skb, NETIF_F_SG, false);
	if (IS_ERR_OR_NULL(segs))
		return false;
	/* Quote one wire packet or fragment every DF-clear IPv4 segment. */
	skb_list_walk_safe(segs, seg, next) {
		if (!mpls_exception_one(seg, path, mode, mtu)) {
			kfree_skb_list(seg);
			return false;
		}
		consume_skb(seg);
	}
	return true;
}
