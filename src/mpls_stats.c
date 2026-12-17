// SPDX-License-Identifier: GPL-2.0-only
#include <linux/proc_fs.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file_net.h>
#include <linux/slab.h>
#include <net/net_namespace.h>

#include "forward.h"

struct mpls_label_stats *mpls_label_account(struct mpls_route_ext *info,
					    unsigned int len)
{
	struct mpls_label_stats *stats = READ_ONCE(info->stats);

	if (!stats) {
		struct mpls_label_stats *new;

		new = kzalloc(sizeof(*new), GFP_NOWAIT);
		if (!new)
			return NULL;
		if (try_cmpxchg(&info->stats, &stats, new))
			stats = new;
		else
			kfree(new);
	}
	atomic64_inc(&stats->packets);
	atomic64_add(len, &stats->bytes);
	return stats;
}

struct mpls_iterator {
	struct seq_net_private net;
	u32 label;
};

/* Some stable trees protect the LFIB with a per-net mutex instead of RTNL. */
static struct mpls_route *mpls_stats_route(struct net *net, u32 label)
{
	struct mpls_route __rcu **table;

#ifdef mpls_dereference
	table = mpls_dereference(net, net->mpls.platform_label);
	return mpls_dereference(net, table[label]);
#else
	table = rtnl_dereference(net->mpls.platform_label);
	return rtnl_dereference(table[label]);
#endif
}

/* Position zero is the heading. Each subsequent position is label + 1. */
static void *mpls_stats_find(struct seq_file *seq, loff_t *pos)
{
	struct mpls_iterator *iter = seq->private;
	struct net *net = seq_file_net(seq);

	if (!*pos)
		return SEQ_START_TOKEN;
	for (; *pos <= net->mpls.platform_labels; (*pos)++) {
		struct mpls_label_stats *stats;
		struct mpls_route *rt;

		iter->label = *pos - 1;
		rt = mpls_stats_route(net, iter->label);
		if (!rt)
			continue;
		stats = READ_ONCE(mpls_route_ext(rt)->stats);
		if (stats && atomic64_read(&stats->packets))
			return stats;
	}
	return NULL;
}

static void *mpls_stats_start(struct seq_file *seq, loff_t *pos)
{
#ifdef mpls_dereference
	mutex_lock(&seq_file_net(seq)->mpls.platform_mutex);
#else
	rtnl_lock();
#endif
	return mpls_stats_find(seq, pos);
}

static void *mpls_stats_next(struct seq_file *seq, void *v, loff_t *pos)
{
	++*pos;
	return mpls_stats_find(seq, pos);
}

static void mpls_stats_stop(struct seq_file *seq, void *v)
{
#ifdef mpls_dereference
	mutex_unlock(&seq_file_net(seq)->mpls.platform_mutex);
#else
	rtnl_unlock();
#endif
}

static int mpls_stats_show(struct seq_file *seq, void *v)
{
	struct mpls_iterator *iter = seq->private;
	struct mpls_label_stats *s = v;

	if (v == SEQ_START_TOKEN)
		seq_puts(seq, "label packets bytes ttl_expired mtu_exceeded no_nexthop drops\n");
	else
		seq_printf(seq, "%u %lld %lld %lld %lld %lld %lld\n",
			   iter->label, atomic64_read(&s->packets),
			   atomic64_read(&s->bytes), atomic64_read(&s->ttl_expired),
			   atomic64_read(&s->mtu_exceeded), atomic64_read(&s->no_nexthop),
			   atomic64_read(&s->drops));
	return 0;
}

static const struct seq_operations mpls_stats_ops = {
	.start = mpls_stats_start,
	.next = mpls_stats_next,
	.stop = mpls_stats_stop,
	.show = mpls_stats_show,
};

int mpls_stats_init(struct net *net)
{
	if (!proc_create_net("mpls_labels", 0400, net->proc_net, &mpls_stats_ops,
			     sizeof(struct mpls_iterator)))
		return -ENOMEM;
	return 0;
}

void mpls_stats_exit(struct net *net)
{
	remove_proc_entry("mpls_labels", net->proc_net);
}
