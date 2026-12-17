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
	struct mpls_route __rcu **table;
	size_t count;
	u32 label;
};

/* Position zero is the heading. Each subsequent position is label + 1. */
static void *mpls_stats_find(struct seq_file *seq, loff_t *pos)
{
	struct mpls_iterator *iter = seq->private;

	if (!*pos)
		return SEQ_START_TOKEN;
	for (; *pos <= iter->count; (*pos)++) {
		struct mpls_label_stats *stats;
		struct mpls_route *rt;

		iter->label = *pos - 1;
#ifdef MPLS_HAVE_LABEL_SEQ
		rt = rcu_dereference(iter->table[iter->label]);
#elif defined(mpls_dereference)
		rt = mpls_dereference(seq_file_net(seq), iter->table[iter->label]);
#else
		rt = rtnl_dereference(iter->table[iter->label]);
#endif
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
	struct mpls_iterator *iter = seq->private;
	struct net *net = seq_file_net(seq);
#ifdef MPLS_HAVE_LABEL_SEQ
	unsigned int sequence;

	/* A concurrent resize can publish a smaller table. Match the LFIB reader. */
	rcu_read_lock();
	do {
		sequence = read_seqcount_begin(&net->mpls.platform_label_seq);
		iter->table = rcu_dereference(net->mpls.platform_label);
		iter->count = net->mpls.platform_labels;
	} while (read_seqcount_retry(&net->mpls.platform_label_seq, sequence));
#elif defined(mpls_dereference)
	mutex_lock(&net->mpls.platform_mutex);
	iter->table = mpls_dereference(net, net->mpls.platform_label);
	iter->count = net->mpls.platform_labels;
#else
	rtnl_lock();
	iter->table = rtnl_dereference(net->mpls.platform_label);
	iter->count = net->mpls.platform_labels;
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
#ifdef MPLS_HAVE_LABEL_SEQ
	rcu_read_unlock();
#elif defined(mpls_dereference)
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
