// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// Disk I/O acquisition — BPF side.
//
// Hooks (both are stable ftrace tracepoints, present since 4.x):
//   tp/block/block_rq_issue     read/write request dispatched
//   tp/block/block_rq_complete  driver completion (error + latency source)
//
// Tracepoint layouts are NOT taken from vmlinux.h on purpose: BTF only carries
// one generic trace_event_raw_block_rq class, while block_rq_complete has a
// different field layout (error instead of bytes, no comm). The structs below
// are byte-for-byte matches of
//   /sys/kernel/tracing/events/block/block_rq_{issue,complete}/format
// verified on Ubuntu 22.04 / 6.8.0-138-generic.

#include "../../vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "../../include/disk.h"

/* ringbuf: 16 MB — same validated size as the other modules. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} rb SEC(".maps");

/* Latency bookkeeping: issue time keyed by (dev, sector).
 * The tracepoint does not expose the request pointer, so (dev, sector) is the
 * only join key available. Collisions only affect the latency value, never
 * the event itself. */
struct rq_key {
    unsigned int dev;
    unsigned int pad;
    unsigned long long sector;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct rq_key);
    __type(value, unsigned long long);
} rq_start SEC(".maps");

/* block_rq_issue: 16B common header, dev@8, sector@16, nr_sector@24, bytes@28,
 * rwbs@32 (8B), comm@40 (16B), cmd@56 (__data_loc). */
struct block_rq_issue_ctx {
    struct trace_entry ent;
    unsigned int dev;
    unsigned int __pad;
    unsigned long long sector;
    unsigned int nr_sector;
    unsigned int bytes;
    char rwbs[DISK_RWBS_LEN];
    char comm[DISK_COMM_LEN];
    __u32 __data_loc_cmd;
};

/* block_rq_complete: dev@8, sector@16, nr_sector@24, error@28,
 * rwbs@32 (8B), cmd@40 (__data_loc) — no comm field. */
struct block_rq_complete_ctx {
    struct trace_entry ent;
    unsigned int dev;
    unsigned int __pad;
    unsigned long long sector;
    unsigned int nr_sector;
    int error;
    char rwbs[DISK_RWBS_LEN];
    __u32 __data_loc_cmd;
};

static __always_inline void fill_task_header(struct Event *ev)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    ev->pid = BPF_CORE_READ(task, pid);
    ev->ppid = BPF_CORE_READ(task, tgid);
    ev->is_process = ev->pid == ev->ppid;

    ev->user_mode_time = BPF_CORE_READ(task, utime);
    ev->kernel_mode_time = BPF_CORE_READ(task, stime);
    ev->voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    ev->involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    ev->start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
}

/* rwbs[0] is the operation class printed by blktrace:
 *   R = read, W = write, F = flush, N = no payload (barrier / internal op).
 * F and N must NOT be folded into WRITE — they carry no user payload (often
 * Bytes=8, Sector=-1) and would inflate the write count. */
static __always_inline int classify(const char *rwbs)
{
    char op = rwbs[0];
    if (op == 'R')
        return EVENT_DISK_READ;
    if (op == 'W')
        return EVENT_DISK_WRITE;
    return EVENT_DISK_FLUSH;
}

SEC("tp/block/block_rq_issue")
int handle_disk_issue(struct block_rq_issue_ctx *ctx)
{
    struct DiskIOEvent *e;
    struct rq_key key = {};

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_task_header(&e->event);

    e->diskIOArguments.dev = ctx->dev;
    e->diskIOArguments.sector = (unsigned int)ctx->sector;
    e->diskIOArguments.sector_start = ctx->sector;
    e->diskIOArguments.nr_sector = ctx->nr_sector;
    e->diskIOArguments.bytes = ctx->bytes;
    e->diskIOArguments.error = 0;
    e->diskIOArguments.latency_ns = 0;
    __builtin_memcpy(e->diskIOArguments.rwbs, ctx->rwbs, DISK_RWBS_LEN);
    __builtin_memcpy(e->diskIOArguments.rq_comm, ctx->comm, DISK_COMM_LEN);

    e->event.event_type = classify(ctx->rwbs);

    key.dev = ctx->dev;
    key.pad = 0;
    key.sector = ctx->sector;
    unsigned long long now = bpf_ktime_get_ns();
    bpf_map_update_elem(&rq_start, &key, &now, BPF_ANY);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/block/block_rq_complete")
int handle_disk_complete(struct block_rq_complete_ctx *ctx)
{
    struct DiskIOEvent *e;
    struct rq_key key = {};

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_task_header(&e->event);

    e->diskIOArguments.dev = ctx->dev;
    e->diskIOArguments.sector = (unsigned int)ctx->sector;
    e->diskIOArguments.sector_start = ctx->sector;
    e->diskIOArguments.nr_sector = ctx->nr_sector;
    e->diskIOArguments.bytes = 0;
    e->diskIOArguments.error = ctx->error;
    __builtin_memcpy(e->diskIOArguments.rwbs, ctx->rwbs, DISK_RWBS_LEN);
    __builtin_memcpy(e->diskIOArguments.rq_comm, e->event.comm, DISK_COMM_LEN);

    e->event.event_type = EVENT_DISK_COMPLETE;

    key.dev = ctx->dev;
    key.pad = 0;
    key.sector = ctx->sector;

    unsigned long long *started = bpf_map_lookup_elem(&rq_start, &key);
    if (started) {
        unsigned long long now = bpf_ktime_get_ns();
        e->diskIOArguments.latency_ns = now - *started;
        bpf_map_delete_elem(&rq_start, &key);
    } else {
        e->diskIOArguments.latency_ns = 0;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
