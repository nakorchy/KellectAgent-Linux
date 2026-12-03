// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// Phase 2 #2: image/executable load detection — BPF side.
//
// Hook: tp/syscalls/sys_enter_mmap, filtered to prot & PROT_EXEC.
// This catches every loading of a executable-backed mapping (ELF .text / .so
// load by ld.so, dlopen, manual mmap of executable files) and also anonymous
// executable mappings (JIT compilers, packers, shellcode) — the EDR-relevant
// subset of mmap that the unfiltered process-module mmap handler does NOT
// isolate.
//
// File path resolution: bpf_d_path is only allowed in BPF_PROG_TYPE_TRACING
// (fentry/fexit/lsm), not in tracepoint programs. So the handler stores the fd
// and lets userspace resolve /proc/<pid>/fd/<fd> via readlink.

#include "../../vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "../../include/image.h"

/* ringbuf: 16 MB — the value validated as safe on both 信创 hosts by the
 * all/user modules (kellect-ebpf skill §3). 512 MB is a定时炸弹 on low-memory
 * hosts (B 阶段 user EINVAL). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} rb SEC(".maps");

/* 差距 #3 unload tracking, two-stage:
 * 1) sys_enter_mmap (PROT_EXEC filtered) stashes {len} in mmap_args_map;
 *    sys_exit_mmap registers {tgid -> actual base} into exec_maps (the mmap
 *    request addr is usually a NULL hint — only the retval is the real base).
 * 2) sys_enter_mprotect registers directly (its addr IS the live mapping).
 * sys_enter_munmap then reports only exact-key hits. LRU keeps the registry
 * bounded; misses (partial unmap, eviction) documented in image.h. */
struct mmap_pending {
    unsigned long len;
};

struct exec_map_key {
    __u64 tgid;
    unsigned long addr;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);                /* pid_tgid */
    __type(value, struct mmap_pending);
} mmap_args_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct exec_map_key);
    __type(value, unsigned long);      /* registered mapping length */
} exec_maps SEC(".maps");


/* Phase 2 #2 Stage 2: mprotect(PROT_EXEC) — executable rights granted to an
 * already-existing mapping (RW->RWX on anonymous memory is the classic
 * shellcode/JIT pattern). Filter identical to mmap: no PROT_EXEC, no event. */
SEC("tp/syscalls/sys_enter_mprotect")
int handle_image_mprotect(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long prot;

    bpf_core_read(&prot, sizeof(prot), &ctx->args[2]);
    if (!(prot & PROT_EXEC))
        return 0;

    struct ImageMprotectEvent *e;
    struct task_struct *task;

    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e)
    {
        bpf_printk("buffer is overflowed, event is losing\n");
        return 0;
    }

    task = (struct task_struct *)bpf_get_current_task();

    /* 10-field standard header (same as handle_image_load) */
    e->event.pid = BPF_CORE_READ(task, pid);
    e->event.ppid = BPF_CORE_READ(task, tgid);
    e->event.event_type = EVENT_IMAGE_MPROTECT;
    e->event.is_process = e->event.pid == e->event.ppid;

    e->event.user_mode_time = BPF_CORE_READ(task, utime);
    e->event.kernel_mode_time = BPF_CORE_READ(task, stime);
    e->event.voluntary_context_switch_count = BPF_CORE_READ(task, nvcsw);
    e->event.involuntary_context_switch_count = BPF_CORE_READ(task, nivcsw);
    e->event.start_time = BPF_CORE_READ(task, start_time);

    bpf_get_current_comm(&e->event.comm, sizeof(e->event.comm));

    /* mprotect syscall args: addr, len, prot */
    bpf_core_read(&e->imageMprotectArguments.addr, sizeof(e->imageMprotectArguments.addr), &ctx->args[0]);
    bpf_core_read(&e->imageMprotectArguments.len,  sizeof(e->imageMprotectArguments.len),  &ctx->args[1]);
    e->imageMprotectArguments.prot = prot;

    /* 差距 #3: mprotect addr is the live mapping address — register directly.
     * Value must go through a stack variable: &e->...len points into the
     * ringbuf record (PTR_TO_MEM) which the verifier rejects as a map-update
     * argument (host-verified fix, 2026-08-23). */
    unsigned long mlen = e->imageMprotectArguments.len;
    __u64 tgid = bpf_get_current_pid_tgid() >> 32;
    struct exec_map_key rk = {.tgid = tgid, .addr = e->imageMprotectArguments.addr};
    bpf_map_update_elem(&exec_maps, &rk, &mlen, BPF_ANY);

    /* send data to user-space for post-processing */
    bpf_ringbuf_submit(e, 0);
    return 0;
}





char LICENSE[] SEC("license") = "GPL";
