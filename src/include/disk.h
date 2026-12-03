// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// Disk I/O module header (functional parity with KellectAgent-Windows
// DiskIORead / DiskIOWrite / DiskIO*Drv* event family).
//
// Two hooks, mirroring the Windows "request issue + driver completion" pair:
//   tp/block/block_rq_issue     -> read/write request handed to the block layer
//   tp/block/block_rq_complete  -> driver finished it (carries error + latency)
//
// Event types live in their own 501+ namespace so they never collide with
// process (1-21), image (401-405), file/network/user ranges.

#ifndef KELLECT_LINUX_DISK_H
#define KELLECT_LINUX_DISK_H

#define TASK_COMM_LEN 64
#define MAX_FILENAME_LEN 127
#define DISK_RWBS_LEN 8
#define DISK_COMM_LEN 16

typedef unsigned int __u32;
typedef __u32 u32;

enum EventType
{
    EVENT_DISK_READ = 501,      /* read request issued to the block layer */
    EVENT_DISK_WRITE = 502,     /* write request issued to the block layer */
    EVENT_DISK_COMPLETE = 503,  /* request completed by the driver (ok or error) */
    EVENT_DISK_FLUSH = 504      /* flush/barrier or op-less request (rwbs F / N) */
};

struct Event {

    // ========================== basic information ==========================
    int pid;
    int ppid;
    char comm[TASK_COMM_LEN];
    int event_type;
    bool is_process;

    // ========================== running information ==========================
    long long unsigned int user_mode_time;
    long long unsigned int kernel_mode_time;
    unsigned long voluntary_context_switch_count;
    unsigned long involuntary_context_switch_count;
    long long unsigned int start_time;

    // ========================== user information ==========================
    uid_t uid;
    gid_t gid;
    uid_t euid;
    gid_t egid;

    char filename[MAX_FILENAME_LEN];
};

/* Fields shared by both tracepoints. dev keeps the kernel encoding
 * (major << 20 | minor) — userspace splits it into Major/Minor for output. */
struct DiskIOArguments {
    unsigned int dev;                /* dev_t: (major << 20) | minor */
    unsigned int sector;             /* lower 32 bits, kept for readability */
    unsigned long long sector_start; /* sector_t: full 64-bit LBA */
    unsigned int nr_sector;          /* number of 512B sectors */
    unsigned int bytes;              /* issue only: request size in bytes */
    int error;                       /* complete only: blk_status_t */
    unsigned long long latency_ns;   /* complete only: issue -> complete */
    char rwbs[DISK_RWBS_LEN];        /* "R"/"W"/"RM"/"WS"/... as printed by ftrace */
    char rq_comm[DISK_COMM_LEN];     /* issue only: submitting task comm */
};

struct DiskIOEvent {
    struct Event event;
    struct DiskIOArguments diskIOArguments;
};

#endif /* KELLECT_LINUX_DISK_H */
