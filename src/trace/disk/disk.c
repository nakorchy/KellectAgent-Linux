// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// Disk I/O acquisition — userspace side.
//
// Consumes DiskIOEvent records from the BPF ringbuf and emits them in the same
// 4-branch shape as the other modules (file/console x json/text).
// The dev_t encoding is split into Major/Minor here because the kernel's
// (major << 20 | minor) form is unreadable in a log line.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <string.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "../../include/disk.h"
#include "disk.skel.h"
#include "../../include/arg_parser.h"
#include "../../include/filter.h"
#include "../../include/basic.h"
#include "../../include/output_sink.h"

struct Args my_args_disk;

FILE *output_disk;

static volatile bool exiting = false;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
    if (level == LIBBPF_DEBUG) {
        return 0;
    }
    return vfprintf(stderr, format, args);
}

static void handle_signal(int signal) {
    exiting = true;
    (void) signal;
}

/* dev_t in tracepoints is (major << 20) | minor; same split as the kernel's
 * MAJOR()/MINOR() macros. */
static unsigned int dev_major(unsigned int dev) { return dev >> 20; }
static unsigned int dev_minor(unsigned int dev) { return dev & ((1u << 20) - 1); }

static int handle_disk_event(void *ctx, void *data, size_t data_sz) {
    const struct Event *e = (const struct Event *) data;
    char *process_type;

    if (e->is_process) {
        process_type = (char *) "process";
    } else {
        process_type = (char *) "thread";
    }

    if (strcmp("kellect", e->comm) == 0) {
        return 0;
    }
    if (strcmp("gnome-terminal-", e->comm) == 0 && my_args_disk.if_output_to_file == false) {
        return 0;
    }
    if (event_filtered_out(e->pid, e->comm, &my_args_disk)) {
        return 0;
    }

    const struct DiskIOEvent *de = (const struct DiskIOEvent *) data;
    const struct DiskIOArguments *io = &de->diskIOArguments;

    char *event_type;
    switch (e->event_type) {
        case EVENT_DISK_READ:     event_type = (char *) "DISK_READ";     break;
        case EVENT_DISK_WRITE:    event_type = (char *) "DISK_WRITE";    break;
        case EVENT_DISK_COMPLETE: event_type = (char *) "DISK_COMPLETE"; break;
        case EVENT_DISK_FLUSH:    event_type = (char *) "DISK_FLUSH";    break;
        default:                  return 0;
    }

    if (e->event_type == EVENT_DISK_COMPLETE) {
        if (my_args_disk.if_output_to_file) {
            if (my_args_disk.if_output_as_json) {
                fprintf(output_disk, "{"
                                     "\"Timestamp\":%ld,"
                                     "\"EventName\":\"%s\", "
                                     "\"ProcessName\":\"%s\", "
                                     "\"ProcessID\":%d, "
                                     "\"ThreadID\":%d, "
                                     "\"ProcessType\":\"%s\", "
                                     "\"Arguments\":{"
                                     "\"Major\":%u, "
                                     "\"Minor\":%u, "
                                     "\"Sector\":%llu, "
                                     "\"NrSector\":%u, "
                                     "\"Error\":%d, "
                                     "\"LatencyNs\":%llu, "
                                     "\"RWBS\":\"%s\"} "
                                     "} \n",
                        getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                        dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                        io->error, io->latency_ns, io->rwbs);
            } else {
                fprintf(output_disk, "%-20ld %-14s %-24s %-7d %-7d %-8s %-8u %-8u %-12llu %-10u %-6d %-12llu %-6s\n",
                        getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                        dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                        io->error, io->latency_ns, io->rwbs);
            }
        } else {
            if (my_args_disk.if_output_as_json) {
                printf("{"
                       "\"Timestamp\":%ld,"
                       "\"EventName\":\"%s\", "
                       "\"ProcessName\":\"%s\", "
                       "\"ProcessID\":%d, "
                       "\"ThreadID\":%d, "
                       "\"ProcessType\":\"%s\", "
                       "\"Arguments\":{"
                       "\"Major\":%u, "
                       "\"Minor\":%u, "
                       "\"Sector\":%llu, "
                       "\"NrSector\":%u, "
                       "\"Error\":%d, "
                       "\"LatencyNs\":%llu, "
                       "\"RWBS\":\"%s\"} "
                       "} \n",
                       getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                       dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                       io->error, io->latency_ns, io->rwbs);
            } else {
                printf("%-20ld %-14s %-24s %-7d %-7d %-8s %-8u %-8u %-12llu %-10u %-6d %-12llu %-6s\n",
                       getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                       dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                       io->error, io->latency_ns, io->rwbs);
            }
        }
        return 0;
    }

    /* EVENT_DISK_READ / EVENT_DISK_WRITE (request issue) */
    if (my_args_disk.if_output_to_file) {
        if (my_args_disk.if_output_as_json) {
            fprintf(output_disk, "{"
                                 "\"Timestamp\":%ld,"
                                 "\"EventName\":\"%s\", "
                                 "\"ProcessName\":\"%s\", "
                                 "\"ProcessID\":%d, "
                                 "\"ThreadID\":%d, "
                                 "\"ProcessType\":\"%s\", "
                                 "\"Arguments\":{"
                                 "\"Major\":%u, "
                                 "\"Minor\":%u, "
                                 "\"Sector\":%llu, "
                                 "\"NrSector\":%u, "
                                 "\"Bytes\":%u, "
                                 "\"RWBS\":\"%s\", "
                                 "\"RQComm\":\"%s\"} "
                                 "} \n",
                    getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                    dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                    io->bytes, io->rwbs, io->rq_comm);
        } else {
            fprintf(output_disk, "%-20ld %-14s %-24s %-7d %-7d %-8s %-8u %-8u %-12llu %-10u %-10u %-6s %-16s\n",
                    getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                    dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                    io->bytes, io->rwbs, io->rq_comm);
        }
    } else {
        if (my_args_disk.if_output_as_json) {
            printf("{"
                   "\"Timestamp\":%ld,"
                   "\"EventName\":\"%s\", "
                   "\"ProcessName\":\"%s\", "
                   "\"ProcessID\":%d, "
                   "\"ThreadID\":%d, "
                   "\"ProcessType\":\"%s\", "
                   "\"Arguments\":{"
                   "\"Major\":%u, "
                   "\"Minor\":%u, "
                   "\"Sector\":%llu, "
                   "\"NrSector\":%u, "
                   "\"Bytes\":%u, "
                   "\"RWBS\":\"%s\", "
                   "\"RQComm\":\"%s\"} "
                   "} \n",
                   getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                   dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                   io->bytes, io->rwbs, io->rq_comm);
        } else {
            printf("%-20ld %-14s %-24s %-7d %-7d %-8s %-8u %-8u %-12llu %-10u %-10u %-6s %-16s\n",
                   getCurrentTimestamp(TIMESTAMP_MICROSECOND), event_type, e->comm, e->pid, e->ppid, process_type,
                   dev_major(io->dev), dev_minor(io->dev), io->sector_start, io->nr_sector,
                   io->bytes, io->rwbs, io->rq_comm);
        }
    }

    (void) ctx;
    (void) data_sz;
    return 0;
}

int test_disk(Args args) {
    my_args_disk = args;

    if (my_args_disk.if_output_to_file) {
        output_disk = create_output_sink(&my_args_disk);
        if (output_disk == NULL) {
            fprintf(stderr, "please enter a valid file name/path\n");
            return 1;
        }
    }

    struct ring_buffer *rb = NULL;
    struct disk_bpf *skel;
    int err;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    libbpf_set_print(libbpf_print_fn);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    skel = disk_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }

    err = disk_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load and verify BPF skeleton: %d (%s)\n", err, strerror(-err));
        goto cleanup;
    }

    err = disk_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_disk_event, NULL, NULL);
    if (!rb) {
        err = -1;
        fprintf(stderr, "Failed to create ring buffer\n");
        goto cleanup;
    }

    if (!my_args_disk.if_output_as_json) {
        if (my_args_disk.if_output_to_file) {
            fprintf(output_disk, "%-20s %-14s %-24s %-7s %-7s %10s\n",
                    "TimeStamp", "EventName", "COMM", "PID", "PPID", "PROCESS/THREAD");
        } else {
            printf("%-20s %-14s %-24s %-7s %-7s %10s\n",
                   "TimeStamp", "EventName", "COMM", "PID", "PPID", "PROCESS/THREAD");
        }
    }

    while (!exiting) {
        err = ring_buffer__poll(rb, 10);
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

    if (output_disk != NULL) close_output_sink(output_disk);

cleanup:
    ring_buffer__free(rb);
    disk_bpf__destroy(skel);

    return err < 0 ? -err : 0;
}
