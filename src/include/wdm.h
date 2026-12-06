// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// WDM projection for KellectAgent-Linux, mirroring KellectAgent-Windows
// (source/process/sub_event.cpp: TranstoWdm + eventType/ignoreEvent/fileEntity).
//
// Windows rules reproduced:
//   1. Whitelist: only events present in the eventType map reach WDM. Anything
//      else is dropped (upstream returns STATUS_FAIL).
//   2. ignoreEvent list: the event exists in the map but is still skipped.
//   3. fileEntity list: only these events may CREATE a file object node. A read
//      event whose file node does not exist yet is dropped (upstream FAILS).
//   4. Node tables dedupe: processList (PName+PID), fileList (path),
//      socketList ("daddr:dport => saddr:sport").
//   5. DiskIO is excluded outright.
//   6. File/Tcp branches tag the new process node with ParentSubject = its own
//      uuid (upstream quirk); the Process branch emits parent then child.
//   7. WDMVersion is not emitted (dropped by request).

#ifndef KELLECT_LINUX_WDM_H
#define KELLECT_LINUX_WDM_H

#include <cstdio>
#include <cstring>
#include <cstdlib>

static inline const char *wdm_find_key(const char *s, const char *key)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (n <= 0) return NULL;
    const char *p = s;
    int in_str = 0;
    while (*p) {
        if (in_str) {
            if (*p == '\\' && p[1]) { p += 2; continue; }
            if (*p == '"') in_str = 0;
            p++;
            continue;
        }
        if (*p == '"') {
            if (strncmp(p, pat, (size_t)n) == 0) return p + n;
            in_str = 1;
            p++;
            continue;
        }
        p++;
    }
    return NULL;
}

static inline int wdm_read_str(const char *s, const char *key, char *out, int cap)
{
    const char *p = wdm_find_key(s, key);
    if (!p) { out[0] = '\0'; return 0; }
    while (*p == ' ') p++;
    if (*p != '"') { out[0] = '\0'; return 0; }
    p++;
    int i = 0;
    while (*p && *p != '"' && i < cap - 1) {
        if (*p == '\\' && p[1]) {
            if (i < cap - 2) { out[i++] = '\\'; out[i++] = p[1]; }
            p += 2;
            continue;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i;
}

static inline long long wdm_read_num(const char *s, const char *key, long long dflt)
{
    const char *p = wdm_find_key(s, key);
    if (!p) return dflt;
    while (*p == ' ') p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    return (end == p) ? dflt : v;
}

static inline int wdm_read_args(const char *s, char *out, int cap)
{
    const char *p = wdm_find_key(s, "Arguments");
    if (!p) { out[0] = '\0'; return 0; }
    while (*p == ' ') p++;
    if (*p != '{') { out[0] = '\0'; return 0; }
    const char *start = p;
    int depth = 0, in_str = 0;
    while (*p) {
        char c = *p;
        if (in_str) {
            if (c == '\\' && p[1]) { p += 2; continue; }
            if (c == '"') in_str = 0;
        } else {
            if (c == '"') in_str = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) {
                    p++;
                    int len = (int)(p - start);
                    if (len >= cap) len = cap - 1;
                    memcpy(out, start, (size_t)len);
                    out[len] = '\0';
                    return len;
                }
            }
        }
        p++;
    }
    out[0] = '\0';
    return 0;
}

static inline void wdm_escape(const char *in, char *out, int cap)
{
    int i = 0;
    for (const char *p = in; *p && i < cap - 2; p++) {
        if (*p == '"' || *p == '\\') {
            if (i < cap - 3) { out[i++] = '\\'; out[i++] = *p; }
        } else if (*p == '\n' || *p == '\r' || *p == '\t') {
            out[i++] = ' ';
        } else {
            out[i++] = *p;
        }
    }
    out[i] = '\0';
}

static inline void wdm_make_uuid(const char *seed, char out[37])
{
    unsigned long long h1 = 1469598103934665603ULL;
    unsigned long long h2 = 1099511628211ULL;
    for (const char *p = seed; *p; p++) {
        h1 ^= (unsigned char)*p; h1 *= 1099511628211ULL;
        h2 ^= (unsigned char)(*p + 0x9e); h2 *= 1099511628211ULL;
    }
    snprintf(out, 37, "%08X-%04X-%04x-%04X-%012llX",
             (unsigned int)(h1 >> 32),
             (unsigned int)(h1 & 0xFFFF),
             (unsigned int)(((h1 >> 16) & 0x0FFF) | 0x4000),
             (unsigned int)(((h2 >> 48) & 0x3FFF) | 0x8000),
             (unsigned long long)(h2 & 0xFFFFFFFFFFFFULL));
}

#define WDM_MAP_SLOTS  1024
#define WDM_KEY_MAX    320

struct wdm_kv { char key[WDM_KEY_MAX]; char uuid[37]; };
struct wdm_map { struct wdm_kv slot[WDM_MAP_SLOTS]; int used; };

static struct wdm_map g_proc_map;
static struct wdm_map g_file_map;
static struct wdm_map g_sock_map;

static inline const char *wdm_map_get(struct wdm_map *m, const char *key)
{
    for (int i = 0; i < m->used; i++)
        if (strcmp(m->slot[i].key, key) == 0)
            return m->slot[i].uuid;
    return NULL;
}

static inline void wdm_map_put(struct wdm_map *m, const char *key, const char *uuid)
{
    if (m->used >= WDM_MAP_SLOTS) return;
    snprintf(m->slot[m->used].key, WDM_KEY_MAX, "%s", key);
    snprintf(m->slot[m->used].uuid, 37, "%s", uuid);
    m->used++;
}

static inline int wdm_is_pseudo_path(const char *p)
{
    if (p[0] == '[') return 1;
    if (strncmp(p, "pipe:[", 6) == 0) return 1;
    if (strncmp(p, "socket:[", 8) == 0) return 1;
    if (strncmp(p, "anon_inode", 10) == 0) return 1;
    return 0;
}

/* ---------------- event families (node semantics) ------------------------- */

static inline int wdm_is_process_event(const char *t)
{
    const char *p[] = { "DCStart", "DCEnd", "EXIT", "EXIT_GROUP", "EXECVE", "EXECVEAT",
                        "EXEC", "FORK", "VFORK", "CLONE", "CLONE3" };
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++)
        if (strcmp(t, p[i]) == 0) return 1;
    return 0;
}

static inline int wdm_is_net_event(const char *t)
{
    const char *p[] = { "SENDMSG", "SENDMMSG", "SENDTO", "DS_SENDMSG", "DS_SENDTO",
                        "DS_SENDMMSG", "UDP_SendMsg", "TCP_Retransmit",
                        "RECVMSG", "RECVMMSG", "RECVFROM", "DS_RECVMSG", "DS_RECVFROM",
                        "DS_RECVMMSG",
                        /* connection lifecycle: emitted by the network domain and
                         * needed for its WDM stream to be non-empty */
                        "CONNECT", "ACCEPT", "SOCKET", "SOCKETPAIR", "BIND" };
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++)
        if (strcmp(t, p[i]) == 0) return 1;
    return 0;
}

#include "wdm_args.h"

/* ---------------- node emitters ------------------------------------------ */

static inline int wdm_emit_process_node(char *out, int cap, const char *uuid,
                                        long long pid, const char *pname_esc,
                                        const char *parent_uuid_or_null,
                                        long long ts, const char *args,
                                        const char *host, int with_source)
{
    int n = snprintf(out, (size_t)cap,
        "{\"data\":{\"Subject\":{"
        "\"NodeType\":\"process\",\"PID\":%lld,\"PName\":\"%s\","
        "\"ParentSubject\":%s,\"TimeStamp\":%lld,"
        "\"Type\":\"SUBJECT_PROCESS\",\"uuid\":\"%s\"},"
        "\"args\":%s,\"weights\":1}",
        pid, pname_esc, parent_uuid_or_null, ts, uuid, args[0] ? args : "{}");
    if (with_source)
        n += snprintf(out + n, (size_t)(cap - n), ",\"source\":\"%s\"", host);
    n += snprintf(out + n, (size_t)(cap - n), "}\n");
    return n;
}

static inline int wdm_emit_file_node(char *out, int cap, const char *uuid,
                                     const char *path_esc, long long ts, const char *args)
{
    return snprintf(out, (size_t)cap,
        "{\"data\":{\"Object\":{"
        "\"NodeType\":\"file\",\"Path\":\"%s\",\"TimeStamp\":%lld,"
        "\"Type\":\"FILE_OBJECT_FILE\",\"uuid\":\"%s\"},"
        "\"args\":%s,\"weights\":1}}\n",
        path_esc, ts, uuid, args[0] ? args : "{}");
}

static inline int wdm_emit_socket_node(char *out, int cap, const char *uuid,
                                       const char *daddr, long long dport,
                                       const char *saddr, long long sport,
                                       long long ts, const char *args)
{
    return snprintf(out, (size_t)cap,
        "{\"data\":{\"Object\":{"
        "\"NodeType\":\"socket\",\"TimeStamp\":%lld,\"Type\":\"FILE_OBJECT_UNIX_SOCKET\","
        "\"daddr\":\"%s\",\"dport\":%lld,\"saddr\":\"%s\",\"sport\":%lld,"
        "\"uuid\":\"%s\"},\"args\":%s,\"weights\":1}}\n",
        ts, daddr, dport, saddr, sport, uuid, args[0] ? args : "{}");
}

static inline int wdm_emit_event(char *out, int cap, const char *uuid, const char *type,
                                 const char *subject, const char *object,
                                 const char *cmdline_esc, int has_cmd,
                                 long long ts, const char *args)
{
    return snprintf(out, (size_t)cap,
        "{\"data\":{\"Event\":{"
        "\"CommandLine\":%s%s%s,\"TimeStamp\":%lld,\"Type\":\"%s\","
        "\"object\":\"%s\",\"object2\":null,\"subject\":\"%s\",\"uuid\":\"%s\"},"
        "\"args\":%s,\"weights\":1}}\n",
        has_cmd ? "\"" : "", has_cmd ? cmdline_esc : "null", has_cmd ? "\"" : "",
        ts, type, object, subject, uuid, args[0] ? args : "{}");
}

/* ---------------- whitelist (upstream eventType map) --------------------- */

static inline int wdm_event_name(const char *t, char *out, int cap)
{
    /* Same whitelist as upstream eventType, but the emitted name keeps the
     * Linux event name: EVENT_<EventName>. */
    const char *p[] = { "DCStart", "DCEnd", "EXIT", "EXIT_GROUP",
                        "EXECVE", "EXECVEAT", "EXEC", "FORK", "VFORK", "CLONE", "CLONE3",
                        "OPEN_FILE", "WRITE_FILE", "PWRITE64", "PWRITEV",
                        "READ_FILE", "PREAD64", "PREADV",
                        "DELETE", "UNLINK", "RENAME", "RENAMEAT", "RENAMEAT2",
                        "SENDMSG", "SENDMMSG", "SENDTO", "DS_SENDMSG", "DS_SENDTO",
                        "DS_SENDMMSG", "UDP_SendMsg", "TCP_Retransmit",
                        "RECVMSG", "RECVMMSG", "RECVFROM", "DS_RECVMSG", "DS_RECVFROM",
                        "DS_RECVMMSG",
                        "CONNECT", "ACCEPT", "SOCKET", "SOCKETPAIR", "BIND" };
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++) {
        if (strcmp(t, p[i]) == 0) {
            snprintf(out, (size_t)cap, "EVENT_%s", t);
            return 1;
        }
    }
    return 0;                          /* not whitelisted -> no WDM record */
}

/* Upstream fileEntity: only these events may CREATE a file node. A read event
 * whose file node is unknown is dropped (upstream returns STATUS_FAIL). */
static inline int wdm_may_create_file(const char *t)
{
    const char *p[] = { "OPEN_FILE", "WRITE_FILE", "PWRITE64", "PWRITEV",
                        "DELETE", "UNLINK", "RENAME", "RENAMEAT", "RENAMEAT2" };
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++)
        if (strcmp(t, p[i]) == 0) return 1;
    return 0;
}

/* ---------------- transform ---------------------------------------------- */

static inline int wdm_transform_line(const char *in, int in_len, char *out, int out_cap,
                                     const char *host_uuid)
{
    char type[64] = "";
    char pname[128] = "", pname_esc[256] = "";
    char cmdline[256] = "", cmdline_esc[512] = "";
    char args[768] = "";
    char seed[512], local_p[37], local_o[37];
    const char *host = host_uuid ? host_uuid : "";

    if (in_len <= 0 || in[0] != '{')
        return -1;
    if (wdm_read_str(in, "EventName", type, sizeof(type)) <= 0 || type[0] == '\0')
        return -1;

    if (strncmp(type, "DISK", 4) == 0)   /* upstream drops DiskIO */
        return -1;

    char evt_name[96];
    if (!wdm_event_name(type, evt_name, sizeof(evt_name)))   /* not whitelisted */
        return -1;

    long long ts = wdm_read_num(in, "Timestamp", 0);
    long long pid = wdm_read_num(in, "ProcessID", -1);
    long long tid = wdm_read_num(in, "ThreadID", -1);
    int is_snap = (strcmp(type, "DCStart") == 0 || strcmp(type, "DCEnd") == 0);
    long long self_pid = is_snap ? pid : ((tid > 0) ? tid : pid);
    long long snap_ppid = is_snap ? tid : -1;

    wdm_read_str(in, "ProcessName", pname, sizeof(pname));
    wdm_read_args(in, args, sizeof(args));
    wdm_read_str(in, "CommandLine", cmdline, sizeof(cmdline));
    wdm_escape(pname, pname_esc, sizeof(pname_esc));
    wdm_escape(cmdline, cmdline_esc, sizeof(cmdline_esc));

    /* Upstream keys processList by PName+PID (sub_event.cpp:1164). */
    char pKey[WDM_KEY_MAX];
    snprintf(pKey, sizeof(pKey), "%s%lld", pname_esc, self_pid);

    long long parent_pre = is_snap ? snap_ppid : wdm_read_num(args, "ParentPID", -1);
    char wargs[768];
    wdm_build_args(wargs, sizeof(wargs), type, args, self_pid, pid, parent_pre);

    int n = 0;

    /* ---------------- process family ------------------------------------ */
    if (wdm_is_process_event(type)) {
        char ppname[128] = "";
        wdm_read_str(args, "ParentPName", ppname, sizeof(ppname));

        /* Upstream quirk kept verbatim (sub_event.cpp:1216-1237): the node it
         * declares for the PARENT is filled with the event's own PID/PName, and
         * the parent key is "parentName + parentId". Reproducing it is what
         * makes the two-Subject-per-process pattern appear, exactly like
         * kellect_wdm_process.json lines 1-2. */
        char ppKey[WDM_KEY_MAX];
        snprintf(ppKey, sizeof(ppKey), "%s%lld", ppname, parent_pre);
        const char *pp_uuid = wdm_map_get(&g_proc_map, ppKey);
        if (pp_uuid == NULL) {
            snprintf(seed, sizeof(seed), "%s|PP|%s", host, ppKey);
            wdm_make_uuid(seed, local_p);
            n += wdm_emit_process_node(out + n, out_cap - n, local_p, self_pid, pname_esc,
                                       "null", ts, wargs, host, 1);
            wdm_map_put(&g_proc_map, ppKey, local_p);
            pp_uuid = local_p;
        }

        const char *self_uuid = wdm_map_get(&g_proc_map, pKey);
        if (self_uuid == NULL) {
            snprintf(seed, sizeof(seed), "%s|P|%s", host, pKey);
            wdm_make_uuid(seed, local_o);
            char pf[64];
            if (pp_uuid) snprintf(pf, sizeof(pf), "\"%s\"", pp_uuid);
            else         snprintf(pf, sizeof(pf), "null");
            n += wdm_emit_process_node(out + n, out_cap - n, local_o, self_pid, pname_esc,
                                       pf, ts, wargs, host, 1);
            wdm_map_put(&g_proc_map, pKey, local_o);
            self_uuid = local_o;
        }

        char evt[37];
        snprintf(seed, sizeof(seed), "%s|E|%s|%lld|%s", host, type, ts, pKey);
        wdm_make_uuid(seed, evt);
        n += wdm_emit_event(out + n, out_cap - n, evt, evt_name,
                            pp_uuid ? pp_uuid : self_uuid, self_uuid,
                            cmdline_esc, cmdline[0] != 0, ts, wargs);
        return n;
    }

    /* ---------------- file / network ------------------------------------ */
    char fpath[512] = "";
    int is_net = wdm_is_net_event(type);

    if (!is_net) {
        const char *fk[] = { "FileName", "Filename", "OpenFilename", "OpenPath", "Path" };
        for (size_t i = 0; i < sizeof(fk) / sizeof(fk[0]); i++) {
            if (wdm_read_str(args, fk[i], fpath, sizeof(fpath)) > 0 && fpath[0])
                break;
        }
        if (fpath[0] == '\0' || wdm_is_pseudo_path(fpath))
            return 0;
    }

    const char *puuid = wdm_map_get(&g_proc_map, pKey);
    int may_create = is_net ? 1 : wdm_may_create_file(type);

    char fpath_esc[1024] = "";
    if (!is_net)
        wdm_escape(fpath, fpath_esc, sizeof(fpath_esc));

    /* A read on a file whose node was never created is dropped (upstream). */
    if (!is_net && !may_create) {
        const char *fuuid = wdm_map_get(&g_file_map, fpath_esc);
        if (fuuid == NULL || puuid == NULL)
            return 0;
        char evt[37];
        snprintf(seed, sizeof(seed), "%s|E|%s|%lld|%s|%s", host, type, ts, pKey, fuuid);
        wdm_make_uuid(seed, evt);
        n += wdm_emit_event(out + n, out_cap - n, evt, evt_name, puuid, fuuid,
                            cmdline_esc, 0, ts, wargs);
        return n;
    }

    /* Ensure the process node (upstream sets ParentSubject to its own uuid). */
    if (puuid == NULL) {
        snprintf(seed, sizeof(seed), "%s|P|%s", host, pKey);
        wdm_make_uuid(seed, local_p);
        char self_ref[64];
        snprintf(self_ref, sizeof(self_ref), "\"%s\"", local_p);
        n += wdm_emit_process_node(out + n, out_cap - n, local_p, self_pid, pname_esc,
                                   self_ref, ts, wargs, host, 0);
        wdm_map_put(&g_proc_map, pKey, local_p);
        puuid = local_p;
    }

    const char *obj_uuid;

    if (is_net) {
        char daddr[128] = "", saddr[64] = "";
        wdm_read_str(args, "Address", daddr, sizeof(daddr));
        wdm_read_str(args, "saddr", saddr, sizeof(saddr));
        long long dport = wdm_read_num(args, "Port", 0);
        long long sport = wdm_read_num(args, "sport", 0);

        /* SOCKET / SOCKETPAIR / BIND carry no peer address: key those nodes by
         * the descriptor so they do not all collapse into one node. */
        long long fd = wdm_read_num(args, "fd", -1);
        char skey[WDM_KEY_MAX];
        if (daddr[0] != 0)
            snprintf(skey, sizeof(skey), "%s:%lld => %s:%lld", daddr, dport, saddr, sport);
        else
            snprintf(skey, sizeof(skey), "fd:%lld", fd);
        obj_uuid = wdm_map_get(&g_sock_map, skey);
        if (obj_uuid == NULL) {
            snprintf(seed, sizeof(seed), "%s|S|%s", host, skey);
            wdm_make_uuid(seed, local_o);
            n += wdm_emit_socket_node(out + n, out_cap - n, local_o, daddr, dport,
                                      saddr, sport, ts, wargs);
            wdm_map_put(&g_sock_map, skey, local_o);
            obj_uuid = local_o;
        }
    } else {
        obj_uuid = wdm_map_get(&g_file_map, fpath_esc);
        if (obj_uuid == NULL) {
            snprintf(seed, sizeof(seed), "%s|F|%s", host, fpath_esc);
            wdm_make_uuid(seed, local_o);
            n += wdm_emit_file_node(out + n, out_cap - n, local_o, fpath_esc, ts, wargs);
            wdm_map_put(&g_file_map, fpath_esc, local_o);
            obj_uuid = local_o;
        }
    }

    char evt[37];
    snprintf(seed, sizeof(seed), "%s|E|%s|%lld|%s|%s", host, type, ts, pKey, obj_uuid);
    wdm_make_uuid(seed, evt);
    n += wdm_emit_event(out + n, out_cap - n, evt, evt_name, puuid, obj_uuid,
                        cmdline_esc, 0, ts, wargs);
    return n;
}

#endif /* KELLECT_LINUX_WDM_H */
