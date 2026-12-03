/* WDM args builder: emits the Windows ETW property names, filled from the
 * Linux event wherever an equivalent exists. Included by wdm.h after the JSON
 * helpers and the event-family predicates are defined.
 *
 * Windows side reference: source/process/sub_event.cpp Getargs()/Entity_Declare.
 * Field mapping (Windows <- Linux):
 *   ProcessId <- pid, ParentId <- ppid, ImageFileName <- Executable/Filename,
 *   UserSID <- UID, ExitStatus <- ExitStatus (0 when absent)
 *   FileName <- path, FileObject <- fd, FileKey <- Inode,
 *   IoSize <- ReadBytes/len, Offset <- pos, TTID <- tgid
 *   daddr/dport/saddr/sport <- Address/Port/saddr/sport, size <- len
 */
#ifndef KELLECT_LINUX_WDM_ARGS_H
#define KELLECT_LINUX_WDM_ARGS_H

static inline void wdm_build_args(char *out, int cap, const char *type,
                                  const char *nargs, long long pid, long long tgid,
                                  long long ppid)
{
    char v[512] = "", v2[128] = "";
    long long n;

    if (wdm_is_process_event(type)) {
        char exe_esc[1024] = "", cmd[256] = "", cmd_esc[512] = "";
        wdm_read_str(nargs, "Executable", v, sizeof(v));
        if (v[0] == '\0')
            wdm_read_str(nargs, "Filename", v, sizeof(v));
        wdm_escape(v, exe_esc, sizeof(exe_esc));
        wdm_read_str(nargs, "CommandLine", cmd, sizeof(cmd));
        wdm_escape(cmd, cmd_esc, sizeof(cmd_esc));
        /* ApplicationId / DirectoryTableBase / Flags / PackageFullName /
         * UniqueProcessKey are Windows EPROCESS internals with no Linux
         * counterpart; emitted as 0 so the property set is identical. */
        snprintf(out, (size_t)cap,
            "{\"ApplicationId\":0,\"CommandLine\":\"%s\",\"DirectoryTableBase\":0,"
            "\"ExitStatus\":%lld,\"Flags\":0,\"ImageFileName\":\"%s\","
            "\"PackageFullName\":0,\"ParentId\":%lld,\"ProcessId\":%lld,"
            "\"SessionId\":0,\"UniqueProcessKey\":0,\"UserSID\":\"%lld\"}",
            cmd_esc, wdm_read_num(nargs, "ExitStatus", 0), exe_esc,
            ppid, pid, wdm_read_num(nargs, "UID", 0));
        return;
    }

    if (wdm_is_net_event(type)) {
        char daddr[128] = "", saddr[64] = "";
        wdm_read_str(nargs, "Address", daddr, sizeof(daddr));
        wdm_read_str(nargs, "saddr", saddr, sizeof(saddr));
        long long dport = wdm_read_num(nargs, "Port", 0);
        long long sport = wdm_read_num(nargs, "sport", 0);
        long long size = wdm_read_num(nargs, "len", -1);
        if (size < 0)
            size = wdm_read_num(nargs, "size", 0);
        snprintf(out, (size_t)cap,
            "{\"PID\":%lld,\"connid\":0,\"daddr\":\"%s\",\"dport\":%lld,"
            "\"saddr\":\"%s\",\"sport\":%lld,\"seqnum\":0,\"size\":%lld}",
            pid, daddr, dport, saddr, sport, size);
        return;
    }

    const char *fk[] = { "FileName", "Filename", "OpenFilename", "OpenPath", "Path" };
    for (size_t i = 0; i < sizeof(fk) / sizeof(fk[0]); i++) {
        if (wdm_read_str(nargs, fk[i], v2, sizeof(v2)) > 0 && v2[0] != '\0')
            break;
    }
    {
        char path_esc[1024] = "";
        long long fd, iosize;
        wdm_escape(v2, path_esc, sizeof(path_esc));
        fd = wdm_read_num(nargs, "fd", 0);
        n = wdm_read_num(nargs, "Inode", -1);
        if (n < 0)
            n = wdm_read_num(nargs, "OpenDFD", -1);
        if (n < 0)
            n = 0;
        iosize = wdm_read_num(nargs, "ReadBytes", -1);
        if (iosize < 0)
            iosize = wdm_read_num(nargs, "size", -1);
        if (iosize < 0)
            iosize = wdm_read_num(nargs, "len", 0);
        snprintf(out, (size_t)cap,
            "{\"FileName\":\"%s\",\"FileObject\":%lld,\"FileKey\":%lld,"
            "\"IoSize\":%lld,\"Offset\":%lld,\"TTID\":%lld}",
            path_esc, fd, n, iosize, wdm_read_num(nargs, "pos", 0), tgid);
    }
}

#endif /* KELLECT_LINUX_WDM_ARGS_H */
