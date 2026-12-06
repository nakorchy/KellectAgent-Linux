# **KELLECT** : a **K**ernel-based Efficient and **L**oss**l**ess Event Log Coll**ec**tor

[简体中文](./README.zh-CN.md) | English

## KELLECT Introduction

**KELLECT** (a **K**ernel-based efficient and **L**oss**l**ess event log coll**ec**tor) is a framework for kernel-level event log processing, including the stages of acquisition, cleaning, fusion, storage and analysis. KELLECT is divided into KellectAgent and KellectService according to different functions.

### KellectAgent-Linux Introduction

KellectAgent-Linux is a kernel-level event log collector for Linux based on **eBPF** (**e**xtended **B**erkeley **P**acket **F**ilter). It is written in C/C++ with libbpf 1.0 (CO-RE), runs as a single binary, and traces kernel events of the whole system with low overhead.

The following event domains are covered:

| Domain | Events |
|--------|--------|
| process | fork, clone, clone3, vfork, exec, execve, execveat, exit, exit_group, kill, tkill, tgkill, ptrace, pipe, pipe2, mmap, mprotect |
| file | open, read, write, pread, pwrite, rename, renameat, renameat2, unlink, delete, chmod, fchmod, chdir, fchdir, mkdir, mkdirat, rmdir, link, linkat, symlink, symlinkat, dup, dup2, truncate, ftruncate, close, stat |
| network | socket, bind, connect, accept, accept4, sendto, sendmsg, sendmmsg, recvfrom, recvmsg, recvmmsg, getpeername, socketpair, disconnect, retransmit, IPv4 and IPv6 |
| user | setuid, setreuid, setresuid, setgid, setregid, setresgid |
| image | mprotect (executable-memory protection change) |
| disk | block request issue and completion: read, write, complete, flush |
| conf | all domains merged into a single stream |

Every event is delivered as one JSON line. Three output backends are provided:

- Output to the console;
- Output to a file;
- Output to a TCP collector (`tcp://host:port`, auto-reconnect, graceful drain).

A second output format, **WDM** (Windows Common Data Model), can be produced at the same time and is written to a separate file, so that Linux and Windows traces of the same host can be compared edge by edge.

KellectAgent-Linux must run as **root**.

## **Implementation Details**

KellectAgent-Linux uses a number of third-party libraries, as shown below.

| Module | Version | URL | Purpose |
|--------|---------|-----|---------|
| bpftool | v7.0 | https://github.com/libbpf/bpftool | BTF dump, skeleton generation |
| libbpf | v1.0.0 | https://github.com/libbpf/libbpf | BPF loader (CO-RE) |
| blazesym | prebuilt | https://github.com/libbpf/blazesym | call-stack symbolization (static) |

`libbpf` and `bpftool` are vendored under `src/`; `blazesym` ships prebuilt under `src/include/`.

The development of KellectAgent-Linux mainly depends on clang and GNU make; the software and versions used for development are shown in the table below.

| Tool Name | Version |
|-----------|---------|
| clang (BPF target) | 14.0.0 |
| libbpf | 1.0.0 |
| GNU Make | 4.3 |
| g++ | 11.4.0 |

The systems and kernels verified so far are listed below.

| System | System Version | Kernel Version |
|--------|----------------|----------------|
| Ubuntu Kylin | 22.04 | 5.15.0-25-generic |
| openKylin | - | 6.1.0-4-generic (custom `#5ok1-KYLINOS`) |
| Ubuntu | 22.04.5 | 6.8.0-149-generic |

The directory of KellectAgent-Linux is shown below.

| Directory | Meaning |
|-----------|---------|
| `release` | executable and intermediate objects (on the build host) |
| `src/basic` | argument parsing and common utilities |
| `src/include` | headers, WDM projector, blazesym prebuilt library |
| `src/trace/process` | process and thread domain |
| `src/trace/file` | file domain |
| `src/trace/network` | network domain |
| `src/trace/user` | user-credential domain |
| `src/trace/image` | executable-memory domain |
| `src/trace/disk` | block I/O domain |
| `src/trace/all` | merged domain (`-e all` / `-e conf`) |
| `src/libbpf`, `src/bpftool` | vendored libraries |
| `doc` | per-domain documentation |

## **KellectAgent Manual**

### **Usage of the command-line**

KellectAgent-Linux runs on Linux kernels with BTF enabled (`CONFIG_DEBUG_INFO_BTF=y`, check that `/sys/kernel/btf/vmlinux` exists).

> **Note:** root privileges are required, for BPF program loading and tracepoint attaching.

```text
-e [event_type]        event domain: all (default), process, file, network, user,
                       image, conf, disk
-f [format]            output format: text (default), json, origin, wdm
-o file                redirect output to a file
-o tcp://host:port     forward events over TCP (auto-reconnect, graceful drain)
--wdm-file <path>      file for the WDM stream (default: <output>.wdm.jsonl)
-p, --pid <list>       only emit events from these pids
--exclude-pid <list>   drop events from these pids
--comm <list>          only emit events whose comm matches
--exclude-comm <list>  drop events whose comm matches
-d                     debug mode (verbose libbpf output)
-l [search]            list available probes
--info                 print kernel BPF support information
-h, --help             show this help
-V, --version          print the version
```

For example, the following command collects all system events and writes them to `test.json`:

```bash
sudo ./release/kellect -e all -f json -o test.json
```

To collect the file domain and additionally produce the WDM stream:

```bash
sudo ./release/kellect -e file -f wdm -o /tmp/file.json
# events    -> /tmp/file.json
# WDM edges -> /tmp/file.json.wdm.jsonl
```

### **Prepare vmlinux.h**

Each BPF source includes `src/vmlinux.h`, generated from the kernel BTF. Generate it once per kernel version:

```bash
cd src
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

A copy generated on a host with the same `uname -r` can be reused; different kernel versions require regeneration.

### **Output backends**

| Mode | Behavior |
|------|----------|
| console | print to stdout (default) |
| file | `-o /path/file`, line buffered, `Host-UUID` injected |
| TCP | `-o tcp://host:port`, non-blocking queue plus a dedicated output thread, reconnect every second, graceful drain on SIGINT |

## **Output Format**

Event records follow the JSON specification. Each record consists of common properties and private properties.

- Common properties

  | Property | Description |
  |----------|-------------|
  | EventName | name of the event, e.g. `OPEN_FILE` |
  | Timestamp | time the event was processed, in 100 ns ticks |
  | ProcessName | name of the process (`comm`) |
  | ProcessID | identifier of the **thread** that generated the event |
  | ThreadID | identifier of the **thread group**, that is the process id |
  | ProcessType | `process` when `ProcessID == ThreadID`, otherwise `thread` |
  | ParentName | parent process name, process domain only |
  | Host-UUID | host identity, used to separate sources in multi-host analysis |
  | Arguments | private properties of the specific event |

  > Note the naming inherited from the original implementation: `ProcessID` is the thread id and `ThreadID` is the thread group id.

- Private properties

  They vary per event. Examples:

  1. `OPEN_FILE`

     | Property | Description |
     |----------|-------------|
     | OpenDFD | directory file descriptor passed to `openat` |
     | OpenFilename | path passed by the caller |
     | OpenFlags | flag word |
     | OpenMode | mode word |

  2. `BIND`

     | Property | Description |
     |----------|-------------|
     | fd | socket descriptor |
     | Addrlen | length of the address |
     | SaFamily | address family (2 IPv4, 10 IPv6, 16 netlink) |
     | Port | port in host byte order |
     | Address | address text |

  3. `EXEC`

     | Property | Description |
     |----------|-------------|
     | OldPID | thread id before the image was replaced |
     | PID | thread id after the image was replaced |
     | Executable | resolved path of the new image |
     | UserStackId / KernStackId | symbolized call stack |

Output examples:

```json
{"Host-UUID":"3e290078aff046df9ed5fef5ade27aaf","Timestamp":17962019290038890,
 "EventName":"EXEC","ProcessName":"bash","ProcessID":18940,"ThreadID":18940,
 "ProcessType":"process","ParentName":"bash","Arguments":{"OldPID":18940,
 "PID":18940,"Executable":"/usr/bin/bash","UserStackId":6340,"KernStackId":15579}}

{"Host-UUID":"3e290078aff046df9ed5fef5ade27aaf","Timestamp":17962019290034646,
 "EventName":"EXIT","ProcessName":"sleep","ProcessID":18937,"ThreadID":18937,
 "ProcessType":"process","ParentName":"bash","Arguments":{"Exit_code":0,
 "PID":18937,"ExitPName":"sleep","Priority":120}}
```

## **WDM (Windows Common Data Model) output format**

WDM projection is enabled with `-f wdm` and is written to its own file (`<output>.wdm.jsonl` by default, overridable with `--wdm-file`). The native JSON stream keeps flowing to `-o`.

An action produces up to three records: a `Subject` node, an `Object` node and an `Event` edge. Nodes are declared once per entity and reused, so an edge references nodes by `uuid`.

```json
# Subject (process node)
{"data":{"Subject":{"NodeType":"process","PID":8484,"PName":"talker",
  "ParentSubject":"<uuid or null>","TimeStamp":...,"Type":"SUBJECT_PROCESS",
  "uuid":"..."},"args":{...},"weights":1},"source":"..."}

# Object (file node)
{"data":{"Object":{"NodeType":"file","Path":"/dev/shm/fastrtps_xxx",
  "TimeStamp":...,"Type":"FILE_OBJECT_FILE","uuid":"..."},
  "args":{...},"weights":1}}

# Object (socket node)
{"data":{"Object":{"NodeType":"socket","TimeStamp":...,
  "Type":"FILE_OBJECT_UNIX_SOCKET","daddr":"239.255.0.1","dport":7400,
  "saddr":"","sport":0,"uuid":"..."},"args":{...},"weights":1}}

# Event (edge)
{"data":{"Event":{"CommandLine":null,"TimeStamp":...,"Type":"EVENT_SENDTO",
  "object":"<uuid>","object2":null,"subject":"<uuid>","uuid":"..."},
  "args":{...},"weights":1}}
```

The projection follows the same rules as KellectAgent-Windows:

1. Only events present in the whitelist are projected; everything else is dropped.
2. `processList`, `fileList` and `socketList` deduplicate nodes, so a repeated action reuses the existing `uuid`.
3. Only a defined set of file events may create a file node; a read that refers to a file node which was never created is dropped.
4. Disk I/O events are excluded, matching the Windows collector.
5. Anonymous handles (`[eventfd]`, `[timerfd]`, `pipe:[N]`, `socket:[N]`) are not projected as file nodes.

```bash
sudo ./release/kellect -e all -f wdm -o /tmp/all.json
head -3 /tmp/all.json.wdm.jsonl
```

## **Documentation**

| Document | Content |
|----------|---------|
| [doc/manual.md](doc/manual.md) | environment, vmlinux.h, build, options, output backends |
| [doc/process.md](doc/process.md) | process and thread domain |
| [doc/file.md](doc/file.md) | file domain |
| [doc/network.md](doc/network.md) | network domain |
| [doc/user.md](doc/user.md) | user-credential domain |
| [doc/image.md](doc/image.md) | executable-memory domain |

## Dataset

We use KellectAgent-Linux as the collection tool. Traces of the same scenarios collected on Windows are shared at [Kellect Website](http://www.kellect.org), so that the two collectors can be compared event by event.

## Future Work

1. <s>ETW-based Windows kernel events log collector (V1.0, released)</s>
2. eBPF-based Linux kernel events log collector (V1.1, developing)
3. Common Data Model interface.
