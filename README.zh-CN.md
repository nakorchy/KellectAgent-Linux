# **KELLECT** :一个基于内核的高效无损事件日志采集器

简体中文 | [English](./README.md)

## KELLECT 简介

**KELLECT**（a **K**ernel-based efficient and **L**oss**l**ess event log coll**ec**tor）是一个面向内核级事件日志处理的框架，包含采集、清洗、融合、存储与分析等阶段。KELLECT 按功能划分为 KellectAgent 与 KellectService 两部分。

### KellectAgent-Linux 简介

KellectAgent-Linux 是面向 Linux 系统的内核级事件日志采集器，基于 **eBPF**（**e**xtended **B**erkeley **P**acket **F**ilter）实现。程序使用 C/C++ 编写，依赖 libbpf 1.0（CO-RE），编译为单个可执行文件，以较低开销追踪全系统的内核事件。

当前覆盖的事件域如下：

| 事件域 | 事件 |
|--------|------|
| process | fork、clone、clone3、vfork、exec、execve、execveat、exit、exit_group、kill、tkill、tgkill、ptrace、pipe、pipe2、mmap、mprotect |
| file | open、read、write、pread、pwrite、rename、renameat、renameat2、unlink、delete、chmod、fchmod、chdir、fchdir、mkdir、mkdirat、rmdir、link、linkat、symlink、symlinkat、dup、dup2、truncate、ftruncate、close、stat |
| network | socket、bind、connect、accept、accept4、sendto、sendmsg、sendmmsg、recvfrom、recvmsg、recvmmsg、getpeername、socketpair、连接断开与重传，支持 IPv4 与 IPv6 |
| user | setuid、setreuid、setresuid、setgid、setregid、setresgid |
| image | mprotect（可执行内存保护属性变更） |
| disk | 块设备请求下发与完成：读、写、完成、刷盘 |
| conf | 全部事件域合并为单一事件流 |

每条事件输出为一行 JSON。程序提供三种输出后端：

- 输出到控制台；
- 输出到指定文件；
- 输出到指定 TCP 采集端（`tcp://host:port`，自动重连，退出时优雅排空）

除原生 JSON 外，程序还可同时产出 **WDM**（Windows Common Data Model）格式，写入**独立的另一个文件**，便于与同一台主机上 Windows 端的采集结果逐条对比。

KellectAgent-Linux 必须以 **root** 身份运行。

## **实现细节**

KellectAgent-Linux 使用的第三方库如下表所示。

| 模块 | 版本 | 地址 | 用途 |
|------|------|------|------|
| bpftool | v7.0 | https://github.com/libbpf/bpftool | BTF 导出、skeleton 生成 |
| libbpf | v1.0.0 | https://github.com/libbpf/libbpf | BPF 加载器（CO-RE） |
| blazesym | 预编译 | https://github.com/libbpf/blazesym | 调用栈符号化（静态链接） |

其中 `libbpf` 与 `bpftool` 以源码形式随仓库携带（`src/`），`blazesym` 以预编译形式放在 `src/include/` 下。

KellectAgent-Linux 的开发主要依赖 clang 与 GNU make，所用软件及版本如下表所示。

| 工具名称 | 版本 |
|----------|------|
| clang（BPF 目标） | 14.0.0 |
| libbpf | 1.0.0 |
| GNU Make | 4.3 |
| g++ | 11.4.0 |

目前已验证的系统与内核如下表所示。

| 系统 | 系统版本 | 内核版本 |
|------|----------|----------|
| Ubuntu Kylin | 22.04 | 5.15.0-25-generic |
| openKylin | - | 6.1.0-4-generic（定制 `#5ok1-KYLINOS`） |
| Ubuntu | 22.04.5 | 6.8.0-149-generic |

KellectAgent-Linux 的目录结构如下表所示。

| 目录 | 含义 |
|------|------|
| `release` | 可执行文件与中间产物（构建主机上） |
| `src/basic` | 参数解析与公共工具 |
| `src/include` | 头文件、WDM 投影模块、blazesym 预编译库 |
| `src/trace/process` | 进程与线程事件域 |
| `src/trace/file` | 文件事件域 |
| `src/trace/network` | 网络事件域 |
| `src/trace/user` | 用户凭证事件域 |
| `src/trace/image` | 可执行内存事件域 |
| `src/trace/disk` | 块设备 IO 事件域 |
| `src/trace/all` | 合并事件域（`-e all` / `-e conf`） |
| `src/libbpf`、`src/bpftool` | 随仓库携带的依赖库 |
| `doc` | 分域文档 |

## **KELLECT 使用说明**

### **通过命令行调用**

KellectAgent-Linux 可运行在开启 BTF 的 Linux 内核上（`CONFIG_DEBUG_INFO_BTF=y`，可检查 `/sys/kernel/btf/vmlinux` 是否存在）。

> **注意：** 必须以 root 身份运行，加载 BPF 程序与挂载 tracepoint 都需要特权。

```text
-e [event_type]        事件域：all（默认）、process、file、network、user、
                       image、conf、disk
-f [format]            输出格式：text（默认）、json、origin、wdm
-o file                将输出重定向到文件
-o tcp://host:port     通过 TCP 转发事件（自动重连、退出时优雅排空）
--wdm-file <path>      指定 WDM 流的输出文件（默认 <output>.wdm.jsonl）
-p, --pid <list>       仅输出这些进程的事件
--exclude-pid <list>   丢弃这些进程的事件
--comm <list>          仅输出进程名匹配的事件
--exclude-comm <list>  丢弃进程名匹配的事件
-d                     调试模式（输出详细的 libbpf 日志）
-l [search]            列出可用探针
--info                 打印内核 BPF 支持信息
-h, --help             显示帮助
-V, --version          打印版本号
```

例如，下面的命令采集全部系统事件并写入 `test.json`：

```bash
sudo ./release/kellect -e all -f json -o test.json
```

若采集文件域并同时产出 WDM 流：

```bash
sudo ./release/kellect -e file -f wdm -o /tmp/file.json
# 原生事件 -> /tmp/file.json
# WDM 边   -> /tmp/file.json.wdm.jsonl
```

### **准备 vmlinux.h**

每个 BPF 源文件都包含 `src/vmlinux.h`，其内容由内核 BTF 导出。每个内核版本生成一次即可：

```bash
cd src
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

在与本机 `uname -r` 相同的主机上生成的副本可以直接复用；内核版本不同则必须重新生成。

### **输出后端**

| 模式 | 行为 |
|------|------|
| console | 输出到标准输出（默认） |
| file | `-o /path/file`，行缓冲，自动注入 `Host-UUID` |
| TCP | `-o tcp://host:port`，非阻塞队列加独立输出线程，每秒重连，收到 SIGINT 时优雅排空 |

## **输出格式**

事件记录遵循 JSON 规范，每条记录由公共属性与私有属性两部分组成。

- 公共属性

  | 属性 | 描述 |
  |------|------|
  | EventName | 事件名称，例如 `OPEN_FILE` |
  | Timestamp | 事件处理时刻，单位为 100 纳秒 |
  | ProcessName | 进程名（`comm`） |
  | ProcessID | 产生该事件的**线程**标识 |
  | ThreadID | 线程组标识，即进程标识 |
  | ProcessType | 当 `ProcessID == ThreadID` 时为 `process`，否则为 `thread` |
  | ParentName | 父进程名，仅进程域事件携带 |
  | Host-UUID | 主机标识，用于多主机联合分析时区分日志来源 |
  | Arguments | 该事件类型的私有属性 |

  > 注意沿用自原实现的命名：`ProcessID` 是线程标识，`ThreadID` 才是线程组标识。

- 私有属性

  随事件类型不同而变化，例如：

  1. `OPEN_FILE` 事件

     | 属性 | 描述 |
     |------|------|
     | OpenDFD | 传给 `openat` 的目录文件描述符 |
     | OpenFilename | 调用方传入的路径 |
     | OpenFlags | 标志位 |
     | OpenMode | 模式位 |

  2. `BIND` 事件

     | 属性 | 描述 |
     |------|------|
     | fd | 套接字描述符 |
     | Addrlen | 地址长度 |
     | SaFamily | 地址族（2 为 IPv4，10 为 IPv6，16 为 netlink） |
     | Port | 主机字节序的端口 |
     | Address | 地址文本 |

  3. `EXEC` 事件

     | 属性 | 描述 |
     |------|------|
     | OldPID | 镜像替换前的线程标识 |
     | PID | 镜像替换后的线程标识 |
     | Executable | 新镜像的解析后路径 |
     | UserStackId / KernStackId | 已符号化的调用栈 |

输出示例如下：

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

## **WDM（windows common data model）输出格式**

使用 `-f wdm` 开启 WDM 投影，结果写入**独立文件**（默认 `<output>.wdm.jsonl`，可通过 `--wdm-file` 指定）。原生 JSON 流仍然写入 `-o` 指定的位置，两者互不干扰。

一次动作最多产生三条记录：一个 `Subject` 主体节点、一个 `Object` 客体节点和一条 `Event` 事件边。节点按实体去重、只声明一次，事件边通过 `uuid` 引用节点。

```json
# Subject（进程节点）
{"data":{"Subject":{"NodeType":"process","PID":8484,"PName":"talker",
  "ParentSubject":"<uuid 或 null>","TimeStamp":...,"Type":"SUBJECT_PROCESS",
  "uuid":"..."},"args":{...},"weights":1},"source":"..."}

# Object（文件节点）
{"data":{"Object":{"NodeType":"file","Path":"/dev/shm/fastrtps_xxx",
  "TimeStamp":...,"Type":"FILE_OBJECT_FILE","uuid":"..."},
  "args":{...},"weights":1}}

# Object（套接字节点）
{"data":{"Object":{"NodeType":"socket","TimeStamp":...,
  "Type":"FILE_OBJECT_UNIX_SOCKET","daddr":"239.255.0.1","dport":7400,
  "saddr":"","sport":0,"uuid":"..."},"args":{...},"weights":1}}

# Event（事件边）
{"data":{"Event":{"CommandLine":null,"TimeStamp":...,"Type":"EVENT_SENDTO",
  "object":"<uuid>","object2":null,"subject":"<uuid>","uuid":"..."},
  "args":{...},"weights":1}}
```

投影规则与 KellectAgent-Windows 保持一致：

1. 只有白名单内的事件才会被投影，其余直接丢弃。
2. `processList`、`fileList`、`socketList` 三张实体表负责节点去重，重复动作复用已有 `uuid`。
3. 只有指定的一批文件事件可以创建文件节点；读事件若引用了从未创建过的文件节点，则整条丢弃。
4. 磁盘 IO 事件被排除，与 Windows 端保持一致。
5. 匿名句柄（`[eventfd]`、`[timerfd]`、`pipe:[N]`、`socket:[N]`）不作为文件节点投影。

```bash
sudo ./release/kellect -e all -f wdm -o /tmp/all.json
head -3 /tmp/all.json.wdm.jsonl
```

## **文档**

| 文档 | 内容 |
|------|------|
| [doc/manual.md](doc/manual.md) | 环境准备、vmlinux.h、构建、参数、输出后端 |
| [doc/process.md](doc/process.md) | 进程与线程事件域 |
| [doc/file.md](doc/file.md) | 文件事件域 |
| [doc/network.md](doc/network.md) | 网络事件域 |
| [doc/user.md](doc/user.md) | 用户凭证事件域 |
| [doc/image.md](doc/image.md) | 可执行内存事件域 |

## 数据集

我们使用 KellectAgent-Linux 作为采集工具。同一批场景在 Windows 端采集到的数据在 [Kellect 官网](http://www.kellect.org) 共享，便于两种采集器逐条对照。

## 未来计划

1. <s>基于 ETW 的 Windows 内核事件日志采集器（V1.0，已发布）</s>
2. 基于 eBPF 的 Linux 内核事件日志采集器（V1.1，开发中）
3. 通用数据模型（Common Data Model）接口。
