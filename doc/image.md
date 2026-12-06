# KellectAgent-Linux — Image & Injection Events

> Part of the [KellectAgent-Linux documentation](../README.md).

### Image & injection (1 event type, `-e image`)

| Event | Description |
|:-----:|-------------|
| Image_Mprotect | `mprotect` granting `PROT_EXEC` on existing memory — `RW -> RWX` on anonymous memory is flagged as the strongest injection signal |

### Scope note

The image domain previously also collected `mmap` with `PROT_EXEC` (image load),
`munmap` of tracked executable mappings (image unload) and kernel module
load/unload. Those probes were removed: they duplicated what the process and
file domains already report, and the module hooks are not available on all
kernel configurations.

Only `mprotect` remains, because a protection change from writable to
writable-and-executable on anonymous memory has no equivalent in the other
domains and is the most direct kernel-level signal of code injection.

The event identifiers `401` and `403`–`405` are retired; `402` stays
assigned to `Image_Mprotect` so that previously collected logs remain
comparable.
