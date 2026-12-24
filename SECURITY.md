# Security Policy & Perimeter (`ntconfine`)

This document describes the exact security perimeter of `ntconfine`
(`nimbleterminal.dev/ntconfine`), what it enforces on each operating system,
what lies outside its threat model, and the invariants that human reviewers and
coding agents must preserve.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.
Send reports privately to **`security@neomantra.net`** with a description of the
issue, affected platform/kernel version, and a minimal reproduction.

---

## 1. Threat Model & Trust Boundary

`ntconfine` is designed to **confine a trusted helper executable that processes
untrusted inputs** (such as media containers, PDFs, SVGs, fonts, images, or
untrusted queries).

| In scope (defended against) | Out of scope (requires a VM / container) |
| --- | --- |
| Memory corruption, parser bugs, or logic flaws inside the worker or its native libraries (`libmpv`, `ffmpeg`, PDFium, image/font decoders) | Running **untrusted or adversarial binaries** (`Policy.ExecPaths` must contain trusted local executables) |
| Arbitrary file reads (`$HOME`, `~/.ssh`, `/etc`, credential stores) or directory enumeration outside `Policy.ReadPaths` / `Policy.ExecPaths` | **Kernel exploits** (the worker shares the host OS kernel) |
| File creation, modification, truncation, chmod/chown/xattr/chattr on readable files (unless under `Policy.WritePaths`; on Linux chmod/chown/xattr are refused there too unless the policy sets `Policy.AllowMetadata`, section 8) | **Speculative execution / CPU side channels** across processes on the same core |
| Outbound or inbound network connections (`socket`, TCP/UDP, Unix domain sockets), except the one host-owned socket a policy may name in `Policy.ProxySocket` (section 5) and, with `Policy.GPU` on Linux, inbound connections to a socket the worker listens on (section 6) | **Hard kernel RSS/VM enforcement on macOS** (Darwin ignores `setrlimit(RLIMIT_AS)`; macOS hosts must enforce per-request deadlines and payload caps in their IPC protocol) |
| Terminal escape injection via `/dev/tty` or raw worker `stderr` | |
| Signaling any process outside the sandbox (`kill`, `tgkill`, `pidfd_send_signal`, or a descriptor's owner), and by default any process but the worker's own first one (section 7), or host FD/memory theft (`pidfd_getfd`, `process_vm_readv`, `ptrace`) | |
| Reaching other processes of the same user through what the kernel guards by user alone: changing their resource limits, or using their System V shared memory, semaphores and message queues, or their POSIX message queues (Linux); listing processes or reading another process's information (macOS) | |
| Rewriting a binary that later runs outside the sandbox, the stage or the host's own executable: a policy that would allow it is refused (section 2) | |
| Reading the environment the host was started with: on Linux any process's outside the sandbox, on macOS that of every process that links `ntconfine` (section 4) | |
| Passing a root host's capabilities to the worker: the Linux stage gives up every capability before the worker runs | |

### What a worker can still reach

A worker runs as the host's user, and some of what the kernel allows between processes of
one user is mediated neither by Landlock nor by the filter. These are known and not closed:

- **Linux: the scheduling of other processes of its user.** A worker can lower their
  priority and I/O priority, pin them to one CPU, or move them to the idle scheduling
  class. That slows them; it does not kill them or read them. The filter cannot refuse it
  without breaking ordinary programs, which address their own threads the same way, by an
  ID the filter cannot tell from another process's. Where the host runs as root the kernel
  refuses it, because the worker then holds fewer capabilities than root's processes.
- **Linux, where the kernel has no Landlock signal scope: a signal to the worker's
  process ID after the worker has gone.** There the filter is what keeps a worker's
  signals to itself, and it knows the worker by its process ID (the generated region of
  section 3 says for which kernels and calls). Every process the worker starts inherits
  that filter. One that outlives the worker can signal whatever process the kernel gives
  that number to next, if it is the user's. The filter has no way to name "the caller",
  and refusing the calls outright would stop a program signalling its own threads. Where
  the scope exists it refuses such a signal whatever the number. From how the filter
  works; not run.
- **Linux: outliving the helper.** A process the worker starts can leave the worker's
  process group, and `Helper.Close` kills only that group. It stays confined (Landlock and
  the filter) but keeps the worker's access: its write paths, its proxy socket, CPU time.
  Do not hand a worker's writable directories or proxy socket to another task without
  making sure none of its processes is left. Closing this needs a PID namespace, which is
  not implemented.
- **Linux: metadata outside the policy paths.** A worker can tell whether any path exists
  and read its size, times, owner and extended attributes, and it can watch a directory it
  cannot list for changes, which shows the names of files created there. File contents
  and directory listings stay refused.
- **Linux: `Policy.ExecPaths` is not a boundary against a subverted worker.** It can run
  any ELF file it may read by handing it to the dynamic loader, which the default policy
  lets it execute; the loader maps the file instead of executing it. What runs is confined
  the same way.
- **Linux: filesystem ioctls on files it may read.** The filter refuses the request codes
  listed in section 3. Others that a file's owner may issue on a descriptor opened only for
  reading are not mediated by Landlock, which mediates ioctls on devices only; one example
  is enabling fs-verity, which makes a file permanently read-only on a filesystem that
  supports it. Not tested.
- **macOS: the command line of every process of its user, and the environment of most of
  them.** Only a process marked restricted keeps its environment to itself: Apple's own
  programs, and every process that links `ntconfine`, including the host. Other programs'
  environments are readable, and through them anything a shell exported to the programs
  it started. A Go host can hide its own command line by calling `HideCommandLine` first
  thing in `main`. See section 4.

---

## 2. Pre-Launch Binary & Policy Verification

Before any process is spawned, `ntconfine` validates both the policy and the
executables:

1. **Closed-by-default `Policy`:** The zero `Policy` grants no readable,
   writable, or executable paths and sets `AllowUnsandboxed: false`.
2. **`Policy.Validate()`:**
   - Rejects empty `ExecPaths` and caps the number of paths in each list and
     the total length of all paths (see **Enforced limits** below).
   - Requires every path in `ReadPaths`, `WritePaths`, and `ExecPaths` to be
     non-empty, valid UTF-8, free of NUL, C0 and C1 control characters, and DEL,
     clean (`filepath.Clean(p) == p`, so no `.` or `..` elements and no repeated
     or trailing separators), and absolute.
   - The same path check applies to `WorkerPath` and the stage binary path, and
     the Rust client's `StageSpec::validate` mirrors it.
3. **`VerifyBinary` & `ResolveSibling`:**
   - `ResolveSibling` resolves a bare binary name strictly inside
     `filepath.Dir(evalSymlinks(os.Executable()))` and **never** searches `$PATH`.
   - `VerifyBinary` resolves symlinks on the binary path and verifies that the
     target is a regular executable file (`mode & 0111 != 0`), is not group- or
     world-writable (`mode & 0022 == 0`), has neither `setuid` nor `setgid` set,
     is owned by the current effective UID or `root` (`uid == 0`), and resides
     in a parent directory that is either not world-writable or has the sticky
     bit (`+t`) set.
   - Every client checks the stage binary this way before starting it: the
     root package, `pkg/confine`'s `StartStage`, and the Rust client's
     `start_stage`. `pkg/confine` then runs the resolved path it checked.
4. **No worker can rewrite a binary that runs outside the sandbox.** The
   stage runs before any confinement, and the host is not confined at all.
   A worker that could change either would have its own code run unconfined
   the next time that binary starts. So a policy whose `WritePaths` would
   let the worker change the stage binary or the host's own executable is
   refused before anything starts. `Policy.CheckOutsideWritePaths` makes the
   check. The root package's `StartHelper` and `Command` check the host, and
   on Linux the stage. `pkg/confine`'s `StartStage` and the Rust client check
   both. The stage checks itself as well, so a host in any language is
   covered.
   - A file counts as changeable when it, or any directory above it, is a
     `WritePaths` entry. Files are compared, not names, as Landlock compares
     them: a symbolic link, a bind mount, a macOS firmlink or a name in
     another case does not hide a match.
   - On Linux a filesystem can be mounted in more than one place, whole or
     in part (a bind mount; a volume and a subpath of it in a container),
     and a file in it then has a path under each. Every such path is
     checked, from the mount table. Before that was done, a worker whose
     write path held the binary's volume by a second mount rewrote the
     binary (Linux 7.0.14, 2026-11-27). Which mount holds the binary is
     asked of the kernel, not read from the table: the table also lists a
     mount that a later one has hidden, at a path that now names a
     directory of the later one, and taking that for the binary's mount
     passed such a policy (Linux 7.0.14, 2026-11-29). Where the table does
     not show the binary's mount at all, as for a program in a chroot whose
     root directory is not a mount point, the write paths are searched for
     the binary itself, as they are for a hard link.
   - A binary is often named by a path that leads through a symbolic link:
     a `current` directory an updater repoints, a name in a `bin`
     directory. The link decides which file runs, so a worker that can
     replace one chooses the stage for every later worker, under any
     policy. Each link followed to reach the binary is therefore checked as
     the binary is: the directory that holds it and every directory above
     that, by every name. The clients check the stage by the path they were
     configured with. Before, they resolved it first, and a policy whose
     write path held the link and not its target started a worker
     (`TestStartRefusesAPolicyThatCouldRepointTheStage`, macOS 27.2 and
     Linux 7.0.14, 2026-12-01). A link can also be repointed while a worker
     is being started, by an updater moving `current` to the next release.
     So the clients resolve the name once, check the path it resolved to as
     well as the name, and run that path: before, the name was resolved
     once to check it and again to run it, and when the link changed in
     between, a stage inside a write path was run, by the launch and by
     the probe for `AllowMetadata`
     (`TestAStageSwitchedWhileItIsChosenIsNeverRunFromAWritePath`,
     `TestAStageSwitchedWhileItIsStartedIsNeverRunFromAWritePath`, and the
     Rust client's test of the same name; each switches the link in a loop
     while it starts workers, for two seconds; Linux 7.0.14, and macOS 27.2
     for the Go client in `pkg/confine`, 2026-12-01). What is kept between
     the check and the launch is that path, not the file: a file put there
     in between is the one that runs. A worker cannot put one there under a
     policy that passed the check; whoever else can write there can. The
     stage, checking
     itself, knows only its resolved path: **a host in another language,
     which has no client to do this, must keep the links to its stage out
     of `WritePaths` itself.**
     A host that names no stage uses the one beside its own executable, and
     that name is checked link by link in the same way; resolving it first
     once lost them (`TestTheStageBesideTheHostIsCheckedByItsLinksToo`).
     The policy is refused before the stage is run for any purpose, by
     `StartHelper` and `Command` and by `MetadataAvailable` called directly,
     whatever an earlier call remembers
     (`TestTheStageIsNotRunBeforeItsWritePathsAreChecked`,
     `TestMetadataAvailableRefusesBeforeItRunsTheStage`).
   - **The links a host is started through are not checked, and cannot be.**
     The host is checked as the system reports its executable. On Linux
     that is the file itself, every link resolved; the name a service
     manager, a shell or a `bin` directory started it by is gone. A worker
     that can replace a link on that path chooses what runs as the host the
     next time. No client knows that path, so the deployment must keep
     such links, and every directory above them, out of `WritePaths`. Not
     closed.
   - A binary that is no longer there, as when an updater has removed the
     version a running host was started from, has nothing to rewrite. A
     worker that can write where it was can put a file back, which the
     host's next start would run, so the deepest directory left above it
     is checked in its place. A symbolic link to nothing is still an
     error: where it leads cannot be examined.
   - A file with a second hard link can be changed through that link. For
     a binary owned by this user that has one, every write path on the
     binary's filesystem is searched, and the policy is refused if a link is
     found there or a directory there cannot be read. A link outside every
     write path is no risk: a worker cannot write there, and cannot bring a
     file from outside its write paths into them, by a link of its own or by
     moving it. Build tools leave such links: cargo links
     `target/debug/<name>` to its copy under `deps`.
   - Binaries the worker runs, such as `WorkerPath` and `ExecPaths`, are not
     included. A worker that rewrites one only changes what later runs inside
     the same sandbox.
   - Programs the host itself starts later are not included either: no
     library can know them. Keep them outside `WritePaths`.

   (`TestStartRefusesAPolicyThatCouldRewriteTheHost`,
   `TestStartRefusesAPolicyThatCouldRewriteTheStage`,
   `TestStageRefusesAPolicyThatCouldRewriteIt`,
   `TestCheckOutsideWritePaths`, `TestCheckOutsideWritePathsFindsHardLinks`,
   `TestWorkerCannotLinkAnOutsideFileIntoItsWritePaths`,
   `TestOtherNamesFollowsTheMountTable`. Two need root to mount and are
   skipped otherwise: `TestCheckOutsideWritePathsFollowsASecondMount` and
   `TestCheckOutsideWritePathsFindsAHardLinkOnAMountBelow`.)

---

### Enforced limits

<!-- BEGIN GENERATED:limits (edit the code, then run `task security-doc`) -->
| Limit | Value | Set by |
| --- | --- | --- |
| Paths in each `Policy` list | 128 | `confine.MaxPolicyPaths` |
| Total length of all `Policy` paths | 32 KiB | `confine.MaxPolicyPathBytes` |
| Encoded `StageSpec` | 1 MiB | `confine.MaxSpecBytes` |
| Captured worker `stderr` | 64 KiB | `confine.MaxStderrBytes` |
| `Policy.ProxySocket` path | 103 bytes | `confine.MaxProxySocketPathBytes` |
| Linux `RLIMIT_NOFILE` default | 1024 | `Policy.MaxOpenFiles` |
| Linux `RLIMIT_AS` default | 16 GiB | `Policy.MaxAddressSpace` |
| Linux `RLIMIT_NPROC` default | 4096 | `Policy.MaxProcesses` |
<!-- END GENERATED:limits -->

---

## 3. Linux Confinement Perimeter (`landlock+seccomp`)

On Linux, `ntconfine` launches a small, pure-Go (`CGO_ENABLED=0`) stage process
(`ntconfine-stage` or self-reexec via `--stage fd:<N>`) before `execve`ing the
worker. The minimum kernel is stated under **Landlock rules** below.

### Why a separate stage process is required
Go (especially with CGO/`goffi`) and Rust hosts are already multi-threaded
before spawning a helper. Executing `ntconfine-stage` starts a fresh process
that applies resource limits, Landlock, and `seccomp-bpf` across all of its OS
threads before loading any worker libraries or executing worker code.

### Stage lockdown sequence (`RunStagePolicy`)
1. **No policy paths in `argv`:** The parent passes the base64url-encoded JSON
   `StageSpec` over an inherited anonymous pipe (`--stage fd:<N>`), size-capped
   when encoding and when reading (see **Enforced limits**), and closes the
   descriptor immediately after reading. Nothing sensitive appears in
   `/proc/<pid>/cmdline` or `ps`. Every descriptor above the spec descriptor is
   then marked close-on-exec, so the worker inherits only what the launch
   contract names (section 9).
2. **Resource limits (`setrlimit`):** `RLIMIT_CORE` is set to zero, which
   disables core dumps that could leak memory to disk. `RLIMIT_NOFILE`,
   `RLIMIT_AS`, and `RLIMIT_NPROC` take the defaults under **Enforced limits**
   unless the matching `Policy` field is set, and are clamped to the hard limit.
3. **Capabilities:** after the Landlock rules are built and before they are
   applied, the stage clears every capability on every thread (effective,
   permitted, inheritable and ambient, and the bounding set where it holds the
   right to) and checks that none is left. A host running as root therefore
   gives its worker none, and with `no_new_privs` set in the next step
   `execve` cannot give any back.
4. **Landlock:** `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `landlock_restrict_self`
   are applied across all OS threads via `syscall.AllThreadsSyscall`. Every
   existing path is canonicalized with `filepath.EvalSymlinks` before its
   `path_beneath` rule is added. On a kernel below the minimum ABI,
   `Probe().Available` is `false`, `Probe().Detail` names the kernel's ABI, and
   `StartHelper`, `Command`, and the stage fail closed with `ErrUnavailable`.
   The exact rights are under **Landlock rules** below.
   **A rule on an entry of `/proc` is kept alive by a descriptor the worker
   inherits.** A rule is tied to the file it was made for, and the proc
   filesystem makes a file anew each time the kernel has dropped it from its
   cache, as it does when memory is short; the rule then matches nothing. The
   stage therefore leaves open, for each such entry, the descriptor it made
   the rule with, which only names the entry and keeps it in the cache
   (section 9).
5. **Seccomp-BPF:** One filter is installed on all threads with
   `SECCOMP_SET_MODE_FILTER` and `SECCOMP_FILTER_TSYNC`. Its exact contents are
   under **Seccomp filter** below. `execve` stays allowed so the stage can
   start the worker; Landlock limits what can be executed. `ftruncate` is not
   denied because it needs a descriptor already open for writing, which
   Landlock only permits under `Policy.WritePaths`.
6. **Irreversible post-`restrict()` failure handling:** Once `landlock_restrict_self`
   succeeds, `RunStagePolicy` never returns to an in-process caller; if
   `seccomp-bpf` or `execve` fails, it writes to `stderr` and calls `os.Exit(1)`.

### Landlock rules

<!-- BEGIN GENERATED:landlock (edit the code, then run `task security-doc`) -->
- **Minimum Landlock ABI:** 3 (Linux 6.2). Older kernels are reported as unavailable.
- **Highest Landlock ABI requested:** 10. If a newer kernel rejects the request, the stage retries at ABI 6.

| Granted on | Rights |
| --- | --- |
| `Policy.ReadPaths` | `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR` |
| `Policy.WritePaths` | `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR`, `LANDLOCK_ACCESS_FS_REMOVE_DIR`, `LANDLOCK_ACCESS_FS_REMOVE_FILE`, `LANDLOCK_ACCESS_FS_MAKE_DIR`, `LANDLOCK_ACCESS_FS_MAKE_REG`, `LANDLOCK_ACCESS_FS_MAKE_SYM`, `LANDLOCK_ACCESS_FS_REFER`, `LANDLOCK_ACCESS_FS_TRUNCATE` |
| `Policy.ExecPaths` and the worker binary | `LANDLOCK_ACCESS_FS_EXECUTE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR` |
| `/dev/null` | `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_TRUNCATE` |
| the `Policy.ProxySocket` socket file | `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` |
| with `Policy.GPU`, the NVIDIA device nodes present: `/dev/nvidiactl`, `/dev/nvidia-uvm`, `/dev/nvidia[0-9]*` | `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_IOCTL_DEV` |
| with `Policy.GPU`: `/proc/driver/nvidia`, `/proc/self`, `/proc/devices`, `/proc/cpuinfo`, `/proc/sys/vm/mmap_min_addr`, `/sys/devices/system/cpu`, `/sys/devices/system/memory`, `/sys/devices/system/node`, `/sys/bus/pci/devices`, `/sys/kernel/mm/transparent_hugepage` | `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR` |
| with `Policy.GPU`, of the worker's own process: `/proc/self/task`, `/proc/self/oom_score_adj` | `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR`, `LANDLOCK_ACCESS_FS_TRUNCATE` |

`Policy.ProxySocket` needs Landlock ABI 9 (Linux 7.1), the first that mediates connecting to a pathname Unix socket. On an older kernel a policy that sets it is refused.

A path that is a file rather than a directory receives only the rights above that are also in: `LANDLOCK_ACCESS_FS_EXECUTE`, `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_TRUNCATE`, `LANDLOCK_ACCESS_FS_IOCTL_DEV`. The proxy socket's right is the exception: it is given to the socket file itself.

Every filesystem right the kernel's ABI supports is handled, so anything not granted above is denied:

| From ABI | Rights handled |
| --- | --- |
| 1 | `LANDLOCK_ACCESS_FS_EXECUTE`, `LANDLOCK_ACCESS_FS_WRITE_FILE`, `LANDLOCK_ACCESS_FS_READ_FILE`, `LANDLOCK_ACCESS_FS_READ_DIR`, `LANDLOCK_ACCESS_FS_REMOVE_DIR`, `LANDLOCK_ACCESS_FS_REMOVE_FILE`, `LANDLOCK_ACCESS_FS_MAKE_CHAR`, `LANDLOCK_ACCESS_FS_MAKE_DIR`, `LANDLOCK_ACCESS_FS_MAKE_REG`, `LANDLOCK_ACCESS_FS_MAKE_SOCK`, `LANDLOCK_ACCESS_FS_MAKE_FIFO`, `LANDLOCK_ACCESS_FS_MAKE_BLOCK`, `LANDLOCK_ACCESS_FS_MAKE_SYM` |
| 2 | `LANDLOCK_ACCESS_FS_REFER` |
| 3 | `LANDLOCK_ACCESS_FS_TRUNCATE` |
| 5 | `LANDLOCK_ACCESS_FS_IOCTL_DEV` |
| 9 | `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` |

Network and IPC rights are handled with no allow rules, so they are denied outright:

| From ABI | Denied |
| --- | --- |
| 4 | `LANDLOCK_ACCESS_NET_BIND_TCP`, `LANDLOCK_ACCESS_NET_CONNECT_TCP` |
| 6 | `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, `LANDLOCK_SCOPE_SIGNAL` |
| 10 | `LANDLOCK_ACCESS_NET_BIND_UDP`, `LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP` |
<!-- END GENERATED:landlock -->

### Seccomp filter

<!-- BEGIN GENERATED:seccomp (edit the code, then run `task security-doc`) -->
- **Architectures:** `amd64` (`AUDIT_ARCH` `0xc000003e`), `arm64` (`AUDIT_ARCH` `0xc00000b7`). A syscall from any other architecture, or with a number at or above `0x40000000` (the x32 ABI), kills the process.
- **Syscalls newer than this filter:** every number above `471`, the newest it was reviewed against, returns `ENOSYS`, as on a kernel that does not have the call. The filter allows what it does not list, so a call that a newer kernel adds is refused until it has been looked at.
- **`clone3`** returns `ENOSYS`, so `glibc` falls back to `clone`, whose flags can be inspected.
- **`clone`** returns `EPERM` if any namespace flag in `0x7e020080` (`CLONE_NEW*`) or `CLONE_PARENT` (`0x8000`) is set; ordinary thread and process creation is allowed. A process made with `CLONE_PARENT` would be a child of the host, which never reaps it.
- **`open`** and **`openat`** return `EPERM` if `O_TRUNC` (`0x200`) is set, and **`creat`**, which always truncates, returns `EPERM`, unless the policy sets `Policy.AllowTruncate` or `Policy.GPU` (the NVIDIA library opens files of its own process that way). Then they and `truncate` are not filtered, and Landlock's truncate right decides per file.
- **`ioctl`** returns `EPERM` for these request codes: `FS_IOC_SETFLAGS` (`0x40086602`), `FS_IOC32_SETFLAGS` (`0x40046602`), `FS_IOC_FSSETXATTR` (`0x401c5820`), `TIOCSTI` (`0x5412`).
- **`prlimit64`** returns `EPERM` unless its first argument is `0`, which names the calling process. A process may read and change its own resource limits and nobody else's; the kernel would let it change those of any process of the same user, and a CPU limit of one second kills a process. A process ID is refused even when it is the caller's own: a number in the filter would outlive the process it named.
- **`fcntl`** with `F_SETOWN` (`8`) or `F_SETOWN_EX` (`15`), and **`ioctl`** with `FIOSETOWN` (`0x8901`), `SIOCSPGRP` (`0x8902`), return `EPERM` where the kernel has no Landlock signal scope (below ABI 6, Linux 6.12). They choose the process that a descriptor's signals go to, and without the scope that could be any process of the same user, with any signal. From ABI 6 the scope keeps those signals inside the sandbox and they are not filtered.
- **`tgkill`** and **`tkill`** return `EPERM` unless their first argument is the worker's own PID, and **`kill`** is denied outright (below), unless the policy sets `Policy.AllowSignals`. Then none of the three is filtered and Landlock's signal scope decides: a signal reaches only a process in the worker's own sandbox. That needs Landlock ABI 6 (Linux 6.12); on an older kernel a policy that sets it is refused.
- **`socket`** is denied outright (below) unless the policy sets `Policy.ProxySocket`. Then it is allowed only for domain `AF_UNIX` (`1`) with type `SOCK_STREAM` (`1`), alone or with `SOCK_NONBLOCK` (`0x800`) and `SOCK_CLOEXEC` (`0x80000`); any other domain, type or flag returns `EPERM`.
- **`socket`** with `Policy.GPU`: also allowed for `AF_UNIX` with type `SOCK_SEQPACKET` (`5`) and the same two flags. The NVIDIA library creates one such socket while starting and fails if it cannot.
- **`socketpair`** is allowed only for `AF_UNIX` with type `SOCK_STREAM` or `SOCK_SEQPACKET` and the same two flags, under every policy. Anything else returns `EPERM`, datagram pairs included: either end of one could address any datagram socket on the machine by path.
- **`bind`** and **`listen`** return `EPERM` under every policy except one that sets `Policy.GPU`, so a worker cannot give a socket a name or start listening on one. The NVIDIA library names a socket of its own and listens on it while starting, and fails if it cannot.
- **`connect`** with `Policy.GPU` and no `Policy.ProxySocket`: returns `EPERM`, so the socket that policy allows cannot be connected to anything, on any kernel.
- **Filesystem metadata mutation** (the group below) is denied outright unless the policy sets `Policy.AllowMetadata`. Then these are not filtered: `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `chown`, `lchown`, `fchown`, `fchownat`, `utime`, `utimes`, `futimesat`, `utimensat`, `setxattr`, `lsetxattr`, `fsetxattr`, `setxattrat`, `removexattr`, `lremovexattr`, `fremovexattr`, `removexattrat`. The stage has first made every mount read-only but the writable paths (section 8), so the kernel refuses them everywhere else. `truncate` is not among them; `openat2` is released as well if the policy also sets `Policy.AllowTruncate`.
- With `Policy.AllowMetadata`, `chmod`, `fchmod`, `fchmodat`, `fchmodat2` still return `EPERM` for a mode with a set-ID bit (`06000`, `S_ISUID` and `S_ISGID`).
- **Denied with `EPERM`:**
  - **Network and IPC:** `socket`, `openat2`.
  - **Cross-process signals and FD/memory inspection:** `kill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal`, `pidfd_open`, `pidfd_getfd`, `process_vm_readv`, `process_vm_writev`, `process_madvise`, `ptrace`, `kcmp`.
  - **Namespaces, mounts, and root changes:** `unshare`, `setns`, `mount`, `umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `open_tree_attr`.
  - **System V IPC, shared by every process of the same user:** `shmget`, `shmat`, `shmctl`, `shmdt`, `semget`, `semop`, `semtimedop`, `semctl`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`.
  - **POSIX message queues, shared by every process of the same user:** `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr`.
  - **Kernel attack surface and keyrings:** `init_module`, `finit_module`, `bpf`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `userfaultfd`, `perf_event_open`, `kexec_load`, `kexec_file_load`, `keyctl`, `add_key`, `request_key`.
  - **Filesystem metadata mutation:** `truncate`, `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `chown`, `lchown`, `fchown`, `fchownat`, `utime`, `utimes`, `futimesat`, `utimensat`, `setxattr`, `lsetxattr`, `fsetxattr`, `setxattrat`, `removexattr`, `lremovexattr`, `fremovexattr`, `removexattrat`, `file_setattr`.
- **Not present on `arm64`** (the kernel has no such syscall there): `chmod`, `chown`, `lchown`, `utime`, `utimes`, `futimesat`.
<!-- END GENERATED:seccomp -->

---

## 4. macOS Confinement Perimeter (`sandbox-exec`, `Deprecated: true`)

On macOS, `ntconfine` generates a Seatbelt (`(version 1)`) profile via
`HelperPolicy(pol)` and executes `/usr/bin/sandbox-exec -f <profilePath>`:

1. **No policy paths in `argv`:** Both `StartHelper`/`Command` and
   `RunStagePolicy` write the SBPL profile to a `0600` file in a directory kept
   for profiles under `os.TempDir()`, one per user that only that user can
   enter, and pass `-f <profilePath>` (never `-p <sbpl>`),
   so allowed paths are not exposed in `ps` / `sysctl kern.procargs2`.
   **No worker can write a profile.** A policy may well make the temporary
   directory writable, and a worker that could write there would replace the
   profile the next worker starts under with one that allows everything. Every
   profile therefore denies writing to the profile directories, whatever
   `WritePaths` says (the last file rule in the example profile below), and a
   cached profile is used again only if it still holds exactly what was asked
   for. Against the real sandbox, with the whole temporary directory writable,
   a worker fails to change, replace, remove or add a profile or to move the
   directory aside, and the next worker is still confined
   (`TestDarwinWorkerCannotChangeACachedProfile`,
   `TestDarwinWorkerCannotChangeAStartHelperProfile`,
   `TestDarwinWorkerCannotChangeAStageProfile`, macOS 27.2, 2026-11-18).
2. **`dyld-support.sb`, never `system.sb`:** Importing Apple's `system.sb` grants
   high-specificity `allow` rules for `com.apple.cfprefsd.*`, POSIX shared
   memory, `/private/var/run/syslog`, `/usr/share`, `/Library/Preferences`,
   `/private/var/db/timezone`, `/dev/zero`, and `/dev/dtracehelper` that override
   blanket `deny` rules in Seatbelt. `HelperPolicy` imports only `dyld-support.sb`
   and grants `file-map-executable` alongside `file-read*` on `ReadPaths` and
   `ExecPaths`.
3. **Closed metadata (`stat`) on `/Users` and `/private/etc`:** `HelperPolicy`
   does **not** emit a global `(allow file-read-metadata)`. Instead, it grants
   `file-read-metadata` only on exact `literal` ancestor directories of the
   policy's allowed paths (plus `/tmp`, `/var`, and `/private`; `/` itself is
   readable through `dyld-support.sb`). Both `open(2)` and `stat(2)` on `/etc/passwd`,
   `$HOME`, and `~/.ssh` fail with `EPERM`.
4. **Denied capabilities:** Network, Mach lookup and registration, POSIX shared
   memory, writes under `/cores` (core dumps), the controlling terminal
   `/dev/tty`, the table of every process on the machine, and information about
   any process but the worker itself, apart from the two sysctls item 5
   describes, which the sandbox does not mediate. The terminal and network denies are
   emitted after the path allows. The exact rules are in the example profile
   below. Reading sysctls in general stays allowed, as in Apple's own
   `system.sb`: the C library and the Go runtime cannot start without them.
5. **Known OS caveats (`Probe().Deprecated == true`):**
   - Apple marks `/usr/bin/sandbox-exec` as deprecated.
   - The Darwin kernel does not enforce `setrlimit(RLIMIT_AS)`. Hosts on macOS
     must enforce per-request deadlines and payload size bounds in their
     application protocol.
   - **The kernel gives a worker the command line of every process of its
     user, and the environment of most**, through the `kern.procargs2`
     sysctl. It also looks up any process by its ID for the worker
     (`kern.proc.pid`). The sandbox does not consult the profile for either.
     Denying them by name or by prefix fails, and so does denying sysctls by
     default, though the same rules refuse other sysctls (macOS 27.2,
     2026-11-21).

     **The host's environment is withheld.** The kernel leaves out the
     environment of a process marked restricted, while System Integrity
     Protection is on. Apple's own programs carry the mark. Every process that
     links `ntconfine` marks itself as it starts: a Go host (through either
     package), the stage, and a Go worker. A Rust host marks itself when it
     first starts a stage. The mark lasts for the life of the process and is
     not passed on to the programs it runs. It also keeps dtrace from
     attaching to the process. `Support.HostEnvironmentHidden` reports
     whether this process's environment is withheld. It is false where SIP
     is off, because the kernel then shows it anyway. A worker then reads a
     host's command line and nothing after it
     (`TestDarwinWorkerCannotReadTheEnvironmentOfAnNtconfineProcess`).

     **The host's command line is hidden only if the host asks.** The kernel
     reads a process's arguments from the process's own memory each time it
     is asked, without a copy of its own. `HideCommandLine` (in both Go
     packages) gives `os.Args` copies of the arguments, then overwrites the
     originals with zero bytes. `ps` and every other process then see the
     program name and nothing after it. It is not done automatically,
     because it clears memory that other code may still hold: any string
     taken from the arguments before the call, a flag value parsed earlier
     for one, reads as zero bytes afterwards. A host calls it first thing in
     `main`, before parsing flags. It writes only to strings that lie in
     the memory the kernel reads the command line from. It returns false,
     and changes nothing, when any argument lies elsewhere
     (`TestWorkerCannotReadAHiddenCommandLine`,
     `TestHideArgsWritesOnlyTheArgumentArea`). The Rust client has no
     equivalent, because Rust's standard library reads its arguments from
     that memory each time it is asked for them.

     **Still readable:**
     - The host's command line, unless it calls `HideCommandLine`. Even
       then the arguments show from the moment the process starts until the
       call, and the program name, the executable's path and the
       arguments' total length and number stay visible. Credentials are
       best kept off the command line altogether.
     - The environment of every program of the user that is neither Apple's
       nor linked with `ntconfine`. Terminal emulators, editors and language
       runtimes are such programs, and they hold whatever a shell exported to
       them. A worker finds them by trying process IDs.
     - The environment of a Rust host until it first starts a stage.

     Credentials a host passes to such a program in its environment are
     readable by every worker of the user. This matters most with
     `Policy.ProxySocket`, whose design keeps the credentials in the host
     (section 5).

### Example profile

This is the exact profile `HelperPolicy` emits for a policy with one read path
(`/opt/ntconfine-example/input`), one write path (`/opt/ntconfine-example/output`),
and one executable (`/opt/ntconfine-example/worker`). A path that exists and is
a directory is emitted as `(subpath ...)` where this example shows `(literal ...)`.

<!-- BEGIN GENERATED:macos-profile (edit the code, then run `task security-doc`) -->
```scheme
(version 1)
(deny default)
(import "dyld-support.sb")
(allow syscall*)
(allow system-mac-syscall)
(allow mach-bootstrap)
(deny mach-lookup)
(deny mach-register)
(deny ipc-posix-shm*)
(deny file-write* (subpath "/cores"))
(deny file-read* file-test-existence (subpath "/private/etc") (subpath "/etc") (subpath "/Users") (subpath "/private/var/root"))
(allow process-exec (literal "/opt/ntconfine-example/worker"))
(allow signal (target self))
(allow sysctl-read)
(deny sysctl-read (sysctl-name-prefix "kern.proc."))
(deny process-info*)
(allow process-info* (target self))
(allow file-read* file-test-existence file-map-executable (literal "/opt/ntconfine-example/worker") (literal "/opt/ntconfine-example/input"))
(allow file-read* file-write* file-test-existence (literal "/opt/ntconfine-example/output"))
(allow file-read-metadata file-test-existence (literal "/tmp") (literal "/var") (literal "/private") (literal "/opt/ntconfine-example") (literal "/opt") (literal "/"))
(allow file-read* file-write* file-test-existence (literal "/dev/null"))
(allow file-read* file-test-existence (literal "/dev/urandom") (literal "/dev/random"))
(deny file-read* file-write* (literal "/dev/tty"))
(deny file-write* (regex #"/ntconfine-sbpl-[^/]+(/|$)"))
(deny network*)
```

With `Policy.ProxySocket` set to `/opt/ntconfine-example/proxy.sock`, exactly this is added after the last line:

```scheme
(allow network-outbound (remote unix-socket (path-literal "/opt/ntconfine-example/proxy.sock")))
```

With `Policy.GPU` set, exactly this is added after the last line:

```scheme
(allow iokit-open (iokit-user-client-class "AGXDeviceUserClient"))
(allow mach-lookup (global-name "com.apple.MTLCompilerService"))
```

With `Policy.Camera` set, the profile adds these rules. The OS checks camera authorization separately.

```scheme
(allow device-camera)
(allow iokit-open-user-client (iokit-user-client-class "RootDomainUserClient"))
(allow iokit-open-user-client (iokit-user-client-class "IOSurfaceRootUserClient"))
(allow mach-lookup (global-name "com.apple.tccd"))
(allow mach-lookup (global-name "com.apple.tccd.system"))
(allow mach-lookup (global-name "com.apple.applecamerad"))
(allow mach-lookup (global-name "com.apple.appleh13camerad"))
(allow mach-lookup (global-name "com.apple.cmio.registerassistantservice"))
(allow mach-lookup (global-name "com.apple.cmio.registerassistantservice.system-extensions"))
```

With `Policy.Speaker` set, exactly this is added after the last line. It lets the worker play sound. Recording needs a permission that none of these rules gives.

```scheme
(allow mach-lookup (global-name "com.apple.audio.audiohald"))
(allow mach-lookup (global-name "com.apple.audio.AudioComponentRegistrar"))
(allow file-read* file-test-existence file-map-executable (subpath "/System/Library/Components/CoreAudio.component"))
```
<!-- END GENERATED:macos-profile -->

---

## 5. Proxy Socket: the One Opt-In Network Exception

By default a worker has no network of any kind. `Policy.ProxySocket` is the single,
opt-in exception: it names one Unix domain stream socket that **the host process owns and
listens on**, and the worker may connect to that socket and to nothing else.

What this is for: a worker that must reach a service (a model API, a package index) without
being given the network. The host serves the socket and decides what passes through it.
An allowlist, rate limits, and credentials all live in the host; the worker never holds a
key and cannot name a destination the host does not forward.

### What stays denied with a proxy socket set

- Every other Unix socket, by path or by abstract name.
- Creating any socket that is not a Unix stream socket: no TCP, UDP, raw, netlink, packet
  or vsock socket exists for the worker to use.
- Listening, and giving a socket a name of its own, whether a socket file or (Linux) an
  abstract name. **One exception, on Linux: a policy that also grants the GPU.** The
  NVIDIA library has to name a socket and listen, the filter cannot see which kind of
  socket is being named, and so a worker with both can name a stream socket and listen on
  it. Section 6 says what that exposes and how to avoid it.
- Creating a datagram socket by any route, a connected pair included.
- `io_uring`, namespaces and everything else in sections 3 and 4, unchanged.

### How it is enforced

The exact rules are in the generated regions of sections 2, 3 and 4, rendered from the code.

| | Rule | Verified by |
| --- | --- | --- |
| **macOS** | One `network-outbound` rule naming the socket, placed after the blanket network deny (section 4). The directory's symlinks are resolved; the profile names the real path. | `TestProxySocketIsTheOnlyWayOut`, `TestDarwinProxySocketIsTheOnlyWayOut`: a confined process reaches its proxy socket and fails to reach a second Unix socket, loopback TCP, UDP, or to listen. |
| **Linux** | Seccomp replaces its flat denial of new sockets with a block that allows only Unix stream sockets, and refuses naming a socket and listening (the generated region of section 3). Landlock grants the right to resolve a Unix socket on that one file (section 3). The abstract-socket scope stays on. | `TestProxySocketIsTheOnlyWayOut` on real kernels: Linux 7.1.0 (Landlock ABI 9) and 7.3.4 (ABI 10), aarch64, Ubuntu mainline builds in a KVM guest, as an unprivileged user (2026-11-15). The worker reaches its proxy socket and fails to reach a second Unix socket, the host's abstract socket, TCP, UDP, any other socket family, or to bind or listen. On Linux 7.0 (ABI 8) the same test confirms the policy is refused. The seccomp block is also checked in the BPF simulator for both architectures. **Not run on x86-64**, and not through `task test-sandbox-linux` itself, which needs a Docker host with such a kernel. |

### Requirements and refusals

- **Linux needs a recent Landlock ABI** (the minimum is stated in section 3). Below it,
  nothing in Landlock or seccomp can tell one Unix socket path from another: allowing Unix
  sockets would expose D-Bus, a Docker socket, and every other socket the user can reach.
  `Support.ProxySocket` reports whether the rule can be enforced.
- **Where a sandbox exists but cannot enforce it the worker does not start**, with
  `ErrUnavailable`. This holds even with `AllowUnsandboxed`: a sandbox that exists but
  cannot pin the socket is not a reason to run with a wider rule, or with none. (Where
  there is no sandbox at all, `AllowUnsandboxed` means what it always means: the worker
  runs unconfined, with the whole network.)
- The path must be clean, absolute, short enough for a socket address (see *Enforced limits*
  in section 2), and **outside every `WritePaths` entry**, or the worker could replace the
  socket with its own.
- The socket must exist when the worker starts. On Linux a missing socket is an error at
  stage time, not a silently skipped rule.
- On Linux the rule belongs to the socket file that exists at that moment. If the host
  removes the socket and creates it again, a running worker can no longer reach it: the
  failure is closed, and the worker has to be restarted.
- `Policy.Validate` compares the socket with `WritePaths` as written, without resolving
  symbolic links. On macOS the rule names a path, so starting a worker compares the two
  again as the profile resolves them (`/tmp` is `/private/tmp`, and case-insensitive APFS
  volumes are compared case-insensitively) and refuses a policy whose socket lies in a
  writable path
  (`TestDarwinProxySocketInsideAWritablePathBySymlinkIsRefused`). The reason, tried
  against the real sandbox on macOS 27.2 (2026-11-18): a worker that can write the
  socket's directory can rename another Unix socket onto the name, and its connection then
  reaches that socket. On Linux a worker that
  could replace the socket file would only lose its own access, for the reason above.
- A stage that does not know the field refuses the spec (section 9). One from v0.2 or
  earlier ignores it instead, and the worker gets no network: the failure is closed.

### What it does not do

- **It does not filter what the worker sends.** Everything about where traffic goes is the
  host proxy's job. A proxy that forwards anything gives the worker the whole network.
- **A Unix socket can carry file descriptors** (`SCM_RIGHTS`). The host end must never send
  one and should ignore any it receives.
- **It does not help a program that insists on opening its own TCP connection**, such as one
  that only understands an `HTTPS_PROXY` URL on loopback. Pinning a loopback TCP port is
  possible on macOS but not on Linux, where Landlock's TCP rules name a port and not an
  address, so the worker could reach that port on any host. Doing it properly on Linux needs
  a network namespace with a relay inside it. That is not implemented.
- The alternative that needs no rule at all remains available and is tighter still: pass an
  already-connected socket in `HelperConfig.ExtraFiles`. A worker can read and write an
  inherited descriptor with new sockets fully denied. Use that for workers you write yourself.

---

## 6. GPU: an Opt-In for Workers That Run Models

By default a worker cannot use the GPU. `Policy.GPU` grants it, for a worker that runs a
model with a GPU runtime such as Metal or CUDA. It is implemented for Apple silicon and
for the NVIDIA driver on Linux.

### What is granted, and how it was found

The rules are in the generated profile of section 4. On Apple silicon there are two:

| Rule | Why | Needed when |
| --- | --- | --- |
| Open the GPU device's IOKit user client | Without it Metal reports no device at all | Always |
| Look up the system's shader compiler service | Without it, compiling shader source fails; a device, buffers and precompiled shaders still work | The worker compiles shaders at run time |

They were found by starting from the closed profile, adding broad allowances until a Metal
compute pass ran, then removing everything that could be removed without breaking it. Each
of the two was confirmed necessary by taking it away. `TestDarwinGPU` runs a real compute
pass in the sandbox with a shader compiled from source, and checks that with the GPU granted
a worker still cannot look up other system services, read `/etc`, or open a TCP connection.

A third requirement is not a sandbox rule: **the worker must start in a directory it may
read.** A process that touches Metal reads its working directory at start-up and is killed
without a message if it cannot. Set `HelperConfig.Dir`; a GPU policy without it is refused
with an error that says so. The refusal applies on Linux too, where it has not been shown
to be needed, so that one policy behaves the same on both.

### Linux with the NVIDIA driver

Found by tracing a CUDA runtime loading and running a model, then running the same thing
confined and removing each refusal that stopped it. The exact paths, rights and syscall
rules are in the generated regions of section 3; this table gives the reasons. With
`Policy.GPU` the worker gets:

| Grant | Why |
| --- | --- |
| Open the driver's device nodes read-write, with their device ioctls | These are the driver. Everything the GPU does is an ioctl on them. The display node and the driver's other nodes are not granted |
| Read some of `/proc` and `/sys` | The driver's library reads them to find the device and lay out memory: the driver's parameters, the worker's own process entry, and the machine's CPU, memory, NUMA and PCI layout |
| Write two entries of the worker's own process in `/proc` | The library names its threads and sets its own out-of-memory score, and fails if it cannot. The thread entry is a directory, so this covers every per-thread file of the worker's own process, its own memory included. A process can do all of that to itself by other means |
| Truncation left to Landlock, exactly as `Policy.AllowTruncate` does, for every path the worker may write | The library opens those `/proc` files with `O_TRUNC` |
| One kind of socket, a Unix sequenced-packet socket, which the worker can name and listen on but not connect (the exact rule is in section 3) | The library creates one while starting, to look for NVIDIA's optional process-sharing daemon, and a second that it binds to an abstract name of its own and listens on. Creating, binding and listening were each refused in turn and each refusal made start-up fail. Refusing the connection attempt does not: the daemon need not exist, and the library carries on |

The caller still lists what is specific to the installation in `ReadPaths`: the CUDA
library directory, `/etc/ld.so.cache`, `/usr/share/nvidia`, the runtime's own library and
the model.

**The socket grant is the one to weigh.** Every other socket domain and type stays refused
by seccomp.

- **Out: nothing, on any kernel.** A sequenced-packet socket carries nothing until it is
  connected, and with the GPU granted and no proxy socket the worker's attempts to connect
  are refused outright. This does not depend on Landlock, so it holds on kernels too old to
  refuse a connection to a socket path. With a proxy socket as well, connecting is allowed
  and Landlock pins it to that one socket, which needs the kernel a proxy socket needs.
  A datagram pair, whose ends could address a socket by path without connecting, cannot be
  created under any policy.
- **In: a process outside the sandbox can connect to a socket the worker listens on.** The
  library must be able to bind an abstract name and listen, so the worker can too, under any
  name it likes. Nothing reaches such a socket unless a process outside chooses to connect
  to it, and workers in other sandboxes cannot (Landlock's abstract-socket scope, where the
  kernel has it). Two things follow. A worker could take an abstract name that some other
  program on the machine expects to find a service at. And whatever connects can exchange
  data, and file descriptors, with the worker. This is not closed; the filter cannot see
  which name is bound.
- **With a proxy socket as well, the name can be a stream one.** The filter cannot see
  which kind of socket is bound either. With the GPU alone the worker can create only a
  sequenced-packet socket, a kind almost nothing else uses. With a proxy socket too it can
  create stream sockets, and so take an abstract *stream* name, the kind ordinary programs
  connect to, and listen on it. Its way out is still the one proxy socket. A host that
  needs the GPU and a way out and cannot accept this can leave `ProxySocket` unset and
  hand the worker an already connected socket in `HelperConfig.ExtraFiles`: the worker
  then cannot create a stream socket at all. This is not closed either.

Verified on Linux 7.0 (aarch64, NVIDIA GB10, Landlock ABI 8) by ntbrainbox's
`TestLiveConfinedDS4`: an 87 GB model loaded and ran a turn with tool calls inside the
sandbox, in about the time it takes outside it (25 s to load, 39 s for the turn), with the
connection refusal in place. On the same machine `TestLinuxGPUSocketCannotConnect` shows a
worker with the GPU granted failing to connect to a socket the host listens on. The seccomp
part is also checked in a simulator for both architectures
(`TestGPUFilterAllowsOnlyUnixSeqpacketSockets`, `TestGPUFilterRefusesConnect`). Non-fatal refusals
seen in the trace and left refused: a NUMA node file under one PCI device, `/etc/localtime`,
and removing and recreating nodes under `/dev/char`.

### What it exposes

- **The GPU driver.** It is a large body of kernel code, and a worker with the GPU calls
  into it directly. A subverted worker gains that as an attack surface. This is the same
  exposure every application with a window has, and browsers confine it to one dedicated
  process for this reason. Grant it to a worker that runs a model; do not grant it to a
  worker that only parses files.
- **The shader compiler service** (macOS). The worker hands it shader source to compile. The service
  runs as its own process under its own sandbox, outside this one.
- **The machine's GPU time and memory.** Nothing here limits how much a worker uses, and on
  macOS there is no address-space limit either (section 1). A worker can make the machine
  slow for everything else.
- **On Linux, a listening socket** that a process outside the sandbox can connect to. See
  "The socket grant is the one to weigh" above.
- **Not exposed:** the window server and the display, any other IOKit device, any other
  system service, and the network.

### Limits and what is not done

- **Apple silicon hardware only.** The device class named in the rule is Apple's own GPU. An
  Intel Mac has different ones, and so has a virtual machine on Apple silicon, whose GPU is
  a paravirtual one; the rules for those have not been worked out, and neither machine was
  run. On either, `Probe` reports no GPU and a policy that sets `GPU` is refused, by the
  client and by the stage (`TestDarwinGPUIsReportedOnlyWhereTheRulesNameADevice`,
  `TestDarwinWithoutItsGPUAPolicyThatAsksForItIsRefused`).
- **On Linux, the NVIDIA driver only.** A policy that sets `GPU` on a machine without its
  device nodes is refused. Other drivers (the DRM render nodes that Vulkan and OpenCL use on
  AMD and Intel hardware) have not been worked out. x86-64 with NVIDIA has not been run; it
  is expected to be the same.
- **On Linux, tested with one CUDA runtime and one driver version.** Another may read or
  write something else.
- **The shader cache is not writable**, so a worker compiles its shaders again each time it
  starts. This is once per process, not once per use: after a process has compiled a shader
  and built its pipeline, running it again costs nothing extra. What is lost is the on-disk
  cache that would let a new process skip the compile. Metal prints a warning about the
  cache directory and continues.
  - This is inferred from that warning. A second launch has not been timed, and how long a
    real runtime's shaders take to compile has not been measured. It is expected to be small
    next to loading a model.
  - If it matters, the fix to try is a writable cache directory of the worker's own, not
    the user's real one. Whether Metal can be pointed at one inside the sandbox is untested.
- **On macOS, verified with a small compute pass, not with a model runtime.** A real engine
  may ask for more: very large allocations, more threads, other frameworks. That has not
  been run.
- `Support.GPU` reports whether the grant is available. Where a sandbox exists but cannot
  grant it, the worker does not start, whatever `AllowUnsandboxed` says. (Where there is no
  sandbox at all, `AllowUnsandboxed` means what it always means.)

---

## 7. Signals Within the Sandbox: an Opt-In for Workers That Run Programs

By default a Linux worker can signal one process: its own first one. That suits a worker
that is a single process. A worker that runs other programs is broken by it, in ways found
by running ordinary tools in the box on Linux 7.0: a shell cannot stop a job, `timeout`
cannot fire, a Python program cannot terminate a subprocess, and `rsync` hung. A process the
worker starts cannot even signal itself, which is how `abort()` and thread-directed signals
in language runtimes work.

`Policy.AllowSignals` lets a worker signal the processes in its own sandbox, and no others.
The filter stops refusing the calls named in section 3, and Landlock's signal scope, which
is always on where the kernel has it, decides who can be reached.

### What a worker can and cannot signal with it

Measured from inside a Landlock domain with the signal scope, with the same results on
Linux 7.0, 7.1.0 and 7.3.4 (aarch64, 2026-11-15):

| Target | Result |
| --- | --- |
| Itself, another of its threads, its process group | Allowed |
| A process it started, and a process that one started | Allowed |
| A process it started that has since confined itself further | Allowed |
| The host process that started it | Refused |
| Any other process of the same user outside the sandbox, by process ID, thread ID or a pidfd | Refused |
| A worker in another sandbox, the same policy included | Refused |
| Every process at once (`kill -1`) | Reaches only the sandbox; processes outside were sent a real `SIGTERM` this way in a test and survived |
| An outside process through asynchronous I/O ownership (the calls are in the generated region of section 3) | Not delivered |

`TestAllowSignalsStaysInsideTheSandbox` checks the first, second and the refusals through
the whole stage on a real kernel; `TestSignalsFilterChangesOnlyKillTgkillTkill` checks in
the simulator that nothing else about the filter changes.

### What it exposes

- **Every process in the sandbox to every other.** A subverted program in the box can stop
  or kill the worker's other processes. They are all one trust domain already.
- **Which process IDs exist on the machine.** A signal to a process outside is refused with
  one error and a signal to a process ID that does not exist with another. The worker
  learns nothing else about them.
- The other ways to send a signal stay refused; they are in the generated region of
  section 3.

### Requirements and what is not verified

- **Linux needs the Landlock ABI stated in section 3.** Below it nothing keeps a signal
  inside the sandbox, so a policy that sets `AllowSignals` is refused: the worker does not
  start, whatever `AllowUnsandboxed` says. `Support.Signals` reports it. **The refusal has
  not been run on such a kernel**; none older than 6.12 was available. The check is on the
  rights the stage actually obtained, so a fallback to an older ABI is refused too.
- **On macOS it changes nothing.** The profile lets a worker signal itself only, and does
  not let it start another process, so there is nothing more to allow.
- Not run on x86-64.

---

## 8. File Metadata: an Opt-In for Workers That Build and Edit

By default a Linux worker cannot change a file's mode, timestamps, owner or extended
attributes at all, even on a file it may write. Landlock does not mediate those calls
(confirmed from inside a Landlock domain on Linux 7.0, 7.1.0 and 7.3.4: `chmod`, `utimensat`,
`chown` and `setxattr` on a file outside every writable path all succeeded), so the filter
refuses them everywhere. Running ordinary tools in the box showed the cost: `touch`,
`chmod`, `cp -p`, `install`, `tar`, `make`, a compiler's linker, Python's file copying and
`git init` all fail. The forms of these calls that newer kernels have added are refused
with the rest (the list is in the generated region of section 3; the filter allows what it
does not list, so each new one has to be added). `TestWithoutAllowMetadataLinuxRefusesIt`
tries them on a real kernel: on Linux 7.0.14, before they were listed, a worker under the
default policy set and removed an extended attribute and set a file attribute on a file
outside every writable path.

`Policy.AllowMetadata` lets a worker make those changes to what it may write and to
nothing else.

### How it is enforced

The stage runs the worker in a mount namespace of its own, in which **every mount is
read-only except a bind mount of each `WritePaths` entry**. The kernel's own read-only
check then refuses a change of mode, times, owner or attributes anywhere else, by path and
by any descriptor the worker opens, and refuses writes there too, as a second barrier
beside Landlock. Only then does the filter stop refusing the calls; which ones is in the
generated region of section 3.

**A descriptor the host opened is not covered by those mounts.** It points at the host's
own mount, which is not read-only, so through it a worker could change the metadata of the
file it names, and from a directory descriptor that of any file the user owns. The stage
therefore examines every descriptor the worker inherits and does not start the worker if
one is a directory (even on a read-only mount, because relative lookup from it walks the
host's mount table and can cross onto a writable mount) or a named file or device on a
mount that is not read-only. It opens
`/dev/null` again inside the namespace. An unnamed pipe, a socket and a file with no name
(a memfd) pass. A named pipe does not: it is a file like any other, told apart from an
unnamed one by the filesystem it is on. Hand such a worker a path to open, not a
descriptor. **The stage cannot see a
descriptor sent to the worker later over a socket**; see *What it exposes* below.

1. The stage starts itself again inside a new user namespace and a new mount namespace,
   and stays behind. A running Go program cannot enter a user namespace, so this takes a
   second process. The host started that outer stage and holds its process ID, so it
   stands in for the worker: it passes on to the worker each signal it is sent, and ends
   as the worker ended, with the same exit status or by the same signal. It holds none of
   the worker's descriptors, its standard streams included, and does nothing else.
2. The inner stage checks that it is in a user namespace made for it, one that maps a
   single user. In anything else, the machine's own namespace included, it touches no mount
   and the worker does not start. The outer stage marks the inner one through its
   environment, which whoever starts a stage controls; the mark is believed only for a
   policy that sets this option, and for any other it changes nothing
   (`TestStageNamespaceMarkAloneChangesNothing`).
3. It makes the mounts private, bind-mounts each writable path onto itself, makes every
   mount read-only, makes those binds writable again, and checks the result. A writable
   path that lies inside another on the same mount gets no bind of its own: the outer
   one's covers it.
4. It examines the descriptors the worker inherits, as above.
5. It gives up, on every thread, the two capabilities it held for that, empties the
   capability bounding set, and checks that none is left.
6. It continues exactly as a stage without this option: limits, Landlock, the filter, then
   the worker.

### What it changes for the worker

- **The worker keeps its own user and group numbers.** Files owned by anyone else appear
  to belong to `nobody`. Access is decided as before; a tool that inspects ownership may
  remark on it.
- **A filesystem mounted inside a writable path stays read-only** unless it is listed in
  `WritePaths` itself.
- **Each `WritePaths` entry is a mount of its own**, so a rename or a hard link from one
  entry to another fails as it does between two filesystems. Within one entry both work.
  A worker that moves files between two directories needs their common parent listed
  (seen on Linux 7.0.14, 2026-11-27; without the option both work). An entry inside
  another is part of that one and an ordinary directory: bound by itself as well, as it
  once was, it could not be renamed or removed, and nothing could be moved across its edge
  (`TestAWritePathInsideAnotherIsAnOrdinaryDirectory`).
- **The host's process is the outer stage, not the worker.** It can be signalled and
  waited for as the worker, with two differences. A stop signal that cannot be caught
  stops the outer stage and leaves the worker running. A signal sent to the whole process
  group, not to the one process, can reach the worker twice: once itself, once passed on
  (from how the signals travel; not run).
- **The set-ID bits stay refused** on the calls that set a mode (section 3). This does not
  cover the mode given when a file is created; see below.
- With `Policy.GPU` the proc filesystem is left as it was, because the NVIDIA library
  writes entries of its own process there. Landlock still limits which.

### Verified, and not

- `TestAllowMetadataStaysInsideWritePaths`, through the whole stage on Linux 7.1.0 and
  7.3.4 (aarch64, KVM guests) and on Ubuntu 24.04 with Linux 7.0 and an AppArmor profile
  installed (2026-11-15): inside the writable path, mode, times and owner change, by path
  and by descriptor; outside it every such change, a write, and a new file are refused; the
  set-ID bits are refused; remounting, unmounting and a new mount namespace are refused;
  the worker runs as its own user with no capability in any set.
- `TestAllowMetadataWithASystemWorker`: a worker that is a root-owned system program
  starts, is confined the same way, and its exit status reaches the host. (Inside the
  namespace root's files appear to belong to `nobody`, so the stage checks who owns the
  worker binary before entering it. It checks the open file and passes it in, and inside
  the namespace an owner it cannot identify is accepted for that file only, not for
  whatever the path names by then:
  `TestOverflowOwnerIsAcceptedOnlyForTheFileTheOuterStageChecked`.)
- `TestAllowMetadataRefusesFilesAndDirectoriesOpenedByTheHost`, on Linux 7.0.14 (aarch64,
  Docker Desktop) as root and as an unprivileged user (2026-11-18, the named pipe
  2026-11-27): a worker handed a file, a directory or a named pipe the host opened does
  not start, and one handed an unnamed pipe does. Before the check existed the same test
  changed the file's mode through the descriptor, and through the directory descriptor
  that of a file reached by a path through `..`; before a named pipe was told apart from
  an unnamed one, it changed the named pipe's mode. Standard input, which is `/dev/null`,
  can no longer have its mode changed by a worker running as root.
- `TestAllowMetadataWorkerLifecycle`: the worker's stderr reaches the host, and closing the
  helper leaves no process behind.
- `TestTheHostsSignalReachesTheWorker`, `TestAWorkersDeathBySignalIsReportedAsThat` and
  `TestAWorkersOutputClosesWhenTheWorkerClosesIt`, each run with and without the option
  and expecting the same, on Linux 7.0.14 (aarch64, Docker Desktop) as root and as an
  unprivileged user (2026-12-01): a worker handles the termination signal its host sends
  and exits cleanly; a worker killed by a signal is reported as killed by it; and a stream
  the worker closes ends for the host at once. Before, with the option, the signal ended
  the outer stage and the worker was killed without running its handler, a death by
  signal arrived as an exit status, and the stream stayed open until the worker exited.
- `TestMetadataFilterChangesOnlyMetadataCalls`, in the simulator for both architectures.
- Forty-four ordinary commands run in the box on Ubuntu 24.04 (file tools, `tar`, `rsync`,
  Python, `gcc`, `make`, `git`, and the ways of signalling a process): 13 succeed under a
  policy with `AllowTruncate` alone, and 43 with `AllowSignals` and `AllowMetadata` as
  well. The one left also fails outside any sandbox.
- With `Policy.GPU` as well: ntbrainbox's live test loaded an 87 GB model and ran a turn in
  the box on the same machine, in the usual time.
- **Not run on x86-64**, and the example profile in `packaging/apparmor` has not been
  installed at its own path: the run above used a profile of the same form naming test
  binaries.

### Where it is unavailable

It needs an unprivileged user namespace with full rights inside it. Where the system
withholds that, the worker does not start, with `ErrUnavailable` and the reason, whatever
`AllowUnsandboxed` says. `MetadataAvailable` runs the stage to find out. It remembers a
yes. A no is asked again each time, because an administrator can put right what stopped
it while the host runs (`TestMetadataAvailableAsksAgainAfterARefusal`), and a stage that
does not answer is given up on (`TestMetadataAvailableGivesUpOnAStageThatDoesNotAnswer`).

- **Ubuntu 23.10 and later** let an unprivileged program create a user namespace but give
  it no rights inside unless an AppArmor profile names the program. Confirmed on Ubuntu
  24.04: the policy is refused at the first mount step. The fix is a profile for the stage
  binary, installed once by an administrator; an example is in
  [`packaging/apparmor/ntconfine-stage`](packaging/apparmor/ntconfine-stage). A package
  would install it. A program that re-executes itself as the stage needs one naming its
  own path.
- **Most containers**, and any host where an administrator has turned unprivileged user
  namespaces off. Not tested.

### What it exposes, and what is left

- **The mount and user namespace code in the kernel**, to the stage, before the worker
  runs. The worker itself cannot reach it: it has no capability, and the filter refuses
  the calls that change mounts and namespaces as before (the generated region of
  section 3).
- **A process outside the sandbox for as long as the worker runs**: the outer stage. It
  runs no code but this library's: it waits, and passes on the signals it is sent. The
  worker cannot signal it (Landlock's scope, or the filter where that is missing) or trace
  it, so it cannot have a signal passed back to itself or to anything else.
- **Every filesystem mounted when the worker started stays in use until it ends.** The
  stage's mount namespace has a copy of each mount. A disk or share that is unmounted
  meanwhile disappears for the host, but its device stays busy: it cannot be ejected, and
  an encrypted volume cannot be closed, until the worker has exited. From the kernel's
  rules for mount namespaces; not run. Not closed.
- **A descriptor sent to the worker while it runs** (over its connection to the host or
  its proxy socket, as `SCM_RIGHTS`) is outside the read-only mounts like any descriptor
  the host opened, and arrives after the stage has looked. A host must not send a worker
  under this policy a descriptor for a file or a directory. Not closed: neither the filter
  nor Landlock can tell where a descriptor came from.
- **A worker can still create a file with a set-ID bit**, with or without this option, by
  giving the mode when it creates the file; the filter does not inspect that. Confirmed
  under Landlock alone on all three kernels. Such a file, in a writable path, would run as
  the worker's user for whoever executes it. Closing this means filtering the mode
  argument of the calls that create files, and is not done.
- **On macOS it changes nothing.** The profile already confines these calls to
  `WritePaths` (`TestAllowMetadataStaysInsideWritePaths` passes there without any new
  rule). It does not filter the set-ID bits: a macOS worker can set them on a file it may
  write.

---

## 9. Descriptor, Environment & Lifecycle Hygiene

- **Atomic `CLOEXEC` creation:** Parent-child sockets and spec pipes use
  `SOCK_CLOEXEC` / `O_CLOEXEC` atomically on Linux and hold `syscall.ForkLock`
  across descriptor creation and `CloseOnExec` on macOS, so processes the Go
  runtime starts concurrently never inherit internal descriptors. The Rust
  client's `SPAWN_LOCK` covers only its own launches: on macOS, where the
  standard library sets close-on-exec on a socket pair after creating it, a
  process the Rust host starts at that moment by other means can inherit the
  host's end of the worker connection.
- **Only the contract's descriptors reach the worker:** the stage marks every
  descriptor above the spec descriptor close-on-exec before anything else, on
  Linux and on macOS, so a descriptor the host or one of its libraries left open
  without close-on-exec does not reach the worker
  (`TestStagePassesOnlyContractDescriptors`). Every descriptor the worker needs
  goes in `ExtraFiles`, below the spec descriptor. On macOS `StartHelper` starts
  `sandbox-exec` without a stage, so there a Go host must itself open
  descriptors close-on-exec, as Go does; a cgo library that does not is not
  covered.
- **One more kind reaches a Linux worker: a descriptor for each entry of `/proc`
  its policy grants**, in `ReadPaths` or `WritePaths` or through `Policy.GPU`,
  the whole of `/proc` excepted. Each only names its entry: nothing can be read
  or written through it, and opening anything by way of it is decided by the
  same Landlock rules. They sit above every descriptor of the contract, and
  never where a worker looks for its connection. Nothing but the worker lives
  as long as the worker, so the worker holds them; **a worker that closes every
  descriptor it does not know gives the grant up**, and may lose it when the
  kernel next drops its caches. Without them a
  worker read `/proc/cpuinfo` and a file of its own process, the kernel was made
  to drop its caches, and both were then refused (Linux 7.0.14, 2026-12-01;
  `TestAGrantInProcSurvivesTheKernelDroppingItsCaches`, which needs root, and
  `TestDescriptorsKeptForProcEntriesStayClearOfTheContract`). Not run with a
  GPU under memory pressure.
- **Unknown spec fields are refused:** a stage that receives a `StageSpec` with a
  field it does not know refuses it instead of ignoring it, because a host newer
  than its stage may be asking for a restriction the stage cannot apply.
- **Non-blocking host socket:** The host end of the worker socketpair is placed
  into non-blocking mode (`syscall.SetNonblock(fd, true)`) before wrapping in
  `os.NewFile`, registering it with Go's netpoller so `SetDeadline` and
  `Close()` can interrupt a blocked `Read` or `Write`.
- **Clean environment & session isolation:** Workers start with an empty
  environment (`Env: []string{}`) and `Setsid: true` (their own process group
  with no controlling terminal).
- **Process-group termination:** `Helper.Close()` and `Process.Close()` close the
  IPC connection, send `SIGKILL` to both `-pid` (the entire process group) and
  `pid`, and reap the child with `Wait()`. A Linux worker's process that has
  left the group is not reached (section 1).
- **Bounded, sanitized `stderr`:** Worker `stderr` is captured into a
  size-capped `BoundedBuffer` (see **Enforced limits**). `Helper.Stderr()`, `Process.Stderr()`, and
  the Rust `Process::stderr()` return it through `SanitizeTerminalText`, which
  removes whole ANSI escape sequences (CSI, OSC, DCS, SOS, PM, APC), all other
  C0/C1 controls except newline and tab, DEL, Unicode bidi marks, embeddings,
  overrides, and isolates, and invalid UTF-8.

---

## 10. Invariant Checklist for Humans and Coding Agents

When modifying `ntconfine`, verify every item below:

- [ ] **Zero external Go dependencies:** `go.mod`, `pkg/confine/go.mod`, and
      `cmd/ntconfine-stage` depend only on the Go standard library (`CGO_ENABLED=0`).
- [ ] **No protocol coupling:** `ntconfine` never imports or defines media,
      rendering, or application wire protocols.
- [ ] **Fail closed:** When `Probe().Available` is `false` and
      `Policy.AllowUnsandboxed` is `false`, `StartHelper` and `Command` must
      return `ErrUnavailable`. When `Probe().Available` is `true`, a missing or
      invalid stage binary must return an error and **never** fall back to
      running unsandboxed.
- [ ] **No `system.sb` or unfiltered `file-read-metadata` on macOS:**
      `TestDarwinHelperPolicyHardening` and `TestDarwinStageDoesNotLeakPolicyPathsInPs`
      must pass on macOS.
- [ ] **Facts come from code:** Every number, mask, syscall name, Landlock
      right, and Seatbelt rule in this file lives in a `GENERATED` region that
      `TestSecurityDocInSync` renders from the code. Change the code, run
      `task security-doc`, and never restate such a fact in the prose.
- [ ] **Preflight gate:** Run `task ci` (and `task test-sandbox-linux` when
      Docker is available) before committing.
