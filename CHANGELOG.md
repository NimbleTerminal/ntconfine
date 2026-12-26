# `ntconfine` CHANGELOG

What changed in each release of `ntconfine`, written for someone deciding whether and how
to upgrade. It is kept by hand: add a line under **Unreleased** with every change a user
would notice, and when a release is cut, rename that section to the version and date.

Until a freeze is announced, the client APIs and stage protocol may change between
versions. Record breaking changes under **Unreleased** in **Breaking**, with what
callers need to change.

Each release lists, in this order and only where there is something to say:

- **Security**: a hole in a released version that this release closes. Read these first.
- **Breaking**: what an existing host or worker must change, or will now be refused.
- **Added**, **Changed**, **Fixed**.
- **Known and not closed**: exposures a new option brings that this release documents but
  does not remove.

A problem found and fixed in an option before that option was ever released is folded into
the option's own entry. The reasoning and the evidence for each change are in its commit
message and in [`SECURITY.md`](./SECURITY.md).

The versions here are those of the root module. `pkg/confine` and `profile` are tagged
separately (`pkg/confine/vX.Y.Z`, `profile/vX.Y.Z`), and the Rust crate
`ntconfine-client` follows the same major and minor version.

## v0.5.0 (2026-12-26)

### Added

- **`Policy.Speaker`**: sound output for a macOS worker, through Core Audio. It adds two
  Mach services and one system component to the profile, and requires enforced confinement:
  it is refused on other systems and with `AllowUnsandboxed`. The profile package reads and
  compares it. Not in the Rust client.

### Fixed

- **`pkg/confine` builds under TinyGo's `js/wasm` target (`-target=wasm`).** TinyGo omits
  `os.SameFile` on `GOOS=js`, where `os.Stat` is unimplemented; `Policy.CheckOutsideWritePaths`
  now fails closed without calling `os.SameFile` on `tinygo && js`.

## v0.4.0 (2026-12-10)

### Added

- **`Helper.Wait(ctx)` reports how the worker ended.** It blocks until the worker has
  exited or `ctx` is done and returns the `*os.ProcessState`, with an `*exec.ExitError`
  for a non-zero exit, as `exec.Cmd.Wait` does. A host no longer has to infer the outcome
  from the connection closing. When `ctx` is done first the worker is left running;
  `Close` stops it. It may be called repeatedly, before or after `Close`.
- **`nimbleterminal.dev/ntconfine/profile` (`cmd/ntconfine-profile`)**: a separate MIT
  workbench for reviewing, running, probing and minimizing per-platform confinement
  policies against trusted output checks, requiring human approval of the exact final
  digest for `check`. Approval accounts for platform-specific executable and mount
  boundaries (including Linux anonymous namespace, pipe and socket mounts), and removal
  trials retain dependencies needed for worker readiness. Accompanied by the model-neutral
  profiling playbook ([`PROFILING.md`](./PROFILING.md)) and offline `profilebench`
  fixtures comparing deterministic minimization against local model proposals.

### Changed

- **Once `Wait` or `Close` is called, a worker's process group is killed as soon as the
  worker exits, before it is reaped.** Processes the worker started used to be killed
  only by `Close`. The reaper shared by `Wait` and `Close` now kills the group while the
  exited worker still holds its PID, and neither `Wait` nor `Close` signals that PID or
  process group once the worker has been reaped (provided the host does not ignore
  `SIGCHLD` or reap children elsewhere). Do not signal `Helper.PID()` directly after
  calling `Wait` or `Close`.

## v0.3.0 (2026-12-01)

### Security

- **Linux: the metadata calls added by newer kernels are refused.** The filter allows what
  it does not list, and it did not list `setxattrat`, `removexattrat` (Linux 6.13) or
  `file_setattr` (6.17). On such a kernel a worker under any policy, the default included,
  could set an extended attribute (a POSIX ACL included) or a file attribute on any file
  its user owns. Affects every release since v0.1.0. `open_tree_attr` is refused too.
- **macOS: a worker cannot write the sandbox profiles.** Profiles are kept under the
  temporary directory. A worker whose `WritePaths` covered it could replace the profile
  that later workers under the same policy start under with one that allows everything.
  Affects every release since v0.1.0. Every profile now denies writing to the profile
  directories, and a cached profile is reused only if its contents are what was asked for.
- **Linux: a worker cannot make a datagram socket pair.** Before Landlock ABI 9 either end
  of one could address any datagram socket on the machine by path, under the default
  policy.
- **Linux: a worker cannot change another process's resource limits.** Under any policy,
  the default included, a worker could lower the limits of any process of its user, the
  host included; a CPU limit of one second kills a process. `prlimit64` is now allowed
  only on the calling process, named as process `0`. Affects every release since v0.1.0.
- **Linux: a worker cannot use System V IPC.** Shared memory, semaphores and message queues
  are found by number and allowed by user alone, and Landlock does not mediate them: a
  worker could read and overwrite the shared memory of any process of its user. Affects
  every release since v0.1.0.
- **Linux: a worker cannot use POSIX message queues.** They are found by name and allowed
  by user alone. Landlock refuses opening one, but not removing one, and it refuses a new
  one only after the queue has been made: a worker under any policy, the default included,
  could remove the queues of any process of its user and leave queues of its own behind.
  Affects every release since v0.1.0.
- **Linux: a worker holds no capabilities, whoever the host runs as.** The stage kept every
  capability of a host running as root, so its worker could, for one, take any user ID.
  Affects every release since v0.1.0.
- **Linux 6.2 to 6.11: a worker cannot have a descriptor signal another process.** Below
  Landlock ABI 6 nothing kept a signal sent through a descriptor's owner (`F_SETOWN` with
  `O_ASYNC`) inside the sandbox, so any signal could reach any process of the user. On those
  kernels setting a descriptor's owner is now refused (checked on Linux 6.6 and 6.8).
  Affects every release since v0.1.0.
- **macOS: a worker cannot list processes or read another process's information.** The
  profile allowed both. Affects every release since v0.1.0.
- **macOS: a worker cannot read its host's environment.** The kernel gives every process
  of a user the command line and environment of the others, and no profile rule refuses
  it, so a worker under any policy could read every secret its host was started with, and
  those of any other process of the user. The kernel withholds the environment of a
  process marked restricted, so every process that links `ntconfine` now marks itself as
  it starts: a Go host, the stage and a Go worker. A Rust host does so when it first starts
  a stage. The command line stays readable unless a Go host calls `HideCommandLine`
  (below). Affects every release since v0.1.0.
- **A worker cannot be given write access to a binary that runs outside the sandbox.** A
  policy whose `WritePaths` covered the stage binary or the host's own executable let the
  worker rewrite it, and its code then ran unconfined the next time that binary started.
  Such a policy is now refused before anything starts, by every client and by the stage
  itself (`SECURITY.md` section 2). Affects every release since v0.1.0.
- **`pkg/confine`: `StartStage` checks the stage binary** as the root package and the Rust
  client do (owner, permissions, no set-ID bits), and runs the resolved path it checked.
  It ran whatever the path named. Affects every release since v0.1.0.
- **The stage passes on only the descriptors the launch contract names.** A descriptor
  above the spec descriptor that the host left open without close-on-exec reached the
  worker. That is easy to do from C, C++ and Rust, or with a cgo library; Go opens its own
  descriptors close-on-exec. Affects every release since v0.1.0.

### Breaking

- **Linux: a worker that calls `bind` or `listen`, or creates a datagram socket pair, is
  refused**, under every policy except one that grants the GPU.
- **Linux: a worker that uses System V IPC or a POSIX message queue is refused**, under
  every policy.
- **Linux: a worker that calls `prlimit64` with a process ID is refused**, its own
  included. `getrlimit`, `setrlimit` and `prlimit` with `0` work as before; a program that
  passes `getpid()` must pass `0`.
- **Linux: a worker that calls `setxattrat`, `removexattrat` or `file_setattr` is
  refused**, as its older forms always were. With `Policy.AllowMetadata` the two
  extended-attribute calls work inside `WritePaths`.
- The test-only environment switch `NTCONFINE_REQUIRE_SANDBOX` is now
  `NT_REQUIRE_SANDBOX`. The old name is not read.
- **The v0.3 stage rejects unknown fields in a `StageSpec`.** Remove unrecognized
  fields before sending a spec to it. The v0.2 stage ignores unknown fields, so
  upgrade the stage alongside the client when adopting new policy settings.
- **Descriptors above the spec descriptor no longer reach the worker.** Pass every
  descriptor the worker needs in `ExtraFiles`, including after `Command`. A Linux worker
  does inherit one descriptor of the stage's own for each entry of `/proc` its policy
  grants, above the others: it only names the entry, and keeps the grant from lapsing when
  the kernel drops its caches. A worker that closes descriptors it does not know should
  leave these open.
- **Linux: a syscall newer than the filter's table returns `ENOSYS`**, as on a kernel that
  does not have it, until it has been reviewed (`SECURITY.md` section 3).
- **Linux: `clone` with `CLONE_PARENT` is refused, and so is `creat` without
  `Policy.AllowTruncate`.** On kernels below 6.12, so is setting a descriptor's owner.
- **Linux: a root host's worker can no longer use root's capabilities**, for example to read
  a file of another user that only root's override of file permissions allowed.
- **A policy whose `WritePaths` reach the stage binary or the host's executable is
  refused**: the binary itself, or any directory above it, whatever it is called, and
  likewise each symbolic link on the path the stage is named by, whether configured or
  found beside the host. The stage is run by the resolved path that was checked: its name
  is resolved once, so a link repointed while a worker starts (an updater moving
  `current`) cannot lead the launch to a path that was not checked. It is the path that
  is kept, not the file: a file put at that path before it runs is what runs, which a
  worker under a policy that passed cannot do. The host is checked as the system reports
  its executable, which on Linux is the file with every link already resolved: a link the
  host is *started* through is not known to the library (see "Known and not closed"). So
  is a
  policy with a write path that holds another hard link to one of those binaries, when the
  binary is yours; a link anywhere else, such as the one `cargo build` leaves, is not
  counted. A binary that is no longer there, such as that of a host whose updater removed
  the version it was started from, is checked by the deepest directory left above it. In
  the single-binary pattern, keep the binary outside the worker's scratch directory.
- **`pkg/confine`: `StartStage` refuses a stage binary** that is not a regular executable
  file, is group- or world-writable, is set-ID, or is owned by someone other than you or
  root.

### Added

- **`Policy.ProxySocket`**: one Unix stream socket that the host owns and listens on, as
  the worker's only way out. Linux needs Landlock ABI 9 (Linux 7.1); where a sandbox
  exists but cannot enforce it the worker does not start. The socket must be outside every
  `WritePaths` entry; on macOS that is judged on resolved paths, when the worker is
  started. `Support.ProxySocket` reports whether it can be enforced.
- **`Policy.AllowTruncate`**: leaves `truncate` and `O_TRUNC` to Landlock, so a Linux
  worker can write files the way nearly every program does.
- **`Policy.GPU`**: GPU computation for a worker, on Apple silicon hardware and on Linux
  with the NVIDIA driver. It needs `HelperConfig.Dir` (or `confine.StartStageIn` / Rust
  `start_stage_in`). `Support.GPU` reports support; on any other machine, an Intel Mac and
  a virtual machine on Apple silicon included, it is false and the policy is refused.
- **`Policy.AllowSignals`**: a Linux worker may signal the processes inside its own
  sandbox. Needs Landlock ABI 6 (Linux 6.12). `Support.Signals` reports support.
- **`Policy.AllowMetadata`**: a Linux worker may change the mode, times, owner and
  attributes of files under `WritePaths`, and nowhere else. The stage runs the worker in a
  user and mount namespace of its own, which needs an unprivileged user namespace with
  full rights (on Ubuntu 23.10 and later, the AppArmor profile in `packaging/apparmor`).
  `MetadataAvailable` reports whether it works here, and asks again after a no. A worker
  that inherits a file, a directory, a named pipe or a device the host opened does not
  start: give it paths, unnamed pipes or sockets. A rename or a hard link from one
  `WritePaths` entry to another fails under it, as between two filesystems; list their
  common parent if the worker moves files between them. The process the host started is
  then a stage process that waits for the worker: it passes on the signals it is sent and
  ends as the worker ended, but `SIGSTOP` stops it and not the worker, and a signal sent
  to the whole process group can reach the worker twice.
- **`Policy.Camera`**: camera access for a macOS worker. Not in the Rust client.
- **`HelperConfig.Dir` and `confine.StartStageIn`**: set the worker's working directory.
- **`ErrCgoStage`**: returned when the Linux stage is linked with cgo, in place of a bare
  "operation not supported".
- **Rust client**: `proxy_socket`, `allow_truncate`, `allow_signals`, `allow_metadata`,
  `gpu`, `MAX_PROXY_SOCKET_PATH_BYTES`, and `start_stage_in` for a working directory.
- **`Policy.CheckOutsideWritePaths`**: whether a worker under a policy could change any of
  the given files, compared by file rather than by name.
- **Signed build provenance for every release archive**, recorded with GitHub's artifact
  attestations. Check an archive with
  `gh attestation verify <archive> --repo NimbleTerminal/ntconfine`.
- **`HideCommandLine`** (both Go packages): overwrites the arguments the process was
  started with, so that no other process, a confined worker included, can read them;
  `os.Args` keeps copies. On macOS every process of a user can read every other's command
  line and no profile refuses it. It is not automatic: call it first thing in `main`,
  before parsing flags, because any string taken from the arguments earlier reads as zero
  bytes afterwards. It writes only to the memory the kernel shows as the command line, and
  otherwise returns false and changes nothing. Not in the Rust client.
- **`Support.HostEnvironmentHidden`**: whether a confined worker cannot read the
  environment this process was started with. On macOS it is false where System Integrity
  Protection is off.

### Changed

- `ntconfine-client` takes its major and minor version from `ntconfine`.
- **macOS: a process that links `ntconfine` is marked restricted for its lifetime.** `ps`
  and every other process, root's included, see its command line but not its environment,
  and dtrace cannot attach to it. The programs it runs are not marked.
- The CI and release workflows pin each GitHub Action to a commit.

### Fixed

- **macOS: a policy path may hold a character that is not printable.** A path with, say, an
  ideographic space, a no-break space or the joiner of an emoji name was written into the
  profile in a form the profile language does not read. The rule matched nothing, and the
  worker was refused a path its policy granted. Affects every release since v0.1.0.

### Known and not closed

Each is described in `SECURITY.md`, in section 1 unless another section is named.

- **`Policy.GPU` on Linux lets the worker name a socket and listen on it**, because the
  NVIDIA library must, and a process outside the sandbox can connect to it. With
  `Policy.ProxySocket` as well, that socket can be a stream socket. To avoid the second,
  leave `ProxySocket` unset and pass a connected socket in `ExtraFiles` (section 6).
- **`Policy.AllowMetadata` does not cover a descriptor sent to the worker while it runs**
  (`SCM_RIGHTS`). A host must not send one for a file or a directory (section 8).
- **`Policy.AllowMetadata` keeps every mounted filesystem in use while the worker runs.** A
  disk or share unmounted meanwhile cannot be ejected, or an encrypted volume closed, until
  the worker exits (section 8).
- **A worker can create a file with a set-ID bit** by giving the mode when it creates the
  file, with or without `AllowMetadata` (section 8).
- **Linux: a worker can lower the priority, CPU placement and scheduling class of another
  process of its user**, unless the host runs as root. It can slow them, not kill or read
  them.
- **A symbolic link the host is started through is not checked.** A service manager or a
  `bin` directory may start the host by a link, and whoever replaces that link chooses
  what runs as the host next time. The library sees only the host's executable as the
  system reports it, resolved on Linux. Keep such links, and the directories above them,
  out of every `WritePaths` (`SECURITY.md` section 2).
- **Linux before 6.12: a process the worker started can signal whatever process is given
  the worker's process ID after the worker has gone.** Without Landlock's signal scope the
  filter lets a signal through by that number alone, and every process the worker starts
  inherits the filter. From Linux 6.12 the scope refuses it.
- **Linux: a process the worker starts can leave its process group and outlive
  `Helper.Close`**, still confined but keeping the worker's write paths and proxy socket.
- **Linux: a worker can read the metadata and extended attributes of any path, and watch a
  directory it cannot list for the names of new files.**
- **Linux: `Policy.ExecPaths` is not a boundary against a subverted worker**, which can run
  any ELF file it may read through the dynamic loader.
- **macOS: a worker can read the command line of every process of its user, and the
  environment of each one that is neither Apple's nor linked with `ntconfine`**, which the
  profile cannot refuse. Terminal emulators, editors and language runtimes are such
  programs, and they hold what a shell exported to them. A host's own command line is
  hidden only if it calls `HideCommandLine`, and even then shows until the call
  (`SECURITY.md` section 4).

## v0.2.0 (2026-11-11)

### Security

- **macOS**: all writes under `/cores` are denied, and `/dev/tty` is denied after the path
  rules, so it holds even if a policy lists `/dev`.
- **Worker stderr is fully sanitized** through `SanitizeTerminalText`: whole ANSI escape
  sequences, bidi controls and invalid UTF-8 are removed, not only control characters.
- **Rust client**: `start_stage` verifies the stage binary as Go's `VerifyBinary` does,
  validates the spec as `Policy.Validate` does, and sanitizes stderr.
- **Linux**: an unknown syscall name or architecture is an error at lockdown, not a
  silent gap in the filter.

### Breaking

- **Linux needs Landlock ABI 3 (Linux 6.2).** Kernels 5.13 through 6.1 are refused with
  `ErrUnavailable`.
- **`Policy.Validate` enforces its documented limits**: a cap on the number and total
  length of paths, and paths must be in clean form. `EncodeStageSpec` refuses a spec over
  `MaxSpecBytes`. The limits are in *Enforced limits* in `SECURITY.md`.

### Added

- The numbers, rules and syscall lists in `SECURITY.md` are rendered from the code and
  checked by `TestSecurityDocInSync` (`task security-doc`, `task security-doc-check`).

### Fixed

- A spec larger than the pipe buffer no longer leaves a blocked goroutine in Go or blocks
  the caller in Rust.
- The root module requires `pkg/confine` v0.2.0, so hosts outside the workspace get the
  validation and sanitizing above.

## v0.1.1 (2026-11-04)

### Added

- Signed and notarized `ntconfine-stage` binaries for macOS in the release archives.

### Fixed

- `SECURITY.md` states the Linux default resource limits the code applies.

## v0.1.0 (2026-11-03)

Initial release: confined worker subprocesses with Landlock and seccomp on Linux and
`sandbox-exec` on macOS, the `ntconfine-stage` binary, the standalone Go client
`pkg/confine`, and the Rust client `ntconfine-client`.
