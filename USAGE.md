# Usage & Multi-Language Integration Guide (`ntconfine`)

`ntconfine` separates **OS process confinement** from **application IPC**. Once
`ntconfine` (or `ntconfine-stage`) locks down the child process and `execve`s
your worker binary, the host and the worker communicate over a pre-connected
bidirectional stream at **file descriptor `3`** (`fd 3` on Linux and macOS;
`stdin`/`stdout` pipes on Windows).

Both the host and the worker can be written in **any language**. This guide
shows how to integrate `ntconfine` in Go, Rust, C++, and Python.

---

## 1. The Launch Contract

When `ntconfine-stage` is invoked as:

```sh
ntconfine-stage --stage fd:<N>
```

the parent and child agree on four descriptor conventions:

| Descriptor in child | Purpose |
| --- | --- |
| `fd 0`, `fd 1` | `/dev/null` (unless overridden via `Command`) |
| `fd 2` (`stderr`) | Pipe to the parent's 64 KiB control-stripped `BoundedBuffer` |
| `fd 3` | Child end of the `SOCK_STREAM` `socketpair(2)` connected to the host |
| `fd 4 .. 3+k` | Optional `ExtraFiles` passed by the host |
| `fd 4+k` (`fd:<N>`) | Read end of an anonymous `pipe(2)` carrying the base64url-encoded JSON `StageSpec` |

The spec descriptor is the last one the worker can be given. The stage marks every
descriptor above it close-on-exec, so one the host left open by mistake does not reach the
worker. On Linux the worker also finds, above those, one descriptor for each entry of
`/proc` its policy grants (`Policy.GPU` grants several). Each only names its entry and
keeps the grant from lapsing when the kernel drops its caches: a worker that closes the
descriptors it does not know should leave them open. A spec with a field the stage does not know is refused, not ignored: a host must not
be newer than the stage it launches.

### `StageSpec` JSON wire format

The parent writes the raw URL-safe base64 (`base64url` without `=` padding)
encoding of this JSON object to the spec pipe and closes the write end:

```json
{
  "version": 1,
  "policy": {
    "read_paths": [
      "/usr/lib",
      "/lib",
      "/lib64",
      "/etc/ld.so.cache",
      "/path/to/allowed/input.dat"
    ],
    "write_paths": [],
    "exec_paths": [
      "/usr/bin",
      "/bin",
      "/path/to/worker"
    ],
    "allow_unsandboxed": false,
    "max_address_space": 4294967296,
    "max_open_files": 256,
    "max_processes": 64,
    "proxy_socket": "",
    "allow_truncate": false,
    "allow_signals": false,
    "allow_metadata": false,
    "gpu": false,
    "camera": false
  },
  "worker_path": "/path/to/worker",
  "worker_args": ["--worker", "input.dat"]
}
```

`ntconfine-stage` reads the token from `fd:<N>`, closes `fd:<N>`, validates the
policy and `workerPath`, applies OS confinement, and `execve`s `workerPath` with
`fd 3` intact.

---

## 2. Go (`nimbleterminal.dev/ntconfine`)

### Single-binary or sibling-worker pattern

In Go, your binary can either launch a separate worker binary + `ntconfine-stage`
beside itself, or re-execute itself for both roles (`StagePath: exe`,
`WorkerPath: exe`):

```go
package main

import (
	"bufio"
	"fmt"
	"os"

	"nimbleterminal.dev/ntconfine"
)

func main() {
	// 1. Stage role (Linux): apply Landlock + rlimits + seccomp-bpf, then execve the worker.
	if len(os.Args) == 3 && os.Args[1] == ntconfine.StageArg {
		if err := ntconfine.RunStage(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(9)
		}
	}

	// 2. Worker role: runs inside the sandbox and speaks over fd 3.
	if len(os.Args) == 2 && os.Args[1] == "--worker" {
		conn := ntconfine.WorkerConn()
		defer conn.Close()
		_, _ = fmt.Fprintln(conn, "pong")
		return
	}

	// 3. Host role: probe support, build a policy, and start the confined worker.
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	pol := ntconfine.DefaultPolicy(exe, "/path/to/allowed/dir")

	helper, err := ntconfine.StartHelper(ntconfine.HelperConfig{
		Policy:     pol,
		WorkerPath: exe,
		WorkerArgs: []string{"--worker"},
		StagePath:  exe, // omit when shipping cmd/ntconfine-stage next to the host binary
	})
	if err != nil {
		panic(err)
	}
	defer helper.Close()

	reply, err := bufio.NewReader(helper.Conn).ReadString('\n')
	if err != nil {
		panic(fmt.Sprintf("worker failed (%v): %s", err, helper.Stderr()))
	}
	fmt.Printf("mechanism=%s enforced=%v reply=%s",
		helper.Support().Mechanism, helper.Enforced(), reply)
}
```

To learn how the worker ended, call `helper.Wait(ctx)`. It returns the worker's
`*os.ProcessState`, and an `*exec.ExitError` for a non-zero exit (nil for exit status 0),
once the worker has exited; if `ctx` is done first it returns `ctx.Err()` and leaves the
worker running for `helper.Close()` to stop. Do not signal `helper.PID()` directly once
`Wait` or `Close` has been called, since the worker is reaped as soon as it exits.

> **When to ship the standalone `ntconfine-stage` binary:** If your Go host links
> CGO or `goffi` (or spawns background threads during `init`), build
> `./cmd/ntconfine-stage` with `CGO_ENABLED=0` and place it beside your host
> binary. Leave `HelperConfig.StagePath` empty and `StartHelper` will resolve it
> automatically via `ResolveSibling("ntconfine-stage")`.
>
> A stage linked with cgo cannot confine its threads and fails closed with
> `ErrCgoStage`. `StartHelper` and `Command` return it up front when the host
> names its own cgo-linked executable as the stage. Any other cgo-linked stage
> exits with that message on its stderr, available from `Helper.Stderr()`. This
> includes `go test` binaries on Linux when cgo is enabled and a dependency
> links it, so run such tests with `CGO_ENABLED=0`.

### Passing extra file descriptors (`ExtraFiles`)

Any `*os.File` entries in `HelperConfig.ExtraFiles` are inherited by the worker
starting at **`fd 4`** (`fd 3` is always the `Helper.Conn` socketpair).

For Linux V4L2 capture, the host opens and validates one `/dev/videoN` device
read/write, passes it as `ExtraFiles[0]`, and closes its copy after launch.
The worker can issue device ioctls on the inherited descriptor. Leave the
camera out of `Policy.ReadPaths` and `Policy.WritePaths`. This works with
ntconfine v0.2.0.

Set `Policy.Camera` only on macOS when the confined worker needs to discover
and open a camera through AVFoundation. The user grants camera access through
macOS privacy controls.

Set `Policy.Speaker` only on macOS when the confined worker plays sound through
Core Audio. Such a worker needs `ExecPaths` and nothing else: no `ReadPaths`, and
so not `DefaultPolicy`, whose system libraries it does not use. It cannot record.
Like `Camera`, it is refused on other systems and with `AllowUnsandboxed`.

### Keeping the host's arguments private (`HideCommandLine`)

On macOS, every process of a user can read the command line of every other one,
and no sandbox profile can stop a confined worker from doing so. Any password,
token or key given to the host as an argument is therefore readable by its
workers. On Linux, other users can read it too.

`HideCommandLine` prevents that. It copies the arguments into `os.Args` for the
program's own use, then overwrites the originals in memory. Afterwards `ps`, and
every other process, sees only the program name:

```go
func main() {
	ntconfine.HideCommandLine() // or confine.HideCommandLine(); before anything reads os.Args
	flag.Parse()
	// ...
}
```

It is not automatic, because it changes memory that other code may still be
using. Call it **first thing in `main`, before parsing flags**. Any string taken
from the arguments before the call reads as zero bytes afterwards, for example a
flag value that was already parsed. The function returns false, and changes
nothing, where it cannot be sure which memory holds the arguments. The
arguments are still visible for the moment between the process starting and
the call, so credentials are better kept off the command line altogether
(`SECURITY.md` section 4).

---

## 3. Standalone Go Stage Client (`nimbleterminal.dev/ntconfine/pkg/confine`)

If your Go application only needs to drive an installed `ntconfine-stage` binary
(or wants to depend only on the MIT-licensed client package without linking the
root enforcement package), import `nimbleterminal.dev/ntconfine/pkg/confine`:

```go
package main

import (
	"bufio"
	"fmt"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

func run(stageBin, workerBin, inputDir string) error {
	spec := confine.StageSpec{
		Version: confine.SpecVersion,
		Policy: confine.Policy{
			ReadPaths: []string{"/usr/lib", "/lib", "/lib64", "/System/Library", inputDir},
			ExecPaths: []string{"/usr/bin", "/bin", workerBin},
		},
		WorkerPath: workerBin,
		WorkerArgs: []string{"--serve"},
	}

	proc, err := confine.StartStage(stageBin, nil, spec)
	if err != nil {
		return err
	}
	defer proc.Close()

	line, err := bufio.NewReader(proc.Conn).ReadString('\n')
	if err != nil {
		return fmt.Errorf("read failed (%w): %s", err, proc.Stderr())
	}
	fmt.Print(line)
	return nil
}
```

Use `confine.StartStageIn(stageBin, nil, dir, spec)` when the worker needs a
specific working directory (required when `Policy.GPU` is `true`).

Before starting anything, `StartStage` checks the stage binary the way the root
package's `VerifyBinary` does: a regular executable, not group- or world-writable,
not set-ID, owned by you or root. It then runs the path it resolved. It also
refuses a policy whose `WritePaths` would let the worker change the stage or your
own program (see below).

---

## Policy Options for Agent Workloads

A worker that runs an agent, a build or a model usually needs more than a decoder does.
Each of these is off by default, and [`SECURITY.md`](SECURITY.md) says exactly what each
one grants and exposes (sections 3 and 5 to 8).

| Field | What it allows | Where |
| --- | --- | --- |
| `Policy.AllowTruncate` | Overwriting and truncating files under `WritePaths`. Without it the Linux stage refuses every open with `O_TRUNC`, which is how most programs write a file | Matters on Linux; no effect on macOS |
| `Policy.AllowSignals` | Signalling the processes in the worker's own sandbox: the ones it starts, and a started process signalling itself. Without it a shell cannot stop a job, `timeout` cannot fire, and `abort()` in a child does not work. Nothing outside the sandbox can be signalled either way | Linux 6.12 or later (Landlock ABI 6); refused on older kernels. No effect on macOS, where a worker cannot start a process |
| `Policy.AllowMetadata` | Changing the mode, timestamps, owner and attributes of files under `WritePaths`, and nowhere else. Without it `touch`, `chmod`, `cp -p`, `tar`, a linker and `git init` all fail on Linux | Linux where an unprivileged user namespace has full rights: not Ubuntu 23.10+ until the AppArmor profile in `packaging/apparmor` is installed, and not most containers. No effect on macOS |
| `Policy.ProxySocket` | Connecting to one Unix stream socket that the host listens on, and to nothing else. Put the allowlist and any credentials in the host process behind it | macOS; Linux 7.1 or later (Landlock ABI 9). Refused on older kernels |
| `Policy.GPU` | GPU computation | Apple silicon hardware (refused on an Intel Mac and in a virtual machine); Linux with the NVIDIA driver |
| `HelperConfig.Dir` | The worker's working directory. Required with `Policy.GPU`, and must be a directory the worker may read | Everywhere |

```go
pol := ntconfine.DefaultPolicy(workerBin, "/opt/models")
pol.WritePaths = []string{scratch}
pol.AllowTruncate = true
pol.AllowSignals = true
pol.AllowMetadata = true
pol.ProxySocket = "/run/myapp/egress.sock" // the host is already listening here
pol.GPU = true

if sup := ntconfine.Probe(); !sup.ProxySocket || !sup.GPU || !sup.Signals {
	// StartHelper would return ErrUnavailable: a policy that cannot be
	// enforced here is refused, never run with less.
}
// AllowMetadata can only be checked by running the stage once:
// ntconfine.MetadataAvailable(cfg) returns nil, or the reason. Given the
// policy you mean to use, it first refuses one that would let the worker
// change the stage, as StartHelper will, and does not run the stage then.
helper, err := ntconfine.StartHelper(ntconfine.HelperConfig{
	Policy:     pol,
	WorkerPath: workerBin,
	Dir:        scratch,
})
```

Things to know before relying on them:

- **A worker shares its user with the host.** On Linux it can still slow other processes of
  that user (their priority and CPU placement), and a process it starts can outlive
  `Helper.Close`, still confined, by leaving its process group. Do not give a worker's
  writable directories or proxy socket to another task without checking none of its
  processes is left. `SECURITY.md` section 1 lists what else is not closed.
- **On macOS, keep credentials out of the host's command line, and out of the environment
  of programs that do not link `ntconfine`.** The kernel gives a worker the command line of
  every process of its user, and the environment of each one not marked restricted. Every
  process that links `ntconfine` marks itself as it starts; a Rust host does so when it
  first starts a stage. `Support.HostEnvironmentHidden` reports whether this process's
  environment is withheld; it is false where System Integrity Protection is off. A Go host
  can also hide its own arguments with `HideCommandLine` (section 2,
  `SECURITY.md` section 4).
- **A worker cannot make connections, name a socket or listen**, apart from the proxy
  socket. Hand it any other connection as an inherited descriptor in
  `HelperConfig.ExtraFiles`. It also cannot create a datagram socket pair.
- **`WritePaths` must not reach the stage binary or the host's own executable.** Both run
  outside the sandbox, so a worker that could rewrite one would have its code run
  unconfined the next time it starts. Such a policy is refused before anything starts, by
  every client and by the stage itself. A directory above the binary counts, however it
  is named, and so does a write path that holds another hard link to a binary you own
  (a link anywhere else is fine, such as the one `cargo build` leaves under
  `target/debug/deps`). A symbolic link on the way to the binary counts as the binary
  does: if `StagePath` is `/opt/app/current/ntconfine-stage` and `current` is a link, a
  write path that holds `current` is refused, since whoever replaces the link chooses the
  stage. Pass `StagePath` as you configure it, not resolved. The same is not done for
  the name your host is started by: the library sees only the host's resolved
  executable, so if a service unit or a `bin` directory starts the host through a link,
  keeping that link out of every `WritePaths` is up to you. Install binaries, and the
  links to them, outside the directories a worker may write; in the single-binary
  pattern, that means outside the worker's scratch directory (`SECURITY.md` section 2).
- **The proxy socket must not be under a `WritePaths` entry**, must exist before the worker
  starts, and on Linux must not be recreated while a worker is running: the worker's access
  belongs to the socket file that existed at start.
- **`Policy.GPU` on Linux is wider than on macOS.** It implies `AllowTruncate`, and the
  worker can listen on a Unix socket that a process outside the sandbox could connect to,
  because the NVIDIA library needs to. It cannot connect out unless a proxy socket is also
  set. You still list the CUDA library directory, `/etc/ld.so.cache`, `/usr/share/nvidia`
  and the model in `ReadPaths`.
- **Changing a file's mode, owner, timestamps or attributes is refused on Linux unless
  `AllowMetadata` is set**, by any route: `chmod`, `touch`, `cp -p`, `install`, and so
  `git init` and a compiler's linker. With it set, the stage is two processes, not one:
  the one the host started stays outside a mount namespace and waits for the worker. It
  passes on the signals it is sent and ends as the worker ended, so `Helper.Close` and
  `Helper.Wait` work as usual (if you signal `Helper.PID()` yourself, do so only while
  neither `Wait` nor `Close` has been called, since the process is reaped as soon as it
  exits). `SIGSTOP` stops it and not the worker, and a signal sent to
  the whole process group can reach the worker twice.
- **With `AllowMetadata`, give the worker paths, not descriptors, for files and
  directories.** A file or directory the host opened is on the host's mount, where nothing
  stops the worker changing its mode, times and attributes (and, from a directory, those
  of other files). The stage refuses to start a worker that inherits one, in `ExtraFiles`
  or as standard input or output; unnamed pipes and sockets are fine, a named pipe (FIFO)
  is not. Do not send one over the connection afterwards either: the stage cannot see
  that.
- **With `AllowMetadata` on Linux, a rename or hard link from one `WritePaths` entry to
  another fails** with "invalid cross-device link", as between two filesystems: each entry
  is a mount of its own in the worker's namespace. Within one entry both work. If the
  worker moves files between two directories, list their common parent; entries inside
  it may stay listed.
- **`Policy.GPU` together with `ProxySocket` lets a Linux worker listen on a Unix stream
  socket** under an abstract name, not only on the sequenced-packet kind the NVIDIA
  library uses. If that matters, leave `ProxySocket` unset and pass the worker a connected
  socket in `ExtraFiles` instead (`SECURITY.md` section 6).
- **On Ubuntu, `AllowMetadata` needs a one-time step as root**: install the AppArmor
  profile from `packaging/apparmor/ntconfine-stage`, with the path of your stage binary in
  it. Until then the policy is refused with a message that says so.
- **`kill` is refused on Linux unless `AllowSignals` is set.**

---

## 4. Rust Stage Client (`rust/ntconfine-client`)

Add `ntconfine-client` (`rust/ntconfine-client`, MIT-licensed, zero external
crate dependencies) to your workspace and call `start_stage`:

```rust
use ntconfine_client::{start_stage, Policy, StageSpec};
use std::io::{BufRead, BufReader, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stage_bin = "/usr/local/bin/ntconfine-stage";
    let worker_bin = "/usr/local/bin/my-rust-worker";

    let mut policy = Policy::default_policy();
    policy.read_paths.push("/var/lib/myapp/inputs".into());
    policy.exec_paths.push(worker_bin.into());
    let spec = StageSpec::new(worker_bin, vec!["--worker".to_string()], policy);

    let mut proc = start_stage(stage_bin, &spec)?;
    proc.conn.write_all(b"ping\n")?;

    let mut reader = BufReader::new(proc.conn.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    println!("worker replied: {line}");

    proc.close()?;
    Ok(())
}
```

The agent-workload options above are the fields `allow_truncate`, `allow_signals`,
`allow_metadata`, `proxy_socket` and `gpu`
of `Policy`, and `start_stage_in(stage_bin, &spec, Some(dir))` sets the working directory:

```rust
policy.write_paths.push(scratch.clone());
policy.allow_truncate = true;
policy.proxy_socket = "/run/myapp/egress.sock".into();
let proc = start_stage_in(stage_bin, &spec, Some(std::path::Path::new(&scratch)))?;
```

The Rust client has no `Probe`. Where a policy cannot be enforced the stage refuses to start
the worker: the connection closes at once and `proc.stderr()` says why.

On macOS, `start_stage` marks the host so that workers cannot read its environment, as the
Go packages do. There is no `HideCommandLine`: Rust's `std::env::args` reads the arguments
from the memory that would be overwritten each time it is called, so it would return empty
strings afterwards. Keep credentials off a Rust host's command line.

Inside the Rust worker binary, wrap `fd 3` with `FromRawFd`:

```rust
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;

fn worker_conn() -> UnixStream {
    // SAFETY: ntconfine attaches the worker end of the socketpair at fd 3.
    unsafe { UnixStream::from_raw_fd(3) }
}
```

---

## 5. C++ Host & Worker Integration

Neither a C++ worker nor a C++ host needs an external library — POSIX
`<sys/socket.h>` and `<unistd.h>` are sufficient.

### C++ Worker (launched by Go, Rust, or C++)

Inside a confined C++ worker, `fd 3` is already open and connected to the host:

```cpp
// worker.cpp — compile with: c++ -O2 -std=c++20 worker.cpp -o my-cpp-worker
#include <cstdio>
#include <cstring>
#include <unistd.h>

static constexpr int kWorkerFD = 3;

int main() {
    char buf[256];
    ssize_t n = ::read(kWorkerFD, buf, sizeof(buf) - 1);
    if (n <= 0) {
        return 1;
    }
    buf[n] = '\0';

    const char* reply = "hello from confined C++ worker\n";
    if (::write(kWorkerFD, reply, std::strlen(reply)) < 0) {
        return 1;
    }
    ::close(kWorkerFD);
    return 0;
}
```

### C++ Host driving `ntconfine-stage`

A C++ host creates a `socketpair` (child end mapped to `fd 3`) and a `pipe`
(read end mapped to `fd 4`), forks and execs `ntconfine-stage --stage fd:4`, and
writes the base64url-encoded `StageSpec` JSON to the pipe:

```cpp
// host.cpp — minimal POSIX launcher for ntconfine-stage
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstring>
#include <string>

struct ConfinedChild {
    pid_t pid = -1;
    int conn_fd = -1;
};

ConfinedChild start_confined(const char* stage_path, const std::string& spec_b64url) {
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return {};
    ::fcntl(sv[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(sv[1], F_SETFD, FD_CLOEXEC);

    int pipefd[2];
    if (::pipe(pipefd) != 0) {
        ::close(sv[0]); ::close(sv[1]);
        return {};
    }
    ::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = ::fork();
    if (pid == 0) {
        ::setsid();
        ::close(sv[0]);
        ::close(pipefd[1]);
        // Map worker socket to fd 3 and spec pipe read end to fd 4 (clearing FD_CLOEXEC).
        if (::dup2(sv[1], 3) < 0 || ::dup2(pipefd[0], 4) < 0) _exit(127);
        if (sv[1] > 4) ::close(sv[1]);
        if (pipefd[0] > 4) ::close(pipefd[0]);

        char* const argv[] = {
            const_cast<char*>(stage_path),
            const_cast<char*>("--stage"),
            const_cast<char*>("fd:4"),
            nullptr
        };
        char* const envp[] = {nullptr};
        ::execve(stage_path, argv, envp);
        _exit(127);
    }

    ::close(sv[1]);
    ::close(pipefd[0]);
    (void)::write(pipefd[1], spec_b64url.data(), spec_b64url.size());
    ::close(pipefd[1]);
    return {pid, sv[0]};
}
```

---

## 6. Python Host & Worker Integration

Python's standard library (`socket`, `os`, `subprocess`, `json`, `base64`) can
both drive `ntconfine-stage` as a host and run inside the sandbox as a worker.

> **Important policy note for Python workers:** Because `python3` is a
> dynamically linked interpreter that reads its standard library and
> `site-packages` at startup, `Policy.ExecPaths` must include the resolved
> `python3` binary (or its parent directory) and `Policy.ReadPaths` must include
> your Python installation prefix (`sys.base_prefix`, `sys.prefix`, and any
> virtual-environment `site-packages` directory).

### Python Worker (`worker.py`)

```python
#!/usr/bin/env python3
import socket
import sys

def main() -> None:
    # fd 3 is the socketpair inherited from ntconfine-stage.
    with socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        data = conn.recv(1024)
        conn.sendall(b"confined-python-ack:" + data)

if __name__ == "__main__":
    main()
```

### Python Host driving `ntconfine-stage`

```python
import base64
import json
import os
import socket
import subprocess
import sys

def start_stage(stage_bin: str, worker_script: str, read_paths: list[str]):
    python_bin = os.path.realpath(sys.executable)
    worker_script = os.path.realpath(worker_script)

    spec = {
        "version": 1,
        "policy": {
            "read_paths": [
                "/usr/lib", "/lib", "/lib64",
                "/System/Library", "/Library/Frameworks",
                "/opt/homebrew", "/usr/local",
                os.path.realpath(sys.base_prefix),
                os.path.realpath(sys.prefix),
                worker_script,
                *read_paths,
            ],
            "exec_paths": [
                "/usr/bin", "/bin",
                os.path.dirname(python_bin),
                python_bin,
            ],
        },
        "worker_path": python_bin,
        "worker_args": ["-I", "-B", worker_script],  # -I isolated mode, -B no .pyc writes
    }
    spec_b64 = base64.urlsafe_b64encode(json.dumps(spec).encode()).rstrip(b"=")

    host_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    pr, pw = os.pipe()

    try:
        # Map child_sock -> fd 3 and pr -> fd 4 in the child before exec:
        def preexec():
            os.dup2(child_sock.fileno(), 3)
            os.dup2(pr, 4)

        proc = subprocess.Popen(
            [stage_bin, "--stage", "fd:4"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env={},
            start_new_session=True,
            pass_fds=(3, 4),
            preexec_fn=preexec,
        )
    finally:
        child_sock.close()
        os.close(pr)

    os.write(pw, spec_b64)
    os.close(pw)
    return proc, host_sock
```
