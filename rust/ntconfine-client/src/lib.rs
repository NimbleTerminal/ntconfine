// Copyright (c) 2026 Neomantra Corp. Licensed under the MIT License.

//! Minimal zero-dependency Rust client for the `ntconfine-stage` launch contract.
//!
//! Launches a confined worker process via `ntconfine-stage --stage fd:4`, passing
//! the JSON/base64 [`StageSpec`] over file descriptor 4 and an inherited IPC
//! `AF_UNIX` stream socket at file descriptor 3.

use std::ffi::c_int;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

/// CLI flag passed to `ntconfine-stage` to enter confinement stage mode.
pub const STAGE_ARG: &str = "--stage";

/// Wire-format version for [`StageSpec`].
pub const SPEC_VERSION: u32 = 1;

/// Filesystem, resource, and syscall confinement policy for a worker process.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub exec_paths: Vec<String>,
    pub allow_unsandboxed: bool,
    pub max_address_space: u64,
    pub max_open_files: u64,
    pub max_processes: u64,
    /// When non-empty, the one network destination the worker may reach: a
    /// Unix domain stream socket that the host owns and listens on. Every
    /// other socket stays denied. The path must be clean and absolute, at
    /// most [`MAX_PROXY_SOCKET_PATH_BYTES`] long, outside every `write_paths`
    /// entry, and the socket must exist when the worker starts. Enforcement
    /// needs Landlock ABI 9 (Linux 7.1) or macOS; elsewhere the stage refuses
    /// to start the worker. Matches the Go `Policy.ProxySocket`.
    pub proxy_socket: String,
    /// Lets the worker truncate the files it may write (`O_TRUNC` and
    /// `truncate(2)`), which the Linux stage otherwise refuses outright.
    /// Which files those are is still decided by `write_paths`. Matches the
    /// Go `Policy.AllowTruncate`.
    pub allow_truncate: bool,
    /// Lets the worker signal the processes in its own sandbox (itself, the
    /// processes it starts, and theirs) and nothing outside it. A worker
    /// that runs other programs on Linux needs it. Enforcement needs
    /// Landlock ABI 6 (Linux 6.12); on an older kernel the stage refuses to
    /// start the worker. Matches the Go `Policy.AllowSignals`.
    pub allow_signals: bool,
    /// Lets the worker change the mode, timestamps, owner and extended
    /// attributes of the files it may write (`chmod`, `touch`, `cp -p`, a
    /// linker, `git`), and of nothing else. On Linux the stage then runs the
    /// worker in a mount namespace of its own, which needs an unprivileged
    /// user namespace with full rights inside it; where the system withholds
    /// that (Ubuntu without the AppArmor profile, most containers) the
    /// stage refuses to start the worker. It also refuses a worker that
    /// inherits a file or directory the host opened, which those mounts do
    /// not cover; pass paths, pipes or sockets. Matches the Go
    /// `Policy.AllowMetadata`.
    pub allow_metadata: bool,
    /// Lets the worker use the machine's GPU for computation (Apple silicon,
    /// or the NVIDIA driver on Linux). It exposes the GPU driver to the
    /// worker; see `SECURITY.md` section 6. A policy that sets it must be
    /// started with a working directory the worker may read, through
    /// [`start_stage_in`]. Matches the Go `Policy.GPU`.
    pub gpu: bool,
}

impl Policy {
    /// Returns the baseline closed confinement policy with platform shared-library
    /// read paths and runtime dynamic loader execution paths.
    pub fn default_policy() -> Self {
        Self {
            read_paths: default_lib_paths(),
            write_paths: Vec::new(),
            exec_paths: default_exec_paths(),
            allow_unsandboxed: false,
            max_address_space: 0,
            max_open_files: 0,
            max_processes: 0,
            proxy_socket: String::new(),
            allow_truncate: false,
            allow_signals: false,
            allow_metadata: false,
            gpu: false,
        }
    }
}

/// Maximum number of entries in each [`Policy`] path list.
pub const MAX_POLICY_PATHS: usize = 128;

/// Maximum total byte length of all [`Policy`] paths.
pub const MAX_POLICY_PATH_BYTES: usize = 32768;

/// Longest [`Policy::proxy_socket`] path accepted. A Unix socket address holds
/// 104 bytes on macOS and 108 on Linux, including the terminating NUL.
pub const MAX_PROXY_SOCKET_PATH_BYTES: usize = 103;

/// Maximum encoded [`StageSpec`] size accepted by `ntconfine-stage`.
pub const MAX_SPEC_BYTES: usize = 1 << 20;

/// Maximum stderr output retained from the stage and worker.
pub const MAX_STDERR_BYTES: usize = 64 << 10;

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn validate_clean_abs_path(path: &str) -> io::Result<()> {
    if !path.starts_with('/') {
        return Err(invalid_input(format!(
            "ntconfine: invalid path {path:?} (must be absolute)"
        )));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(invalid_input(format!(
            "ntconfine: control character in path {path:?}"
        )));
    }
    if path != "/" {
        for part in path[1..].split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err(invalid_input(format!(
                    "ntconfine: path {path:?} is not clean"
                )));
            }
        }
    }
    Ok(())
}

/// Resolves symlinks on `path` and applies the same checks as the Go
/// `VerifyBinary`: a regular executable file that is not group- or
/// world-writable, not setuid/setgid, owned by the effective UID or root, in a
/// directory that is not world-writable unless sticky.
fn verify_binary(path: &Path) -> io::Result<std::path::PathBuf> {
    let resolved = std::fs::canonicalize(path)?;
    let meta = std::fs::metadata(&resolved)?;
    let shown = resolved.display();
    if !meta.is_file() {
        return Err(invalid_input(format!(
            "ntconfine: binary {shown} is not a regular file"
        )));
    }
    let mode = meta.mode();
    if mode & 0o111 == 0 {
        return Err(invalid_input(format!(
            "ntconfine: binary {shown} is not executable"
        )));
    }
    if mode & 0o022 != 0 {
        return Err(invalid_input(format!(
            "ntconfine: binary {shown} is group- or world-writable"
        )));
    }
    if mode & 0o6000 != 0 {
        return Err(invalid_input(format!(
            "ntconfine: binary {shown} has setuid/setgid bit set"
        )));
    }
    let euid = unsafe { geteuid() };
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(invalid_input(format!(
            "ntconfine: binary {shown} has untrusted owner uid {}",
            meta.uid()
        )));
    }
    if let Some(dir) = resolved.parent() {
        let dir_mode = std::fs::metadata(dir)?.mode();
        if dir_mode & 0o002 != 0 && dir_mode & 0o1000 == 0 {
            return Err(invalid_input(format!(
                "ntconfine: parent directory {} is world-writable without sticky bit",
                dir.display()
            )));
        }
    }
    Ok(resolved)
}

/// Refuses a policy under which a worker could change any of `files`, as the
/// Go `Policy.CheckOutsideWritePaths` does. The stage and the host's own
/// executable run outside the sandbox, so a worker that could rewrite one of
/// them would have its code run unconfined the next time it starts.
///
/// A file counts as changeable when it, or any directory above it, is a
/// `write_paths` entry. Files are compared by device and inode, not by name,
/// so a symbolic link, a bind mount, a macOS firmlink or a name in another
/// case does not hide a match. A file of this user's with more than one hard
/// link could be changed through another link anywhere, so it is refused
/// while any write path exists. A write path that does not exist yet is
/// ignored.
fn check_outside_write_paths(
    write_paths: &[String],
    files: &[std::path::PathBuf],
) -> io::Result<()> {
    let mut entries = Vec::new();
    for w in write_paths {
        match std::fs::metadata(w) {
            Ok(meta) => entries.push((w, meta.dev(), meta.ino())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("ntconfine: examine write path {w}: {e}"),
                ))
            }
        }
    }
    if entries.is_empty() {
        return Ok(());
    }
    let euid = unsafe { geteuid() };
    for file in files {
        let resolved = std::fs::canonicalize(file)?;
        let meta = std::fs::metadata(&resolved)?;
        if meta.nlink() > 1 && meta.uid() == euid {
            return Err(invalid_input(format!(
                "ntconfine: {} runs outside the sandbox and has more than one hard link, so a worker may be able to change it through another; give it a single link",
                resolved.display()
            )));
        }
        for dir in resolved.ancestors() {
            let meta = std::fs::metadata(dir)?;
            if let Some((w, _, _)) = entries
                .iter()
                .find(|(_, dev, ino)| *dev == meta.dev() && *ino == meta.ino())
            {
                return Err(invalid_input(format!(
                    "ntconfine: write_paths entry {w} would let the worker change {}, which runs outside the sandbox",
                    resolved.display()
                )));
            }
        }
    }
    Ok(())
}

/// Makes untrusted process output safe to print on a terminal, matching the Go
/// `confine.SanitizeTerminalText`: removes whole ANSI escape sequences, all
/// other C0/C1 controls except newline and tab, DEL, Unicode bidirectional
/// formatting controls, and U+FFFD, then trims surrounding whitespace.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let rs: Vec<u32> = raw.chars().map(|c| c as u32).collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < rs.len() {
        let r = rs[i];
        if r == 0x1b && i + 1 < rs.len() {
            i = skip_escape_sequence(&rs, i + 1);
        } else if r == 0x9b {
            i = skip_csi(&rs, i + 1);
        } else if matches!(r, 0x90 | 0x98 | 0x9d | 0x9e | 0x9f) {
            i = skip_string_sequence(&rs, i + 1);
        } else if r == 0xfffd || is_bidi_control(r) {
            // dropped
        } else if r == 0x0a
            || r == 0x09
            || (r >= 0x20 && r != 0x7f && !(0x80..=0x9f).contains(&r))
        {
            if let Some(c) = char::from_u32(r) {
                out.push(c);
            }
        }
        i += 1;
    }
    out.trim().to_string()
}

// The skip_* helpers take the index just past the introducer (always >= 1) and
// return the index of the last element they consume.
fn skip_escape_sequence(rs: &[u32], mut i: usize) -> usize {
    match rs[i] {
        0x5b => return skip_csi(rs, i + 1),
        0x5d | 0x50 | 0x58 | 0x5e | 0x5f => return skip_string_sequence(rs, i + 1),
        _ => {}
    }
    while i < rs.len() && (0x20..=0x2f).contains(&rs[i]) {
        i += 1;
    }
    if i < rs.len() && (0x30..=0x7e).contains(&rs[i]) {
        return i;
    }
    i - 1
}

fn skip_csi(rs: &[u32], mut i: usize) -> usize {
    while i < rs.len() && (0x20..=0x3f).contains(&rs[i]) {
        i += 1;
    }
    if i < rs.len() && (0x40..=0x7e).contains(&rs[i]) {
        return i;
    }
    i - 1
}

fn skip_string_sequence(rs: &[u32], mut i: usize) -> usize {
    while i < rs.len() {
        if rs[i] == 0x07 || rs[i] == 0x9c {
            return i;
        }
        if rs[i] == 0x1b && i + 1 < rs.len() && rs[i + 1] == 0x5c {
            return i + 1;
        }
        if rs[i] == 0x0a {
            return i - 1;
        }
        i += 1;
    }
    i
}

fn is_bidi_control(r: u32) -> bool {
    r == 0x061c
        || r == 0x200e
        || r == 0x200f
        || (0x202a..=0x202e).contains(&r)
        || (0x2066..=0x2069).contains(&r)
}

/// Wire payload passed to `ntconfine-stage --stage fd:N`.
#[derive(Clone, Debug)]
pub struct StageSpec {
    pub version: u32,
    pub worker_path: String,
    pub worker_args: Vec<String>,
    pub policy: Policy,
}

impl StageSpec {
    /// Creates a versioned [`StageSpec`] for `worker_path` with `worker_args` and `policy`.
    pub fn new(worker_path: impl Into<String>, worker_args: Vec<String>, policy: Policy) -> Self {
        Self {
            version: SPEC_VERSION,
            worker_path: worker_path.into(),
            worker_args,
            policy,
        }
    }

    /// Checks the spec the way `pkg/confine` does before launch: `worker_path`
    /// and every policy path must be absolute, free of control characters, and
    /// already clean (no `.`/`..` elements, repeated or trailing separators);
    /// each path list holds at most [`MAX_POLICY_PATHS`] entries and all policy
    /// paths together are at most [`MAX_POLICY_PATH_BYTES`] bytes. A proxy
    /// socket path must also be clean and absolute, at most
    /// [`MAX_PROXY_SOCKET_PATH_BYTES`] long, and outside every write path.
    pub fn validate(&self) -> io::Result<()> {
        validate_clean_abs_path(&self.worker_path)?;
        let add_worker = !self.policy.exec_paths.iter().any(|p| p == &self.worker_path);
        let mut total = if add_worker {
            self.worker_path.len()
        } else {
            0
        };
        if total > MAX_POLICY_PATH_BYTES {
            return Err(invalid_input(format!(
                "ntconfine: policy paths exceed {MAX_POLICY_PATH_BYTES} bytes in total"
            )));
        }
        for (idx, list) in [
            &self.policy.read_paths,
            &self.policy.write_paths,
            &self.policy.exec_paths,
        ]
        .into_iter()
        .enumerate()
        {
            let count = list.len() + usize::from(idx == 2 && add_worker);
            if count > MAX_POLICY_PATHS {
                return Err(invalid_input(format!(
                    "ntconfine: policy path list has {count} entries (max {MAX_POLICY_PATHS})"
                )));
            }
            for path in list {
                total += path.len();
                if total > MAX_POLICY_PATH_BYTES {
                    return Err(invalid_input(format!(
                        "ntconfine: policy paths exceed {MAX_POLICY_PATH_BYTES} bytes in total"
                    )));
                }
                validate_clean_abs_path(path)?;
            }
        }
        let proxy = &self.policy.proxy_socket;
        if !proxy.is_empty() {
            validate_clean_abs_path(proxy)?;
            if proxy.len() > MAX_PROXY_SOCKET_PATH_BYTES {
                return Err(invalid_input(format!(
                    "ntconfine: proxy socket path is {} bytes (max {MAX_PROXY_SOCKET_PATH_BYTES})",
                    proxy.len()
                )));
            }
            // A worker that can write where the socket lives could replace it
            // with one of its own.
            for w in &self.policy.write_paths {
                let prefix = format!("{}/", w.trim_end_matches('/'));
                if proxy == w || proxy.starts_with(&prefix) {
                    return Err(invalid_input(format!(
                        "ntconfine: proxy socket {proxy:?} is inside the writable path {w:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Serializes this [`StageSpec`] as unpadded URL-safe base64 JSON matching
    /// `pkg/confine.EncodeStageSpec`.
    pub fn encode(&self) -> io::Result<String> {
        if self.worker_path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ntconfine: stage spec requires worker_path",
            ));
        }
        let version = if self.version == 0 {
            SPEC_VERSION
        } else {
            self.version
        };
        let mut json = String::with_capacity(256);
        json.push_str("{\"version\":");
        json.push_str(&version.to_string());
        json.push_str(",\"worker_path\":");
        push_json_str(&mut json, &self.worker_path);
        json.push_str(",\"worker_args\":");
        push_json_str_slice(&mut json, &self.worker_args);
        json.push_str(",\"policy\":{\"read_paths\":");
        push_json_str_slice(&mut json, &self.policy.read_paths);
        json.push_str(",\"write_paths\":");
        push_json_str_slice(&mut json, &self.policy.write_paths);
        json.push_str(",\"exec_paths\":");
        if self
            .policy
            .exec_paths
            .iter()
            .any(|p| p == &self.worker_path)
        {
            push_json_str_slice(&mut json, &self.policy.exec_paths);
        } else {
            let mut execs = Vec::with_capacity(self.policy.exec_paths.len() + 1);
            execs.extend(self.policy.exec_paths.iter().cloned());
            execs.push(self.worker_path.clone());
            push_json_str_slice(&mut json, &execs);
        }
        json.push_str(",\"allow_unsandboxed\":");
        json.push_str(if self.policy.allow_unsandboxed {
            "true"
        } else {
            "false"
        });
        json.push_str(",\"max_address_space\":");
        json.push_str(&self.policy.max_address_space.to_string());
        json.push_str(",\"max_open_files\":");
        json.push_str(&self.policy.max_open_files.to_string());
        json.push_str(",\"max_processes\":");
        json.push_str(&self.policy.max_processes.to_string());
        // Like the Go encoder, leave these out when unset, so a spec that
        // does not use them reads the same to every stage version.
        if !self.policy.proxy_socket.is_empty() {
            json.push_str(",\"proxy_socket\":");
            push_json_str(&mut json, &self.policy.proxy_socket);
        }
        if self.policy.allow_truncate {
            json.push_str(",\"allow_truncate\":true");
        }
        if self.policy.allow_signals {
            json.push_str(",\"allow_signals\":true");
        }
        if self.policy.allow_metadata {
            json.push_str(",\"allow_metadata\":true");
        }
        if self.policy.gpu {
            json.push_str(",\"gpu\":true");
        }
        json.push_str("}}");
        Ok(base64_raw_url_encode(json.as_bytes()))
    }
}

/// Returns the standard read-only system library directories for the current OS,
/// matching `ntconfine.DefaultLibPaths`.
pub fn default_lib_paths() -> Vec<String> {
    if cfg!(target_os = "macos") {
        vec![
            "/opt/homebrew/lib".into(),
            "/opt/homebrew/Cellar".into(),
            "/opt/homebrew/opt".into(),
            "/usr/local/lib".into(),
            "/usr/local/Cellar".into(),
            "/usr/local/opt".into(),
            "/usr/lib".into(),
            "/System/Library".into(),
            "/Library/Fonts".into(),
        ]
    } else if cfg!(target_os = "linux") {
        vec![
            "/lib".into(),
            "/lib64".into(),
            "/usr/lib".into(),
            "/usr/lib64".into(),
            "/usr/local/lib".into(),
            "/etc/ld.so.cache".into(),
            "/etc/fonts".into(),
            "/usr/share/fonts".into(),
            "/usr/local/share/fonts".into(),
            "/var/cache/fontconfig".into(),
        ]
    } else {
        Vec::new()
    }
}

/// Returns the literal dynamic linker paths required for `execve` on Linux.
pub fn default_exec_paths() -> Vec<String> {
    if cfg!(target_os = "linux") {
        vec![
            "/lib64/ld-linux-x86-64.so.2".into(),
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".into(),
            "/usr/lib64/ld-linux-x86-64.so.2".into(),
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".into(),
            "/lib/ld-linux-aarch64.so.1".into(),
            "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1".into(),
            "/usr/lib/ld-linux-aarch64.so.1".into(),
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1".into(),
            "/lib/ld-musl-x86_64.so.1".into(),
            "/lib/ld-musl-aarch64.so.1".into(),
        ]
    } else {
        Vec::new()
    }
}

/// Running confined subprocess launched via `ntconfine-stage`.
pub struct Process {
    pub conn: UnixStream,
    child: Child,
    stderr_buf: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    closed: bool,
}

impl Process {
    /// Returns the captured stderr output (up to 64 KiB) from the stage and
    /// worker, sanitized with [`sanitize_terminal_text`].
    pub fn stderr(&self) -> String {
        let guard = self.stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
        sanitize_terminal_text(&String::from_utf8_lossy(&guard))
    }

    /// Closes the IPC socket, terminates the confined process group, and waits
    /// for the child process to exit.
    pub fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = self.conn.shutdown(std::net::Shutdown::Both);
        let pid = self.child.id() as c_int;
        if pid > 0 {
            unsafe {
                let _ = kill(-pid, SIGKILL);
            }
        }
        let _ = self.child.kill();
        let wait_res = self.child.wait();
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        // Intentional SIGKILL termination of the worker process group is the
        // normal shutdown path; only report an error if reaping the child fails.
        wait_res.map(|_| ())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Launches `stage_path` (`ntconfine-stage`) with `--stage fd:4`, passing `spec`
/// over an inherited pipe at `fd 4` and an `AF_UNIX` stream socket at `fd 3`.
pub fn start_stage(stage_path: impl AsRef<Path>, spec: &StageSpec) -> io::Result<Process> {
    start_stage_in(stage_path, spec, None)
}

/// Like [`start_stage`], and starts the worker in the working directory `dir`
/// when one is given, as the Go `HelperConfig.Dir` does. `None` leaves the
/// host's own working directory, which the worker usually may not read. A
/// policy that grants the GPU must be given a directory the worker may read:
/// a process that touches the GPU reads its working directory at start-up and
/// can die without a message if it cannot.
pub fn start_stage_in(
    stage_path: impl AsRef<Path>,
    spec: &StageSpec,
    dir: Option<&Path>,
) -> io::Result<Process> {
    let stage_path = stage_path.as_ref();
    if stage_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ntconfine: stage_path is required",
        ));
    }
    let stage_path = verify_binary(stage_path)?;
    spec.validate()?;
    check_outside_write_paths(
        &spec.policy.write_paths,
        &[stage_path.clone(), std::env::current_exe()?],
    )?;
    hide_environment();
    match dir {
        Some(dir) => match dir.to_str() {
            Some(d) => validate_clean_abs_path(d)?,
            None => {
                return Err(invalid_input(format!(
                    "ntconfine: working directory {dir:?} is not valid UTF-8"
                )))
            }
        },
        None if spec.policy.gpu => {
            return Err(invalid_input(
                "ntconfine: a policy that grants the GPU needs a working directory the worker may read (start_stage_in)"
                    .to_string(),
            ))
        }
        None => {}
    }

    let encoded = spec.encode()?;
    if encoded.len() > MAX_SPEC_BYTES {
        return Err(invalid_input(format!(
            "ntconfine: encoded stage spec exceeds {MAX_SPEC_BYTES} bytes"
        )));
    }
    let (parent_sock, child_sock) = UnixStream::pair()?;
    let fork_guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (spec_r, mut spec_w) = os_pipe()?;

    let child_sock_fd = child_sock.as_raw_fd();
    let spec_r_fd = spec_r.as_raw_fd();

    let mut cmd = Command::new(stage_path);
    cmd.arg(STAGE_ARG)
        .arg("fd:4")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }

    unsafe {
        cmd.pre_exec(move || {
            let _ = setsid();

            // Avoid clobbering spec_r_fd if it happens to be fd 3.
            let mut safe_spec_fd = spec_r_fd;
            if safe_spec_fd == 3 {
                safe_spec_fd = dup(spec_r_fd);
                if safe_spec_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                if safe_spec_fd == 4 {
                    let next_fd = dup(safe_spec_fd);
                    let _ = close(safe_spec_fd);
                    if next_fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    safe_spec_fd = next_fd;
                }
            }

            if child_sock_fd != 3 {
                if dup2(child_sock_fd, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if fcntl(3, F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }

            if safe_spec_fd != 4 {
                if dup2(safe_spec_fd, 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if fcntl(4, F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }

            if child_sock_fd > 4 {
                let _ = close(child_sock_fd);
            }
            if safe_spec_fd > 4 {
                let _ = close(safe_spec_fd);
            }
            Ok(())
        });
    }

    let spawn_res = cmd.spawn();
    drop(child_sock);
    drop(spec_r);
    drop(fork_guard);
    let mut child = spawn_res?;

    // Feed the spec only after the stage is running and from its own thread, so
    // a spec larger than the pipe buffer cannot block the caller. A stage that
    // exits early closes the read end and the write fails; that failure shows
    // up to the caller as EOF on `conn` plus the stage's stderr.
    thread::spawn(move || {
        let _ = spec_w.write_all(encoded.as_bytes());
    });

    let stderr_buf = Arc::new(Mutex::new(Vec::new()));
    let stderr_thread = child.stderr.take().map(|mut stderr| {
        let buf = Arc::clone(&stderr_buf);
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
                let rem = MAX_STDERR_BYTES.saturating_sub(guard.len());
                if rem == 0 {
                    continue;
                }
                guard.extend_from_slice(&chunk[..n.min(rem)]);
            }
        })
    });

    Ok(Process {
        conn: parent_sock,
        child,
        stderr_buf,
        stderr_thread,
        closed: false,
    })
}

static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// macOS gives every process the command line and environment of every other
/// process of its user (the `kern.procargs2` sysctl), and no sandbox profile
/// refuses it, so a confined worker could read everything its host was started
/// with. The kernel leaves the environment out when the process asked about
/// is marked restricted, as Apple's own programs are, and System Integrity
/// Protection is on. The host marks itself before it starts its first worker,
/// as the Go packages do when the process starts. The mark lasts until the
/// process exits and is not inherited by the programs it runs; it also keeps
/// dtrace from attaching. The command line stays readable.
#[cfg(target_os = "macos")]
fn hide_environment() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    const CS_OPS_MARKRESTRICT: u32 = 8;
    ONCE.call_once(|| unsafe {
        let _ = csops(getpid(), CS_OPS_MARKRESTRICT, std::ptr::null_mut(), 0);
    });
}

/// Elsewhere a confined worker cannot read another process's environment.
#[cfg(not(target_os = "macos"))]
fn hide_environment() {}

#[cfg(target_os = "linux")]
fn os_pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    let mut fds = [0 as c_int; 2];
    let rc = unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
    if rc == 0 {
        return unsafe {
            let r = std::fs::File::from(OwnedFd::from_raw_fd(fds[0]));
            let w = std::fs::File::from(OwnedFd::from_raw_fd(fds[1]));
            Ok((r, w))
        };
    }
    os_pipe_fallback()
}

#[cfg(not(target_os = "linux"))]
fn os_pipe() -> io::Result<(std::fs::File, std::fs::File)> {
    os_pipe_fallback()
}

fn os_pipe_fallback() -> io::Result<(std::fs::File, std::fs::File)> {
    let mut fds = [0 as c_int; 2];
    let rc = unsafe { pipe(fds.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        if fcntl(fds[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(fds[1], F_SETFD, FD_CLOEXEC) < 0 {
            let err = io::Error::last_os_error();
            let _ = close(fds[0]);
            let _ = close(fds[1]);
            return Err(err);
        }
        let r = std::fs::File::from(OwnedFd::from_raw_fd(fds[0]));
        let w = std::fs::File::from(OwnedFd::from_raw_fd(fds[1]));
        Ok((r, w))
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn base64_raw_url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
#[cfg(target_os = "linux")]
const O_CLOEXEC: c_int = 0o2000000;
const SIGKILL: c_int = 9;

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
    #[cfg(target_os = "linux")]
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn dup(oldfd: c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn setsid() -> c_int;
    fn geteuid() -> u32;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    #[cfg(target_os = "macos")]
    fn getpid() -> c_int;
    #[cfg(target_os = "macos")]
    fn csops(pid: c_int, ops: u32, useraddr: *mut std::ffi::c_void, usersize: usize) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write path covers a file when it is the file, or a directory above
    /// it, however it is named; a file of this user's with a second hard link
    /// is refused, since the other link could be anywhere.
    #[test]
    fn check_outside_write_paths_compares_files() {
        let base = std::env::temp_dir().join(format!("ntc-writable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let bin = base.join("bin").join("stage");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let link = base.join("other").join("to-bin");
        std::os::unix::fs::symlink(base.join("bin"), &link).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_string();
        let files = [bin.clone()];
        for (name, write, cover) in [
            ("no write paths", vec![], None),
            ("a sibling directory", vec![s(&base.join("other"))], None),
            (
                "a write path that does not exist",
                vec![s(&base.join("absent"))],
                None,
            ),
            (
                "the file's directory",
                vec![s(&base.join("bin"))],
                Some(s(&base.join("bin"))),
            ),
            ("a directory further up", vec![s(&base)], Some(s(&base))),
            ("the file itself", vec![s(&bin)], Some(s(&bin))),
            (
                "a symbolic link to the file's directory",
                vec![s(&link)],
                Some(s(&link)),
            ),
        ] {
            let got = check_outside_write_paths(&write, &files);
            match cover {
                None => assert!(got.is_ok(), "{name}: {got:?}, want no error"),
                Some(entry) => {
                    let msg = got.expect_err(name).to_string();
                    assert!(
                        msg.contains(&format!("entry {entry} would let")),
                        "{name}: {msg}"
                    );
                }
            }
        }
        std::fs::hard_link(&bin, base.join("other").join("hard")).unwrap();
        let msg = check_outside_write_paths(&[s(&base.join("other"))], &files)
            .expect_err("second hard link")
            .to_string();
        assert!(msg.contains("more than one hard link"), "{msg}");
        assert!(check_outside_write_paths(&[], &files).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sanitize_strips_sequences_and_bidi() {
        for (input, want) in [
            ("plain\ttext\nline two", "plain\ttext\nline two"),
            ("a\x1b[1;31mb\x1b[0mc", "abc"),
            ("a\x1b]0;title\x07b", "ab"),
            ("a\x1bPpayload\x1b\\b", "ab"),
            ("a\x1b]unterminated\nnext", "a\nnext"),
            ("a\u{9b}31mb", "ab"),
            ("a\x1b(Bb", "ab"),
            ("a\x1b", "a"),
            ("a\x1b[", "a"),
            ("safe\u{202e}gnp.exe", "safegnp.exe"),
            ("a\u{2066}b\u{2069}c\u{200e}\u{200f}\u{61c}", "abc"),
            ("a\x7f\x00\rc", "ac"),
        ] {
            assert_eq!(sanitize_terminal_text(input), want, "input {input:?}");
        }
    }

    #[test]
    fn validate_rejects_unclean_and_oversized() {
        let ok = StageSpec::new("/bin/true", vec![], Policy::default());
        assert!(ok.validate().is_ok());
        for bad in ["", "rel/path", "/a/../etc", "/a/./b", "/a//b", "/a/", "/a\nb"] {
            let mut pol = Policy::default();
            pol.read_paths.push(bad.to_string());
            assert!(
                StageSpec::new("/bin/true", vec![], pol).validate().is_err(),
                "accepted {bad:?}"
            );
            assert!(
                StageSpec::new(bad, vec![], Policy::default()).validate().is_err(),
                "accepted worker {bad:?}"
            );
        }
        let mut pol = Policy::default();
        pol.read_paths = vec!["/r".to_string(); MAX_POLICY_PATHS + 1];
        assert!(StageSpec::new("/bin/true", vec![], pol).validate().is_err());
    }

    fn with_proxy(proxy: &str, write_paths: &[&str]) -> StageSpec {
        let mut pol = Policy::default();
        pol.proxy_socket = proxy.to_string();
        pol.write_paths = write_paths.iter().map(|s| s.to_string()).collect();
        StageSpec::new("/bin/true", vec![], pol)
    }

    #[test]
    fn validate_proxy_socket() {
        assert!(with_proxy("/run/p/proxy.sock", &["/work"]).validate().is_ok());
        // Not a prefix match on a path element.
        assert!(with_proxy("/work2/proxy.sock", &["/work"]).validate().is_ok());
        for bad in ["rel.sock", "/a/../p.sock", "/a//p.sock", "/a/p.sock/", "/a\np.sock"] {
            assert!(with_proxy(bad, &[]).validate().is_err(), "accepted {bad:?}");
        }
        // Inside, or the same as, a writable path.
        assert!(with_proxy("/work/proxy.sock", &["/work"]).validate().is_err());
        assert!(with_proxy("/work/a/proxy.sock", &["/tmp", "/work"]).validate().is_err());
        assert!(with_proxy("/work", &["/work"]).validate().is_err());
        assert!(with_proxy("/proxy.sock", &["/"]).validate().is_err());
        // Length: the limit itself is accepted, one more byte is not.
        let at_limit = format!("/{}", "s".repeat(MAX_PROXY_SOCKET_PATH_BYTES - 1));
        assert!(with_proxy(&at_limit, &[]).validate().is_ok());
        assert!(with_proxy(&format!("{at_limit}x"), &[]).validate().is_err());
    }

    fn decode(spec: &StageSpec) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
        for b in spec.encode().unwrap().bytes() {
            acc = (acc << 6) | TABLE.iter().position(|&t| t == b).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn encode_new_fields_only_when_set() {
        let json = decode(&StageSpec::new("/bin/true", vec![], Policy::default()));
        for absent in [
            "proxy_socket",
            "allow_truncate",
            "allow_signals",
            "allow_metadata",
            "gpu",
        ] {
            assert!(!json.contains(absent), "{absent} in {json}");
        }
        let mut pol = Policy::default();
        pol.proxy_socket = "/run/p/\"q\".sock".to_string();
        pol.allow_truncate = true;
        pol.allow_signals = true;
        pol.allow_metadata = true;
        pol.gpu = true;
        let json = decode(&StageSpec::new("/bin/true", vec![], pol));
        assert!(
            json.ends_with(
                r#","proxy_socket":"/run/p/\"q\".sock","allow_truncate":true,"allow_signals":true,"allow_metadata":true,"gpu":true}}"#
            ),
            "{json}"
        );
    }

    #[test]
    fn gpu_policy_needs_a_working_directory() {
        let exe = std::env::current_exe().unwrap();
        let mut pol = Policy::default();
        pol.gpu = true;
        let spec = StageSpec::new("/bin/true", vec![], pol);
        // Refused before anything is launched; `exe` only has to pass the
        // stage binary checks.
        let err = start_stage(&exe, &spec).err().expect("GPU without a directory");
        assert!(err.to_string().contains("working directory"), "{err}");
        let err = start_stage_in(&exe, &spec, Some(Path::new("rel/dir")))
            .err()
            .expect("relative directory");
        assert!(err.to_string().contains("absolute"), "{err}");
    }

    #[test]
    fn encode_includes_worker_in_exec_paths_once() {
        let pol = Policy::default_policy();
        let json = decode(&StageSpec::new("/opt/app/worker", vec![], pol));
        assert!(
            json.contains(r#""/opt/app/worker""#),
            "worker missing from encoded spec: {json}"
        );
        assert_eq!(
            json.matches(r#""/opt/app/worker""#).count(),
            2, // worker_path + exec_paths
            "expected worker once in worker_path and once in exec_paths: {json}"
        );

        let mut explicit = Policy::default_policy();
        explicit.exec_paths.push("/opt/app/worker".to_string());
        let json_explicit = decode(&StageSpec::new("/opt/app/worker", vec![], explicit));
        assert_eq!(
            json_explicit.matches(r#""/opt/app/worker""#).count(),
            2,
            "worker duplicated in exec_paths: {json_explicit}"
        );

        let mut full = Policy::default();
        full.exec_paths = (0..MAX_POLICY_PATHS).map(|i| format!("/e/{i}")).collect();
        assert!(
            StageSpec::new("/opt/app/worker", vec![], full)
                .validate()
                .is_err(),
            "adding worker_path beyond MAX_POLICY_PATHS must fail validate"
        );
    }
}
