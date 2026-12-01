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
    /// inherits a file, a directory or a named pipe the host opened, which
    /// those mounts do not cover; pass paths, unnamed pipes or sockets. Each
    /// write path is a mount of its own there, so a rename or a hard link
    /// from one write path to another fails as between filesystems; a write
    /// path inside another is part of that one. The child process is then a
    /// second stage process that waits for the worker: it passes on the
    /// signals it is sent and ends as the worker ended. `SIGSTOP` stops it
    /// and not the worker, and a signal sent to the whole process group
    /// can reach the worker twice. Matches the Go `Policy.AllowMetadata`.
    pub allow_metadata: bool,
    /// Lets the worker use the machine's GPU for computation (Apple silicon
    /// hardware, or the NVIDIA driver on Linux; elsewhere the stage refuses
    /// the policy). It exposes the GPU driver to the worker; see
    /// `SECURITY.md` section 6. A policy that sets it must be started with a
    /// working directory the worker may read, through [`start_stage_in`].
    /// Matches the Go `Policy.GPU`.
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
/// case does not hide a match. On Linux a filesystem can be mounted in more
/// than one place, whole or in part, and a file in it then has a path under
/// each: every such path is checked, from the mount table. A write path that
/// does not exist yet is ignored.
///
/// A file with more than one hard link can also be changed through another
/// of its links. For a file of this user's that has one, every write path on
/// the file's filesystem is searched for it, which reads each directory
/// under that path, and a directory that cannot be read is an error. A link
/// outside every write path is no risk: a worker cannot write there, and
/// cannot link a file from outside its write paths into them. Cargo leaves
/// such a link (`target/debug/<name>` and its copy under `deps`).
///
/// The same search is made for a file whose mount the mount table does not
/// show, since the table then cannot give its other paths: a program in a
/// chroot whose root directory is not a mount point is such a file.
///
/// A file that is not there, such as the executable of a program whose file
/// was removed after it started, has nothing to change. A worker that can
/// write where it was can put a file there, which the program's next start
/// would run, so the deepest directory that is left above it is checked in
/// its place.
///
/// A file is given as the path it is started by, and that path may lead
/// through symbolic links: a "current" directory an updater repoints, a name
/// in a bin directory. A worker that can replace one of them can make the
/// path name a file of its own, so each link followed to reach the file is
/// checked too: the directory that holds it, and every directory above that.
/// Give the path as configured, not one that has been resolved already.
///
/// A caller that resolves the path itself, to run the file, gives what it
/// resolved to as well, and runs that. A link on the way can be repointed
/// between two looks at the name (an updater moving "current" to the next
/// release), and the path that is run must be one this check was given.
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
    let examine = |what: &str, path: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("ntconfine: {what} {}: {e}", path.display()),
        )
    };
    let euid = unsafe { geteuid() };
    // The files to search the write paths for, by device and inode: those
    // that have another hard link somewhere (marked), and those whose other
    // paths the mount table cannot give.
    let mut search = Vec::new();
    // Refuses if a write path covers `resolved`, a path without symbolic
    // links, by any of its names. `harm` says what the worker could then do.
    // What the mount table cannot settle is left for the search below.
    let mut check = |resolved: &Path, harm: String, hard_linkable: bool| -> io::Result<()> {
        let meta = std::fs::metadata(resolved).map_err(|e| examine("examine", resolved, e))?;
        // The path itself, and any other the mount table gives it.
        let mut names = vec![resolved.to_path_buf()];
        let again = mounted_again_at(resolved, meta.dev(), meta.ino())?;
        let placed = again.is_some();
        names.extend(again.unwrap_or_default());
        for name in &names {
            for dir in name.ancestors() {
                let meta = std::fs::metadata(dir).map_err(|e| examine("examine", dir, e))?;
                if let Some((w, _, _)) = entries
                    .iter()
                    .find(|(_, dev, ino)| *dev == meta.dev() && *ino == meta.ino())
                {
                    let also = if name == resolved {
                        String::new()
                    } else {
                        format!(" and is also mounted at {}", name.display())
                    };
                    return Err(invalid_input(format!(
                        "ntconfine: write_paths entry {w} would let the worker {harm}, which runs outside the sandbox{also}"
                    )));
                }
            }
        }
        let hard_linked = hard_linkable && meta.nlink() > 1 && meta.uid() == euid;
        if hard_linked || !placed {
            search.push((harm, meta.dev(), meta.ino(), hard_linked));
        }
        Ok(())
    };
    for file in files {
        let (resolved, existing, gone) =
            resolve_or_directory_left(file).map_err(|e| examine("resolve", file, e))?;
        // What the worker could do.
        let harm = if gone {
            format!("put a file at {}", file.display())
        } else {
            format!("change {}", resolved.display())
        };
        check(&resolved, harm, !gone)?;
        // Each symbolic link on the way: whoever can replace it decides what
        // the path names.
        for link in links_followed(&existing).map_err(|e| examine("resolve", file, e))? {
            let holds = link.parent().unwrap_or(Path::new("/"));
            let harm = format!(
                "replace the symbolic link {} on the way to {}",
                link.display(),
                file.display()
            );
            check(holds, harm, false)?;
        }
    }
    if search.is_empty() {
        return Ok(());
    }
    let targets: Vec<(u64, u64)> = search.iter().map(|(_, dev, ino, _)| (*dev, *ino)).collect();
    for (w, _, _) in &entries {
        // The entry, and the mounts below it: the search does not enter a
        // directory of another filesystem, and a mount of the file's own may
        // lie beyond one.
        let mut roots = vec![std::path::PathBuf::from(w)];
        if let Ok(resolved) = std::fs::canonicalize(w) {
            roots.extend(mount_points_under(&resolved)?);
        }
        for root in &roots {
            match hard_link_under(root, &targets) {
                Ok(None) => {}
                Ok(Some((link, which))) => {
                    let (harm, _, _, hard_linked) = &search[which];
                    let how = if *hard_linked {
                        ", through its hard link"
                    } else {
                        " and is also mounted at"
                    };
                    return Err(invalid_input(format!(
                        "ntconfine: write_paths entry {w} would let the worker {harm}, which runs outside the sandbox{how} {}",
                        link.display()
                    )));
                }
                Err(e) => {
                    let (harm, _, _, hard_linked) = &search[0];
                    let why = if *hard_linked {
                        "a second hard link"
                    } else {
                        "another mount"
                    };
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "ntconfine: write_paths entry {w} could not be searched for {why} by which the worker could {harm}, which runs outside the sandbox: {e}"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// One line of `/proc/self/mountinfo`: the mount's ID, a filesystem, the
/// directory of it that is mounted, and where. A filesystem can be mounted
/// more than once, whole or in part (a bind mount, a volume and a subpath of
/// it in a container), and a file in it then has a path under each.
#[cfg(target_os = "linux")]
struct Mount {
    id: u64,
    dev: Vec<u8>,
    root: Vec<u8>,
    point: Vec<u8>,
}

/// Reads the mounts this process sees.
#[cfg(target_os = "linux")]
fn mount_table() -> io::Result<Vec<Mount>> {
    let data = std::fs::read("/proc/self/mountinfo")
        .map_err(|e| io::Error::new(e.kind(), format!("ntconfine: read the mount table: {e}")))?;
    Ok(parse_mounts(&data))
}

/// Reads the table as the kernel writes it: the first field of a line is the
/// mount's ID, the third the filesystem's device, the fourth the mounted
/// directory within it, the fifth the mount point. The kernel puts one space
/// between fields and writes a space, a tab, a newline and a backslash inside
/// a name as escapes. Any other white space in a name (a carriage return, a
/// form feed) is the name's own, so only the space separates: splitting on
/// white space of every kind would cut such a name short and give the mount
/// another place.
#[cfg(target_os = "linux")]
fn parse_mounts(table: &[u8]) -> Vec<Mount> {
    table
        .split(|c| *c == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|c| *c == b' ');
            let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
            let dev = fields.nth(1)?;
            let root = fields.next()?;
            let point = fields.next()?;
            Some(Mount {
                id,
                dev: dev.to_vec(),
                root: unescape_mount(root),
                point: unescape_mount(point),
            })
        })
        .collect()
}

/// Undoes the octal escapes the kernel writes for a space, a tab, a newline
/// and a backslash in a path.
#[cfg(target_os = "linux")]
fn unescape_mount(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 4 <= s.len() {
            let d = &s[i + 1..i + 4];
            if d.iter().all(|c| (b'0'..=b'7').contains(c)) {
                let v = u32::from(d[0] - b'0') * 64
                    + u32::from(d[1] - b'0') * 8
                    + u32::from(d[2] - b'0');
                if let Ok(byte) = u8::try_from(v) {
                    out.push(byte);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// Whether `path` is `dir` or under it; if so, what follows `dir`.
#[cfg(target_os = "linux")]
fn below<'a>(dir: &[u8], path: &'a [u8]) -> Option<&'a [u8]> {
    if dir == b"/" {
        return path.starts_with(b"/").then_some(path);
    }
    if path.starts_with(dir) && (path.len() == dir.len() || path[dir.len()] == b'/') {
        return Some(&path[dir.len()..]);
    }
    None
}

/// Puts `rest`, as `below` returns it, after `dir`.
#[cfg(target_os = "linux")]
fn join_mount(dir: &[u8], rest: &[u8]) -> Vec<u8> {
    match (dir == b"/", rest.is_empty()) {
        (true, true) => b"/".to_vec(),
        (true, false) => rest.to_vec(),
        _ => [dir, rest].concat(),
    }
}

/// The ID of the mount that holds the file at `path`, a path without
/// symbolic links whose file has that device and inode. The kernel is asked,
/// through a descriptor that only names the file (`O_PATH`: nothing is
/// opened, so a named pipe does not wait and a device is not touched). The
/// mount table cannot say: it lists a mount that another has hidden like any
/// other.
#[cfg(target_os = "linux")]
fn mount_id_of(path: &Path, dev: u64, ino: u64) -> io::Result<u64> {
    use std::os::unix::fs::OpenOptionsExt;
    let find = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!("ntconfine: find the mount of {}: {e}", path.display()),
        )
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH)
        .open(path)
        .map_err(find)?;
    let meta = file.metadata().map_err(find)?;
    if meta.dev() != dev || meta.ino() != ino {
        return Err(io::Error::other(format!(
            "ntconfine: {} changed while it was examined",
            path.display()
        )));
    }
    let info =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).map_err(find)?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| {
            io::Error::other(format!(
                "ntconfine: find the mount of {}: the kernel gave no mount ID",
                path.display()
            ))
        })
}

/// The other paths at which the mount table shows the file at `path`, which
/// must have no symbolic link in it and be in the mount with that ID: one
/// for each further mount of its filesystem that includes it. `None` if the
/// table does not show that mount above `path`, and the file's other names
/// then cannot be read from it. It does not for a program in a chroot whose
/// root directory is not a mount point: the mount is mounted above the root,
/// and the table shows only what is below.
#[cfg(target_os = "linux")]
fn other_names(mounts: &[Mount], id: u64, path: &[u8]) -> Option<Vec<Vec<u8>>> {
    let holds = mounts.iter().rev().find(|m| m.id == id)?;
    let rest = below(&holds.point, path)?;
    let in_filesystem = join_mount(&holds.root, rest);
    Some(
        mounts
            .iter()
            .filter(|m| m.dev == holds.dev)
            .filter_map(|m| below(&m.root, &in_filesystem).map(|r| join_mount(&m.point, r)))
            .filter(|name| name != path)
            .collect(),
    )
}

/// The other paths at which the file at `resolved`, a path without symbolic
/// links, can be reached through another mount of its filesystem. Each is
/// checked to be that file: a name the mount table gives can be covered by
/// another mount. `None` if the mount table does not show the file's mount,
/// so that it cannot say.
#[cfg(target_os = "linux")]
fn mounted_again_at(
    resolved: &Path,
    dev: u64,
    ino: u64,
) -> io::Result<Option<Vec<std::path::PathBuf>>> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let id = mount_id_of(resolved, dev, ino)?;
    let mounts = mount_table()?;
    Ok(
        other_names(&mounts, id, resolved.as_os_str().as_bytes()).map(|names| {
            names
                .into_iter()
                .map(|name| std::path::PathBuf::from(std::ffi::OsString::from_vec(name)))
                .filter(|name| {
                    std::fs::metadata(name)
                        .map(|m| m.dev() == dev && m.ino() == ino)
                        .unwrap_or(false)
                })
                .collect()
        }),
    )
}

/// None: only Linux mounts a filesystem, or part of one, in more than one
/// place.
#[cfg(not(target_os = "linux"))]
fn mounted_again_at(_: &Path, _: u64, _: u64) -> io::Result<Option<Vec<std::path::PathBuf>>> {
    Ok(Some(Vec::new()))
}

/// The mount points below `dir`, a path without symbolic links.
#[cfg(target_os = "linux")]
fn mount_points_under(dir: &Path) -> io::Result<Vec<std::path::PathBuf>> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let dir = dir.as_os_str().as_bytes();
    Ok(mount_table()?
        .into_iter()
        .filter(|m| m.point != dir && below(dir, &m.point).is_some())
        .map(|m| std::path::PathBuf::from(std::ffi::OsString::from_vec(m.point)))
        .collect())
}

/// None, for the same reason.
#[cfg(not(target_os = "linux"))]
fn mount_points_under(_: &Path) -> io::Result<Vec<std::path::PathBuf>> {
    Ok(Vec::new())
}

/// The file this program's next start will come from, as Go's
/// `os.Executable` gives it.
fn host_executable() -> io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("ntconfine: find this program's executable: {e}"),
        )
    })?;
    Ok(without_deleted_mark(exe))
}

/// Removes the " (deleted)" that Linux appends to the name of a running
/// program whose file was replaced or removed, as a package upgrade does.
/// The standard library passes the mark on; Go's `os.Executable` removes it.
/// The name without it is where the program will next be started from.
fn without_deleted_mark(exe: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        if let Some(name) = exe.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
            return std::ffi::OsString::from_vec(name.to_vec()).into();
        }
    }
    exe
}

/// Resolves the symbolic links in `file`. If nothing is at `file`, gives
/// instead the deepest directory above it that exists, resolved, and `true`.
/// The second path is the one that was resolved: `file`, or that directory
/// as `file` names it. A symbolic link whose target is missing is not
/// "nothing": where it leads cannot be examined, and that is an error.
fn resolve_or_directory_left(
    file: &Path,
) -> io::Result<(std::path::PathBuf, std::path::PathBuf, bool)> {
    let missing = match std::fs::canonicalize(file) {
        Ok(resolved) => return Ok((resolved, file.to_path_buf(), false)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => e,
        Err(e) => return Err(e),
    };
    for name in file.ancestors() {
        match std::fs::symlink_metadata(name) {
            Ok(_) if name == file => break, // a link to nothing
            Ok(_) => return Ok((std::fs::canonicalize(name)?, name.to_path_buf(), true)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Err(missing)
}

/// The symbolic links followed in resolving `path`, which must exist: each as
/// the directory that holds it, itself free of links, joined with the link's
/// name. A link's target can lead through further links; those are followed
/// and returned too.
fn links_followed(path: &Path) -> io::Result<Vec<std::path::PathBuf>> {
    use std::path::{Component, PathBuf};
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parts = |p: &Path| -> Vec<std::ffi::OsString> {
        p.components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name.to_os_string()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            })
            .collect()
    };
    let mut links = Vec::new();
    let mut resolved = PathBuf::from("/");
    // The components still to walk, the next one last.
    let mut pending = parts(&path);
    pending.reverse();
    while let Some(part) = pending.pop() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&part);
        if !std::fs::symlink_metadata(&next)?.file_type().is_symlink() {
            resolved = next;
            continue;
        }
        let target = std::fs::read_link(&next)?;
        links.push(next);
        if links.len() > 255 {
            return Err(io::Error::other(format!(
                "too many symbolic links in {}",
                path.display()
            )));
        }
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        pending.extend(parts(&target).into_iter().rev());
    }
    Ok(links)
}

/// Looks under `root` for another name of any of `targets`, each a device
/// and an inode: a hard link, or the file itself in another mount of its
/// filesystem. Returns that path and the index of its target. Either is on
/// the file's own filesystem, so a directory on another is not entered. A
/// directory that cannot be read is an error, since it cannot be shown to
/// hold no link; a name that goes away while it is examined is not.
fn hard_link_under(
    root: &Path,
    targets: &[(u64, u64)],
) -> io::Result<Option<(std::path::PathBuf, usize)>> {
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let named =
        |path: &Path, e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let root = match std::fs::canonicalize(root) {
        Ok(root) => root,
        Err(e) if gone(&e) => return Ok(None),
        Err(e) => return Err(named(root, e)),
    };
    let mut pending = vec![root];
    while let Some(path) = pending.pop() {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(named(&path, e)),
        };
        if meta.is_file() || meta.is_dir() {
            let found = targets
                .iter()
                .position(|(dev, ino)| *dev == meta.dev() && *ino == meta.ino());
            if let Some(which) = found {
                return Ok(Some((path, which)));
            }
        }
        if !meta.is_dir() || !targets.iter().any(|(dev, _)| *dev == meta.dev()) {
            continue;
        }
        let entries = match std::fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(named(&path, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| named(&path, e))?;
            // Only a regular file can be the link, and only a directory can
            // hold one; the entry's type is known without examining it.
            match entry.file_type() {
                Ok(kind) if kind.is_file() || kind.is_dir() => pending.push(entry.path()),
                Ok(_) => {}
                Err(e) if gone(&e) => {}
                Err(e) => return Err(named(&entry.path(), e)),
            }
        }
    }
    Ok(None)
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
    // The path that will be run, as it resolved just now, and the stage as it
    // was named, for the links on the way to it. The name is not trusted to
    // lead to that path still: a link on the way can be repointed at any
    // moment, and checking only where it leads now would let a stage that no
    // check has seen run from inside a write path.
    let configured = stage_path.to_path_buf();
    let stage_path = verify_binary(stage_path)?;
    spec.validate()?;
    check_outside_write_paths(
        &spec.policy.write_paths,
        &[stage_path.clone(), configured, host_executable()?],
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
#[cfg(target_os = "linux")]
const O_PATH: c_int = 0o10000000;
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
    /// it, however it is named.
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
        // A file that is not there could be put there; the error says which.
        let msg = check_outside_write_paths(&[s(&base)], &[base.join("absent")])
            .expect_err("a file that does not exist, under a write path")
            .to_string();
        assert!(
            msg.contains("would let the worker put a file at") && msg.contains("absent"),
            "{msg}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A file is reachable at every place its filesystem is mounted, whole
    /// or in part, so a write path covering any of them covers the file. The
    /// table is as the kernel writes it: a volume mounted whole at `/data`,
    /// one of its directories again at `/opt/app`, one of its files at
    /// `/run/host`, a name with a space, a mount that covers another, and a
    /// mount hidden by a later one over its parent. Which mount holds a file
    /// is the kernel's to say, not the table's.
    #[cfg(target_os = "linux")]
    #[test]
    fn other_names_follow_the_mount_table() {
        let table = b"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 8:2 / /data rw,relatime shared:2 - ext4 /dev/sdb1 rw
31 22 8:2 /app/bin /opt/app rw,relatime shared:2 - ext4 /dev/sdb1 rw
32 22 8:2 /app/bin/host /run/host rw,relatime shared:2 - ext4 /dev/sdb1 rw
33 22 8:2 /my\\040files /mnt/my\\040files rw,relatime shared:2 - ext4 /dev/sdb1 rw
34 22 8:3 / /covered rw,relatime - ext4 /dev/sdc1 rw
35 22 8:4 /sub /covered rw,relatime - ext4 /dev/sdd1 rw
36 22 8:4 / /whole rw,relatime - ext4 /dev/sdd1 rw
40 22 8:5 / /mnt/a/b rw,relatime - tmpfs tmpfs rw
41 22 8:6 / /mnt/a rw,relatime - tmpfs tmpfs rw
42 22 8:6 / /srv/w/y rw,relatime - tmpfs tmpfs rw
50 22 8:7 /no\xc2\xa0break /mnt/no\xc2\xa0break rw,relatime - ext4 /dev/sde1 rw
51 22 8:7 / /vol rw,relatime - ext4 /dev/sde1 rw
52 22 8:8 / /mnt/form\x0cfeed\rreturn rw,relatime - ext4 /dev/sdf1 rw
53 22 8:8 /x /again rw,relatime - ext4 /dev/sdf1 rw
";
        let mounts = parse_mounts(table);
        for (name, mount, path, want) in [
            (
                "a directory of the volume mounted again",
                31,
                "/opt/app/host",
                vec!["/data/app/bin/host", "/run/host"],
            ),
            (
                "the same file from the whole volume",
                30,
                "/data/app/bin/host",
                vec!["/opt/app/host", "/run/host"],
            ),
            (
                "a file mounted alone",
                32,
                "/run/host",
                vec!["/data/app/bin/host", "/opt/app/host"],
            ),
            (
                "a file of the volume that is mounted once",
                30,
                "/data/other/file",
                vec![],
            ),
            (
                "a name that only begins like the mounted directory",
                30,
                "/data/app/binary",
                vec![],
            ),
            ("a file on the root filesystem", 22, "/usr/bin/host", vec![]),
            (
                "a name with a space",
                33,
                "/mnt/my files/x",
                vec!["/data/my files/x"],
            ),
            (
                "under a mount that covers another",
                35,
                "/covered/x",
                vec!["/whole/sub/x"],
            ),
            (
                "in the mount over a hidden mount's parent",
                41,
                "/mnt/a/b/host",
                vec!["/srv/w/y/b/host"],
            ),
            // The kernel writes a space, a tab, a newline and a backslash as
            // escapes and separates fields with a space. Any other white
            // space in a name is part of the name.
            (
                "a mount point with a no-break space",
                50,
                "/mnt/no\u{a0}break/host",
                vec!["/vol/no\u{a0}break/host"],
            ),
            (
                "a mount point with a form feed and a carriage return",
                52,
                "/mnt/form\x0cfeed\rreturn/x/host",
                vec!["/again/host"],
            ),
        ] {
            let mut got: Vec<String> = other_names(&mounts, mount, path.as_bytes())
                .unwrap_or_else(|| panic!("{name}: not placed"))
                .into_iter()
                .map(|n| String::from_utf8(n).unwrap())
                .collect();
            got.sort();
            assert_eq!(got, want, "{name}");
        }
        for (name, mount, path) in [
            ("a mount the table does not list", 99, "/data/app/bin/host"),
            (
                "a mount the table has somewhere else",
                36,
                "/data/app/bin/host",
            ),
        ] {
            assert!(
                other_names(&mounts, mount, path.as_bytes()).is_none(),
                "{name}"
            );
        }
    }

    /// Linux marks the name of a running program that was replaced on disk,
    /// as a package upgrade does. The name without the mark is where the
    /// program's next start comes from, so that is the file to check.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_replaced_executable_keeps_its_name() {
        use std::path::PathBuf;
        for (given, want) in [
            ("/opt/app/bin/host (deleted)", "/opt/app/bin/host"),
            ("/opt/app/bin/host", "/opt/app/bin/host"),
            ("/opt/app (deleted)/host", "/opt/app (deleted)/host"),
        ] {
            assert_eq!(
                without_deleted_mark(PathBuf::from(given)),
                PathBuf::from(want)
            );
        }
    }

    /// A file with a second hard link can be changed through that link, so a
    /// write path that holds one covers the file. A link anywhere else
    /// changes nothing: cargo itself links `target/debug/<name>` to its copy
    /// under `deps`, and a worker cannot make a link of its own.
    #[test]
    fn check_outside_write_paths_finds_hard_links() {
        let base = std::env::temp_dir().join(format!("ntc-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in ["bin", "other", "elsewhere"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        let base = std::fs::canonicalize(&base).unwrap();
        let bin = base.join("bin").join("stage");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let outside = base.join("elsewhere").join("hard");
        std::fs::hard_link(&bin, &outside).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_string();
        let other = base.join("other");
        let files = [bin.clone()];

        let got = check_outside_write_paths(&[s(&other)], &files);
        assert!(got.is_ok(), "a link outside every write path: {got:?}");
        assert!(check_outside_write_paths(&[], &files).is_ok());
        let msg = check_outside_write_paths(&[s(&base.join("elsewhere"))], &files)
            .expect_err("a write path holding the link")
            .to_string();
        assert!(
            msg.contains(&format!("through its hard link {}", outside.display())),
            "{msg}"
        );

        // Several files are checked in one pass; the error names the linked one.
        let single = base.join("bin").join("single");
        std::fs::write(&single, b"#!/bin/sh\n").unwrap();
        let msg = check_outside_write_paths(&[s(&base.join("elsewhere"))], &[single, bin.clone()])
            .expect_err("the second of two files")
            .to_string();
        assert!(
            msg.contains(&format!("change {}, which", bin.display())),
            "{msg}"
        );

        // A link deep under a write path, the path named through a symbolic link.
        let deep = other.join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::hard_link(&bin, deep.join("hard")).unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        for write in [s(&other), s(&alias)] {
            let msg = check_outside_write_paths(std::slice::from_ref(&write), &files)
                .expect_err("a link deep inside")
                .to_string();
            assert!(
                msg.contains(&format!("entry {write} would let")) && msg.contains("a/b/hard"),
                "{msg}"
            );
        }

        // A directory that cannot be read may hold a link: refused, not passed.
        if unsafe { geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&deep, std::fs::Permissions::from_mode(0o000)).unwrap();
            let got = check_outside_write_paths(&[s(&other)], &files);
            std::fs::set_permissions(&deep, std::fs::Permissions::from_mode(0o700)).unwrap();
            let msg = got.expect_err("an unreadable directory").to_string();
            assert!(msg.contains(&s(&deep)), "{msg}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A program whose file was removed after it started, as an updater does
    /// when it installs the next version and deletes the old one. Nothing is
    /// there to rewrite, but a worker that can write where the file was can
    /// put one back, and the program's next start would run it. So the
    /// directories that are left above it are checked in its place.
    #[test]
    fn check_outside_write_paths_for_a_file_that_is_gone() {
        let base = std::env::temp_dir().join(format!("ntc-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let versions = base.join("app").join("versions");
        for d in [
            &versions,
            &base.join("app").join("other"),
            &base.join("project"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let link = base.join("project").join("to-versions");
        std::os::unix::fs::symlink(&versions, &link).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_string();
        let gone = versions.join("1.2").join("bin").join("app"); // 1.2 was removed whole
        for (name, write, covered) in [
            ("a project directory elsewhere", base.join("project"), false),
            (
                "a sibling of the directory that is left",
                base.join("app").join("other"),
                false,
            ),
            (
                "the removed directory itself, which grants nothing",
                versions.join("1.2"),
                false,
            ),
            ("the directory that is left", versions.clone(), true),
            ("a directory further up", base.clone(), true),
            (
                "a symbolic link to the directory that is left",
                link.clone(),
                true,
            ),
        ] {
            let got = check_outside_write_paths(&[s(&write)], std::slice::from_ref(&gone));
            if covered {
                let msg = got.expect_err(name).to_string();
                let want = format!(
                    "entry {} would let the worker put a file at {}",
                    write.display(),
                    gone.display()
                );
                assert!(msg.contains(&want), "{name}: {msg}");
            } else {
                assert!(got.is_ok(), "{name}: {got:?}");
            }
        }

        // A symbolic link whose target is missing is not nothing: where it
        // leads cannot be examined.
        let dangling = base.join("app").join("current");
        std::os::unix::fs::symlink(versions.join("1.2"), &dangling).unwrap();
        let elsewhere = [s(&base.join("project"))];
        for file in [dangling.clone(), dangling.join("bin").join("app")] {
            let got = check_outside_write_paths(&elsewhere, std::slice::from_ref(&file));
            assert!(got.is_err(), "{}: accepted", file.display());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A binary is often reached through a symbolic link: a "current"
    /// directory that an updater points at the installed version, a name in a
    /// bin directory. The link decides which file runs. A worker that can
    /// replace a link on the way can point the name at a file of its own, so
    /// each link followed to reach the file is checked as the file is.
    #[test]
    fn check_outside_write_paths_covers_the_links_that_lead_to_a_file() {
        let base = std::env::temp_dir().join(format!("ntc-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let dir = |name: &str| {
            let d = base.join(name);
            std::fs::create_dir_all(&d).unwrap();
            d
        };
        let link = |target: &Path, name: std::path::PathBuf| {
            std::os::unix::fs::symlink(target, &name).unwrap();
            name
        };
        let (app, other) = (dir("opt/app"), dir("other"));
        let stage = app.join("stage");
        std::fs::write(&stage, b"#!/bin/sh\n").unwrap();
        let to_file = link(&stage, dir("links").join("stage"));
        let to_dir = link(&app, dir("current").join("app"));
        let relative = link(Path::new("../opt/app/stage"), dir("rel").join("stage"));
        let second = link(&stage, dir("b").join("second"));
        let first = link(&second, dir("a").join("first"));
        let s = |p: &Path| p.to_str().unwrap().to_string();
        for (name, file, write, refused) in [
            (
                "a link to the file, write path elsewhere",
                to_file.clone(),
                other.clone(),
                None,
            ),
            (
                "a link to the file, in a write path",
                to_file.clone(),
                base.join("links"),
                Some(to_file.clone()),
            ),
            (
                "a link to the file's directory, in a write path",
                to_dir.join("stage"),
                base.join("current"),
                Some(to_dir.clone()),
            ),
            (
                "a relative link, in a write path",
                relative.clone(),
                base.join("rel"),
                Some(relative.clone()),
            ),
            (
                "a relative link, write path elsewhere",
                relative.clone(),
                other.clone(),
                None,
            ),
            (
                "the first of two links, in a write path",
                first.clone(),
                base.join("a"),
                Some(first.clone()),
            ),
            (
                "the second of two links, in a write path",
                first.clone(),
                base.join("b"),
                Some(second.clone()),
            ),
            (
                "two links, write path elsewhere",
                first.clone(),
                other.clone(),
                None,
            ),
            (
                "a write path above the link",
                to_file.clone(),
                base.clone(),
                Some(base.clone()),
            ),
        ] {
            let got = check_outside_write_paths(&[s(&write)], std::slice::from_ref(&file));
            match refused {
                None => assert!(got.is_ok(), "{name}: {got:?}"),
                Some(named) => {
                    let msg = got.expect_err(name).to_string();
                    assert!(msg.contains(&s(&named)), "{name}: {msg}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A mount can be hidden: one filesystem mounted at a directory, then
    /// another over that directory's parent. The mount table still lists the
    /// first, at a path that now names a directory of the second. A binary
    /// there is in the second filesystem, and that one's other mounts are
    /// where else it can be reached. Needs root and CAP_SYS_ADMIN to mount.
    #[cfg(target_os = "linux")]
    #[test]
    fn check_outside_write_paths_is_not_misled_by_a_hidden_mount() {
        struct Mounted(Vec<std::path::PathBuf>, std::path::PathBuf);
        impl Drop for Mounted {
            fn drop(&mut self) {
                for target in self.0.iter().rev() {
                    let _ = Command::new("umount").arg(target).status();
                }
                let _ = std::fs::remove_dir_all(&self.1);
            }
        }
        let base = std::env::temp_dir().join(format!("ntc-hidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let (parent, write) = (base.join("mnt").join("a"), base.join("srv").join("w"));
        let (under, again) = (parent.join("b"), write.join("y"));
        std::fs::create_dir_all(&under).unwrap();
        std::fs::create_dir_all(&again).unwrap();
        let mut mounted = Mounted(Vec::new(), base.clone());
        let mut mount = |args: &[&str], target: &Path| {
            let done = Command::new("mount")
                .args(args)
                .arg(target)
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if done {
                mounted.0.push(target.to_path_buf());
            }
            done
        };
        // Soon hidden; then, over its parent, the one that holds the binary.
        if !mount(&["-t", "tmpfs", "tmpfs"], &under) || !mount(&["-t", "tmpfs", "tmpfs"], &parent) {
            eprintln!("  hidden mount: cannot mount here; run as root with CAP_SYS_ADMIN");
            return;
        }
        std::fs::create_dir(&under).unwrap();
        let binary = under.join("host");
        std::fs::write(&binary, b"#!/bin/sh\n").unwrap();
        let writes = [write.to_str().unwrap().to_string()];
        let files = [binary.clone()];
        let got = check_outside_write_paths(&writes, &files);
        assert!(got.is_ok(), "before the second mount: {got:?}");
        assert!(mount(&["--bind", parent.to_str().unwrap()], &again));
        let msg = check_outside_write_paths(&writes, &files)
            .expect_err("a write path over another mount of the binary's filesystem")
            .to_string();
        assert!(
            msg.contains(&format!(
                "entry {} would let the worker change {}",
                writes[0],
                binary.display()
            )),
            "{msg}"
        );
    }

    /// The binary's own directory mounted again under a write path, the
    /// binary named by its first path. The mount table gives its other name
    /// where it shows the binary's mount; where it does not (see the next
    /// test), the write path is searched for the file itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn check_outside_write_paths_finds_the_binarys_directory_under_a_write_path() {
        let base = std::env::temp_dir().join(format!("ntc-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let (bin, write) = (base.join("volume").join("bin"), base.join("write"));
        let below = write.join("a").join("sub");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&below).unwrap();
        let binary = bin.join("host");
        std::fs::write(&binary, b"#!/bin/sh\n").unwrap();
        let writes = [write.to_str().unwrap().to_string()];
        let files = [binary.clone()];
        let got = check_outside_write_paths(&writes, &files);
        assert!(got.is_ok(), "before the mount: {got:?}");
        let bound = Command::new("mount")
            .arg("--bind")
            .args([&bin, &below])
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !bound {
            eprintln!("  mounted directory: cannot mount here; run as root with CAP_SYS_ADMIN");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let got = check_outside_write_paths(&writes, &files);
        let unmounted = Command::new("umount")
            .arg(&below)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if unmounted {
            let _ = std::fs::remove_dir_all(&base);
        }
        let msg = got
            .expect_err("the binary's directory mounted under the write path")
            .to_string();
        let want = format!(
            "entry {} would let the worker change {}, which runs outside the sandbox and is also mounted at {}",
            writes[0],
            binary.display(),
            below.join("host").display()
        );
        assert!(msg.contains(&want), "{msg}");
    }

    /// Marks the tests run again inside a chroot by the test below.
    #[cfg(target_os = "linux")]
    const INSIDE_CHROOT_ENV: &str = "NTCONFINE_TEST_INSIDE_CHROOT";

    /// A program in a chroot whose root directory is not a mount point: the
    /// mount that holds its files is mounted above its root, and the mount
    /// table, which shows only what is below the root, leaves it out. The
    /// checks must give the same answers there. This runs every test of
    /// them again inside such a chroot, the ones that mount included. Needs
    /// root and CAP_SYS_ADMIN.
    #[cfg(target_os = "linux")]
    #[test]
    fn write_path_checks_hold_where_the_mount_table_lacks_the_mount() {
        if std::env::var_os(INSIDE_CHROOT_ENV).is_some() {
            return;
        }
        // The system directories are mounted in the chroot read-only, and
        // the chroot is removed only once every one of them is unmounted:
        // removing it otherwise would remove what is mounted there.
        struct Chroot(std::path::PathBuf, Vec<std::path::PathBuf>);
        impl Drop for Chroot {
            fn drop(&mut self) {
                let mut clear = true;
                for target in self.1.iter().rev() {
                    clear &= Command::new("umount")
                        .arg(target)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                }
                if clear {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
        }
        let root = std::env::temp_dir().join(format!("ntc-chroot-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut chroot = Chroot(std::fs::canonicalize(&root).unwrap(), Vec::new());
        let root = chroot.0.clone();
        let mut mount = |args: &[&str], target: &Path| {
            let done = Command::new("mount")
                .args(args)
                .arg(target)
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if done {
                chroot.1.push(target.to_path_buf());
            }
            done
        };
        for d in ["bin", "proc", "tmp"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        if !mount(&["-t", "proc", "proc"], &root.join("proc")) {
            eprintln!("  chroot: cannot mount here; run as root with CAP_SYS_ADMIN");
            return;
        }
        // The tests inside send what mount(8) prints to /dev/null.
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::fs::write(root.join("dev").join("null"), b"").unwrap();
        assert!(mount(
            &["--bind", "/dev/null"],
            &root.join("dev").join("null")
        ));
        // What this program and mount(8) are linked with.
        for dir in ["usr", "lib", "lib64"] {
            let (system, inside) = (Path::new("/").join(dir), root.join(dir));
            match std::fs::symlink_metadata(&system) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    std::os::unix::fs::symlink(std::fs::read_link(&system).unwrap(), &inside)
                        .unwrap();
                }
                Ok(_) => {
                    std::fs::create_dir_all(&inside).unwrap();
                    assert!(mount(&["-o", "bind,ro", system.to_str().unwrap()], &inside));
                }
                Err(_) => {}
            }
        }
        std::fs::copy(
            std::env::current_exe().unwrap(),
            root.join("bin").join("tests"),
        )
        .unwrap();
        let out = Command::new("chroot")
            .arg(&root)
            .args(["/bin/tests", "--test-threads=1", "--nocapture"])
            .args(["check_outside_write_paths", "inside_the_chroot"])
            .env_clear()
            .env(INSIDE_CHROOT_ENV, "1")
            .env("TMPDIR", "/tmp")
            .env("PATH", "/usr/sbin:/usr/bin")
            .output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.status.success(),
            "the checks inside a chroot:\n{stdout}\n{stderr}"
        );
        let ran = [
            "inside_the_chroot_the_mount_table_lacks_the_mount",
            "check_outside_write_paths_is_not_misled_by_a_hidden_mount",
            "check_outside_write_paths_finds_the_binarys_directory_under_a_write_path",
            "check_outside_write_paths_compares_files",
        ]
        .iter()
        .all(|test| stdout.contains(&format!("{test} ... ok")));
        assert!(
            ran && !stderr.contains("cannot mount here"),
            "not every check ran inside the chroot:\n{stdout}\n{stderr}"
        );
    }

    /// Inside the chroot of the test above, the mount table must not show
    /// the mount that holds this program: otherwise that test tests nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn inside_the_chroot_the_mount_table_lacks_the_mount() {
        if std::env::var_os(INSIDE_CHROOT_ENV).is_none() {
            return;
        }
        use std::os::unix::ffi::OsStrExt;
        let exe = std::env::current_exe().unwrap();
        let meta = std::fs::metadata(&exe).unwrap();
        let id = mount_id_of(&exe, meta.dev(), meta.ino()).unwrap();
        let names = other_names(&mount_table().unwrap(), id, exe.as_os_str().as_bytes());
        assert!(
            names.is_none(),
            "the mount table shows mount {id}, which holds {}",
            exe.display()
        );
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

    /// An updater repoints a link on the way to the stage while workers are
    /// being started. The stage that is run must be one whose own place was
    /// checked against the policy: resolving the name once to choose the file
    /// and again to check it lets the link change in between, and a stage
    /// inside a write path then runs, outside any confinement.
    #[test]
    fn a_stage_switched_while_it_is_started_is_never_run_from_a_write_path() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        let base = std::env::temp_dir().join(format!("ntc-switched-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(&base).unwrap();
        let (outside, inside, links) = (
            base.join("outside"),
            base.join("inside"),
            base.join("links"),
        );
        for d in [&outside, &inside, &links] {
            std::fs::create_dir(d).unwrap();
        }
        let script = |path: &Path, body: &str| {
            std::fs::write(path, body).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let good = outside.join("ntconfine-stage");
        let bad = inside.join("ntconfine-stage");
        // The stage that may run reads its spec to the end, as a stage does.
        script(&good, "#!/bin/sh\ncat <&4 >/dev/null\n");
        // The stage that must not run leaves a mark, named from its own path
        // ($0): no path is written into the script, where a space would
        // split it.
        script(&bad, "#!/bin/sh\n: > \"$0.ran\"\n");
        // The mark is beside whichever name the stage was run by: its own, or
        // the link's, were a launch to go through the link.
        let marks = [
            inside.join("ntconfine-stage.ran"),
            links.join("ntconfine-stage.ran"),
        ];
        let link = links.join("ntconfine-stage");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let mut pol = Policy::default();
        pol.write_paths.push(inside.to_str().unwrap().to_string());
        let spec = StageSpec::new("/bin/true", vec![], pol);

        let stop = Arc::new(AtomicBool::new(false));
        let switcher = {
            let (stop, link, good, bad) = (stop.clone(), link.clone(), good.clone(), bad.clone());
            thread::spawn(move || {
                let next = link.with_extension("next");
                let mut to_bad = true;
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&next);
                    let target = if to_bad { &bad } else { &good };
                    if std::os::unix::fs::symlink(target, &next).is_ok() {
                        let _ = std::fs::rename(&next, &link);
                    }
                    to_bad = !to_bad;
                }
            })
        };

        let (mut started, mut refused, mut ran_it) = (0, 0, false);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < until && !ran_it {
            match start_stage(&link, &spec) {
                Ok(mut proc) => {
                    started += 1;
                    // Until the stage has exited and closed its end.
                    let _ = (&proc.conn).read_to_end(&mut Vec::new());
                    let _ = proc.close();
                }
                Err(_) => refused += 1,
            }
            ran_it = marks.iter().any(|m| m.exists());
        }
        stop.store(true, Ordering::Relaxed);
        switcher.join().unwrap();
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            !ran_it,
            "start_stage ran the stage inside the write path {} (after {started} starts, {refused} refusals)",
            inside.display()
        );
        assert!(
            started > 0 && refused > 0,
            "the link led to one stage throughout ({started} starts, {refused} refusals): nothing was tried"
        );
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
