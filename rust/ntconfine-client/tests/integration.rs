// Copyright (c) 2026 Neomantra Corp. Licensed under the MIT License.

use ntconfine_client::{start_stage, start_stage_in, Policy, StageSpec};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::io::{FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--rust-worker-probe" {
        run_worker_probe(&args[2]);
        return;
    }

    if args.len() >= 2 && args[1] == "--rust-worker-sleep" {
        std::thread::sleep(Duration::from_secs(2));
        return;
    }
    if args.len() >= 5 && args[1] == "--rust-worker-agent" {
        run_worker_agent(&args[2], &args[3], &args[4]);
        return;
    }

    println!("running 3 tests");
    test_rust_stage_confinement();
    println!("test test_rust_stage_confinement ... ok");
    test_rust_agent_policy_fields();
    println!("test test_rust_agent_policy_fields ... ok");
    test_rust_refuses_write_paths_over_binaries();
    println!("test test_rust_refuses_write_paths_over_binaries ... ok\n\ntest result: ok. 3 passed; 0 failed");
}

/// A policy that lets the worker write where the stage or this program is
/// would let it run its code unconfined the next time either starts, so
/// `start_stage` refuses it before starting anything.
fn test_rust_refuses_write_paths_over_binaries() {
    let stage_bin = std::fs::canonicalize(stage_binary()).expect("stage binary");
    let exe =
        std::fs::canonicalize(std::env::current_exe().expect("current_exe")).expect("canonicalize");
    for (name, covered) in [("the stage", &stage_bin), ("this program", &exe)] {
        let dir = covered
            .parent()
            .expect("parent")
            .to_str()
            .unwrap()
            .to_string();
        let mut pol = Policy::default_policy();
        pol.exec_paths.push(exe.to_str().unwrap().to_string());
        pol.write_paths.push(dir.clone());
        let spec = StageSpec::new(
            exe.to_str().unwrap(),
            vec!["--rust-worker-sleep".to_string()],
            pol,
        );
        match start_stage(&stage_bin, &spec) {
            Ok(mut proc) => {
                let _ = proc.close();
                panic!("write_paths [{dir}] covering {name}: started, want it refused");
            }
            Err(e) => {
                let msg = e.to_string();
                let want = format!(
                    "would let the worker change {}, which runs outside the sandbox",
                    covered.display()
                );
                assert!(
                    msg.contains(&want),
                    "write_paths [{dir}] covering {name}: {msg}; want {want:?}"
                );
            }
        }
    }

    // The stage named through a symbolic link, the link in a write path and
    // the stage itself outside: whoever can replace the link chooses the
    // stage every later worker starts through.
    let links = std::env::temp_dir().join(format!("ntc-stage-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&links);
    std::fs::create_dir_all(&links).expect("create the link directory");
    let links = std::fs::canonicalize(&links).expect("canonicalize");
    let link = links.join("ntconfine-stage");
    std::os::unix::fs::symlink(&stage_bin, &link).expect("symlink");
    let mut pol = Policy::default_policy();
    pol.exec_paths.push(exe.to_str().unwrap().to_string());
    pol.write_paths.push(links.to_str().unwrap().to_string());
    let spec = StageSpec::new(
        exe.to_str().unwrap(),
        vec!["--rust-worker-sleep".to_string()],
        pol,
    );
    let got = start_stage(&link, &spec);
    let _ = std::fs::remove_dir_all(&links);
    match got {
        Ok(mut proc) => {
            let _ = proc.close();
            panic!("a write path holding the link to the stage: started, want it refused");
        }
        Err(e) => {
            let msg = e.to_string();
            let want = format!(
                "would let the worker replace the symbolic link {}",
                link.display()
            );
            assert!(msg.contains(&want), "{msg}; want {want:?}");
        }
    }
}

/// Connects to a Unix socket and reads the greeter's line, so "true" means
/// data crossed, not only that connect returned.
fn greeted(path: &str) -> bool {
    let Ok(mut c) = UnixStream::connect(path) else {
        return false;
    };
    let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 5];
    c.read_exact(&mut buf).is_ok() && &buf == b"hello"
}

fn run_worker_agent(write_dir: &str, proxy: &str, other: &str) {
    let mut conn = unsafe { UnixStream::from(OwnedFd::from_raw_fd(3)) };
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    // std::fs::write opens with O_TRUNC, as most programs do.
    let target = PathBuf::from(write_dir).join("out.txt");
    let write_new = std::fs::write(&target, b"first version, the longer one").is_ok();
    let overwrite = std::fs::write(&target, b"second").is_ok();
    // Start a process and stop it, as a shell or a timeout would.
    let kill_child = match Command::new(std::env::current_exe().unwrap())
        .args(["--rust-worker-sleep"])
        .spawn()
    {
        Ok(mut child) => {
            let ok = Command::new("/bin/kill")
                .arg(child.id().to_string())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = child.wait();
            ok.to_string()
        }
        Err(_) => "nochild".to_string(),
    };
    let report = format!(
        "cwd={cwd} write_new={write_new} overwrite={overwrite} proxy={} other={} kill_child={kill_child}\n",
        greeted(proxy),
        greeted(other)
    );
    let _ = conn.write_all(report.as_bytes());
    let _ = conn.shutdown(std::net::Shutdown::Write);
}

fn stage_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root");
    std::env::var_os("NTCONFINE_STAGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("bin").join("ntconfine-stage"))
}

fn start_greeter(path: &std::path::Path) {
    let listener = UnixListener::bind(path).expect("bind greeter");
    std::thread::spawn(move || {
        for c in listener.incoming().flatten() {
            let mut c = c;
            let _ = c.write_all(b"hello\n");
        }
    });
}

/// Runs the agent worker under `policy` and returns its report and stderr. An
/// empty report means the stage refused to start the worker.
fn run_agent(policy: Policy, dir: Option<&std::path::Path>, args: [&str; 3]) -> (String, String) {
    let self_exe = std::env::current_exe().expect("current_exe");
    let self_exe = std::fs::canonicalize(&self_exe).unwrap_or(self_exe);
    let mut policy = policy;
    policy
        .exec_paths
        .push(self_exe.to_string_lossy().into_owned());
    let mut worker_args = vec!["--rust-worker-agent".to_string()];
    worker_args.extend(args.iter().map(|s| s.to_string()));
    let spec = StageSpec::new(self_exe.to_string_lossy().into_owned(), worker_args, policy);
    let mut proc = start_stage_in(stage_binary(), &spec, dir).expect("start_stage_in");
    let mut report = String::new();
    let _ = proc.conn.read_to_string(&mut report);
    let _ = proc.close();
    (report, proc.stderr())
}

/// The fields added for agent workloads: `allow_truncate`, `proxy_socket`,
/// and the working directory. (`gpu` needs GPU hardware and is covered only
/// by the unit tests.)
fn test_rust_agent_policy_fields() {
    let pid = std::process::id();
    // A Unix socket path must be short, so not std::env::temp_dir() on macOS.
    let raw = PathBuf::from(format!("/tmp/ntc-rs-{pid}"));
    let _ = std::fs::remove_dir_all(&raw);
    std::fs::create_dir_all(raw.join("w")).expect("create dirs");
    std::fs::create_dir_all(raw.join("s")).expect("create dirs");
    let base = std::fs::canonicalize(&raw).expect("canonicalize");
    let write_dir = base.join("w");
    let proxy = base.join("s").join("proxy.sock");
    let other = base.join("s").join("other.sock");
    start_greeter(&proxy);
    start_greeter(&other);
    let (w, p, o) = (
        write_dir.to_str().unwrap(),
        proxy.to_str().unwrap(),
        other.to_str().unwrap(),
    );
    let base_policy = || {
        let mut pol = Policy::default_policy();
        pol.write_paths.push(w.to_string());
        pol
    };

    // 1. allow_truncate and a working directory; no proxy socket, so no
    //    Unix socket is reachable, the one named "proxy" included.
    let mut pol = base_policy();
    pol.allow_truncate = true;
    pol.allow_signals = true;
    pol.exec_paths.push("/bin/kill".to_string());
    pol.exec_paths.push("/usr/bin/kill".to_string());
    let (report, stderr) = run_agent(pol, Some(&write_dir), [w, p, o]);
    // With allow_signals a Linux worker can stop a process it started. (A
    // macOS worker cannot start one at all.)
    let want_kill = if cfg!(target_os = "linux") {
        "kill_child=true"
    } else {
        "kill_child=nochild"
    };
    assert!(
        report.contains(want_kill),
        "allow_signals: want {want_kill:?} in report={report:?} stderr={stderr:?}"
    );
    for want in [
        format!("cwd={w} "),
        "write_new=true".into(),
        "overwrite=true".into(),
        "proxy=false".into(),
        "other=false".into(),
    ] {
        assert!(
            report.contains(&want),
            "allow_truncate: want {want:?} in report={report:?} stderr={stderr:?}"
        );
    }
    assert_eq!(
        std::fs::read(write_dir.join("out.txt")).ok().as_deref(),
        Some(&b"second"[..])
    );

    // 2. Without allow_truncate the Linux stage refuses every O_TRUNC open.
    let _ = std::fs::remove_file(write_dir.join("out.txt"));
    let (report, stderr) = run_agent(base_policy(), Some(&write_dir), [w, p, o]);
    let want = if cfg!(target_os = "linux") {
        "overwrite=false"
    } else {
        "overwrite=true"
    };
    assert!(
        report.contains(want),
        "no allow_truncate: want {want:?} in report={report:?} stderr={stderr:?}"
    );
    assert!(
        !report.contains("kill_child=true"),
        "no allow_signals, but the worker stopped its child: report={report:?}"
    );

    // 3. A proxy socket: the worker reaches it and no other socket. Where the
    //    kernel cannot pin one socket (Linux before 7.1) the stage must refuse
    //    to start the worker, and say why.
    let mut pol = base_policy();
    pol.proxy_socket = p.to_string();
    let (report, stderr) = run_agent(pol, Some(&write_dir), [w, p, o]);
    if report.is_empty() {
        assert!(
            cfg!(target_os = "linux") && stderr.contains("proxy socket needs Landlock ABI"),
            "proxy socket: the worker did not start, and not for the expected reason: stderr={stderr:?}"
        );
        println!("  proxy socket: refused by this kernel, as designed ({stderr})");
    } else {
        assert!(
            report.contains("proxy=true") && report.contains("other=false"),
            "proxy socket: report={report:?} stderr={stderr:?}"
        );
        println!("  proxy socket: enforced (reached the proxy socket, refused the other)");
    }
    let _ = std::fs::remove_dir_all(&base);
}

fn run_worker_probe(tmp_dir: &str) {
    let mut conn = unsafe { UnixStream::from(OwnedFd::from_raw_fd(3)) };
    let mut req = [0u8; 4];
    if conn.read_exact(&mut req).is_err() || &req != b"ping" {
        std::process::exit(2);
    }

    let env_empty = std::env::vars_os().next().is_none();
    let allowed_ok = std::fs::read_to_string(PathBuf::from(tmp_dir).join("allowed.txt"))
        .map(|s| s == "hello from rust")
        .unwrap_or(false);
    let passwd_denied = std::fs::read("/etc/passwd").is_err();
    let write_denied = std::fs::write(PathBuf::from(tmp_dir).join("new.txt"), b"x").is_err();
    let addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    let net_denied = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err();

    let report = format!(
        "env_empty={env_empty} allowed_ok={allowed_ok} passwd_denied={passwd_denied} write_denied={write_denied} net_denied={net_denied}\n"
    );
    let _ = conn.write_all(report.as_bytes());
    let _ = conn.shutdown(std::net::Shutdown::Write);
}

fn test_rust_stage_confinement() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root");
    let stage_bin = std::env::var_os("NTCONFINE_STAGE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("bin").join("ntconfine-stage"));
    if !stage_bin.exists() {
        let status = Command::new("go")
            .current_dir(repo_root)
            .env("CGO_ENABLED", "0")
            .args([
                "build",
                "-o",
                stage_bin.to_str().unwrap(),
                "./cmd/ntconfine-stage",
            ])
            .status()
            .expect("failed to invoke go build for ntconfine-stage");
        assert!(status.success(), "go build ntconfine-stage failed");
    }

    let raw_tmp = std::env::temp_dir().join(format!("ntconfine-rust-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&raw_tmp);
    std::fs::create_dir_all(&raw_tmp).expect("create temp dir");
    let tmp_dir = std::fs::canonicalize(&raw_tmp).expect("canonicalize temp dir");
    let allowed_file = tmp_dir.join("allowed.txt");
    std::fs::write(&allowed_file, b"hello from rust").expect("write allowed.txt");

    let self_exe = std::env::current_exe().expect("current_exe");
    let self_exe = std::fs::canonicalize(&self_exe).unwrap_or(self_exe);

    let mut policy = Policy::default_policy();
    policy
        .read_paths
        .push(tmp_dir.to_string_lossy().into_owned());
    policy
        .exec_paths
        .push(self_exe.to_string_lossy().into_owned());

    let spec = StageSpec::new(
        self_exe.to_string_lossy().into_owned(),
        vec![
            "--rust-worker-probe".into(),
            tmp_dir.to_string_lossy().into_owned(),
        ],
        policy,
    );

    let mut proc = start_stage(&stage_bin, &spec).expect("start_stage");
    if let Err(e) = proc.conn.write_all(b"ping") {
        let _ = proc.close();
        panic!("write ping failed: {e}; stderr={:?}", proc.stderr());
    }

    let mut report = String::new();
    let read_res = proc.conn.read_to_string(&mut report);
    let close_res = proc.close();
    let stderr = proc.stderr();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Err(e) = read_res {
        panic!("read probe report failed: {e}; close={close_res:?}; stderr={stderr:?}");
    }
    if let Err(e) = close_res {
        panic!("close stage process failed: {e}; stderr={stderr:?}");
    }

    assert!(
        report.contains("env_empty=true"),
        "expected empty env in confined worker, got report={report:?} stderr={stderr:?}"
    );
    assert!(
        report.contains("allowed_ok=true"),
        "expected allowed read to succeed, got report={report:?} stderr={stderr:?}"
    );
    assert!(
        report.contains("passwd_denied=true"),
        "expected /etc/passwd read to be denied, got report={report:?} stderr={stderr:?}"
    );
    assert!(
        report.contains("write_denied=true"),
        "expected write to read-only dir to be denied, got report={report:?} stderr={stderr:?}"
    );
    assert!(
        report.contains("net_denied=true"),
        "expected outbound TCP connect to be denied, got report={report:?} stderr={stderr:?}"
    );
}
