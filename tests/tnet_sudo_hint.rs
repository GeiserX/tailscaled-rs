//! End-to-end checks for the non-root access-denied sudo/operator hint on commands that exit
//! directly from their handlers (`tnet up`, `tnet up --json`, `tnet login`, `tnet lock disable`,
//! `tnet switch`, `tnet file cp`, `tnet debug portmap`).

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use tailscaled_rs::localapi::Response;

static UNIQUE: AtomicU64 = AtomicU64::new(0);

struct StubDaemon {
    socket: PathBuf,
}

impl StubDaemon {
    fn start(reply: Response) -> Self {
        let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
        let socket = std::env::temp_dir().join(format!("tnet-sh-{}-{n}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bind stub daemon socket");

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut line = String::new();
                if BufReader::new(stream.try_clone().expect("clone stub stream"))
                    .read_line(&mut line)
                    .is_err()
                {
                    break;
                }
                let mut body = serde_json::to_vec(&reply).expect("serialize stub reply");
                body.push(b'\n');
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        Self { socket }
    }

    fn run_tnet(&self, args: &[&str]) -> Output {
        tnet_command()
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .expect("spawn tnet")
    }
}

fn tnet_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
    cmd.env_remove("SSH_CONNECTION")
        .env_remove("SSH_CLIENT")
        .env_remove("SUDO_USER")
        .env_remove("TAILNETD_SOCKET")
        .env_remove("TAILNETD_STATE_DIR");
    cmd
}

/// The CLI's shell quoting for a retry command argument (`shell_quote_arg` in `src/bin/tnet.rs`).
fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        return arg.to_string();
    }
    if !arg.bytes().any(|b| b"\"$`\\!\n\r".contains(&b)) {
        return format!("\"{arg}\"");
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

impl Drop for StubDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn is_root() -> bool {
    // SAFETY: `getuid` has no preconditions and cannot fail.
    unsafe { libc::getuid() == 0 }
}

#[test]
fn up_and_up_json_print_sudo_hint_on_stderr_without_breaking_json() {
    if is_root() {
        return;
    }
    let stub = StubDaemon::start(Response::Error {
        message: "start access denied".to_string(),
    });

    let out = stub.run_tnet(&["up", "--accept-routes"]);
    assert!(!out.status.success(), "up must exit non-zero on denial");
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The operator setup targets the same daemon as the refused command.
    let operator_line = format!(
        "To not require root, use 'sudo tnet --socket {} set --operator=$USER' once.",
        shell_quote(stub.socket.to_str().expect("UTF-8 temp dir"))
    );
    assert!(
        stderr.contains(&operator_line),
        "expected {operator_line:?} on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("set --operator=$USER' once"),
        "expected operator hint on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("up --accept-routes"),
        "expected retry command on stderr, got: {stderr}"
    );

    let json_out = stub.run_tnet(&["up", "--accept-routes", "--json"]);
    assert!(
        !json_out.status.success(),
        "up --json must exit non-zero on denial"
    );
    let stdout = String::from_utf8_lossy(&json_out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must remain valid JSON");
    assert_eq!(parsed["Error"], "start access denied");
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert!(
        json_stderr.contains("set --operator=$USER' once"),
        "expected operator hint on stderr for --json, got: {json_stderr}"
    );
}

#[test]
fn login_prints_sudo_hint_on_first_request_denial() {
    if is_root() {
        return;
    }
    let stub = StubDaemon::start(Response::Error {
        message: "profile write access denied".to_string(),
    });

    let out = stub.run_tnet(&["login"]);
    assert!(!out.status.success(), "login must exit non-zero on denial");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("set --operator=$USER' once"),
        "expected operator hint on stderr for login, got: {stderr}"
    );
}

#[test]
fn lock_disable_hint_does_not_echo_disablement_secret() {
    if is_root() {
        return;
    }
    let stub = StubDaemon::start(Response::Error {
        message: "lock access denied".to_string(),
    });

    let secret = "0123456789abcdef0123456789abcdef";
    let out = stub.run_tnet(&["lock", "disable", secret]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("set --operator=$USER' once"),
        "expected generic operator hint on stderr, got: {stderr}"
    );
    assert!(
        !stderr.contains(secret),
        "disablement secret must not appear in stderr: {stderr}"
    );
}

/// Commands that exit straight from their own error branch still print the hint once.
#[test]
fn switch_file_cp_and_portmap_print_sudo_hint_on_denial() {
    if is_root() {
        return;
    }
    let cases: [(&str, &[&str]); 5] = [
        ("profiles access denied", &["switch", "work"]),
        ("profiles access denied", &["switch", "--list"]),
        (
            "file access denied",
            &["file", "cp", "/tmp/a.txt", "/tmp/b.txt", "peer:"],
        ),
        ("debug access denied", &["debug", "portmap"]),
        // The initial inbox listing of a waiting `file get` is refused
        // (Go `cmd/tailscale/cli/file.go:715-718`, returned by `runFileGet` at 795-804).
        ("file access denied", &["file", "get", "--wait", "/"]),
    ];
    for (message, args) in cases {
        let stub = StubDaemon::start(Response::Error {
            message: message.to_string(),
        });
        let out = stub.run_tnet(args);
        assert!(
            !out.status.success(),
            "{args:?} must exit non-zero on denial"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.matches("set --operator=$USER' once").count(),
            1,
            "expected exactly one operator hint for {args:?}, got: {stderr}"
        );
        assert!(
            stderr.contains(message),
            "expected the daemon's refusal for {args:?}, got: {stderr}"
        );
    }
}

/// A socket chosen by `TAILNETD_SOCKET` is named in both commands: sudo drops the variable, so
/// without it they would reach the system daemon instead.
#[test]
fn env_selected_socket_is_named_in_both_hint_commands() {
    if is_root() {
        return;
    }
    let stub = StubDaemon::start(Response::Error {
        message: "prefs write access denied".to_string(),
    });
    let out = tnet_command()
        .env("TAILNETD_SOCKET", &stub.socket)
        .args(["set", "--hostname=x"])
        .output()
        .expect("spawn tnet");
    assert!(!out.status.success(), "set must exit non-zero on denial");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let socket = shell_quote(stub.socket.to_str().expect("UTF-8 temp dir"));
    let retry = format!("Use 'sudo tnet --socket {socket} set --hostname=x'.");
    let operator = format!(
        "To not require root, use 'sudo tnet --socket {socket} set --operator=$USER' once."
    );
    assert!(
        stderr.contains(&retry),
        "expected {retry:?} on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains(&operator),
        "expected {operator:?} on stderr, got: {stderr}"
    );
}

/// A socket path that is not UTF-8 must not panic the hint path. The hint reads argv on every
/// daemon error, before it checks whether the error is a denial, so a failed connect to such a
/// socket (some filesystems refuse the name outright) exercises it.
#[test]
fn non_utf8_socket_does_not_panic_the_hint() {
    use std::os::unix::ffi::OsStrExt;
    if is_root() {
        return;
    }
    let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
    let mut name = format!("tnet-sh-{}-{n}-", std::process::id()).into_bytes();
    name.extend_from_slice(b"\xff.sock");
    let socket = std::env::temp_dir().join(std::ffi::OsStr::from_bytes(&name));
    let out = tnet_command()
        .arg("--socket")
        .arg(&socket)
        .args(["set", "--hostname=x"])
        .output()
        .expect("spawn tnet");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "the hint panicked: {stderr}");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected a normal error exit: {out:?}"
    );
}
