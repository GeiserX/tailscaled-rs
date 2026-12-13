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
        Command::new(env!("CARGO_BIN_EXE_tnet"))
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_CLIENT")
            .env_remove("SUDO_USER")
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .expect("spawn tnet")
    }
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
        stub.socket.display()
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
    let cases: [(&str, &[&str]); 4] = [
        ("profiles access denied", &["switch", "work"]),
        ("profiles access denied", &["switch", "--list"]),
        (
            "file access denied",
            &["file", "cp", "/tmp/a.txt", "/tmp/b.txt", "peer:"],
        ),
        ("debug access denied", &["debug", "portmap"]),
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
