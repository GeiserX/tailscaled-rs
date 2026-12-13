//! `tailnetd` ignores malformed or empty `PORT` environment values and falls back to the platform
//! default port, matching Go `cmd/tailscaled/tailscaled.go:107-122` (`defaultPort`).

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn assert_daemon_starts_with_port_env(label: &str, port_value: &str) {
    let dir =
        std::env::temp_dir().join(format!("tailnetd-port-env-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp state dir");
    let sock = dir.join("tailnetd.sock");

    let mut child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(&sock)
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .env("PORT", port_value)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tailnetd");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll tailnetd") {
            let output = child.wait_with_output().expect("collect tailnetd output");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let _ = std::fs::remove_dir_all(&dir);
            panic!("tailnetd exited early ({status}) with PORT={port_value:?}; stderr:\n{stderr}");
        }
        if UnixStream::connect(&sock).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let _ = child.kill();
    let output = child.wait_with_output().expect("reap tailnetd");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        ready,
        "tailnetd did not bind its LocalAPI socket within 5s with PORT={port_value:?}; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn malformed_port_env_does_not_fail_startup() {
    assert_daemon_starts_with_port_env("malformed", "notaport");
}

#[test]
fn empty_port_env_does_not_fail_startup() {
    assert_daemon_starts_with_port_env("empty", "");
}
