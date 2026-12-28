//! Go v1.106.0 cmd/tailscale/cli/debug.go:274-285,666-718. Exercise the real CLI over
//! a private Unix socket. Keep the writer open so a bounded watch cannot rely on EOF.

use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::timeout;

async fn watch(args: &[&str], frames: &str) -> (Value, Output) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("ipn-{}-{id}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
    cmd.arg("--socket")
        .arg(&path)
        .args(["debug", "watch-ipn"])
        .args(args);
    let client = tokio::task::spawn_blocking(move || cmd.output().unwrap());
    // Do not wait for the client here as well: with a negative count it can be gone before this looks
    // at the connection, which then still waits to be accepted.
    let Ok(accepted) = timeout(Duration::from_secs(10), listener.accept()).await else {
        std::fs::remove_file(&path).unwrap();
        let out = client.await.unwrap();
        panic!("did not connect: {}", String::from_utf8_lossy(&out.stderr));
    };
    let accepted = accepted.unwrap().0;
    std::fs::remove_file(&path).unwrap();
    let mut socket = BufReader::new(accepted);
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    socket.write_all(frames.as_bytes()).await.unwrap();
    let out = timeout(Duration::from_secs(10), client)
        .await
        .expect("watch should exit while the daemon is still connected")
        .unwrap();
    (serde_json::from_str(&line).unwrap(), out)
}

const INITIAL: &str = r#"{"kind":"notify","initial_status":{"state":"Stopped","peers":[]}}"#;
const UPDATE: &str = r#"{"kind":"notify", "state":"Starting"}"#;
const UNEXPECTED: &str = r#"{"kind":"ok","message":"ignored"}"#;
const ERROR: &str = r#"{"kind":"error","message":"end of test"}"#;

#[tokio::test]
async fn initial_status_counts_as_one_and_stops_before_the_next_frame() {
    let frames = format!("\n{UNEXPECTED}\n{INITIAL}\n{UPDATE}\n{ERROR}\n");
    let (request, out) = watch(&["--initial-status", "--count=1"], &frames).await;
    assert_eq!(request["cmd"], "watch");
    assert_eq!(request["initial_status"], true);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, format!("{INITIAL}\n").as_bytes());
}

#[tokio::test]
async fn zero_and_omitted_count_keep_streaming_until_daemon_error() {
    let frames = format!("{UPDATE}\n{UPDATE}\n{ERROR}\n");
    for args in [&["--count=0"][..], &[]] {
        let (request, out) = watch(args, &frames).await;
        assert_eq!(
            request,
            // Go's `--initial` and `--initial-suggested-exit-node` both default to false
            // (cmd/tailscale/cli/debug.go:274,281), so neither bit is asked for by default.
            json!({
                "cmd":"watch", "policy":true, "peer_changes":true, "peer_patches":true
            })
        );
        assert_eq!(out.stdout, format!("{UPDATE}\n{UPDATE}\n").as_bytes());
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(out.stderr, b"error: end of test\n");
    }
}

#[tokio::test]
async fn count_two_exits_on_an_open_stream_without_an_initial_status() {
    let frames = format!("{UPDATE}\n{UPDATE}\n");
    let (request, out) = watch(&["--initial-status=false", "--count", "2"], &frames).await;
    assert!(request.get("initial_status").is_none());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, frames.as_bytes());
}

#[tokio::test]
async fn negative_count_subscribes_but_never_reads_a_notification() {
    // Go uses a signed int and tests the bound before calling watcher.Next().
    for args in [
        &["--count=-1"][..],
        &["--count", "-0x1"],
        &["--count", "-0o1"],
        &["--count", "-0b1"],
    ] {
        let (request, out) = watch(args, "").await;
        assert_eq!(request["cmd"], "watch");
        assert!(out.status.success(), "{out:?}");
        assert!(out.stdout.is_empty());
    }
}

#[tokio::test]
async fn peer_changes_and_peer_patches_default_true_and_can_be_disabled() {
    // Go cmd/tailscale/cli/debug.go:283,285: --peer-changes and --peer-patches default true.
    let (request, out) = watch(
        &["--peer-changes=false", "--peer-patches=false", "--count=1"],
        &format!("{UPDATE}\n"),
    )
    .await;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(request, json!({ "cmd": "watch", "policy": true }));
}

#[tokio::test]
async fn remaining_go_watch_ipn_mask_flags_toggle_request_bits() {
    // Go cmd/tailscale/cli/debug.go:276-286,671-703.
    let (request, out) = watch(
        &[
            "--engine-updates",
            "--initial-drive-shares=true",
            "--initial-outgoing-files",
            "--initial-health",
            "--health-actions",
            "--initial-client-version",
            "--peer-wireguard-state",
            "--count=1",
        ],
        &format!("{UPDATE}\n"),
    )
    .await;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        request,
        json!({
            "cmd": "watch",
            "policy": true,
            "peer_changes": true,
            "peer_patches": true,
            "engine_updates": true,
            "initial_drive_shares": true,
            "initial_outgoing_files": true,
            "initial_health": true,
            "health_actions": true,
            "initial_client_version": true,
            "peer_wireguard_state": true,
        })
    );
}
