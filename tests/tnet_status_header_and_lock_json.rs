//! Go v1.106.0 parity tests for `status --header` (`cmd/tailscale/cli/status.go:58,159-162`)
//! and `lock status --json=<ver>` (`cmd/tailscale/cli/tailnet-lock.go:210,227-236`).

use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::timeout;

async fn roundtrip_cli(args: &[&str], reply: &str) -> (Value, Output) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cligaps-sl-{}-{id}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
    cmd.arg("--socket").arg(&path).args(args);
    let mut client = tokio::task::spawn_blocking(move || cmd.output().unwrap());

    let accepted = tokio::select! {
        res = listener.accept() => res.unwrap().0,
        res = &mut client => {
            let out = res.unwrap();
            let _ = std::fs::remove_file(&path);
            panic!(
                "tnet exited before connecting (code {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    let _ = std::fs::remove_file(&path);

    let mut socket = BufReader::new(accepted);
    let mut req_line = String::new();
    socket.read_line(&mut req_line).await.unwrap();
    socket.write_all(reply.as_bytes()).await.unwrap();
    socket.write_all(b"\n").await.unwrap();
    socket.shutdown().await.unwrap();

    let out = timeout(Duration::from_secs(10), client)
        .await
        .expect("tnet should exit after reply")
        .unwrap();
    (serde_json::from_str(&req_line).unwrap(), out)
}

fn status_reply() -> String {
    json!({
        "kind": "status",
        "state": "Running",
        "want_running": true,
        "self_name": "self-box",
        "self_ipv4": "100.64.0.1",
        "peers": [
            {
                "name": "peer-one",
                "ipv4": "100.64.0.2",
                "online": true,
                "is_exit_node": false
            }
        ],
        "prefs": {}
    })
    .to_string()
}

fn lock_status_reply() -> String {
    json!({
        "kind": "lock",
        "enabled": true,
        "head": "aum-head-123",
        "disabled": false
    })
    .to_string()
}

#[tokio::test]
async fn status_header_prints_column_headers_only_when_enabled() {
    let reply = status_reply();

    for args in [
        &["status", "--header"][..],
        &["status", "--header=true"][..],
    ] {
        let (req, out) = roundtrip_cli(args, &reply).await;
        assert_eq!(req["cmd"], "status");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        let peers_idx = lines
            .iter()
            .position(|l| l.starts_with("peers:"))
            .expect("peers line present");
        assert!(lines[peers_idx + 1].contains("Hostname"));
        assert!(lines[peers_idx + 1].contains("IP"));
        assert!(lines[peers_idx + 1].contains("Status"));
        assert!(lines[peers_idx + 2].contains("--------"));
        assert!(lines[peers_idx + 2].contains("--"));
        assert!(lines[peers_idx + 2].contains("------"));
        assert!(lines[peers_idx + 3].contains("peer-one"));
    }

    for args in [&["status"][..], &["status", "--header=false"][..]] {
        let (_req, out) = roundtrip_cli(args, &reply).await;
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains("Hostname"), "unexpected header: {stdout}");
        assert!(stdout.contains("peer-one"));
    }
}

#[tokio::test]
async fn status_header_ignored_with_json_and_omitted_without_peers() {
    let reply = status_reply();

    let (_req, out) = roundtrip_cli(&["status", "--header", "--json"], &reply).await;
    assert!(out.status.success(), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(v["BackendState"], "Running");

    let (_req, out) = roundtrip_cli(&["status", "--header", "--peers=false"], &reply).await;
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains("Hostname"),
        "no peer table, no header: {stdout}"
    );
}

#[tokio::test]
async fn lock_status_json_accepts_go_schema_versions_and_refuses_unknown() {
    let reply = lock_status_reply();

    // Bare --json, --json=true, --json=1 all emit schema 1 JSON.
    for args in [
        &["lock", "status", "--json"][..],
        &["lock", "status", "--json=true"][..],
        &["lock", "status", "--json=1"][..],
    ] {
        let (req, out) = roundtrip_cli(args, &reply).await;
        assert_eq!(req["cmd"], "lock_status");
        assert!(out.status.success(), "{out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        // Go's schema-1 `tslockjsonv1.StatusResponse` field names, not the old lowercase shape.
        assert_eq!(
            v,
            json!({
                "SchemaVersion": "1", "Enabled": true, "Head": "aum-head-123",
                "NodeKeySigned": false,
                "NodeKeySignature": {"SigKind": "invalid", "Signature": ""},
                "TrustedKeys": [],
            })
        );
    }

    // --json=false selects the human form.
    let (_req, out) = roundtrip_cli(&["lock", "status", "--json=false"], &reply).await;
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with("Tailnet Lock is ENABLED.\n\n"),
        "{stdout}"
    );

    // --json=0 and --json=2 are refused with Go's exact text (`unrecognised version: N`).
    for (flag, ver) in [("--json=0", 0), ("--json=2", 2)] {
        let (_req, out) = roundtrip_cli(&["lock", "status", flag], &reply).await;
        assert!(!out.status.success(), "{flag} must fail");
        assert!(out.stdout.is_empty(), "nothing printed on refusal");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(&format!("unrecognised version: {ver}")),
            "expected Go refusal in stderr, got: {stderr}"
        );
    }

    // Unparseable --json=bogus fails before connecting to any socket.
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .args([
            "--socket",
            "/nonexistent/tnet-lock-status-parse-test.sock",
            "lock",
            "status",
            "--json=bogus",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("parse error"),
        "expected Go parse error before daemon round-trip, got: {stderr}"
    );
}
