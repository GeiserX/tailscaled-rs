//! Go v1.106.0 parity tests for `debug reload-config` (`cmd/tailscale/cli/debug.go:244-249`),
//! `debug prefs --pretty` (`debug.go:263,631-647`, `ipn/prefs.go:568-673`),
//! `debug metrics --watch` (`debug.go:144,938-989`), and
//! `debug watch-ipn --initial/--initial-suggested-exit-node` (`debug.go:274,281,666-704`).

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
    let path = std::env::temp_dir().join(format!("cligaps-dbg-{}-{id}.sock", std::process::id()));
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

#[tokio::test]
async fn debug_reload_config_aliases_reload_config() {
    let (req, out) = roundtrip_cli(
        &["debug", "reload-config"],
        &json!({ "kind": "reload_config", "reloaded": true }).to_string(),
    )
    .await;
    assert_eq!(req["cmd"], "reload_config");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "config reloaded\n");

    let (_req, out) = roundtrip_cli(
        &["debug", "reload-config"],
        &json!({ "kind": "reload_config", "reloaded": false }).to_string(),
    )
    .await;
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "config mode not in use\n"
    );
}

#[tokio::test]
async fn debug_prefs_pretty_prints_go_single_line_summary() {
    let reply = json!({
        "kind": "prefs",
        "hostname": "dev-box",
        "exit_node": "100.64.0.9",
        "advertise_exit_node": false,
        "advertise_routes": ["10.0.0.0/24"],
        "advertise_tags": ["tag:eng"],
        "accept_routes": true,
        "accept_dns": true,
        "shields_up": true,
        "ssh": true,
        "ssh_running": true,
        "tun": false,
        "advertise_connector": true,
        "auto_update": true,
        "update_check": true,
        "operator": "alice",
        "report_posture": true,
        "webclient": true,
        "exit_node_allow_lan_access": true
    })
    .to_string();

    for args in [
        &["debug", "prefs", "--pretty"][..],
        &["debug", "prefs", "--pretty=true"][..],
    ] {
        let (req, out) = roundtrip_cli(args, &reply).await;
        assert_eq!(req["cmd"], "get_prefs");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let line = stdout.trim_end_matches('\n');
        assert!(!line.contains('\n'), "expected single line: {stdout}");
        assert!(line.starts_with("Prefs{") && line.ends_with('}'), "{line}");
        assert!(line.contains("ra=true"));
        assert!(line.contains("dns=true"));
        assert!(line.contains("ssh=true"));
        assert!(line.contains("webclient=true"));
        assert!(line.contains("shields=true"));
        assert!(line.contains("exit=100.64.0.9 lan=true"));
        assert!(line.contains("routes=[10.0.0.0/24] "));
        assert!(line.contains("tags=tag:eng"));
        assert!(line.contains("host=\"dev-box\""));
        assert!(line.contains("op=\"alice\""));
        // Go `AutoUpdatePrefs.Pretty` / `AppConnectorPrefs.Pretty` (ipn/prefs.go:736-750).
        assert!(line.contains("update=on"));
        assert!(line.contains("appconnector=advertise"));
        assert!(line.contains("posture=true"));
    }

    // Default and `--pretty=false` stay JSON.
    for args in [
        &["debug", "prefs"][..],
        &["debug", "prefs", "--pretty=false"][..],
    ] {
        let (_req, out) = roundtrip_cli(args, &reply).await;
        assert!(out.status.success(), "{out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
        assert_eq!(v["hostname"], "dev-box");
    }
}

#[tokio::test]
async fn debug_metrics_watch_prints_go_formatted_deltas() {
    let path =
        std::env::temp_dir().join(format!("cligaps-metrics-watch-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();

    let sock_path = path.clone();
    let client = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_tnet"))
            .arg("--socket")
            .arg(&sock_path)
            .args(["debug", "metrics", "--watch"])
            .output()
            .unwrap()
    });

    let replies = [
        json!({
            "kind": "metrics",
            "text": "# HELP tx_packets sent\ntx_packets 10\nrx_bytes 100\n"
        })
        .to_string(),
        json!({
            "kind": "metrics",
            "text": "# HELP tx_packets sent\ntx_packets 15\nrx_bytes 100\n"
        })
        .to_string(),
        json!({
            "kind": "error",
            "message": "done"
        })
        .to_string(),
    ];

    for reply in &replies {
        let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("client should poll again")
            .unwrap();
        let mut sock = BufReader::new(stream);
        let mut req = String::new();
        sock.read_line(&mut req).await.unwrap();
        let v: Value = serde_json::from_str(&req).unwrap();
        assert_eq!(v["cmd"], "metrics");
        sock.write_all(reply.as_bytes()).await.unwrap();
        sock.write_all(b"\n").await.unwrap();
        sock.shutdown().await.unwrap();
    }
    let _ = std::fs::remove_file(&path);

    let out = timeout(Duration::from_secs(10), client)
        .await
        .expect("metrics --watch should exit on daemon error")
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "tx_packets    +5 => 15\n\n"
    );
}

#[tokio::test]
async fn debug_watch_ipn_mask_flags_toggle_initial_and_suggested_exit_node() {
    let frame = r#"{"kind":"notify","state":"Running"}"#;

    let (req, out) = roundtrip_cli(
        &[
            "debug",
            "watch-ipn",
            "--initial=false",
            "--initial-suggested-exit-node=false",
            "--count=1",
        ],
        frame,
    )
    .await;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        req,
        json!({
            "cmd": "watch",
            "peer_changes": true,
            "peer_patches": true,
            "policy": true
        })
    );

    let (req, out) = roundtrip_cli(
        &[
            "debug",
            "watch-ipn",
            "--initial",
            "--initial-suggested-exit-node=true",
            "--count=1",
        ],
        frame,
    )
    .await;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        req,
        json!({
            "cmd": "watch",
            "initial_state": true,
            "peer_changes": true,
            "peer_patches": true,
            "prefs": true,
            "policy": true,
            "suggested_exit_node": true
        })
    );
}

/// A Ctrl-C that lands while `debug metrics --watch` waits on the daemon must end the run, as it
/// does in Go (no SIGINT handler, default disposition). A handler armed only around the 1 s sleep
/// would swallow this signal and leave the loop running.
#[tokio::test]
async fn debug_metrics_watch_dies_on_sigint_during_a_request() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let path = std::env::temp_dir().join(format!(
        "cligaps-metrics-sigint-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_tnet"));
    command
        .arg("--socket")
        .arg(&path)
        .args(["debug", "metrics", "--watch"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // A shell starts a background job with SIGINT ignored, and a child inherits that.
    // SAFETY: signal(2) is async-signal-safe, and the closure does nothing else.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let pid = child.id() as libc::pid_t;

    // First poll: answer it, so the loop reaches its sleep and goes round again.
    let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("first poll")
        .unwrap();
    let mut sock = BufReader::new(stream);
    let mut req = String::new();
    sock.read_line(&mut req).await.unwrap();
    sock.write_all(b"{\"kind\":\"metrics\",\"text\":\"a 1\\n\"}\n")
        .await
        .unwrap();
    sock.shutdown().await.unwrap();

    // Second poll: hold the reply and interrupt the client while it waits.
    let (stream2, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("second poll")
        .unwrap();
    let mut sock2 = BufReader::new(stream2);
    let mut req2 = String::new();
    sock2.read_line(&mut req2).await.unwrap();
    // SAFETY: plain kill(2) on our own child's pid.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);

    let status = timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait().unwrap()),
    )
    .await
    .expect("SIGINT mid-request must end `debug metrics --watch`")
    .unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?}");
    drop(sock2);
}
