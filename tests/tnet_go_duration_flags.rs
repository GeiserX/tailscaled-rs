//! Go v1.106.0 parses `--timeout` on `up` (`cmd/tailscale/cli/up.go:137`), `wait`
//! (`cmd/tailscale/cli/wait.go:56`), and `ping` (`cmd/tailscale/cli/ping.go:57`) with
//! `flag.DurationVar` (`time.ParseDuration`).
//!
//! These offline tests verify both the CLI grammar (accepting Go durations including compound,
//! fractional, sub-second, zero, and negative forms; refusing bare non-zero integers and unknown
//! units with Go's exact error text) and the runtime/wire effects against a local stub socket.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::{sleep, timeout};

fn missing_socket(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tnet-dur-miss-{tag}-{}-{id}.sock",
        std::process::id()
    ))
}

fn stub_socket(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tnet-dur-{tag}-{}-{id}.sock", std::process::id()))
}

fn run_tnet(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tnet"))
        .args(args)
        .env_remove("TS_AUTH_KEY")
        .output()
        .expect("tnet binary should run")
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Every `--timeout` flag accepts Go's `time.ParseDuration` forms (including negative values
/// passed as a separate argument or with `=`) and reaches the daemon instead of dying at clap.
#[test]
fn timeout_flags_accept_go_durations_and_reach_daemon() {
    let socket = missing_socket("ok");
    let sock = socket.to_str().expect("utf-8 temp dir");

    for duration in [
        "30s", "300ms", "1h2m3.5s", "0", "0s", "-1.5h", "12µs", "12μs",
    ] {
        // `up --timeout <dur>`
        let out = run_tnet(&["--socket", sock, "up", "--timeout", duration]);
        assert_ne!(
            out.status.code(),
            Some(2),
            "`up --timeout {duration}` must parse as a Go duration; stderr:\n{}",
            stderr_text(&out)
        );
        // `ping --timeout <dur> 100.64.0.2`
        let out = run_tnet(&[
            "--socket",
            sock,
            "ping",
            "--timeout",
            duration,
            "100.64.0.2",
        ]);
        assert_ne!(
            out.status.code(),
            Some(2),
            "`ping --timeout {duration}` must parse as a Go duration; stderr:\n{}",
            stderr_text(&out)
        );
    }
}

/// Go's `time.ParseDuration` refuses bare non-zero integers (`missing unit`) and unknown units
/// (`unknown unit`). `tnet` must exit 2 with Go's exact error text on `up`, `wait`, and `ping`.
#[test]
fn timeout_flags_refuse_bare_nonzero_integers_and_bad_units_like_go() {
    let socket = missing_socket("bad");
    let sock = socket.to_str().expect("utf-8 temp dir");

    let cases: &[(&[&str], &str)] = &[
        (
            &["--socket", sock, "up", "--timeout", "30"],
            r#"time: missing unit in duration "30""#,
        ),
        (
            &["--socket", sock, "wait", "--timeout=1"],
            r#"time: missing unit in duration "1""#,
        ),
        (
            &["--socket", sock, "ping", "--timeout", "5", "100.64.0.2"],
            r#"time: missing unit in duration "5""#,
        ),
        (
            &["--socket", sock, "up", "--timeout=1d"],
            r#"time: unknown unit "d" in duration "1d""#,
        ),
        (
            &["--socket", sock, "wait", "--timeout=abc"],
            r#"time: invalid duration "abc""#,
        ),
        (
            &["--socket", sock, "ping", "--timeout=1d", "100.64.0.2"],
            r#"time: unknown unit "d" in duration "1d""#,
        ),
    ];

    for (args, expected) in cases {
        let out = run_tnet(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must fail argument parsing with exit 2; stderr:\n{}",
            stderr_text(&out)
        );
        let err = stderr_text(&out);
        assert!(
            err.contains(expected),
            "{args:?} should report Go's error {expected:?}; got:\n{err}"
        );
    }
}

/// `tnet wait --timeout=200ms` honors sub-second Go durations and reports the formatted duration.
#[tokio::test]
async fn wait_honors_subsecond_go_duration_timeout() {
    let path = stub_socket("subsec");
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(["wait", "--timeout=200ms"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let finished = timeout(Duration::from_secs(5), async {
        // Accept the status request and hold it open so the 200ms deadline fires.
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(&mut stream)
            .read_line(&mut line)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["cmd"],
            "status"
        );
        while child.try_wait().unwrap().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if finished.is_err() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(finished.is_ok(), "wait --timeout=200ms hung: {out:?}");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let err = stderr_text(&out);
    assert!(
        err.contains("timed out waiting for the node to reach Running (waited 200ms)"),
        "expected Go-formatted 200ms timeout error; got:\n{err}"
    );
}

/// Go `cmd/tailscale/cli/wait.go:69` only arms a timeout when `waitArgs.timeout > 0`, so a
/// negative duration waits indefinitely rather than expiring immediately.
#[tokio::test]
async fn wait_negative_duration_waits_indefinitely_like_go() {
    let path = stub_socket("neg");
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&path)
        .args(["wait", "--timeout=-1.5h"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let finished = timeout(Duration::from_secs(5), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(&mut stream)
            .read_line(&mut line)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["cmd"],
            "status"
        );
        sleep(Duration::from_millis(100)).await;
        stream
            .write_all(
                b"{\"kind\":\"status\",\"state\":\"Running\",\"self_ipv4\":\"100.64.0.1\"}\n",
            )
            .await
            .unwrap();
        while child.try_wait().unwrap().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if finished.is_err() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(finished.is_ok(), "wait --timeout=-1.5h hung: {out:?}");
    assert!(
        out.status.success(),
        "negative wait --timeout must wait indefinitely like Go; stderr:\n{}",
        stderr_text(&out)
    );
}

/// `tnet ping --timeout <dur>` converts Go durations to `timeout_ms` on the LocalAPI wire, and
/// leaves `timeout_ms` unset when omitted so the daemon applies Go's 5s default.
#[tokio::test]
async fn ping_sends_parsed_go_duration_ms_over_localapi() {
    let cases: &[(&[&str], Option<u64>)] = &[
        (&["-c", "1", "100.64.0.2"], None),
        (&["-c", "1", "--timeout", "300ms", "100.64.0.2"], Some(300)),
        (&["-c", "1", "--timeout=5s", "100.64.0.2"], Some(5_000)),
        (
            &["-c", "1", "--timeout=1h2m3.5s", "100.64.0.2"],
            Some(3_723_500),
        ),
        (&["-c", "1", "--timeout=500us", "100.64.0.2"], Some(1)),
        (&["-c", "1", "--timeout=0", "100.64.0.2"], Some(0)),
        (&["-c", "1", "--timeout=-1.5h", "100.64.0.2"], Some(0)),
    ];

    for (args, expected_ms) in cases {
        let path = stub_socket("ping");
        let listener = UnixListener::bind(&path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
            .arg("--socket")
            .arg(&path)
            .arg("ping")
            .args(*args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let ping_req = timeout(Duration::from_secs(5), async {
            // 1. status gate
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut l1 = String::new();
            BufReader::new(&mut s1).read_line(&mut l1).await.unwrap();
            assert_eq!(serde_json::from_str::<Value>(&l1).unwrap()["cmd"], "status");
            s1.write_all(b"{\"kind\":\"status\",\"state\":\"Running\"}\n")
                .await
                .unwrap();

            // 2. ping request
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut l2 = String::new();
            BufReader::new(&mut s2).read_line(&mut l2).await.unwrap();
            let req: Value = serde_json::from_str(&l2).unwrap();
            assert_eq!(req["cmd"], "ping");
            s2.write_all(
                b"{\"kind\":\"ping\",\"rtt_ms\":1.5,\"ip\":\"100.64.0.2\",\"endpoint\":\"192.0.2.1:41641\"}\n",
            )
            .await
            .unwrap();

            while child.try_wait().unwrap().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
            req
        })
        .await;

        if ping_req.is_err() {
            let _ = child.kill();
        }
        let out = child.wait_with_output().unwrap();
        let _ = std::fs::remove_file(&path);
        let req = ping_req.unwrap_or_else(|_| panic!("ping {args:?} hung: {out:?}"));
        assert!(
            out.status.success(),
            "ping {args:?} should succeed; stderr:\n{}",
            stderr_text(&out)
        );
        let got_ms = req.get("timeout_ms").and_then(Value::as_u64);
        assert_eq!(
            got_ms, *expected_ms,
            "ping {args:?} sent wrong timeout_ms in {req}"
        );
    }
}
