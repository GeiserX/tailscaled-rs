//! Integration tests for `tnet file get --wait` and `--loop` against a mock LocalAPI socket.
//!
//! Covers Go v1.106.0 `cmd/tailscale/cli/file.go:620-621,710-844`:
//! - `--wait` refused with `/dev/null` (`file.go:808-810`)
//! - `--wait` / `--loop` refused with the fork's two-positional `<name> <dest>` form
//! - target directory validated before entering wait (`file.go:773-775`)
//! - `--wait` loops `file_list` with `wait_sec = 3600` across empty timeout replies (`file.go:831-844`)
//! - `--wait` re-enters wait if the post-wait `file_list` recheck finds the inbox empty again
//!   (`file.go:714-729`)
//! - `--wait` goes back to waiting when its drain finds the inbox already emptied by another client
//! - a relative target directory reaches the daemon as an absolute path (`file.go:773-775,694`),
//!   and is refused when that path is not UTF-8

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::{Instant, timeout_at};

fn unique_temp_path(prefix: &str, suffix: &str) -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{id}{suffix}", std::process::id()))
}

async fn read_request(listener: &UnixListener) -> (Value, tokio::net::UnixStream) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut line = String::new();
    BufReader::new(&mut stream)
        .read_line(&mut line)
        .await
        .unwrap();
    let req: Value = serde_json::from_str(line.trim()).unwrap();
    (req, stream)
}

/// Wait for `child` until `deadline`, the same deadline the mock daemon's script runs under, so a
/// CLI that hangs after the last scripted reply fails the test instead of blocking it. On expiry the
/// child is killed and reaped. Returns its output and whether it exited by itself in time.
async fn finish_child(
    mut child: std::process::Child,
    deadline: Instant,
) -> (std::process::Output, bool) {
    loop {
        if child.try_wait().unwrap().is_some() {
            return (child.wait_with_output().unwrap(), true);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return (child.wait_with_output().unwrap(), false);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn file_get_wait_rejects_dev_null_without_talking_to_daemon() {
    let missing_sock = unique_temp_path("filewait-nosock", ".sock");
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&missing_sock)
        .args(["file", "get", "--wait", "/dev/null"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("can't use --wait with /dev/null target"),
        "expected Go's /dev/null --wait refusal, got: {stderr:?}"
    );
}

#[test]
fn file_get_wait_and_loop_reject_two_positional_single_file_mode() {
    let missing_sock = unique_temp_path("filewait-nosock2", ".sock");
    for flag in ["--wait", "--loop"] {
        let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
            .arg("--socket")
            .arg(&missing_sock)
            .args(["file", "get", flag, "a.txt", "/tmp/out.txt"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "flag={flag}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--wait") && stderr.contains("--loop"),
            "flag={flag}: expected clear refusal, got: {stderr:?}"
        );
    }
}

#[test]
fn file_get_wait_rejects_missing_directory_before_waiting() {
    let missing_sock = unique_temp_path("filewait-nosock3", ".sock");
    let missing_dir = unique_temp_path("filewait-missing-dir", "");
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&missing_sock)
        .args(["file", "get", "--wait", missing_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is not a directory"),
        "expected directory validation error, got: {stderr:?}"
    );
}

#[tokio::test]
async fn file_get_wait_retries_across_empty_timeout_and_drains() {
    let sock_path = unique_temp_path("filewait-retry", ".sock");
    let target_dir = unique_temp_path("filewait-retry-dir", "");
    std::fs::create_dir_all(&target_dir).unwrap();
    let listener = UnixListener::bind(&sock_path).unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&sock_path)
        .args([
            "file",
            "get",
            "--wait",
            "--verbose",
            target_dir.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let target_str = target_dir.to_str().unwrap().to_string();
    let written_path = target_dir.join("note.txt").to_string_lossy().into_owned();

    let deadline = Instant::now() + Duration::from_secs(5);
    let script = timeout_at(deadline, async {
        // 1. Initial non-blocking FileList -> empty.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(
            req.get("wait_sec").is_none(),
            "initial list must not wait: {req}"
        );
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[]}\n")
            .await
            .unwrap();

        // 2. First wait_sec=3600 call -> empty (simulates 1h deadline expiry; must retry).
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert_eq!(req["wait_sec"], 3600);
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[]}\n")
            .await
            .unwrap();

        // 3. Second wait_sec=3600 call -> file arrived.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert_eq!(req["wait_sec"], 3600);
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"note.txt\",\"size\":5}]}\n")
            .await
            .unwrap();

        // 4. Post-wait non-blocking recheck -> still waiting.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"note.txt\",\"size\":5}]}\n")
            .await
            .unwrap();

        // 5. Drain into target_dir.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_get_dir");
        assert_eq!(req["dir"], target_str);
        assert_eq!(req["conflict"], "skip");
        let reply = serde_json::json!({
            "kind": "files_got",
            "results": [{
                "name": "note.txt",
                "size": 5,
                "written": written_path,
            }]
        });
        stream
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
    })
    .await;

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&target_dir);

    assert!(
        script.is_ok(),
        "timed out waiting for expected requests: {out:?}"
    );
    assert!(exited, "tnet did not exit before the deadline: {out:?}");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("waiting for file..."),
        "expected verbose waiting line, got: {stdout:?}"
    );
    assert!(
        stdout.contains("wrote note.txt as"),
        "expected verbose wrote line, got: {stdout:?}"
    );
    assert!(
        stdout.contains("moved 1/1 files"),
        "expected verbose tally, got: {stdout:?}"
    );
}

#[tokio::test]
async fn file_get_wait_reenters_wait_when_recheck_finds_inbox_empty() {
    let sock_path = unique_temp_path("filewait-recheck", ".sock");
    let target_dir = unique_temp_path("filewait-recheck-dir", "");
    std::fs::create_dir_all(&target_dir).unwrap();
    let listener = UnixListener::bind(&sock_path).unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&sock_path)
        .args(["file", "get", "--wait", target_dir.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let written_path = target_dir.join("b.txt").to_string_lossy().into_owned();

    let deadline = Instant::now() + Duration::from_secs(5);
    let script = timeout_at(deadline, async {
        // 1. Initial list -> empty.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[]}\n")
            .await
            .unwrap();

        // 2. First wait -> reports a.txt.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert_eq!(req["wait_sec"], 3600);
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"a.txt\",\"size\":1}]}\n")
            .await
            .unwrap();

        // 3. Recheck list -> empty (competing consumer drained a.txt).
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[]}\n")
            .await
            .unwrap();

        // 4. Second wait -> reports b.txt.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert_eq!(req["wait_sec"], 3600);
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"b.txt\",\"size\":2}]}\n")
            .await
            .unwrap();

        // 5. Recheck list -> b.txt present.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"b.txt\",\"size\":2}]}\n")
            .await
            .unwrap();

        // 6. Drain.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_get_dir");
        let reply = serde_json::json!({
            "kind": "files_got",
            "results": [{
                "name": "b.txt",
                "size": 2,
                "written": written_path,
            }]
        });
        stream
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
    })
    .await;

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&target_dir);

    assert!(
        script.is_ok(),
        "timed out waiting for expected requests: {out:?}"
    );
    assert!(exited, "tnet did not exit before the deadline: {out:?}");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("b.txt"),
        "expected b.txt in output: {stdout:?}"
    );
}

/// Another client can drain the inbox between our non-empty list and our `file_get_dir`. The drain
/// then comes back empty, and `--wait` must go back to waiting rather than exit without a file.
#[tokio::test]
async fn file_get_wait_keeps_waiting_when_another_client_drained_first() {
    let sock_path = unique_temp_path("filewait-raced", ".sock");
    let target_dir = unique_temp_path("filewait-raced-dir", "");
    std::fs::create_dir_all(&target_dir).unwrap();
    let listener = UnixListener::bind(&sock_path).unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&sock_path)
        .args(["file", "get", "--wait", target_dir.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let written_path = target_dir.join("b.txt").to_string_lossy().into_owned();

    let deadline = Instant::now() + Duration::from_secs(5);
    let script = timeout_at(deadline, async {
        // 1. The inbox holds a.txt.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"a.txt\",\"size\":1}]}\n")
            .await
            .unwrap();

        // 2. Another client took a.txt first: the drain moves nothing.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_get_dir");
        stream
            .write_all(b"{\"kind\":\"files_got\",\"results\":[]}\n")
            .await
            .unwrap();

        // 3. Back to the wait: list -> empty, then wait -> b.txt arrives.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[]}\n")
            .await
            .unwrap();
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert_eq!(req["wait_sec"], 3600);
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"b.txt\",\"size\":2}]}\n")
            .await
            .unwrap();
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_list");
        assert!(req.get("wait_sec").is_none());
        stream
            .write_all(b"{\"kind\":\"files\",\"files\":[{\"name\":\"b.txt\",\"size\":2}]}\n")
            .await
            .unwrap();

        // 4. This drain gets b.txt.
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_get_dir");
        let reply = serde_json::json!({
            "kind": "files_got",
            "results": [{"name": "b.txt", "size": 2, "written": written_path}]
        });
        stream
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
    })
    .await;

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&target_dir);

    assert!(
        script.is_ok(),
        "timed out waiting for expected requests: {out:?}"
    );
    assert!(exited, "tnet did not exit before the deadline: {out:?}");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("b.txt") && !stdout.contains("no files waiting"),
        "expected only the b.txt drain to be reported: {stdout:?}"
    );
}

/// The daemon writes the files, and it would resolve a relative target against its own working
/// directory. Go's CLI writes them itself, relative to the caller (`file.go:773-775,694`), so tnet
/// sends the daemon the absolute path it validated, in plain, `--wait` and `--loop` drains alike.
#[tokio::test]
async fn file_get_sends_the_daemon_the_target_dir_relative_to_the_cli() {
    let parent = unique_temp_path("filewait-reldir", "");
    std::fs::create_dir_all(parent.join("inbox")).unwrap();
    // The CLI's working directory comes back from getcwd with symlinks resolved (macOS `/var`).
    let expected = std::fs::canonicalize(parent.join("inbox"))
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    for mode in [None, Some("--wait"), Some("--loop")] {
        let sock_path = unique_temp_path("filewait-reldir", ".sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
        cmd.current_dir(&parent)
            .arg("--socket")
            .arg(&sock_path)
            .args(["file", "get"]);
        if let Some(flag) = mode {
            cmd.arg(flag);
        }
        let child = cmd
            .arg("inbox")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let script = timeout_at(deadline, async {
            if mode.is_some() {
                let (req, mut stream) = read_request(&listener).await;
                assert_eq!(req["cmd"], "file_list");
                stream
                    .write_all(
                        b"{\"kind\":\"files\",\"files\":[{\"name\":\"a.txt\",\"size\":1}]}\n",
                    )
                    .await
                    .unwrap();
            }
            let (req, mut stream) = read_request(&listener).await;
            assert_eq!(req["cmd"], "file_get_dir");
            let dir = req["dir"].as_str().unwrap().to_string();
            let reply = serde_json::json!({
                "kind": "files_got",
                "results": [{"name": "a.txt", "size": 1, "written": format!("{dir}/a.txt")}]
            });
            stream
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
            dir
        })
        .await;

        // `--loop` never exits by itself; the other two must.
        let (out, exited) = finish_child(
            child,
            if mode == Some("--loop") {
                Instant::now()
            } else {
                deadline
            },
        )
        .await;
        let _ = std::fs::remove_file(&sock_path);
        let dir = script.unwrap_or_else(|_| panic!("mode={mode:?}: timed out: {out:?}"));
        assert_eq!(dir, expected, "mode={mode:?}: {out:?}");
        if mode != Some("--loop") {
            assert!(exited, "mode={mode:?}: tnet did not exit: {out:?}");
            assert_eq!(out.status.code(), Some(0), "mode={mode:?}: {out:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&parent);
}

/// A CLI whose working directory is not UTF-8 cannot send the absolute target, and sending the
/// relative one would let the daemon write into its own working directory. `tnet` refuses in plain,
/// `--wait` and `--loop` drains alike, before it talks to the daemon. Linux only: macOS file
/// systems refuse a name that is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn file_get_refuses_a_relative_target_under_a_non_utf8_working_dir() {
    use std::os::unix::ffi::OsStrExt;
    let parent = unique_temp_path("filewait-nonutf8", "");
    let cwd = parent.join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    std::fs::create_dir_all(cwd.join("inbox")).unwrap();
    for mode in [None, Some("--wait"), Some("--loop")] {
        // No daemon listens here: a request would fail with a socket error, not the refusal.
        let missing_sock = unique_temp_path("filewait-nonutf8", ".sock");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
        cmd.current_dir(&cwd)
            .arg("--socket")
            .arg(&missing_sock)
            .args(["file", "get"]);
        if let Some(flag) = mode {
            cmd.arg(flag);
        }
        let out = cmd.arg("inbox").output().unwrap();
        assert_eq!(out.status.code(), Some(1), "mode={mode:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("not valid UTF-8") && !stderr.contains("talking to daemon"),
            "mode={mode:?}: expected the UTF-8 refusal before any daemon call, got: {stderr:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&parent);
}
