//! Integration tests for `tnet file cp` from stdin, with `--verbose`, the progress replies and the
//! no-progress warning, against a mock LocalAPI socket.
//!
//! Covers Go v1.106.0 `cmd/tailscale/cli/file.go`:
//! - `-` reads stdin and, without `--name`, names it `stdin` + an extension (`file.go:176-186,536`)
//! - `--verbose` logs `sending %q to %v/%v/%v ...` and `sent %q` (`file.go:218-220,276-278`)
//! - the first file warns when no bytes moved in 3 seconds, worded by the offline bit
//!   (`file.go:229-241`), and does not when bytes moved
//! - a daemon without progress replies still completes the send

use std::io::Write as _;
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

async fn reply(stream: &mut tokio::net::UnixStream, line: Value) {
    let mut bytes = serde_json::to_vec(&line).unwrap();
    bytes.push(b'\n');
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
}

/// Wait for `child` until `deadline`; on expiry kill it. Returns its output and whether it exited
/// by itself in time.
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

fn spawn_cp(sock: &std::path::Path, args: &[&str], stdin: Option<&[u8]>) -> std::process::Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(sock)
        .args(["file", "cp"])
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(data) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(data).unwrap();
        // Dropping the pipe closes stdin, which the CLI reads to the end before it connects.
    }
    child
}

#[tokio::test]
async fn stdin_is_sent_as_a_named_file_with_verbose_logs() {
    let sock = unique_temp_path("filecp-stdin", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let body = b"hello taildrop\n";
    let child = spawn_cp(&sock, &["--verbose", "-", "laptop:"], Some(body));

    let deadline = Instant::now() + Duration::from_secs(10);
    let spooled = timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["cmd"], "file_cp", "{req}");
        assert_eq!(req["peer"], "laptop");
        assert_eq!(req["progress"], true, "the CLI asks for progress: {req}");
        assert_eq!(
            req["name"], "stdin.txt",
            "Go names UTF-8 stdin stdin.txt: {req}"
        );
        let path = std::path::PathBuf::from(req["path"].as_str().unwrap());
        assert!(path.is_absolute(), "{req}");
        // The daemon reads stdin's bytes from this file, which only the caller may read.
        assert_eq!(std::fs::read(&path).unwrap(), body);
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "spool file mode {mode:o}");
        }
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_started", "name": "stdin.txt",
                "ip": "100.64.0.9", "stable_id": "nSTABLE", "size": body.len(), "offline": false}),
        )
        .await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_progress", "sent": body.len()}),
        )
        .await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent stdin.txt (15 bytes) to laptop"}),
        )
        .await;
        path
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    assert!(exited, "tnet must exit after the final reply: {out:?}");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout, "ok: sent stdin.txt (15 bytes) to laptop\n");
    assert!(
        stderr.contains("sending \"stdin.txt\" to laptop/100.64.0.9/nSTABLE ...\n"),
        "{stderr:?}"
    );
    assert!(stderr.contains("sent \"stdin.txt\"\n"), "{stderr:?}");
    assert!(
        !stderr.contains("\r\x1b[K"),
        "no progress line or warning when stderr is not a terminal and bytes moved: {stderr:?}"
    );
    assert!(
        !spooled.exists(),
        "the spool file is removed after the send"
    );
}

#[tokio::test]
async fn stdin_with_name_skips_the_sniff() {
    let sock = unique_temp_path("filecp-stdin-name", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let child = spawn_cp(
        &sock,
        &["--name", "notes.md", "-", "[fd7a:115c:a1e0::9]:"],
        Some(b"\x00\x01"),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["name"], "notes.md", "{req}");
        assert_eq!(req["peer"], "fd7a:115c:a1e0::9");
        // An older daemon answers with its one-line result only; the send still completes.
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent notes.md (2 bytes)"}),
        )
        .await;
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    assert!(exited && out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ok: sent notes.md (2 bytes)\n"
    );
}

#[tokio::test]
async fn first_file_warns_when_no_bytes_move_for_three_seconds() {
    let sock = unique_temp_path("filecp-warn", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let file = unique_temp_path("filecp-warn-src", ".bin");
    std::fs::write(&file, b"payload").unwrap();
    let child = spawn_cp(&sock, &[file.to_str().unwrap(), "laptop:"], None);

    let deadline = Instant::now() + Duration::from_secs(15);
    timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["path"], file.to_str().unwrap(), "{req}");
        assert!(
            req["name"].is_null(),
            "no --name, the daemon derives it: {req}"
        );
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_started", "name": "x.bin",
                "ip": "100.64.0.9", "stable_id": "nS", "size": 7, "offline": true}),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(3600)).await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "error", "message": "taildrop send failed: Timeout"}),
        )
        .await;
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&file);
    assert!(exited, "{out:?}");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("\r\x1b[K# warning: laptop is reportedly offline; trying anyway\n"),
        "{stderr:?}"
    );
    assert!(
        stderr.contains("error: sending "),
        "the failure is still reported: {stderr:?}"
    );
}

#[tokio::test]
async fn moving_bytes_disarm_the_warning() {
    let sock = unique_temp_path("filecp-nowarn", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let file = unique_temp_path("filecp-nowarn-src", ".bin");
    std::fs::write(&file, b"payload").unwrap();
    let child = spawn_cp(&sock, &[file.to_str().unwrap(), "laptop:"], None);

    let deadline = Instant::now() + Duration::from_secs(15);
    timeout_at(deadline, async {
        let (_req, mut stream) = read_request(&listener).await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_started", "name": "x.bin",
                "ip": "100.64.0.9", "stable_id": "nS", "size": 7, "offline": false}),
        )
        .await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_progress", "sent": 3}),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(3600)).await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent x.bin (7 bytes) to laptop"}),
        )
        .await;
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&file);
    assert!(exited && out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("warning"), "{stderr:?}");
}

#[tokio::test]
async fn relative_source_reaches_the_daemon_absolute() {
    let sock = unique_temp_path("filecp-rel", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let dir = unique_temp_path("filecp-rel-dir", "");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"x").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&sock)
        .args(["file", "cp", "a.txt", "laptop:"])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let sent_path = timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent"}),
        )
        .await;
        req["path"].as_str().unwrap().to_string()
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    assert!(exited && out.status.success(), "{out:?}");
    // The child's working directory is the real path of `dir` (on macOS the temp dir sits behind
    // the `/var` symlink).
    let want = std::fs::canonicalize(&dir).unwrap().join("a.txt");
    assert_eq!(std::path::Path::new(&sent_path), want);
    let _ = std::fs::remove_dir_all(&dir);
}
