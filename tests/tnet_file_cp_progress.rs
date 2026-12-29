//! Integration tests for `tnet file cp` from stdin, with `--verbose`, the progress replies and the
//! no-progress warning, against a mock LocalAPI socket.
//!
//! Covers Go v1.106.0 `cmd/tailscale/cli/file.go`:
//! - `-` reads stdin and, without `--name`, names it `stdin` + an extension (`file.go:176-186,536`)
//! - `--verbose` logs `sending %q to %v/%v/%v ...` and `sent %q` (`file.go:218-220,276-278`)
//! - the first file warns when no bytes moved in 3 seconds, worded by the offline bit
//!   (`file.go:229-241`), and does not when bytes moved
//! - a daemon without progress replies still completes the send
//! - the target is checked before stdin is read, so a refused target never spools stdin
//!   (`file.go:116-124` before `:176-190`), and the multi-file guards use Go's text (`:126-132`)

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::time::{Instant, timeout_at};

/// Only ends a test that hangs, so it allows for a machine under load.
const HANGS_AFTER: Duration = Duration::from_secs(60);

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

/// Collect `child`'s stderr on a thread. The receiver fires once `needle` has been printed, and the
/// thread returns everything when stderr closes.
fn watch_stderr(
    child: &mut std::process::Child,
    needle: &'static str,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    std::thread::JoinHandle<String>,
) {
    use std::io::Read as _;
    let mut pipe = child.stderr.take().unwrap();
    let (seen, on_seen) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let mut seen = Some(seen);
        let mut all = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n @ 1..) = pipe.read(&mut buf) {
            all.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&all).contains(needle)
                && let Some(seen) = seen.take()
            {
                let _ = seen.send(());
            }
        }
        String::from_utf8_lossy(&all).into_owned()
    });
    (on_seen, thread)
}

/// The stdin spool files a `tnet` process with this pid has beside its socket (the test sockets sit
/// in the temporary directory).
fn spool_files(pid: u32) -> Vec<std::path::PathBuf> {
    let prefix = format!("tnet-file-cp-{pid}-");
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect()
}

/// Read the stdin target check the CLI sends first, and answer it with `answer`.
async fn answer_target_check(listener: &UnixListener, peer: &str, answer: Value) {
    let (req, mut stream) = read_request(listener).await;
    assert_eq!(req["cmd"], "file_cp", "{req}");
    assert_eq!(
        req["target_only"], true,
        "stdin checks the target first: {req}"
    );
    assert_eq!(req["peer"], peer, "{req}");
    assert_eq!(req["path"], "", "a target check names no file: {req}");
    assert!(req.get("progress").is_none(), "{req}");
    reply(&mut stream, answer).await;
}

fn spawn_cp(sock: &std::path::Path, args: &[&str], stdin: Option<&[u8]>) -> std::process::Child {
    spawn_cp_with(Command::new(env!("CARGO_BIN_EXE_tnet")), sock, args, stdin)
}

fn spawn_cp_with(
    mut cmd: Command,
    sock: &std::path::Path,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> std::process::Child {
    let mut child = cmd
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
        // Dropping the pipe closes stdin, which the CLI reads to the end after its target check.
    }
    child
}

#[tokio::test]
async fn stdin_is_sent_as_a_named_file_with_verbose_logs() {
    let sock = unique_temp_path("filecp-stdin", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let body = b"hello taildrop\n";
    let child = spawn_cp(&sock, &["--verbose", "-", "laptop:"], Some(body));
    let pid = child.id();

    let deadline = Instant::now() + HANGS_AFTER;
    let spooled = timeout_at(deadline, async {
        answer_target_check(
            &listener,
            "laptop",
            serde_json::json!({"kind": "file_cp_target", "stable_id": "nSTABLE"}),
        )
        .await;
        let (req, mut stream) = read_request(&listener).await;
        // The send names the node the check resolved, so a name that moves to another node in
        // between cannot redirect it (Go sends to the stable id, `file.go:121,255`).
        assert_eq!(req["stable_id"], "nSTABLE", "{req}");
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
        // The daemon holds the file open once it has started, so the CLI removes the name then,
        // before the send ends.
        let gone_by = Instant::now() + HANGS_AFTER / 2;
        while path.exists() && Instant::now() < gone_by {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !path.exists(),
            "the spool is removed once the daemon has opened it"
        );
        assert!(spool_files(pid).is_empty());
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

/// Also the compatibility case: an older daemon, which knows neither the target check nor
/// progress replies.
#[tokio::test]
async fn stdin_with_name_skips_the_sniff() {
    let sock = unique_temp_path("filecp-stdin-name", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let child = spawn_cp(
        &sock,
        &["--name", "notes.md", "-", "[fd7a:115c:a1e0::9]:"],
        Some(b"\x00\x01"),
    );

    let deadline = Instant::now() + HANGS_AFTER;
    timeout_at(deadline, async {
        // A daemon older than the target check ignores `target_only`, resolves the target and
        // refuses the empty path. The CLI then skips the check and sends as before.
        answer_target_check(
            &listener,
            "fd7a:115c:a1e0::9",
            serde_json::json!({"kind": "error", "message": "cannot derive a file name from path \"\""}),
        )
        .await;
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["name"], "notes.md", "{req}");
        assert!(req.get("stable_id").is_none(), "no checked node to name: {req}");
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
    let mut child = spawn_cp(&sock, &[file.to_str().unwrap(), "laptop:"], None);
    let (warned, stderr) = watch_stderr(&mut child, "trying anyway\n");

    let deadline = Instant::now() + HANGS_AFTER;
    timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        assert_eq!(req["path"], file.to_str().unwrap(), "{req}");
        assert!(
            req["name"].is_null(),
            "no --name, the daemon derives it: {req}"
        );
        let started = Instant::now();
        reply(
            &mut stream,
            serde_json::json!({"kind": "file_cp_started", "name": "x.bin",
                "ip": "100.64.0.9", "stable_id": "nS", "size": 7, "offline": true}),
        )
        .await;
        warned.await.expect("the CLI must print the warning");
        assert!(started.elapsed() >= Duration::from_secs(3), "too early");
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
    let stderr = stderr.join().unwrap();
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

    let deadline = Instant::now() + HANGS_AFTER;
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

    let deadline = Instant::now() + HANGS_AFTER;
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

/// With the working directory gone a relative file cannot be resolved. That fails the file, not the
/// batch: a later absolute file is still sent, and the command exits 1.
#[tokio::test]
async fn an_unresolvable_file_does_not_stop_the_batch() {
    let sock = unique_temp_path("filecp-nocwd", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    // In a directory of its own: macOS looks for a deleted working directory by reading its whole parent,
    // and in a full temp directory that takes seconds.
    let parent = unique_temp_path("filecp-nocwd-dir", "");
    let dir = parent.join("gone");
    std::fs::create_dir_all(&dir).unwrap();
    let file = unique_temp_path("filecp-nocwd", ".txt");
    std::fs::write(&file, b"x").unwrap();
    let child = Command::new("sh")
        .args([
            "-c",
            r#"rmdir "$1" && exec "$2" --socket "$3" file cp a.txt "$4" laptop:"#,
            "sh",
        ])
        .arg(&dir)
        .arg(env!("CARGO_BIN_EXE_tnet"))
        .arg(&sock)
        .arg(&file)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + HANGS_AFTER;
    let sent = timeout_at(deadline, async {
        let (req, mut stream) = read_request(&listener).await;
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent"}),
        )
        .await;
        req["path"].as_str().unwrap().to_string()
    })
    .await;
    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&parent);
    let sent = sent.unwrap_or_else(|_| panic!("the absolute file was not sent: {out:?}"));
    assert_eq!(std::path::Path::new(&sent), file);
    assert!(exited && out.status.code() == Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: sending a.txt: cannot read the working directory"),
        "{stderr:?}"
    );
}

/// A refused target ends the command before stdin is read: nothing is written to disk and no send
/// is asked for (Go checks the target at `file.go:116-124`, before it reads stdin at `:176-190`).
#[tokio::test]
async fn a_refused_target_never_spools_stdin() {
    let sock = unique_temp_path("filecp-refused", ".sock");
    let listener = UnixListener::bind(&sock).unwrap();
    // More than the pipe buffer, so a CLI that read stdin first would block before it connects.
    let body = vec![b'x'; 1 << 20];
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(&sock)
        .args(["file", "cp", "-", "laptop:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut pipe = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(pipe) = pipe.as_mut() {
            let _ = pipe.write_all(&body);
        }
    });

    let deadline = Instant::now() + HANGS_AFTER;
    let refusal = "can't send to laptop: cannot send files: peer is owned by a different user";
    timeout_at(deadline, async {
        answer_target_check(
            &listener,
            "laptop",
            serde_json::json!({"kind": "error", "message": refusal}),
        )
        .await;
        assert!(
            spool_files(pid).is_empty(),
            "stdin is not spooled for a refused target"
        );
    })
    .await
    .expect("the CLI must check the target before it reads stdin");

    let (out, exited) = finish_child(child, deadline).await;
    let _ = writer.join();
    let _ = std::fs::remove_file(&sock);
    assert!(exited, "{out:?}");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("error: {refusal}\n")
    );
    assert!(spool_files(pid).is_empty());
}

/// Stdin spools beside the daemon's socket, not in the temporary directory: the shipped systemd
/// units set `PrivateTmp`, so the daemon cannot see the caller's. A relative `--socket` that is a
/// symlink still gives the absolute path of the real socket's directory.
#[tokio::test]
async fn stdin_spools_beside_the_socket() {
    let dir = unique_temp_path("filecp-spool", "");
    std::fs::create_dir_all(dir.join("tmp")).unwrap();
    let listener = UnixListener::bind(dir.join("d.sock")).unwrap();
    std::os::unix::fs::symlink(dir.join("d.sock"), dir.join("tmp/link.sock")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tnet"));
    cmd.current_dir(&dir).env("TMPDIR", dir.join("tmp"));
    let child = spawn_cp_with(
        cmd,
        std::path::Path::new("tmp/link.sock"),
        &["--name", "n.bin", "-", "laptop:"],
        Some(b"abc"),
    );

    let deadline = Instant::now() + HANGS_AFTER;
    let sent_path = timeout_at(deadline, async {
        answer_target_check(
            &listener,
            "laptop",
            serde_json::json!({"kind": "file_cp_target", "stable_id": "nS"}),
        )
        .await;
        let (req, mut stream) = read_request(&listener).await;
        let path = req["path"].as_str().unwrap().to_string();
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        reply(
            &mut stream,
            serde_json::json!({"kind": "ok", "message": "sent"}),
        )
        .await;
        path
    })
    .await
    .expect("the mock daemon's script must finish in time");

    let (out, exited) = finish_child(child, deadline).await;
    assert!(exited && out.status.success(), "{out:?}");
    let sent_path = std::path::Path::new(&sent_path);
    assert!(sent_path.is_absolute(), "{sent_path:?}");
    assert_eq!(
        std::fs::canonicalize(sent_path.parent().unwrap()).unwrap(),
        std::fs::canonicalize(&dir).unwrap()
    );
    assert!(!sent_path.exists(), "the spool file is removed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Go's multi-file guard texts (`cmd/tailscale/cli/file.go:126-132`). Stdin's guard comes after
/// the target check, as in Go.
#[tokio::test]
async fn multi_file_guards_use_gos_text() {
    let sock = unique_temp_path("filecp-guards", ".sock");
    let out = spawn_cp(&sock, &["--name", "x", "a", "b", "laptop:"], None)
        .wait_with_output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("can't use --name= with multiple files"),
        "{out:?}"
    );

    let listener = UnixListener::bind(&sock).unwrap();
    let child = spawn_cp(&sock, &["a", "-", "laptop:"], Some(b""));
    let deadline = Instant::now() + HANGS_AFTER;
    timeout_at(
        deadline,
        answer_target_check(
            &listener,
            "laptop",
            serde_json::json!({"kind": "file_cp_target", "stable_id": "nS"}),
        ),
    )
    .await
    .expect("the target is checked first");
    let (out, exited) = finish_child(child, deadline).await;
    let _ = std::fs::remove_file(&sock);
    assert!(exited && !out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("can't use '-' as STDIN file when providing filename arguments"),
        "{out:?}"
    );
}
