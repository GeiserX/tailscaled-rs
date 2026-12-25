//! A peer or a log reader that goes away must not end the daemon. Go's `tailscaled` ignores SIGPIPE
//! too (`cmd/tailscaled/tailscaled.go`, `startIPNServer`). The short commands of `tailnetd` print to
//! pipes such as `| head`, and still end quietly.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// A daemon on a state directory of its own. It is stopped and its directory removed on drop.
struct Daemon {
    child: Child,
    dir: PathBuf,
}

impl Daemon {
    fn start(name: &str, stdout: Stdio, stderr: Stdio) -> Self {
        let dir = std::env::temp_dir().join(format!("tailnetd-pipe-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the state directory");
        let child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
            .arg("--statedir")
            .arg(&dir)
            .arg("--socket")
            .arg(dir.join("s"))
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env("TAILNETD_LOG", "info")
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("start tailnetd");
        Self { child, dir }
    }

    /// Wait until the daemon answers on its socket. Panics if it ends before that.
    fn wait_until_it_serves(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while UnixStream::connect(self.dir.join("s")).is_err() {
            if let Some(status) = self.child.try_wait().expect("poll tailnetd") {
                panic!("tailnetd ended: {status}");
            }
            assert!(Instant::now() < deadline, "tailnetd does not serve");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_daemon_keeps_running_after_a_sigpipe() {
    let mut daemon = Daemon::start("signal", Stdio::piped(), Stdio::null());
    // Keep the log pipe open and empty, so that only the signal below is tested.
    let mut log = daemon.child.stdout.take().expect("the log pipe");
    std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
    daemon.wait_until_it_serves();

    let pid = daemon.child.id().to_string();
    let sent = Command::new("kill").args(["-PIPE", &pid]).status();
    assert!(sent.expect("run kill").success());
    std::thread::sleep(Duration::from_millis(300));
    daemon.wait_until_it_serves();

    #[cfg(target_os = "linux")]
    {
        const SIGPIPE_BIT: u64 = 1 << 12;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read status");
        let ignored = status
            .lines()
            .find_map(|l| l.strip_prefix("SigIgn:"))
            .expect("a SigIgn line");
        let ignored = u64::from_str_radix(ignored.trim(), 16).expect("a hex mask");
        assert_ne!(ignored & SIGPIPE_BIT, 0, "SigIgn is {ignored:x}");
    }
}

#[test]
fn the_daemon_keeps_running_when_its_log_reader_goes_away() {
    let mut daemon = Daemon::start("log", Stdio::piped(), Stdio::null());
    // The first line comes long before the socket, so more lines meet the closed pipe.
    let mut log = BufReader::new(daemon.child.stdout.take().expect("the log pipe"));
    let mut line = String::new();
    log.read_line(&mut line).expect("read the first log line");
    drop(log);
    daemon.wait_until_it_serves();
}

/// As in `tailnetd 2>&1 | head -n 1`: the report of a failed write to the log fails too.
#[test]
fn the_daemon_keeps_running_when_nobody_reads_its_log_and_its_errors() {
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    let both = writer.try_clone().expect("copy the pipe");
    let mut daemon = Daemon::start("merged", both.into(), writer.into());
    let mut log = BufReader::new(reader);
    let mut line = String::new();
    log.read_line(&mut line).expect("read the first log line");
    drop(log);
    daemon.wait_until_it_serves();
}

/// Start a command of `tnet` that serves until Ctrl-C, on a port that the system picks, and return it
/// with the first line that it prints.
fn start_server(args: &[&str], stderr: Stdio) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .args(["--socket", "/nonexistent/s"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .expect("start tnet");
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().expect("stdout"));
    out.read_line(&mut line).expect("read the first line");
    // The line comes just before the setting under test.
    std::thread::sleep(Duration::from_millis(500));
    (child, line)
}

/// A client that goes away must not end these servers.
#[test]
fn the_servers_of_tnet_keep_running_after_a_sigpipe() {
    for (args, says) in [
        (&["cert", "--serve-demo", "127.0.0.1:0"][..], "running TLS"),
        (
            &["status", "--web", "--listen", "127.0.0.1:0", "--no-browser"],
            "Serving Tailscale status",
        ),
        (
            &[
                "web",
                "--readonly",
                "--listen",
                "127.0.0.1:0",
                "--no-browser",
            ],
            "Serving Tailscale status",
        ),
    ] {
        let (mut child, line) = start_server(args, Stdio::null());
        let sent = Command::new("kill")
            .args(["-PIPE", &child.id().to_string()])
            .status();
        std::thread::sleep(Duration::from_millis(300));
        let ended = child.try_wait().expect("poll tnet");
        let _ = child.kill();
        let _ = child.wait();
        assert!(line.starts_with(says), "{args:?}: got {line:?}");
        assert!(sent.expect("run kill").success());
        assert_eq!(ended, None, "{args:?} must still serve");
    }
}

/// The status page reports a daemon that it cannot reach on stderr, and answers the browser too.
#[test]
fn the_status_page_answers_when_nobody_reads_its_errors() {
    use std::io::Write as _;
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let args = ["status", "--web", "--listen", "127.0.0.1:0", "--no-browser"];
    let (mut child, line) = start_server(&args, writer.into());
    let addr = line
        .split("http://")
        .nth(1)
        .and_then(|rest| rest.split(['/', ' ']).next())
        .unwrap_or_default();
    let mut answer = String::new();
    let asked = std::net::TcpStream::connect(addr).and_then(|mut conn| {
        conn.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        conn.read_to_string(&mut answer)
    });
    let _ = child.kill();
    let _ = child.wait();
    asked.unwrap_or_else(|e| panic!("{line:?}: {e}"));
    assert!(answer.starts_with("HTTP/1.1 "), "{answer:?}");
}

/// Run `tailnetd` with a stdout or stderr that nobody reads any more, and return its other output.
fn run_with_closed_output(args: &[&str], close_stderr: bool) -> (ExitStatus, String) {
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_tailnetd"));
    command.args(args).env_remove("TS_RS_EXPERIMENT");
    if close_stderr {
        command.stderr(writer).stdout(Stdio::piped());
    } else {
        command.stdout(writer).stderr(Stdio::piped());
    }
    let mut child = command.spawn().expect("start tailnetd");
    let mut other = String::new();
    if close_stderr {
        let mut out = child.stdout.take().expect("stdout");
        out.read_to_string(&mut other).expect("read stdout");
    } else {
        let mut err = child.stderr.take().expect("stderr");
        err.read_to_string(&mut other).expect("read stderr");
    }
    (child.wait().expect("wait for tailnetd"), other)
}

#[test]
fn short_commands_end_quietly_when_nobody_reads_their_output() {
    for (args, close_stderr) in [
        (&["--version"][..], false),
        (&["--help"], false),
        (&["debug", "--get-url", "http://127.0.0.1:1/"], false),
        (&["debug", "--ifconfig"], true),
        (&["debug", "--monitor"], true),
        (&["--cleanup", "--socket", "/nonexistent/s"], false),
    ] {
        let (status, other) = run_with_closed_output(args, close_stderr);
        assert_eq!(other, "", "{args:?} must print nothing else");
        assert_ne!(status.code(), Some(101), "{args:?} must not panic");
    }
}

#[test]
fn a_refusal_keeps_its_exit_code_when_nobody_reads_it() {
    let mut refused = vec![
        // Without the opt-in to experimental software.
        &["--socket", "/nonexistent/s"][..],
        &["--bird-socket", "/nonexistent/b"],
        &["--encrypt-state"],
        &["--tun", ""],
        &["debug", "--get-url", "not a url"],
    ];
    if cfg!(target_os = "macos") {
        refused.push(&["--tun", "utun"]);
    }
    for args in refused {
        let (status, _) = run_with_closed_output(args, true);
        assert_eq!(status.code(), Some(1), "{args:?}");
    }
}
