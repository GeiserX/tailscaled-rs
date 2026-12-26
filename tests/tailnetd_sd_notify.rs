//! `tailnetd` tells systemd that it is up, on the socket that `$NOTIFY_SOCKET` names. A unit with
//! `Type=notify` counts as started only after that.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[path = "support/full_notify_queue.rs"]
mod full_notify_queue;
use full_notify_queue::{FullQueue, assert_ready, localapi_answers};

/// A daemon on a state directory of its own. It is stopped and its directory removed on drop.
struct Daemon {
    child: Child,
    dir: PathBuf,
}

fn dir_of(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tailnetd-notify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the state directory");
    dir
}

impl Daemon {
    fn start(dir: PathBuf, notify: &OsStr) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
            .arg("--statedir")
            .arg(&dir)
            .arg("--socket")
            .arg(dir.join("s"))
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env("NOTIFY_SOCKET", notify)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start tailnetd");
        Self { child, dir }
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
fn a_socket_with_a_path_gets_the_message() {
    let dir = dir_of("path");
    let path = dir.join("notify");
    let systemd = UnixDatagram::bind(&path).unwrap();
    let _daemon = Daemon::start(dir, path.as_os_str());
    assert_ready(&systemd);
}

#[test]
fn an_abstract_socket_gets_the_message() {
    let name = format!("tailnetd-notify-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(&name).unwrap();
    let systemd = UnixDatagram::bind_addr(&addr).unwrap();
    let _daemon = Daemon::start(dir_of("abstract"), format!("@{name}").as_ref());
    assert_ready(&systemd);
}

/// systemd starts the services that wait for `tailnetd` when it gets the message, so `tnet` has to work
/// by then. The queue of this systemd is full, so the message waits. The LocalAPI answers all the same.
#[test]
fn the_localapi_answers_before_the_message() {
    let dir = dir_of("order");
    let (notify, localapi) = (dir.join("notify"), dir.join("s"));
    let systemd = FullQueue::new(&notify);
    let _daemon = Daemon::start(dir, notify.as_os_str());
    assert!(localapi_answers(&localapi, Duration::from_secs(30)));
    systemd.read_until_ready();
}

/// SIGTERM is a clean stop also while the message waits. Without its handler the signal ends the
/// process at once, and the exit is not a success.
#[test]
fn a_stop_does_not_wait_for_the_message() {
    const SIGTERM: u32 = 15;
    let dir = dir_of("stop");
    let notify = dir.join("notify");
    let _systemd = FullQueue::new(&notify);
    let mut daemon = Daemon::start(dir, notify.as_os_str());
    let pid = daemon.child.id();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let caught = status.lines().find_map(|l| l.strip_prefix("SigCgt:"));
        let caught = u64::from_str_radix(caught.unwrap().trim(), 16).unwrap();
        if caught & (1 << (SIGTERM - 1)) != 0 {
            break;
        }
        assert!(Instant::now() < deadline, "no handler for SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    }
    let sent = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    assert!(sent.unwrap().success());
    let exit = loop {
        if let Some(exit) = daemon.child.try_wait().unwrap() {
            break exit;
        }
        assert!(Instant::now() < deadline, "tailnetd does not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(exit.success(), "{exit}");
}

/// A message that cannot be sent is no reason to stop.
#[test]
fn a_socket_that_is_not_there_does_not_stop_the_daemon() {
    let too_long = "/".repeat(4096);
    for (name, notify) in [
        ("gone", "/nonexistent/n"),
        ("long", &too_long),
        ("empty", ""),
    ] {
        let dir = dir_of(name);
        let socket = dir.join("s");
        let mut daemon = Daemon::start(dir, notify.as_ref());
        let deadline = Instant::now() + Duration::from_secs(30);
        while UnixStream::connect(&socket).is_err() {
            assert_eq!(daemon.child.try_wait().unwrap(), None, "{name}");
            assert!(Instant::now() < deadline, "{name}: tailnetd does not serve");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(daemon.child.try_wait().unwrap(), None, "{name}");
    }
}
