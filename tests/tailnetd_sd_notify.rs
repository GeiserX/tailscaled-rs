//! `tailnetd` tells systemd that it is up, on the socket that `$NOTIFY_SOCKET` names. A unit with
//! `Type=notify` counts as started only after that.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

fn assert_ready(systemd: &UnixDatagram) {
    systemd
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut message = [0u8; 64];
    let n = systemd.recv(&mut message).expect("a message from tailnetd");
    assert_eq!(&message[..n], b"READY=1\n");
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
