//! `tnet file cp -` run by root: a daemon that runs as another user must be able to read the file
//! stdin was buffered in, and root must not write one where a third user is in control. Only root can
//! set this up, so the tests are `#[ignore]`d; CI runs them with sudo.
#![cfg(target_os = "linux")]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The daemon's user, and a third one. Neither needs to exist.
const DAEMON: u32 = 61_001;
const OTHER: u32 = 61_002;

/// A directory under `/run`, which only root can write to; removed on drop.
struct RunDir(PathBuf);

impl RunDir {
    fn new(name: &str, owner: u32) -> Self {
        assert_eq!(tailscaled_rs::sys::euid(), 0, "this test needs root");
        let dir = PathBuf::from(format!("/run/tnet-cp-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        chown(&dir, Some(owner), Some(owner)).unwrap();
        Self(dir)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Become `uid` on this thread only. The C library's own calls change the whole process.
fn become_user(uid: u32) {
    // SAFETY: plain system calls with integer arguments.
    unsafe {
        assert_eq!(libc::syscall(libc::SYS_setgroups, 0, 0), 0);
        assert_eq!(libc::syscall(libc::SYS_setresgid, uid, uid, uid), 0);
        assert_eq!(libc::syscall(libc::SYS_setresuid, uid, uid, uid), 0);
    }
}

type DaemonThread = std::thread::JoinHandle<Option<(PathBuf, std::io::Result<Vec<u8>>)>>;

/// A daemon of the user `uid` on `socket`: it accepts the target check, and returns what it
/// could read of the file in the send request, with the file's path.
fn daemon(socket: &Path, uid: u32) -> DaemonThread {
    let socket = socket.to_path_buf();
    // `tnet` makes the file with the group of this process, and only the thread changes user.
    let creator_gid = rustix::process::getegid().as_raw();
    let (ready, listening) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        become_user(uid);
        let listener = UnixListener::bind(&socket).unwrap();
        ready.send(()).unwrap();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            if line == "stop\n" {
                return None;
            }
            if line.is_empty() {
                continue; // a connection that only asks who the daemon is
            }
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            if req["target_only"] == true {
                writeln!(stream, r#"{{"kind":"file_cp_target","stable_id":"nS"}}"#).unwrap();
                continue;
            }
            let path = PathBuf::from(req["path"].as_str().unwrap());
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(
                (meta.uid(), meta.gid(), meta.mode() & 0o777),
                (uid, creator_gid, 0o600)
            );
            let read = std::fs::read(&path);
            writeln!(stream, r#"{{"kind":"ok","message":"sent"}}"#).unwrap();
            return Some((path, read));
        }
        unreachable!("incoming never ends")
    });
    listening.recv().unwrap();
    thread
}

fn send_stdin(socket: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(socket)
        .args(["file", "cp", "--name", "n.txt", "-", "laptop:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A refusal comes before stdin is read, so this write may fail.
    let _ = child.stdin.take().unwrap().write_all(b"from root");
    child.wait_with_output().unwrap()
}

fn assert_refused(out: &Output, why: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains(why), "{out:?}");
}

/// End a daemon that must not have got a send request.
fn stop(socket: &Path, daemon: DaemonThread) {
    let mut conn = std::os::unix::net::UnixStream::connect(socket).unwrap();
    conn.write_all(b"stop\n").unwrap();
    assert!(daemon.join().unwrap().is_none());
}

#[test]
#[ignore = "needs root"]
fn root_sends_stdin_through_a_daemon_of_another_user() {
    let dir = RunDir::new("send", DAEMON);
    let daemon = daemon(&dir.0.join("s"), DAEMON);
    // Root's own link to the socket is followed.
    let link = RunDir::new("link", 0);
    std::os::unix::fs::symlink(dir.0.join("s"), link.0.join("l")).unwrap();

    let out = send_stdin(&link.0.join("l"));
    assert!(out.status.success(), "{out:?}");
    let (path, read) = daemon.join().unwrap().expect("a send request");
    assert_eq!(path.parent(), Some(dir.0.as_path()));
    assert_eq!(read.expect("the daemon must read the file"), b"from root");
    assert!(!path.exists(), "the file is removed after the send");
}

#[test]
#[ignore = "needs root"]
fn root_leaves_no_stdin_where_a_third_user_is_in_control() {
    let dir = RunDir::new("refuse", DAEMON);
    let socket = dir.0.join("s");
    let daemon = daemon(&socket, DAEMON);
    let theirs = RunDir::new("third", OTHER);
    std::os::unix::fs::symlink(&socket, theirs.0.join("l")).unwrap();

    let through_their_dir = send_stdin(&theirs.0.join("l"));
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    let in_an_open_dir = send_stdin(&socket);
    // Root's own group can have members who are not root.
    chown(&dir.0, Some(0), Some(0)).unwrap();
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o775)).unwrap();
    let in_a_dir_of_roots_group = send_stdin(&socket);
    let entries = std::fs::read_dir(&dir.0).unwrap().count();

    stop(&socket, daemon);
    assert_refused(&through_their_dir, "belongs to another user");
    assert_refused(&in_an_open_dir, "other users can write to it");
    assert_refused(&in_a_dir_of_roots_group, "other users can write to it");
    assert_eq!(entries, 1, "only the socket is in the directory");
}

/// An ACL that lets a third user write shows as a group that can write (mode 0775). One that lets that
/// user only read leaves the mode at 0755, so only the look at the ACL itself finds it.
#[test]
#[ignore = "needs root"]
fn root_leaves_no_stdin_in_a_directory_that_an_acl_opens() {
    for (perm, mode, why) in [
        (7, 0o775, "other users can write to it"),
        (5, 0o755, "has an ACL"),
    ] {
        refuses_a_directory_with_an_acl(perm, mode, why);
    }
}

fn refuses_a_directory_with_an_acl(perm: u16, shown: u32, why: &str) {
    let dir = RunDir::new("acl", 0);
    let socket = dir.0.join("s");
    // The third user's entry, in the kernel's xattr form: version 2, then tag, permissions and id.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, perm, OTHER),
        (0x04, 5, u32::MAX),
        (0x10, perm, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    let no_flags = rustix::fs::XattrFlags::empty();
    rustix::fs::setxattr(&dir.0, "system.posix_acl_access", &acl, no_flags).unwrap();
    let mode = std::fs::metadata(&dir.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, shown);

    let daemon = daemon(&socket, 0);
    assert_refused(&send_stdin(&socket), why);
    stop(&socket, daemon);
}

/// A daemon of root gets the same checks: a third user's link could point elsewhere by the time the
/// file is made.
#[test]
#[ignore = "needs root"]
fn root_checks_the_path_to_a_daemon_of_root_too() {
    let dir = RunDir::new("own", 0);
    let socket = dir.0.join("s");
    let daemon = daemon(&socket, 0);
    let theirs = RunDir::new("own-third", OTHER);
    std::os::unix::fs::symlink(&socket, theirs.0.join("l")).unwrap();

    assert_refused(&send_stdin(&theirs.0.join("l")), "belongs to another user");
    let out = send_stdin(&socket);
    assert!(out.status.success(), "{out:?}");
    let (path, read) = daemon.join().unwrap().expect("a send request");
    assert_eq!(path.parent(), Some(dir.0.as_path()));
    assert_eq!(read.unwrap(), b"from root");
}
