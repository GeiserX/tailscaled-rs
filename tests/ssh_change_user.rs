//! `--ssh` needs a daemon that can start a session as another user. The daemon tests that itself, so
//! being root is not enough: the shipped systemd units take the capabilities away.

#![cfg(all(unix, feature = "ssh"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const TAILNETD: &str = env!("CARGO_BIN_EXE_tailnetd");

fn tnet(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        // In a login over a tailnet, `set --ssh` asks for `--accept-risk=lose-ssh` first.
        .env_remove("SSH_CLIENT")
        .output()
        .expect("run tnet")
}

fn wait_for(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "tailnetd does not serve");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `set --ssh` is refused for `reason` and leaves nothing behind; other settings still work.
fn assert_refused(socket: &Path, state: &Path, reason: &str) {
    let set = tnet(socket, &["set", "--ssh"]);
    let stderr = String::from_utf8_lossy(&set.stderr);
    assert!(!set.status.success(), "set --ssh was accepted");
    assert!(stderr.contains(reason), "{stderr}");
    assert!(!state.join("prefs.json").exists(), "the prefs were saved");
    let set = tnet(socket, &["set", "--no-ssh"]);
    assert!(set.status.success(), "{set:?}");
}

/// A daemon without a service. It is stopped and its directory removed on drop.
struct Daemon(std::process::Child, PathBuf);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

#[test]
fn a_daemon_that_is_not_root_refuses_ssh() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = std::env::temp_dir().join(format!("tailnetd-ssh-uid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let root = std::fs::metadata(&dir).unwrap().uid() == 0;
    let child = Command::new(TAILNETD)
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(dir.join("s"))
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start tailnetd");
    let _daemon = Daemon(child, dir.clone());
    wait_for(&dir.join("s"));
    if !root {
        assert_refused(&dir.join("s"), &dir, "not as root");
    }
}

/// The settings that the packaging document gives to an operator who wants the SSH server.
#[cfg(target_os = "linux")]
fn documented_drop_in() -> String {
    let doc = include_str!("../packaging/README.md");
    let section = doc.split("### Tailscale SSH").nth(1).expect("the section");
    let ini = section.split("```ini\n").nth(1).expect("the drop-in");
    ini.split("```").next().unwrap().to_owned()
}

/// Both shipped units, started by systemd with the names and paths of this test.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root and systemd"]
fn root_a_shipped_unit_refuses_ssh_and_the_documented_drop_in_allows_it() {
    struct Unit(String);
    impl Unit {
        fn systemctl(&self, verb: &str) -> bool {
            let systemctl = Command::new("systemctl").args([verb, &self.0]).status();
            systemctl.expect("run systemctl").success()
        }
        fn file(&self) -> String {
            format!("/run/systemd/system/{}.service", self.0)
        }
        fn clean(&self) {
            self.systemctl("stop");
            let _ = std::fs::remove_file(self.file());
            let _ = std::fs::remove_dir_all(format!("{}.d", self.file()));
            let _ = std::fs::remove_dir_all(format!("/opt/{}", self.0));
            let _ = std::fs::remove_dir_all(format!("/var/lib/{}", self.0));
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        }
    }
    impl Drop for Unit {
        fn drop(&mut self) {
            self.clean();
        }
    }

    for (kind, shipped) in [
        (
            "user",
            include_str!("../packaging/systemd/tailnetd.service"),
        ),
        (
            "tun",
            include_str!("../packaging/systemd/tailnetd-tun.service"),
        ),
    ] {
        let unit = Unit(format!("tailnetd-ssh-test-{kind}-{}", std::process::id()));
        // Not in the build directory: the unit cannot see /home.
        let program = format!("/opt/{0}/{0}", unit.0);
        std::fs::create_dir_all(format!("/opt/{}", unit.0)).unwrap();
        std::fs::copy(TAILNETD, &program).unwrap();
        let text: String = shipped
            .lines()
            // They change the host.
            .filter(|line| !line.starts_with("ExecStartPre="))
            .map(|line| {
                line.replace("/usr/local/bin/tailnetd", &program)
                    .replace("/var/lib/tailnetd", &format!("/var/lib/{}", unit.0))
                    .replace(
                        "StateDirectory=tailnetd",
                        &format!("StateDirectory={}", unit.0),
                    )
                    .replace("/etc/default/tailnetd", "/nonexistent")
                    + "\n"
            })
            .collect();
        std::fs::write(unit.file(), text).unwrap();
        let reload = Command::new("systemctl").arg("daemon-reload").status();
        assert!(reload.unwrap().success());
        assert!(unit.systemctl("restart"), "{kind}: the unit does not start");
        let state = PathBuf::from(format!("/var/lib/{}", unit.0));
        let socket = state.join("tailnetd.sock");
        assert_refused(&socket, &state, "CAP_SETGID and CAP_SETUID");

        std::fs::create_dir_all(format!("{}.d", unit.file())).unwrap();
        std::fs::write(format!("{}.d/ssh.conf", unit.file()), documented_drop_in()).unwrap();
        let reload = Command::new("systemctl").arg("daemon-reload").status();
        assert!(reload.unwrap().success());
        assert!(
            unit.systemctl("restart"),
            "{kind}: no start with the drop-in"
        );
        let set = tnet(&socket, &["set", "--ssh"]);
        assert!(set.status.success(), "{kind}: {set:?}");
    }
}

/// What counts is the right to change the user, not the user: uid 1 without capabilities has no such
/// right, although it may change to itself, and uid 1 with them has it.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root and setpriv"]
fn root_a_daemon_of_another_user_needs_the_capabilities() {
    for (kind, caps) in [("none", ""), ("both", "+setuid,+setgid")] {
        let dir = PathBuf::from(format!(
            "/opt/tailnetd-ssh-uid1-{kind}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("state")).unwrap();
        std::fs::copy(TAILNETD, dir.join("tailnetd")).unwrap();
        std::os::unix::fs::chown(dir.join("state"), Some(1), Some(1)).unwrap();
        let mut command = Command::new("setpriv");
        command.args(["--reuid", "1", "--regid", "1", "--clear-groups"]);
        if !caps.is_empty() {
            command.args(["--inh-caps", caps, "--ambient-caps", caps]);
        }
        let socket = dir.join("state/s");
        let child = command
            .arg(dir.join("tailnetd"))
            .arg("--statedir")
            .arg(dir.join("state"))
            .arg("--socket")
            .arg(&socket)
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start tailnetd with setpriv");
        let _daemon = Daemon(child, dir.clone());
        wait_for(&socket);
        if caps.is_empty() {
            assert_refused(&socket, &dir.join("state"), "uid 1 and not as root");
        } else {
            let set = tnet(&socket, &["set", "--ssh"]);
            assert!(set.status.success(), "{set:?}");
        }
    }
}
