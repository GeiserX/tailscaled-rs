//! The administrator's `AuthKey` enrols a machine that has no login yet. At a start, the daemon does not
//! use it while another profile has logged in, as Go does (`startLocked`,
//! `ipn/ipnlocal/local.go:3297-3305`): after a lost `current-profile` it would enrol a second node.
#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

struct Daemon {
    child: Child,
    dir: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Start `tailnetd` with a policy that wants the node up and has an `AuthKey`, and return what the
/// log says about that key.
fn key_line(name: &str, prepare: impl Fn(&Path)) -> String {
    let dir = std::env::temp_dir().join(format!("tnd-polkey-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    prepare(&dir);
    // A control server that never answers.
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = dir.join("policy.json");
    let settings = serde_json::json!({
        "AlwaysOn.Enabled": true,
        "AuthKey": "tskey-auth-FAKE",
        "LoginURL": format!("http://{}", control.local_addr().unwrap()),
    });
    std::fs::write(&policy, settings.to_string()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_tailnetd"))
        .arg("--statedir")
        .arg(&dir)
        .arg("--socket")
        .arg(dir.join("s"))
        .arg("--syspolicy-file")
        .arg(&policy)
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .env("TAILNETD_LOG", "info")
        // Not the file of this host, which could set the log level or a key.
        .env("TS_DEBUG_ENV_FILE", "/dev/null")
        .env_remove("TS_AUTH_KEY")
        .env_remove("TS_AUTHKEY")
        .env_remove("TS_CONTROL_URL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start tailnetd");
    let mut daemon = Daemon { child, dir };
    let (tx, lines) = mpsc::channel();
    let out: [Box<dyn std::io::Read + Send>; 2] = [
        Box::new(daemon.child.stdout.take().unwrap()),
        Box::new(daemon.child.stderr.take().unwrap()),
    ];
    for out in out {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
    }
    drop(tx);
    let mut seen = Vec::new();
    loop {
        match lines.recv_timeout(Duration::from_secs(30)) {
            Ok(line) if line.contains("AuthKey") && line.contains("system policy") => return line,
            Ok(line) => seen.push(line),
            Err(e) => panic!("{name}: no word about the key ({e}):\n{}", seen.join("\n")),
        }
    }
}

const LOGGED_IN: &str = r#"{"control_url":"https://hs.example.com","has_logged_in":true}"#;

#[test]
fn a_machine_without_a_login_takes_the_key() {
    let line = key_line("new", |_| {});
    assert!(line.contains("registering with the AuthKey"), "{line}");
}

#[test]
fn a_lost_current_profile_does_not_enrol_a_second_node() {
    for list in [r#"{"profiles":{"work":{}}}"#, "{"] {
        let line = key_line("lost", |dir| {
            let work = dir.join("profiles").join("work");
            std::fs::create_dir_all(&work).unwrap();
            std::fs::write(work.join("prefs.json"), LOGGED_IN).unwrap();
            std::fs::write(dir.join("profiles.json"), list).unwrap();
        });
        assert!(line.contains("not taking the AuthKey"), "{list}: {line}");
        assert!(line.contains("another profile"), "{list}: {line}");
    }
}
