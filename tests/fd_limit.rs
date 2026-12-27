//! The daemon raises its soft limit of open files at the start, as Go does for every program, and a
//! child such as an SSH session gets the original limit back. The limit belongs to the process, so
//! this has a test binary of its own, with one test that changes it.
#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use rustix::process::{Resource, getrlimit, setrlimit};
use tailscaled_rs::fdlimit::raise;

const LOW: u64 = 200;

fn soft_limit_in(mut shell: Command) -> String {
    let out = shell.args(["-c", "ulimit -Sn"]).output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A daemon and its state directory. Both go when the test ends, also if it fails.
struct Daemon(Child, PathBuf);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// `raise` in this process: the soft limit before, after, and in a child.
#[test]
fn the_soft_limit_is_raised_and_a_forked_child_gets_the_old_one() {
    let mut low = getrlimit(Resource::Nofile);
    #[cfg(target_os = "macos")]
    {
        // The limit is already the highest that the system allows for a process.
        let sysctl = Command::new("sysctl")
            .args(["-n", "kern.maxfilesperproc"])
            .output()
            .unwrap();
        let max = String::from_utf8(sysctl.stdout).unwrap();
        let mut highest = low;
        highest.current = Some(max.trim().parse().unwrap());
        setrlimit(Resource::Nofile, highest).unwrap();
        assert_eq!(raise().unwrap(), None);
        assert_eq!(getrlimit(Resource::Nofile), highest);
    }
    low.current = Some(LOW);
    setrlimit(Resource::Nofile, low).unwrap();

    let raised = raise().unwrap().expect("there is something to raise");
    let now = getrlimit(Resource::Nofile);
    assert_eq!((&raised.from, &raised.to), (&low, &now));
    assert_eq!(now.maximum, low.maximum, "the hard limit stays");
    let soft = now.current.unwrap();
    assert!(soft > LOW);
    if cfg!(target_os = "linux") {
        // Less one, as Go sets it.
        assert_eq!(Some(soft + 1), now.maximum);
    }

    // The engine starts an SSH session like this: with a step between `fork` and `exec`.
    let mut session = Command::new("/bin/sh");
    // SAFETY: the step does nothing.
    unsafe { session.pre_exec(|| Ok(())) };
    assert_eq!(soft_limit_in(session), LOW.to_string());
    assert_eq!(
        getrlimit(Resource::Nofile),
        now,
        "the daemon keeps its limit"
    );

    // A limit that somebody else has set is left alone.
    let mut other = now;
    other.current = Some(LOW + 1);
    setrlimit(Resource::Nofile, other).unwrap();
    let mut session = Command::new("/bin/sh");
    // SAFETY: the step does nothing.
    unsafe { session.pre_exec(|| Ok(())) };
    assert_eq!(soft_limit_in(session), (LOW + 1).to_string());

    // A second call leaves it alone too.
    assert_eq!(raise().unwrap(), None);
    assert_eq!(getrlimit(Resource::Nofile), other);
}

/// The daemon does it at its start.
#[test]
fn the_daemon_raises_its_limit() {
    let dir = std::env::temp_dir().join(format!("tailnetd-fd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let child = Command::new("/bin/sh")
        .args([
            "-c",
            r#"ulimit -Sn "$1" && exec "$2" --statedir "$3" --socket "$3/s""#,
            "sh",
        ])
        .arg(LOW.to_string())
        .arg(env!("CARGO_BIN_EXE_tailnetd"))
        .arg(&dir)
        .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
        .env("TAILNETD_LOG", "info")
        // Not the file of this host, which could set the log level.
        .env("TS_DEBUG_ENV_FILE", "/dev/null")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut daemon = Daemon(child, dir);
    let mut seen = Vec::new();
    let mut raised = false;
    for line in BufReader::new(daemon.0.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        raised |= line.contains("raised the limit of open files");
        let serving = line.contains("listening");
        seen.push(line);
        if raised || serving {
            break;
        }
    }
    // The kernel's word for it, where it can be asked about another process.
    #[cfg(target_os = "linux")]
    {
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", daemon.0.id())).unwrap();
        let line = limits.lines().find(|l| l.starts_with("Max open files"));
        let soft = line.unwrap().split_whitespace().nth(3).unwrap();
        assert!(soft.parse::<u64>().unwrap() > LOW, "{line:?}");
    }
    assert!(raised, "{}", seen.join("\n"));
}
