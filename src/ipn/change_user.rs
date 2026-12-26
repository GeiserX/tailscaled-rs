//! Whether this daemon can start a program as another user, which the Tailscale SSH server does for
//! each session.
//!
//! Go's `tailscaled` does not check this: its own unit file leaves all capabilities to the daemon.
//! The units of this project take them away, and a session would then fail after the login. So `up`
//! and `set` ask here first.

use anyhow::{Result, anyhow};

/// `CAP_SETGID` and `CAP_SETUID` (`linux/capability.h`), with their names.
const NEEDED: [(u32, &str); 2] = [(6, "CAP_SETGID"), (7, "CAP_SETUID")];

/// How long the shell may take. It does nothing, so only a host in trouble needs this long.
#[cfg(unix)]
const LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Start a shell that does nothing as another user, with the calls that a session needs
/// (`setgroups`, `setgid`, `setuid`). To be root is not enough, because a service can lack the
/// capabilities or filter the calls. It is not necessary either, if the service has the capabilities.
#[cfg(unix)]
pub(super) fn check() -> Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    let status = std::fs::read_to_string("/proc/self/status").ok();
    let euid = crate::auth::current_euid();
    let mut uids = ids(status.as_deref(), "Uid:");
    uids.push(euid);
    let child = Command::new("/bin/sh")
        .args(["-c", ":"])
        .uid(another(&uids))
        .gid(another(&ids(status.as_deref(), "Gid:")))
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let refused = match child.and_then(|child| wait_at_most(child, LIMIT)) {
        Ok(status) if status.success() => return Ok(()),
        // A filter can end the process instead of refusing the call.
        Ok(status) => status.to_string(),
        // The user changes before the shell starts, so a host without this shell has passed.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => e.to_string(),
    };
    Err(anyhow!(refusal(euid, status.as_deref(), &refused)))
}

/// The ids in a line of `/proc/self/status`: real, effective, saved and file system.
#[cfg_attr(not(unix), allow(dead_code))]
fn ids(status: Option<&str>, name: &str) -> Vec<u32> {
    let line = status.and_then(|status| status.lines().find_map(|line| line.strip_prefix(name)));
    line.unwrap_or_default()
        .split_whitespace()
        .filter_map(|id| id.parse().ok())
        .collect()
}

/// An id that is not root's and not one of `current`, because every process may change to an id that
/// it already has. It needs no account, and a user namespace that maps more than root maps it too.
#[cfg_attr(not(unix), allow(dead_code))]
fn another(current: &[u32]) -> u32 {
    (1..).find(|id| !current.contains(id)).unwrap_or(1)
}

/// Wait for `child`. After `limit`, end it and return an error.
#[cfg(unix)]
fn wait_at_most(
    mut child: std::process::Child,
    limit: std::time::Duration,
) -> std::io::Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            // On a thread: a daemon without CAP_KILL cannot end a process of another user, and must
            // not wait for it here.
            if let Err(e) = std::thread::Builder::new().spawn(move || child.wait()) {
                tracing::warn!(error = %e, "cannot wait for the end of the user check");
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no answer within {limit:?}"),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// The SSH server does not run on this system; [`crate::featureknob`] says so.
#[cfg(not(unix))]
pub(super) fn check() -> Result<()> {
    Ok(())
}

/// Why the user cannot change, and what to do. `status` is `/proc/self/status`, where it exists.
#[cfg_attr(not(unix), allow(dead_code))]
fn refusal(euid: u32, status: Option<&str>, refused: &str) -> String {
    let missing: Vec<&str> = NEEDED
        .iter()
        .filter(|(bit, _)| {
            status.is_some_and(|status| !super::config::status_cap_eff_has_bit(status, *bit))
        })
        .map(|&(_, name)| name)
        .collect();
    let (why, remedy) = if euid != 0 {
        (
            format!("it runs as uid {euid} and not as root"),
            "Run tailnetd as root",
        )
    } else if !missing.is_empty() {
        (
            format!("its service does not give it {}", missing.join(" and ")),
            "Change the service as \"Tailscale SSH\" in packaging/README.md describes",
        )
    } else {
        (
            format!("the system refused it ({refused})"),
            "If a service runs it, change the service as \"Tailscale SSH\" in packaging/README.md \
             describes",
        )
    };
    format!(
        "the daemon cannot start a session as another user: {why}. {remedy}, or turn the SSH server \
         off with `tnet set --no-ssh`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_the_reason_and_the_way_out() {
        let status = |caps: u64| format!("Name:\ttailnetd\nCapEff:\t{caps:016x}\n");
        let both = 1 << 6 | 1 << 7;
        for (euid, caps, expected) in [
            (501, None, "uid 501 and not as root. Run tailnetd as root"),
            (1000, Some(0), "uid 1000 and not as root"),
            (0, Some(0), "does not give it CAP_SETGID and CAP_SETUID"),
            (0, Some(1 << 6), "does not give it CAP_SETUID. Change"),
            (0, Some(1 << 7), "does not give it CAP_SETGID. Change"),
            (0, Some(both), "the system refused it (EPERM)"),
            (0, None, "the system refused it (EPERM)"),
        ] {
            let text = refusal(euid, caps.map(status).as_deref(), "EPERM");
            assert!(text.contains(expected), "{euid} {caps:?}: {text}");
            assert!(text.contains("tnet set --no-ssh"), "{text}");
        }
    }

    #[test]
    fn the_test_changes_to_an_id_that_the_daemon_does_not_have() {
        let status = "Name:\ttailnetd\nUid:\t1\t3\t1\t3\nGid:\t0\t0\t0\t0\n";
        assert_eq!(ids(Some(status), "Uid:"), [1, 3, 1, 3]);
        assert_eq!(another(&ids(Some(status), "Uid:")), 2);
        assert_eq!(another(&ids(Some(status), "Gid:")), 1);
        assert_eq!(another(&ids(None, "Uid:")), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_shell_that_hangs_is_ended_and_reaped() {
        use std::time::{Duration, Instant};
        let child = std::process::Command::new("sleep").arg("30").spawn();
        let child = child.unwrap();
        let pid = child.id().to_string();
        let start = Instant::now();
        let refused = wait_at_most(child, Duration::from_millis(100)).unwrap_err();
        assert!(
            refused.to_string().contains("no answer within"),
            "{refused}"
        );
        // `kill -0` finds a process until its parent has reaped it.
        let exists = || {
            let mut kill = std::process::Command::new("kill");
            let kill = kill.args(["-0", &pid]).stderr(std::process::Stdio::null());
            kill.status().unwrap().success()
        };
        while exists() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{pid} still exists"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_daemon_without_root_cannot_change_the_user() {
        // As root the answer depends on the service; `tests/ssh_change_user.rs` covers it.
        if crate::auth::current_euid() != 0 {
            let refused = check().unwrap_err().to_string();
            assert!(refused.contains("not as root"), "{refused}");
        }
    }
}
