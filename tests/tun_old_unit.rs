//! The TUN unit for systemd from 0.76.1, word for word, with this daemon.
//!
//! That unit gives the daemon a read-only `/etc`. Since the engine writes `/etc/resolv.conf` on a host without
//! systemd-resolved, a node with that unit must still start, connect and stay up, and `tnet status` must say
//! what to do. With `/etc` open for it, the same unit sets DNS and says nothing.
//!
//! It installs `tailnetd` as the service of the host and stops systemd-resolved, so it runs only on a machine
//! that is thrown away afterwards: as root, with `TAILNETD_TEST_OWNS_HOST=1`, `TAILNETD_HS_URL` and
//! `TAILNETD_HS_AUTHKEY` for a Headscale with MagicDNS.
#![cfg(all(target_os = "linux", feature = "tun"))]

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use tailscaled_rs::ipn::WARN_READ_ONLY_DNS_FILES;

const OLD_UNIT: &str = include_str!("data/tailnetd-tun-0.76.1.service");
const UNIT_FILE: &str = "/etc/systemd/system/tailnetd.service";
const PROGRAM: &str = "/usr/local/bin/tailnetd";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const QUAD_100: &str = "100.100.100.100";
/// The engine tries again after 1, 2, 4 seconds and so on, up to 60.
const STAYS_UP: Duration = Duration::from_secs(100);

/// Run a shell command that has to work, and return what it printed.
fn sh(command: &str) -> String {
    let out = Command::new("timeout")
        .args(["60", "sh", "-c", command])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "`{command}`: {text}{stderr}");
    text
}

fn unit_is(property: &str) -> String {
    let shown = sh(&format!("systemctl show tailnetd -p {property} --value"));
    shown.trim().to_owned()
}

/// `tnet status`: its text, also if it exits with 1.
fn status() -> String {
    let out = Command::new("timeout")
        .args(["20", env!("CARGO_BIN_EXE_tnet"), "status"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let begin = Instant::now();
    while !ok() {
        assert!(begin.elapsed() < Duration::from_secs(60), "never: {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Every file under `/etc` with its size, its time of change and its target.
fn files_in_etc() -> String {
    sh("find /etc -printf '%p %y %s %T@ %l\\n' | sort")
}

fn assert_stopped_in_order() {
    sh("systemctl stop tailnetd");
    let state = ["ActiveState", "Result", "NRestarts"].map(unit_is);
    assert_eq!(state, ["inactive", "success", "0"]);
    assert!(!Path::new("/sys/class/net/tailscale0").exists());
    for family in ["-4", "-6"] {
        let rules = sh(&format!("ip {family} rule"));
        assert!(
            !rules.contains("lookup 52") && !rules.contains("0x80000"),
            "{rules}"
        );
        // A table that was never used does not exist.
        let routes = sh(&format!("ip {family} route show table 52 2>&1 || true"));
        assert!(
            routes.is_empty() || routes.contains("does not exist"),
            "{routes}"
        );
    }
    let chains = sh("iptables-save; ip6tables-save");
    assert!(!chains.contains(":ts-"), "{chains}");
}

/// Puts the host back, also after a failed check.
struct Host(Vec<u8>);

impl Drop for Host {
    fn drop(&mut self) {
        let log = Command::new("journalctl")
            .args(["-u", "tailnetd", "--no-pager", "-o", "cat"])
            .output();
        if let Ok(log) = log {
            eprintln!("journal:\n{}", String::from_utf8_lossy(&log.stdout));
        }
        let _ = Command::new("systemctl")
            .args(["stop", "tailnetd"])
            .status();
        let _ = std::fs::write(RESOLV_CONF, &self.0);
    }
}

#[test]
#[ignore = "needs root, systemd, a machine to throw away and a headscale with MagicDNS"]
fn root_a_node_with_the_tun_unit_of_0_76_1_works_without_host_dns() {
    let owns = std::env::var("TAILNETD_TEST_OWNS_HOST");
    assert_eq!(owns.as_deref(), Ok("1"), "this test changes the whole host");
    let url = std::env::var("TAILNETD_HS_URL").unwrap();
    let key = std::env::var("TAILNETD_HS_AUTHKEY").unwrap();
    for file in [UNIT_FILE, PROGRAM, "/var/lib/tailnetd"] {
        assert!(!Path::new(file).exists(), "{file} is there already");
    }

    // A host with a plain file. It asks the servers that systemd-resolved asked.
    let of_host = std::fs::read("/run/systemd/resolve/resolv.conf").unwrap();
    sh("systemctl mask --runtime --now systemd-resolved");
    std::fs::remove_file(RESOLV_CONF).unwrap();
    std::fs::write(RESOLV_CONF, &of_host).unwrap();
    let _host = Host(of_host.clone());
    std::fs::copy(env!("CARGO_BIN_EXE_tailnetd"), PROGRAM).unwrap();
    std::fs::write(UNIT_FILE, OLD_UNIT).unwrap();
    sh("systemctl daemon-reload");
    let before = files_in_etc();

    sh("systemctl start tailnetd");
    let pid = unit_is("MainPID");
    let up = Command::new("timeout")
        .args([
            "90",
            env!("CARGO_BIN_EXE_tnet"),
            "up",
            "--tun",
            "--timeout=60s",
        ])
        .args(["--login-server", &url, "--auth-key", &key])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&up.stderr);
    assert!(up.status.success(), "`tnet up`: {said}");
    until("the advice in the status", || {
        status().contains(WARN_READ_ONLY_DNS_FILES)
    });
    let shown = status();
    eprintln!("status with the old unit:\n{shown}");
    assert!(shown.contains("Read-only file system"), "{shown}");

    // The node answers for its own name at the address of MagicDNS, through its interface.
    let json = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .args(["status", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let name = json["self_name"].as_str().unwrap();
    let ip = json["self_ipv4"].as_str().unwrap();
    let ask = format!("dig +short +time=3 +tries=2 @{QUAD_100} {name} A");
    until("an answer of MagicDNS", || sh(&ask).trim() == ip);

    let begin = Instant::now();
    while begin.elapsed() < STAYS_UP {
        let state = ["ActiveState", "NRestarts", "MainPID"].map(unit_is);
        assert_eq!(state, ["active", "0", &pid], "after {:?}", begin.elapsed());
        let shown = status();
        assert!(
            shown.contains(ip) && shown.contains(WARN_READ_ONLY_DNS_FILES),
            "{shown}"
        );
        std::thread::sleep(Duration::from_secs(5));
    }
    assert_eq!(sh(&ask).trim(), ip);
    assert_eq!(files_in_etc(), before);
    assert_stopped_in_order();
    assert_eq!(files_in_etc(), before);
    assert_eq!(std::fs::read(RESOLV_CONF).unwrap(), of_host);

    // The other side: with `/etc` open, the same unit sets DNS and there is nothing to say.
    std::fs::create_dir_all("/run/systemd/system/tailnetd.service.d").unwrap();
    std::fs::write(
        "/run/systemd/system/tailnetd.service.d/etc.conf",
        "[Service]\nReadWritePaths=/etc\n",
    )
    .unwrap();
    sh("systemctl daemon-reload && systemctl start tailnetd");
    let resolves = format!("getent ahostsv4 {name}");
    until("the DNS settings", || {
        std::fs::read_to_string(RESOLV_CONF)
            .unwrap()
            .contains(QUAD_100)
    });
    until("the name through the host", || {
        let out = Command::new("sh").args(["-c", &resolves]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).starts_with(ip)
    });
    let shown = status();
    eprintln!("status with /etc open:\n{shown}");
    assert!(shown.contains(ip), "{shown}");
    assert!(
        !shown.contains("read-only") && !shown.contains("Read-only"),
        "{shown}"
    );
    assert_stopped_in_order();
    assert_eq!(std::fs::read(RESOLV_CONF).unwrap(), of_host);
}
