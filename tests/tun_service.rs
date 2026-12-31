//! `tailnetd` in TUN mode on a Linux host without systemd-resolved, most of it as the service of the host.
//!
//! There the engine writes `/etc/resolv.conf` or asks `resolvconf`, and the sandbox of the systemd unit has
//! to let it. A host whose file still names a node that is gone has no DNS, so these tests also kill the
//! daemon and look at what its clean-up does.
//!
//! They install `tailnetd` as the service of the host and stop systemd-resolved, and one installs
//! `resolvconf`. So they run only on a machine that is thrown away afterwards, as the last step there: as
//! root, one after the other, with `TAILNETD_TEST_OWNS_HOST=1`, and with `TAILNETD_HS_URL` and
//! `TAILNETD_HS_AUTHKEY` for a Headscale with MagicDNS.
#![cfg(all(target_os = "linux", feature = "tun"))]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant, SystemTime};

use tailscaled_rs::{hostreap::GO_SOCKET, ipn::WARN_READ_ONLY_DNS_FILES};

const UNIT: &str = include_str!("../packaging/systemd/tailnetd-tun.service");
/// The TUN unit from 0.76.1, word for word. It gives the daemon a read-only `/etc`.
const OLD_UNIT: &str = include_str!("data/tailnetd-tun-0.76.1.service");
const UNIT_FILE: &str = "/etc/systemd/system/tailnetd.service";
const DROP_IN: &str = "/run/systemd/system/tailnetd.service.d/test.conf";
const PROGRAM: &str = "/usr/local/bin/tailnetd";
const STATE: &str = "/var/lib/tailnetd";
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The file of the host, while ours is in its place.
const BACKUP: &str = "/etc/resolv.pre-tailscale-backup.conf";
const QUAD_100: &str = "100.100.100.100";
/// From the archive that keeps every version: the normal one drops a version when a newer one is there.
const RESOLVCONF_DEB: &str = "https://snapshot.debian.org/archive/debian/20250423T144753Z/pool/main/r/resolvconf/resolvconf_1.94_all.deb";
const RESOLVCONF_SHA256: &str = "dfcc4c792e59c2b3fe6d2ae01dd7ff64f1e39d1c261a79d5a42c321f2aadc110";
/// The engine tries again after 1, 2, 4 seconds and so on, up to 60.
const STAYS_UP: Duration = Duration::from_secs(100);

/// Run a shell command that has to work within `limit` seconds, and return what it printed.
fn sh_within(limit: u32, command: &str) -> String {
    let out = Command::new("timeout")
        .args([&limit.to_string(), "sh", "-c", command])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // So `timeout` says that it ended the command. What that has printed says nothing then.
    assert_ne!(
        out.status.code(),
        Some(124),
        "`{command}`: not done after {limit} s"
    );
    assert!(out.status.success(), "`{command}`: {text}{stderr}");
    text
}

fn sh(command: &str) -> String {
    sh_within(60, command)
}

fn unit_is(property: &str) -> String {
    let shown = sh(&format!("systemctl show tailnetd -p {property} --value"));
    shown.trim().to_owned()
}

/// `tnet` for the daemon with its state in `state`.
fn tnet(state: &Path, args: &[&str]) -> Output {
    Command::new("timeout")
        .args(["90", env!("CARGO_BIN_EXE_tnet"), "--socket"])
        .arg(state.join("tailnetd.sock"))
        .args(args)
        .output()
        .unwrap()
}

/// `tnet status`: its text, also if it exits with 1.
fn status(state: &Path) -> String {
    let out = tnet(state, &["status"]);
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

/// Every file where the daemon can have DNS settings, with a sum of what is in it, or where a link leads.
/// Without `/etc/skel`, the files of a new user: on a CI runner that is a whole toolchain, and reading it can
/// take longer than a command may.
fn contents() -> BTreeSet<String> {
    let listed = sh(
        "dirs=/etc; [ ! -d /run/resolvconf ] || dirs='/etc /run/resolvconf'
        find $dirs -path /etc/skel -prune -o -type f -exec sha256sum '{}' +
        find $dirs -path /etc/skel -prune -o ! -type f -printf '%y %p %l\\n'",
    );
    listed.lines().map(str::to_owned).collect()
}

/// Two lists of [`contents`] are the same. If not, say only what differs.
fn assert_same(is: &BTreeSet<String>, should: &BTreeSet<String>, when: &str) {
    let new: Vec<_> = is.difference(should).collect();
    let gone: Vec<_> = should.difference(is).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "{when}: new {new:?}, gone {gone:?}"
    );
}

fn resolv_conf() -> String {
    std::fs::read_to_string(RESOLV_CONF).unwrap()
}

/// The name and the address of a node.
struct Node(String, String);

impl Node {
    /// Bring the node of the daemon in `state` up in TUN mode.
    fn up(state: &Path, name: &str) -> Self {
        let url = std::env::var("TAILNETD_HS_URL").unwrap();
        let key = std::env::var("TAILNETD_HS_AUTHKEY").unwrap();
        let name = format!("--hostname={name}");
        let args = ["up", "--tun", "--timeout=60s", &name];
        let args = [&args[..], &["--login-server", &url, "--auth-key", &key]].concat();
        let up = tnet(state, &args);
        let said = String::from_utf8_lossy(&up.stderr);
        assert!(up.status.success(), "`tnet up`: {said}");
        let json = tnet(state, &["status", "--json"]).stdout;
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        Self(
            text(&json["Self"]["DNSName"]),
            text(&json["TailscaleIPs"][0]),
        )
    }

    /// Whether the programs of the host get the address of the node for its name.
    fn resolves(&self) -> bool {
        let getent = Command::new("timeout")
            .args(["10", "getent", "ahostsv4", &self.0])
            .output();
        String::from_utf8_lossy(&getent.unwrap().stdout).starts_with(&self.1)
    }

    fn has_dns(&self) {
        until("MagicDNS on the host", || {
            resolv_conf().contains(QUAD_100) && self.resolves()
        });
    }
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

/// The host, with a plain `/etc/resolv.conf` that names the servers systemd-resolved asked, and without a
/// `tailnetd`. It is put back at the end, also after a failed check.
struct Host {
    servers: String,
    began: SystemTime,
}

impl Host {
    fn take() -> Self {
        let owns = std::env::var("TAILNETD_TEST_OWNS_HOST");
        assert_eq!(
            owns.as_deref(),
            Ok("1"),
            "these tests change the whole host"
        );
        for file in [UNIT_FILE, PROGRAM, STATE, GO_SOCKET] {
            assert!(!Path::new(file).exists(), "{file} is there already");
        }
        // The last test left a file there, not the link of systemd-resolved.
        let link = std::fs::read_link(RESOLV_CONF);
        let servers = match link {
            Ok(_) => std::fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap(),
            Err(_) => resolv_conf(),
        };
        sh("systemctl mask --runtime --now systemd-resolved");
        std::fs::copy(env!("CARGO_BIN_EXE_tailnetd"), PROGRAM).unwrap();
        let host = Self {
            servers,
            began: SystemTime::now(),
        };
        host.has_a_file();
        host
    }

    fn has_a_file(&self) {
        std::fs::remove_file(RESOLV_CONF).ok();
        std::fs::write(RESOLV_CONF, &self.servers).unwrap();
    }

    /// Install the service. A drop-in changes it.
    fn install(&self, unit: &str, drop_in: &str) {
        std::fs::write(UNIT_FILE, unit).unwrap();
        std::fs::create_dir_all(Path::new(DROP_IN).parent().unwrap()).unwrap();
        std::fs::write(DROP_IN, format!("[Service]\n{drop_in}\n")).unwrap();
        sh("systemctl daemon-reload");
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let began = self.began.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let log = Command::new("journalctl")
            .args(["-u", "tailnetd", "--no-pager", "-o", "cat", "--since"])
            .arg(format!("@{}", began.as_secs()))
            .output();
        if let Ok(log) = log {
            eprintln!("journal:\n{}", String::from_utf8_lossy(&log.stdout));
        }
        let _ = Command::new("systemctl")
            .args(["stop", "tailnetd"])
            .status();
        for file in [UNIT_FILE, DROP_IN, PROGRAM, GO_SOCKET, BACKUP, RESOLV_CONF] {
            let _ = std::fs::remove_file(file);
        }
        let _ = std::fs::remove_dir_all(STATE);
        let _ = std::fs::write(RESOLV_CONF, &self.servers);
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let _ = Command::new("systemctl")
            .args(["reset-failed", "tailnetd"])
            .status();
    }
}

/// With the unit from 0.76.1, a node must still start, connect and stay up, and `tnet status` must say what to
/// do. With `/etc` open for it, the same unit sets DNS and says nothing.
#[test]
#[ignore = "needs root, systemd, a machine to throw away and a headscale with MagicDNS"]
fn root_a_node_with_the_tun_unit_of_0_76_1_works_without_host_dns() {
    let host = Host::take();
    let state = Path::new(STATE);
    host.install(OLD_UNIT, "");
    let before = files_in_etc();

    sh("systemctl start tailnetd");
    let pid = unit_is("MainPID");
    let node = Node::up(state, "old-unit");
    until("the advice in the status", || {
        status(state).contains(WARN_READ_ONLY_DNS_FILES)
    });
    let shown = status(state);
    eprintln!("status with the old unit:\n{shown}");
    assert!(shown.contains("Read-only file system"), "{shown}");

    // The node answers for its own name at the address of MagicDNS, through its interface.
    let Node(name, ip) = &node;
    let ask = format!("dig +short +time=3 +tries=2 @{QUAD_100} {name} A");
    let retry = format!("{ask} || true");
    until("an answer of MagicDNS", || sh(&retry).trim() == ip);

    let begin = Instant::now();
    while begin.elapsed() < STAYS_UP {
        let is = ["ActiveState", "NRestarts", "MainPID"].map(unit_is);
        assert_eq!(is, ["active", "0", &pid], "after {:?}", begin.elapsed());
        let shown = status(state);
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
    assert_eq!(resolv_conf(), host.servers);

    // As UPGRADING.md says.
    host.install(
        OLD_UNIT,
        "ReadWritePaths=/etc\nReadWritePaths=-/run/resolvconf",
    );
    sh("systemctl start tailnetd");
    node.has_dns();
    let shown = status(state);
    eprintln!("status with /etc open:\n{shown}");
    assert!(shown.contains(ip), "{shown}");
    assert!(!shown.contains("ead-only"), "{shown}");
    assert_stopped_in_order();
    assert_eq!(resolv_conf(), host.servers);
}

/// The service sets the DNS of the host and puts every file back, at a stop and after a crash. Only `stays`,
/// entries of [`contents`], may be new then, and has to be. `while_up` looks at the files in between.
fn the_service_sets_dns_and_puts_it_back(
    node: &Node,
    what: &str,
    stays: &[&str],
    while_up: impl Fn(),
) {
    let mut after = contents();
    for entry in stays {
        assert!(after.insert((*entry).to_owned()), "{what}: {entry}");
    }
    let host_has = resolv_conf();
    for crash in [false, true] {
        let when = format!("{what}, crash: {crash}");
        sh("systemctl start tailnetd");
        node.has_dns();
        let shown = status(Path::new(STATE));
        assert!(shown.contains(&node.1), "{when}: {shown}");
        assert!(!shown.contains("DNS"), "{when}: {shown}");
        while_up();
        if crash {
            // Then systemd runs `tailnetd --cleanup`, in the sandbox of the unit.
            sh("systemctl kill -s KILL tailnetd");
            until("the end of the service", || {
                unit_is("ActiveState") == "failed"
            });
            assert_eq!(unit_is("Result"), "signal", "{when}");
        } else {
            assert_stopped_in_order();
        }
        assert_eq!(resolv_conf(), host_has, "{when}");
        assert_same(&contents(), &after, &when);
    }
    // What a crash leaves besides DNS goes with the next node.
    sh("systemctl reset-failed tailnetd && systemctl start tailnetd");
    node.has_dns();
    assert_stopped_in_order();
    assert_same(&contents(), &after, &format!("{what}, at the end"));
}

/// The unit that we ship, for each way in which a host has its `/etc/resolv.conf`.
#[test]
#[ignore = "needs root, systemd, a machine to throw away and a headscale with MagicDNS"]
fn root_the_tun_unit_lets_the_node_set_dns_and_put_it_back() {
    let host = Host::take();
    // A crash is looked at before the next start.
    host.install(UNIT, "Restart=no");
    sh("systemctl start tailnetd");
    let node = Node::up(Path::new(STATE), "new-unit");
    assert_stopped_in_order();

    the_service_sets_dns_and_puts_it_back(&node, "a file", &[], || {
        assert_eq!(std::fs::read_to_string(BACKUP).unwrap(), host.servers);
    });

    // As NetworkManager has it, for example. The file behind the link stays as it is.
    let target = "/run/tailnetd-test-resolv.conf";
    std::fs::write(target, &host.servers).unwrap();
    std::fs::remove_file(RESOLV_CONF).unwrap();
    std::os::unix::fs::symlink(target, RESOLV_CONF).unwrap();
    the_service_sets_dns_and_puts_it_back(&node, "a link into /run", &[], || {
        assert_eq!(std::fs::read_link(BACKUP).unwrap(), Path::new(target));
        assert_eq!(std::fs::read_to_string(target).unwrap(), host.servers);
    });
    std::fs::remove_file(target).unwrap();

    // Debian's `resolvconf`, as its package sets it up, with what a DHCP client gives it. Ubuntu has only
    // the one of systemd-resolved, which this package takes off the host.
    host.has_a_file();
    let install = format!(
        "set -e; cd /run; export DEBIAN_FRONTEND=noninteractive
         curl -fsSL --retry 3 -o resolvconf.deb {RESOLVCONF_DEB} || {{
             echo 'the download of resolvconf from Debian failed' >&2; exit 1; }}
         echo '{RESOLVCONF_SHA256}  resolvconf.deb' | sha256sum -c -
         apt-get update; apt-get install -y ./resolvconf.deb
         systemctl stop resolvconf-pull-resolved.path; resolvconf -d systemd-resolved"
    );
    sh_within(300, &install);
    let version = sh("resolvconf --version");
    assert!(version.starts_with("Debian resolvconf"), "{version}");
    std::fs::remove_file(RESOLV_CONF).ok();
    std::os::unix::fs::symlink("../run/resolvconf/resolv.conf", RESOLV_CONF).unwrap();
    std::fs::write(target, &host.servers).unwrap();
    sh(&format!(
        "resolvconf --enable-updates && grep ^nameserver {target} | resolvconf -a eth0.dhclient"
    ));
    std::fs::remove_file(target).unwrap();
    assert!(resolv_conf().contains("nameserver "), "{}", resolv_conf());
    // Like Go's, the engine takes its script away and leaves the folder that it made for it, empty.
    let folder = "d /etc/resolvconf/update-libc.d ";
    the_service_sets_dns_and_puts_it_back(&node, "resolvconf", &[folder], || {
        for file in [
            "/etc/resolvconf/update-libc.d/tailscale",
            "/run/resolvconf/interface/tun-tailscale.inet",
        ] {
            assert!(Path::new(file).exists(), "{file}");
        }
        assert!(!Path::new(BACKUP).exists());
    });
}

/// A `tailnetd` without a service, in a folder of its own.
struct Daemon {
    child: Child,
    dir: PathBuf,
}

impl Daemon {
    /// Start one, and wait until it answers: then its clean-up at the start is done.
    fn start(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let child = Command::new(PROGRAM)
            .arg("--statedir")
            .arg(dir)
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env("TS_DEBUG_ENV_FILE", "/dev/null")
            .env_remove("TS_AUTH_KEY")
            .env_remove("TS_AUTHKEY")
            .env_remove("TAILNETD_NO_REAP")
            .spawn()
            .unwrap();
        let dir = dir.to_owned();
        let daemon = Self { child, dir };
        until("an answer of the daemon", || {
            tnet(&daemon.dir, &["status", "--json"]).status.success()
        });
        daemon
    }

    /// SIGKILL: nothing is put back.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    fn stop(mut self) {
        sh(&format!("kill -TERM {}", self.child.id()));
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Already done unless a check failed.
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(self.dir.join("tailnetd.sock"));
    }
}

/// `tailnetd --cleanup`, and its exit code.
fn cleanup(dir: &Path) -> Option<i32> {
    let out = Command::new(PROGRAM)
        .args(["--cleanup", "--statedir"])
        .arg(dir)
        .output()
        .unwrap();
    eprintln!("cleanup: {out:?}");
    out.status.code()
}

/// `--cleanup` and a start take the DNS settings of a killed node off the host. They leave those of a node that
/// runs, and all of them while something answers on the socket of Go's `tailscaled`.
#[test]
#[ignore = "needs root, a machine to throw away and a headscale with MagicDNS"]
fn root_a_cleanup_takes_only_the_dns_settings_of_a_killed_node() {
    let host = Host::take();
    let folder = tempdir();
    let (first, second) = (folder.0.join("first"), folder.0.join("second"));
    let before = contents();
    let is_back = |what: &str| {
        assert_eq!(resolv_conf(), host.servers, "{what}");
        assert_eq!(contents(), before, "{what}");
    };

    // Killed, then `--cleanup`.
    let daemon = Daemon::start(&first);
    let node = Node::up(&first, "killed");
    node.has_dns();
    daemon.kill();
    assert!(resolv_conf().contains(QUAD_100), "nothing to clean up");
    assert_eq!(cleanup(&first), Some(0));
    is_back("after --cleanup");

    // Killed, and something answers on the socket of Go.
    let daemon = Daemon::start(&first);
    node.has_dns();
    daemon.kill();
    let ours = contents();
    let go = Path::new(GO_SOCKET);
    std::fs::create_dir_all(go.parent().unwrap()).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(go).unwrap();
    // This one has no node, so it changes nothing after its clean-up.
    Daemon::start(&second).stop();
    assert_eq!(contents(), ours, "a start while Go runs");
    assert_eq!(cleanup(&second), Some(1));
    assert_eq!(contents(), ours, "--cleanup while Go runs");
    drop(listener);
    std::fs::remove_file(go).unwrap();
    Daemon::start(&second).stop();
    is_back("after a start without Go");

    // The node of another daemon runs.
    let daemon = Daemon::start(&first);
    node.has_dns();
    let ours = contents();
    assert_eq!(cleanup(&second), Some(0));
    assert_eq!(contents(), ours, "--cleanup beside a node");
    Daemon::start(&second).stop();
    assert_eq!(contents(), ours, "a start beside a node");
    assert!(node.resolves());
    daemon.stop();
    is_back("after the stop");
}

struct TempDir(PathBuf);

fn tempdir() -> TempDir {
    let dir = std::env::temp_dir().join(format!("tailnetd-service-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
