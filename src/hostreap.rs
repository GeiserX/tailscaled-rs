//! Removes **stale host network state** that a hard kill left behind, at a start and with `--cleanup`.
//!
//! ## Why this exists
//!
//! In kernel-TUN mode the engine changes the *host*: routes, DNS settings and, on Linux, firewall rules.
//! A **graceful** shutdown reverses all of them. A **hard** kill, such as a `SIGKILL`, a panic-abort or a
//! power loss, is the gap. On macOS the resolver and the files in `/etc/resolver` keep pointing at a
//! MagicDNS server that is no longer listening, and any route the kernel did not purge with the vanished
//! `utunN` keeps **blackholing** its CIDR into a dead interface. Neither heals until a node with a TUN
//! device starts again.
//!
//! So `tailnetd` cleans up at every start, **before the engine is brought up**, also when the node
//! stays down, and with `--cleanup`. Go's `tailscaled` does the same
//! (v1.106.8 `cmd/tailscaled/tailscaled.go:561-569`). Its `router.CleanUp` does nothing on macOS, because
//! no `HookCleanUp` is registered for darwin, so the route half goes *beyond* Go. On Linux only the DNS
//! half runs: the engine has no call yet for the firewall rules, the policy rules and the routes. The
//! next start in TUN mode replaces those.
//!
//! ## DNS
//!
//! The engine does it (`tailscale::clean_up_dns`): it knows what it wrote, and it spares the settings of
//! another node that still runs. This module never opens or deletes those files itself.
//!
//! ## Go's `tailscaled` on the same host
//!
//! On Linux the engine uses the same names as Go's `tailscaled`, so a cleanup could take the settings of a
//! running one off the host, and with them perhaps the connection of the person at the keyboard. So
//! nothing here touches the DNS settings while a `tailscaled` answers on its default socket, and
//! `--cleanup` leaves the whole host alone then. Go makes no such check. One that uses another socket is
//! not seen.
//!
//! ## Routes
//!
//! The engine has no call for routes. The reaper matches leftovers by a **stable, externally
//! observable marker**: the shape a `route add … -interface utunN` entry has in the host FIB. It is
//! asserted against real `netstat` output in the tests below, and the module fails *safe* (reaps
//! nothing) whenever the observed output does not match it.
//!
//! ## What it will and will not touch
//!
//! A route is reaped only when **all** of these hold (see `is_interface_scoped_utun_route` and
//! `stale_utun_routes`):
//!
//! 1. it is an IPv4 or IPv6 route without a scope;
//! 2. its output interface is a `utun*` device (the macOS TUN naming the engine uses);
//! 3. its gateway *is* that interface name — the exact form `route add -interface <if>` produces,
//!    as opposed to an IP gateway or a kernel `link#N` cloning route;
//! 4. its flags carry `S` (`RTF_STATIC`) — added by an explicit `route add`, not kernel-generated;
//! 5. **that interface no longer exists on the host.** This is the safety interlock: a route whose
//!    output interface is gone can only blackhole, so removing it cannot break a working path. Its
//!    converse is equally deliberate — if some *other* VPN has since taken the recycled `utunN`
//!    name, its live routes are indistinguishable from ours, so we leave them alone.
//!
//! Everything is **best-effort and non-fatal**: a missing binary, an unparsable table or a failed
//! delete is logged and the daemon starts anyway. Losing the cleanup is never a reason to refuse to
//! bring the node up. The whole pass can be skipped with `TAILNETD_NO_REAP=1`.

use std::{
    io::ErrorKind,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net};

/// Env var that, when set to `1`, skips the entire reap pass. Intended for debugging, and for the
/// operator who deliberately keeps hand-made static routes on a `utun` device and wants them left
/// strictly alone.
pub const NO_REAP_VAR: &str = "TAILNETD_NO_REAP";

/// The default socket of Go's `tailscaled` (v1.106.8 `paths/paths.go:57-88`; `/var/run` is `/run` on Linux).
pub const GO_SOCKET: &str = if cfg!(target_os = "macos") {
    "/var/run/tailscaled.socket"
} else {
    "/var/run/tailscale/tailscaled.sock"
};

/// `route(8)`. On macOS it lives in `/sbin` (`/usr/sbin/route` is the Linux path and does not exist).
const ROUTE_BIN: &str = "/sbin/route";
/// `netstat(8)`, used read-only to dump the FIB.
const NETSTAT_BIN: &str = "/usr/sbin/netstat";
/// Interface-name prefix of a macOS TUN device (the engine's `tun_name` default on darwin).
const TUN_IF_PREFIX: &str = "utun";

/// The two address families of the FIB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    /// The name `netstat -f` takes.
    fn name(self) -> &'static str {
        match self {
            Self::V4 => "inet",
            Self::V6 => "inet6",
        }
    }
}

/// One entry of the host FIB, as printed by `netstat -rnW -f inet` or `-f inet6`.
///
/// Only the four columns the reaper decides on are kept; `Expire` is ignored. `destination` is
/// canonicalised out of netstat's abbreviated form (`100.64/10`, `default`, a bare host address)
/// into a real [`IpNet`] by [`parse_destination`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct FibEntry {
    /// Destination prefix, canonicalised (netstat prints it abbreviated).
    destination: IpNet,
    /// Gateway column verbatim: an IP, a `link#N`, or — for an `-interface` route — the interface name.
    gateway: String,
    /// Flags column verbatim (e.g. `USc`); `S` is `RTF_STATIC`.
    flags: String,
    /// Output interface (`Netif` column).
    netif: String,
}

/// What [`reap_stale_host_state`] actually did, so the caller can log one line and tests can assert
/// the decision without inspecting kernel state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReapReport {
    /// Rendered `<cidr> via <ifname>` for each stale route successfully deleted.
    pub routes_reaped: Vec<String>,
    /// Rendered `<cidr> via <ifname>` for each stale route that could not be deleted (best-effort).
    pub routes_failed: Vec<String>,
    /// For each address family whose routes could not be read: which command failed, and why.
    pub scans_failed: Vec<String>,
    /// Why the DNS settings of an earlier run could not be removed.
    pub dns_failed: Option<String>,
}

/// Whether a daemon answers on the socket `path`. If that is not certain, the answer is yes: the caller
/// takes something away from a daemon that does not run.
pub async fn answers(path: &Path) -> bool {
    let connect = tokio::net::UnixStream::connect(path);
    match tokio::time::timeout(Duration::from_secs(2), connect).await {
        Ok(Ok(_)) | Err(_) => true,
        Ok(Err(e)) => {
            let nobody = matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused);
            // What macOS says to a plain file.
            !nobody && e.raw_os_error() != Some(libc::ENOTSOCK)
        }
    }
}

/// Remove host network state left behind by a previous, hard-killed `tailnetd`. With `spare_dns`, the DNS
/// settings stay, because Go's `tailscaled` runs (see the module docs).
///
/// Call this **once at daemon startup, before the engine is brought up** — after logging is
/// initialised (so its outcome is visible) and before any `Device::new`, so the reap can never race
/// the fresh `utun` device and its routes. `--cleanup` calls it too, when no daemon runs.
///
/// A no-op when not root (every mutation here needs it), and under [`NO_REAP_VAR`]. Never fails: the
/// return value is a report, not a `Result`.
///
/// It blocks: it runs other programs, and the engine can wait a few seconds for another process that
/// changes its DNS settings.
pub fn reap_stale_host_state(spare_dns: bool) -> ReapReport {
    let mut report = ReapReport::default();
    if let Some(why) = skip_reason() {
        tracing::debug!("host-reap: skipped: {why}");
        return report;
    }

    // `cfg!` (a runtime constant), NOT `#[cfg]`: the whole module — the marker matching, the argv
    // builders, the parsers — is then compiled, linted and unit-tested on **every** target, including
    // the Linux CI runner. Only a macOS host reaches the shell-outs.
    if cfg!(target_os = "macos") {
        reap_routes(Family::V4, &mut report);
        reap_routes(Family::V6, &mut report);
    }
    if spare_dns {
        tracing::info!(
            "host-reap: a `tailscaled` answers on {GO_SOCKET}, so the DNS settings of the host stay"
        );
    } else {
        clean_up_dns(&mut report);
    }

    if report.routes_reaped.is_empty() {
        tracing::debug!("host-reap: no stale routes found");
    } else {
        tracing::info!(
            routes = ?report.routes_reaped,
            "host-reap: removed routes left by a previous hard kill (SIGKILL/abort skips the \
             engine's graceful teardown)"
        );
    }
    if !report.routes_failed.is_empty() {
        tracing::warn!(
            routes = ?report.routes_failed,
            "host-reap: could not delete some stale routes; they still blackhole into a dead \
             interface (delete them by hand with `route -n delete -inet <cidr>`, or `-inet6`)"
        );
    }
    report
}

/// Why [`reap_stale_host_state`] does nothing here, if it does nothing.
pub fn skip_reason() -> Option<&'static str> {
    let no_reap = std::env::var(NO_REAP_VAR).ok();
    skip_reason_for(no_reap.as_deref(), crate::sys::euid() == 0)
}

/// The opt-out is exactly `"1"`: unset, empty, or any other value
/// leaves the reaper **on** — the conservative default is to clean up after a crash.
fn skip_reason_for(no_reap: Option<&str>, root: bool) -> Option<&'static str> {
    if no_reap == Some("1") {
        Some("TAILNETD_NO_REAP=1 is set")
    } else if !root {
        // A daemon without root runs in userspace-netstack mode and never programmed the host.
        Some("only root can change the network settings of the host")
    } else {
        None
    }
}

/// Remove the engine's DNS settings of nodes that no longer run. A build without TUN never writes any,
/// but an earlier build on this host may have; that build's next start cleans them up.
#[cfg_attr(not(feature = "tun"), allow(unused_variables))]
fn clean_up_dns(report: &mut ReapReport) {
    #[cfg(feature = "tun")]
    if let Err(error) = tailscale::clean_up_dns() {
        tracing::warn!(
            %error,
            "host-reap: could not remove the DNS settings of an earlier run; host DNS may still \
             point at a dead MagicDNS server"
        );
        report.dns_failed = Some(error.to_string());
    }
}

/// Scan the FIB of one address family and delete every stale, `utun`-scoped static route (see the module docs for the
/// five-part match). Best-effort throughout: without a table nothing is reaped, and the report says why.
fn reap_routes(family: Family, report: &mut ReapReport) {
    let table = match routing_table(NETSTAT_BIN, family) {
        Ok(table) => table,
        Err(why) => {
            tracing::warn!("host-reap: not reaping routes: {why}");
            report.scans_failed.push(why);
            return;
        }
    };

    for entry in stale_utun_routes(&parse_netstat(&table), interface_exists) {
        let rendered = format!("{} via {}", entry.destination, entry.netif);
        if delete_route(&entry) {
            report.routes_reaped.push(rendered);
        } else {
            report.routes_failed.push(rendered);
        }
    }
}

/// The routing table of one address family as `netstat` prints it, or why there is none.
fn routing_table(netstat: &str, family: Family) -> Result<String, String> {
    let family = family.name();
    match std::process::Command::new(netstat)
        .args(["-rnW", "-f", family])
        .output()
    {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(out) => Err(format!("{netstat} -rnW -f {family} failed: {}", out.status)),
        Err(e) => Err(format!("cannot run {netstat} -rnW -f {family}: {e}")),
    }
}

/// Delete one stale route, returning whether it is gone.
///
/// Tries the exact inverse of the install first (`… delete -inet <cidr> -interface <if>`, or `-inet6`), then
/// falls back to a destination-only delete. The fallback is what makes this work for the case that
/// *defines* a stale route: the interface named in the entry no longer exists, so `route(8)` may
/// refuse to resolve it as a link-level gateway. A destination-only delete is unambiguous here —
/// macOS holds at most one FIB entry per destination/netmask, and we only issue it for an entry we
/// positively matched in the scan above.
fn delete_route(entry: &FibEntry) -> bool {
    if run_route(&route_delete_argv(&entry.netif, &entry.destination)) {
        return true;
    }
    tracing::debug!(
        destination = %entry.destination,
        netif = %entry.netif,
        "host-reap: interface-scoped delete failed (the interface is gone); retrying by destination"
    );
    run_route(&route_delete_dest_argv(&entry.destination))
}

/// Run `route(8)` with `argv`, returning whether it exited successfully.
fn run_route(argv: &[String]) -> bool {
    match std::process::Command::new(ROUTE_BIN).args(argv).status() {
        Ok(status) => status.success(),
        Err(e) => {
            tracing::debug!(error = %e, "host-reap: cannot run {ROUTE_BIN}");
            false
        }
    }
}

/// Whether `name` is currently a real interface on this host — the staleness interlock.
///
/// `if_nametoindex` returns 0 for an unknown name, which is exactly the "the `utun` this route
/// points at is gone" signal the reaper keys on.
fn interface_exists(name: &str) -> bool {
    let Ok(c_name) = std::ffi::CString::new(name) else {
        // A NUL in an interface name cannot come from `netstat`; treat it as "exists" so the
        // unparsable case never leads to a delete.
        return true;
    };
    // SAFETY: `if_nametoindex` reads a single NUL-terminated C string through the pointer and
    // retains nothing. `c_name` is a valid `CString` that outlives the call.
    unsafe { libc::if_nametoindex(c_name.as_ptr()) != 0 }
}

/// Parse a routing table as printed by `netstat -rnW -f inet` or `-f inet6`.
///
/// Lines that are not FIB rows (the banner, the blank line, the `Internet:` or `Internet6:` heading,
/// the column header) are dropped simply by failing to parse — the destination column of a real row is always
/// an address, `default`, or an abbreviated prefix. Robust to the trailing `Expire` column being
/// present, absent, or `!`.
fn parse_netstat(output: &str) -> Vec<FibEntry> {
    let mut entries = Vec::new();
    let mut family = Family::V4;
    // netstat cuts an entry off at the width of its column, so `/64` can lose a digit and read as a
    // `/6`, or a prefix can lose its length and read as an address. An entry that fills its column
    // is not trusted, and neither is any without a header. `-W` makes the IPv6 column wide enough for every entry.
    let mut width = 0;
    for line in output.lines() {
        match line.trim_end() {
            "Internet:" => family = Family::V4,
            "Internet6:" => {
                family = Family::V6;
                // The width of the IPv4 table says nothing about this one.
                width = 0;
            }
            _ => {}
        }
        let mut fields = line.split_whitespace();
        let (Some(dest), Some(gateway), Some(flags), Some(netif)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if dest == "Destination" {
            // One space ends the column.
            width = line.find(gateway).map_or(0, |start| start - 1);
            continue;
        }
        if family == Family::V6 && dest.len() >= width {
            continue;
        }
        let Some(destination) = parse_destination(family, dest) else {
            continue;
        };
        entries.push(FibEntry {
            destination,
            gateway: gateway.to_owned(),
            flags: flags.to_owned(),
            netif: netif.to_owned(),
        });
    }
    entries
}

/// Canonicalise netstat's destination column into an [`IpNet`].
///
/// macOS prints `default` for the default route. For IPv4 it drops trailing zero octets
/// (`100.64/10`, `192.0.2` = `192.0.2.0/24`), and omits the prefix length when it equals the printed
/// octet count times eight (so a bare `192.0.2` is a `/24` and a bare host address is a `/32`). An
/// IPv6 network is in the usual form, and a bare address is a `/128`. Anything else — a column
/// header, an address with a scope (`fe80::%utun7/64`), a `link#N` — returns `None` and is skipped by
/// the caller.
fn parse_destination(family: Family, token: &str) -> Option<IpNet> {
    if family == Family::V6 {
        if token == "default" {
            return IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0).ok();
        }
        if let Ok(addr) = token.parse::<Ipv6Addr>() {
            return Some(IpNet::from(std::net::IpAddr::V6(addr)));
        }
        return token.parse::<ipnet::Ipv6Net>().ok().map(IpNet::V6);
    }
    if token == "default" {
        return IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0).ok();
    }
    let (addr_part, explicit_prefix) = match token.split_once('/') {
        Some((addr, len)) => (addr, Some(len.parse::<u8>().ok()?)),
        None => (token, None),
    };

    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in addr_part.split('.') {
        if count == 4 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }

    // No explicit `/len` ⇒ netstat elided it because it equals the printed octet count × 8.
    let prefix_len = explicit_prefix.unwrap_or((count * 8) as u8);
    Ipv4Net::new(Ipv4Addr::from(octets), prefix_len)
        .ok()
        .map(IpNet::V4)
}

/// Whether this FIB entry has the shape the engine's `route add … <net> -interface <utunN>`
/// leaves behind: a static route out of a `utun` device whose gateway *is* that device.
///
/// This is marker-matching, not ownership proof — the staleness interlock in [`stale_utun_routes`]
/// is what makes acting on it safe.
fn is_interface_scoped_utun_route(entry: &FibEntry) -> bool {
    entry.netif.starts_with(TUN_IF_PREFIX)
        && entry.gateway == entry.netif
        && entry.flags.contains('S')
}

/// Select the entries the reaper may delete: engine-shaped `utun` routes whose output interface no
/// longer exists on the host.
///
/// `iface_exists` is injected so the whole decision is testable off a live FIB (and off macOS).
fn stale_utun_routes(entries: &[FibEntry], iface_exists: impl Fn(&str) -> bool) -> Vec<FibEntry> {
    entries
        .iter()
        .filter(|e| is_interface_scoped_utun_route(e) && !iface_exists(&e.netif))
        .cloned()
        .collect()
}

/// The family flag of `route(8)`.
fn inet_flag(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-inet",
        IpNet::V6(_) => "-inet6",
    }
}

/// Argv deleting `net` as a point-to-point route via `if_name` — the exact inverse of the install.
fn route_delete_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Argv deleting `net` by destination only — the fallback for when the interface named in the FIB
/// entry no longer exists and `route(8)` will not resolve it as a link-level gateway.
fn route_delete_dest_argv(net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A realistic `netstat -rnW -f inet` capture, in the exact column layout macOS prints (verified
    /// against a live Darwin 25 host). `utun7` is the crashed run's device — gone from the host —
    /// and carries the full engine-shaped set: the split default an exit node installs (`0/1` +
    /// `128/1`), the CGNAT range, a MagicDNS host route and a subnet route. `utun3` belongs to some
    /// *other*, still-running VPN and must be left strictly alone. Addresses are documentation
    /// (RFC 5737), RFC 1918, loopback and Tailscale CGNAT ranges only.
    const NETSTAT_FIXTURE: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.10.1       UGScg                 en0       
0/1                utun7              USc                 utun7
100.64/10          utun7              USc                 utun7
100.100.100.100    utun7              UHS                 utun7
128/1              utun7              USc                 utun7
192.0.2            utun7              USc                 utun7
203.0.113/24       utun7              USc                 utun7
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
192.168.10         link#11            UCS                   en0      !
192.168.10.1/32    link#11            UCS                   en0      !
198.51.100.9       192.168.10.1       UGHS                  en0
100.64/10          utun3              USc                 utun3
100.115.92.0/23    link#12            UCS                 utun3
";

    /// Interface predicate for the fixture: `utun7` is the dangling device of the killed run,
    /// everything else in the capture is live.
    fn fixture_iface_exists(name: &str) -> bool {
        name != "utun7"
    }

    /// On by default: only the exact opt-out value turns it off, and it needs root.
    #[test]
    fn only_the_opt_out_and_a_missing_root_skip_the_pass() {
        for on in [None, Some(""), Some("0"), Some("true"), Some(" 1")] {
            assert_eq!(skip_reason_for(on, true), None, "{on:?}");
            assert!(
                skip_reason_for(on, false).unwrap().contains("root"),
                "{on:?}"
            );
        }
        assert!(
            skip_reason_for(Some("1"), true)
                .unwrap()
                .contains(NO_REAP_VAR)
        );
    }

    /// A new folder for one test, removed at its end, also if an assertion fails.
    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            // Left by a killed run that had the same process number.
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_daemon_answers_only_if_somebody_listens() {
        let dir = TestDir::new("tailnetd-answers");
        let socket = dir.0.join("s");
        assert!(!answers(&socket).await, "no socket");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        assert!(answers(&socket).await);
        drop(listener);
        // A program that another test starts at this moment holds the socket too, until it runs.
        let gone = async {
            while answers(&socket).await {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), gone)
            .await
            .expect("left by a crash");
        let file = dir.0.join("file");
        std::fs::write(&file, "").unwrap();
        assert!(!answers(&file).await, "not a socket");
        // Not known: the name is too long for a socket.
        assert!(answers(&dir.0.join("x".repeat(200))).await);
    }

    #[test]
    fn parse_destination_handles_every_netstat_abbreviation() {
        // `default` is the only non-numeric destination netstat prints.
        assert_eq!(
            parse_destination(Family::V4, "default"),
            Some("0.0.0.0/0".parse().unwrap())
        );
        // Trailing zero octets are dropped and the prefix length elided when it is octets × 8.
        assert_eq!(
            parse_destination(Family::V4, "127"),
            Some("127.0.0.0/8".parse().unwrap())
        );
        assert_eq!(
            parse_destination(Family::V4, "192.0.2"),
            Some("192.0.2.0/24".parse().unwrap())
        );
        // An explicit `/len` wins over the octet-count rule (the abbreviated CGNAT case).
        assert_eq!(
            parse_destination(Family::V4, "100.64/10"),
            Some("100.64.0.0/10".parse().unwrap())
        );
        assert_eq!(
            parse_destination(Family::V4, "0/1"),
            Some("0.0.0.0/1".parse().unwrap())
        );
        assert_eq!(
            parse_destination(Family::V4, "128/1"),
            Some("128.0.0.0/1".parse().unwrap())
        );
        // A bare host address is a /32; a spelled-out net route keeps its printed length.
        assert_eq!(
            parse_destination(Family::V4, "100.100.100.100"),
            Some("100.100.100.100/32".parse().unwrap())
        );
        assert_eq!(
            parse_destination(Family::V4, "203.0.113.0/24"),
            Some("203.0.113.0/24".parse().unwrap())
        );
    }

    #[test]
    fn parse_destination_rejects_everything_that_is_not_an_ipv4_destination() {
        // Header/banner tokens — this is what keeps non-row lines out of the parse.
        assert_eq!(parse_destination(Family::V4, "Destination"), None);
        assert_eq!(parse_destination(Family::V4, "Internet:"), None);
        // Gateway-column shapes must never be mistaken for a destination.
        assert_eq!(parse_destination(Family::V4, "link#11"), None);
        assert_eq!(parse_destination(Family::V4, "utun7"), None);
        assert_eq!(parse_destination(Family::V4, "aa:bb:cc:dd:ee:ff"), None);
        // IPv6 and malformed input.
        assert_eq!(parse_destination(Family::V4, "fe80::%utun3/64"), None);
        assert_eq!(parse_destination(Family::V4, ""), None);
        assert_eq!(parse_destination(Family::V4, "192.0.2."), None);
        assert_eq!(parse_destination(Family::V4, "192.0.2.1.5"), None);
        assert_eq!(parse_destination(Family::V4, "192.0.2.999"), None);
        assert_eq!(parse_destination(Family::V4, "192.0.2.0/33"), None);
        assert_eq!(parse_destination(Family::V4, "192.0.2.0/x"), None);
    }

    /// Built like macOS prints it: an exit node's split default, the tailnet range, a host route
    /// and the interface's own link-local entries, which are scoped and never the engine's.
    const NETSTAT6_FIXTURE: &str = "\
Routing tables

Internet6:
Destination                                           Gateway                                               Flags               Netif Expire
default                                               fe80::%utun3                                          UGcIg               utun3
::1                                                   ::1                                                   UHL                 lo0
::/1                                                  utun7                                                 USc                 utun7
8000::/1                                              utun7                                                 USc                 utun7
fd7a:115c:a1e0::/48                                   utun7                                                 USc                 utun7
fd7a:115c:a1e0::53                                    utun7                                                 UHS                 utun7
2001:db80:1111:2222:3333:4444:5555::/112              utun7                                                 USc                 utun7
2001:db80:1111:2222:3333:4444:5555:6666/127           utun7                                                 USc                 utun7
2001:db80:1111:2222:3333:4444:5555:7777               utun7                                                 UHS                 utun7
fd7a:115c:a1e0::/48                                   utun3                                                 USc                 utun3
fe80::%utun7/64                                       fe80::1%utun7                                         UcI                 utun7
";

    #[test]
    fn stale_ipv6_routes_go_too() {
        let entries = parse_netstat(NETSTAT6_FIXTURE);
        let stale: Vec<String> = stale_utun_routes(&entries, fixture_iface_exists)
            .iter()
            .map(|e| e.destination.to_string())
            .collect();
        assert_eq!(
            stale,
            [
                "::/1",
                "8000::/1",
                "fd7a:115c:a1e0::/48",
                "fd7a:115c:a1e0::53/128",
                "2001:db80:1111:2222:3333:4444:5555:0/112",
                "2001:db80:1111:2222:3333:4444:5555:6666/127",
                "2001:db80:1111:2222:3333:4444:5555:7777/128"
            ]
        );
        assert!(entries.iter().any(|e| e.destination.to_string() == "::/0"));
        let net: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_delete_argv("utun7", &net),
            [
                "-n",
                "-q",
                "delete",
                "-inet6",
                "::/1",
                "-interface",
                "utun7"
            ]
        );
        assert_eq!(
            route_delete_dest_argv(&net),
            ["-n", "-q", "delete", "-inet6", "::/1"]
        );
    }

    /// An entry that a narrow column cut off names another route: `/112` reads as `/11`, and `/127`
    /// as an address.
    #[test]
    fn a_cut_off_ipv6_route_is_left_alone() {
        const NARROW: &str = "\
Internet6:
Destination                             Gateway                                 Flags               Netif Expire
2001:db80:1111:2222:3333:4444:5555::/11 utun7                                   USc                 utun7
2001:db80:1111:2222:3333:4444:5555:6666 utun7                                   USc                 utun7
fd7a:115c:a1e0::/48                     utun7                                   USc                 utun7
";
        let destinations = |table: &str| -> Vec<String> {
            let entries = parse_netstat(table);
            entries.iter().map(|e| e.destination.to_string()).collect()
        };
        assert_eq!(destinations(NARROW), ["fd7a:115c:a1e0::/48"]);
        let headless: String = NARROW
            .lines()
            .filter(|l| !l.starts_with("Dest"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(destinations(&headless).is_empty());
        // Nor does the header of an IPv4 table before it count.
        let after_v4 = "Internet:\nDestination        Gateway            Flags   Netif Expire\n\
                        Internet6:\nfd7a:115c::/32     utun7              USc     utun7\n";
        assert!(destinations(after_v4).is_empty());
    }

    #[test]
    fn parse_netstat_reads_rows_and_drops_the_banner() {
        let entries = parse_netstat(NETSTAT_FIXTURE);
        // The banner, blank line, `Internet:` heading and column header must all fall out.
        assert!(
            !entries.iter().any(|e| e.gateway == "Gateway"),
            "the column header parsed as a FIB row: {entries:?}"
        );
        assert_eq!(entries.len(), 14, "{entries:?}");

        // Spot-check the shape the reaper decides on, including the trailing `!` Expire column.
        let cgnat = entries
            .iter()
            .find(|e| e.netif == "utun7" && e.destination.to_string() == "100.64.0.0/10")
            .expect("the CGNAT route must parse");
        assert_eq!(cgnat.gateway, "utun7");
        assert_eq!(cgnat.flags, "USc");
        let lan = entries
            .iter()
            .find(|e| e.destination.to_string() == "192.168.10.0/24" && e.gateway == "link#11")
            .expect("the LAN cloning route must parse despite the trailing `!`");
        assert_eq!(lan.netif, "en0");
    }

    #[test]
    fn stale_utun_routes_reaps_the_dead_devices_routes_and_nothing_else() {
        let entries = parse_netstat(NETSTAT_FIXTURE);
        let stale = stale_utun_routes(&entries, fixture_iface_exists);

        let mut reaped: Vec<String> = stale.iter().map(|e| e.destination.to_string()).collect();
        reaped.sort();
        assert_eq!(
            reaped,
            vec![
                "0.0.0.0/1",
                "100.100.100.100/32",
                "100.64.0.0/10",
                "128.0.0.0/1",
                "192.0.2.0/24",
                "203.0.113.0/24",
            ],
            "exactly the dead device's engine-shaped routes — including the split default an exit \
             node leaves behind — must be reaped"
        );
        assert!(
            stale.iter().all(|e| e.netif == "utun7"),
            "nothing outside the dead device may be touched: {stale:?}"
        );
    }

    #[test]
    fn stale_utun_routes_leaves_a_live_devices_identical_routes_alone() {
        // The interlock: `utun3` carries a byte-identical `100.64/10` route, but its interface is
        // live, so it is indistinguishable from another VPN's and must survive. Prove it by flipping
        // *only* the interface predicate — the FIB rows are unchanged.
        let entries = parse_netstat(NETSTAT_FIXTURE);
        assert!(
            !stale_utun_routes(&entries, fixture_iface_exists)
                .iter()
                .any(|e| e.netif == "utun3"),
            "a live utun's routes must never be reaped"
        );
        // …and with every interface live, the reaper does nothing at all.
        assert!(stale_utun_routes(&entries, |_| true).is_empty());
    }

    #[test]
    fn stale_utun_routes_requires_every_marker() {
        // Each case is the engine-shaped row with exactly ONE marker broken; none may be reaped even
        // though the interface is (in every case) gone.
        let cases: Vec<(&str, FibEntry)> = vec![
            (
                "gateway is an IP, not the interface (a routed next-hop, not `-interface`)",
                FibEntry {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    gateway: "192.168.10.1".to_owned(),
                    flags: "UGSc".to_owned(),
                    netif: "utun7".to_owned(),
                },
            ),
            (
                "gateway is a kernel `link#N` cloning route, not an explicit `route add`",
                FibEntry {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    gateway: "link#12".to_owned(),
                    flags: "UCS".to_owned(),
                    netif: "utun7".to_owned(),
                },
            ),
            (
                "not RTF_STATIC — kernel-generated, e.g. the device's own on-link entry",
                FibEntry {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    gateway: "utun7".to_owned(),
                    flags: "UHc".to_owned(),
                    netif: "utun7".to_owned(),
                },
            ),
            (
                "not a utun device — the engine never programs the host through one",
                FibEntry {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    gateway: "en0".to_owned(),
                    flags: "USc".to_owned(),
                    netif: "en0".to_owned(),
                },
            ),
        ];
        for (why, entry) in cases {
            assert!(
                stale_utun_routes(std::slice::from_ref(&entry), |_| false).is_empty(),
                "must not reap: {why}"
            );
        }

        // Control: the same row with every marker intact and a dead interface IS reaped, so the
        // cases above fail for the stated reason and not because the fixture is inert.
        let engine_shaped = FibEntry {
            destination: "192.0.2.0/24".parse().unwrap(),
            gateway: "utun7".to_owned(),
            flags: "USc".to_owned(),
            netif: "utun7".to_owned(),
        };
        assert_eq!(
            stale_utun_routes(std::slice::from_ref(&engine_shaped), |_| false).len(),
            1
        );
    }

    #[test]
    fn route_delete_argv_is_the_exact_inverse_of_the_install() {
        // The engine installs with `route -n -q add -inet <net> -interface <if>`; the reaper's
        // primary delete must be that argv with `add` → `delete` and nothing else changed.
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_delete_argv("utun7", &net),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun7"
            ]
        );
        // The fallback drops the (by definition non-existent) interface and matches on destination
        // alone — macOS holds at most one entry per destination/netmask, so this stays unambiguous.
        assert_eq!(
            route_delete_dest_argv(&net),
            vec!["-n", "-q", "delete", "-inet", "100.64.0.0/10"]
        );
        // Both forms name the family once and are quiet/numeric: never a name lookup.
        for argv in [
            route_delete_argv("utun7", &net),
            route_delete_dest_argv(&net),
        ] {
            assert_eq!(argv.iter().filter(|a| a.as_str() == "-inet").count(), 1);
            assert!(argv.contains(&"-n".to_owned()) && argv.contains(&"-q".to_owned()));
        }
    }

    /// Without a routing table there is a reason, never an empty table: that would read as "no stale routes".
    #[test]
    fn a_routing_table_that_cannot_be_read_is_an_error() {
        let missing = routing_table("/nonexistent/netstat", Family::V4).unwrap_err();
        assert!(
            missing.starts_with("cannot run /nonexistent/netstat -rnW -f inet: "),
            "{missing}"
        );
        let failed = routing_table("/usr/bin/false", Family::V6).unwrap_err();
        assert!(
            failed.starts_with("/usr/bin/false -rnW -f inet6 failed: "),
            "{failed}"
        );
        // `echo` succeeds, whatever it is given.
        assert!(routing_table("/bin/echo", Family::V4).is_ok());
    }

    /// **Live format contract (macOS).** The parser is only as good as its assumption about what
    /// `netstat -rnW -f inet` prints, so assert that against the real binary on the real host.
    /// Read-only and root-free: it parses the table and checks the shape, and deletes nothing.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_netstat_output_parses_into_the_expected_shape() {
        let Ok(out) = std::process::Command::new(NETSTAT_BIN)
            .args(["-rnW", "-f", "inet"])
            .output()
        else {
            return; // No netstat: nothing to pin (the reaper itself degrades the same way).
        };
        if !out.status.success() {
            return;
        }
        let table = String::from_utf8_lossy(&out.stdout);
        let entries = parse_netstat(&table);
        assert!(
            !entries.is_empty(),
            "a live macOS host always has IPv4 routes; the parser matched none:\n{table}"
        );
        // Loopback is present on every host and is the cheapest invariant to pin.
        assert!(
            entries.iter().any(|e| e.netif == "lo0"),
            "expected a loopback route in the live table: {entries:?}"
        );
        // Every parsed row must have come from a real data line, never the header.
        assert!(entries.iter().all(|e| !e.flags.is_empty()));
        // The IPv6 table has the same shape, with loopback in it wherever IPv6 is on.
        let out = std::process::Command::new(NETSTAT_BIN)
            .args(["-rnW", "-f", "inet6"])
            .output()
            .unwrap();
        let table = String::from_utf8_lossy(&out.stdout);
        let v6 = parse_netstat(&table);
        assert!(
            v6.iter().any(|e| e.destination.to_string() == "::1/128") || !table.contains("::1 "),
            "{table}"
        );
        // And the live host's own interfaces must read back as existing — the interlock's other half.
        assert!(interface_exists("lo0"));
        assert!(!interface_exists("utun-nonexistent"));
    }
}
