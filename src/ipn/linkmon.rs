//! Link-change monitor — detect a host network-path change (Wi-Fi switch, sleep/wake, an IP or
//! interface coming/going) and tell the engine to re-bind (Go `tailscaled`'s `net/netmon` link
//! monitor → magicsock `Rebind`).
//!
//! ## Why poll, not netlink/route-socket
//!
//! Go subscribes to OS link events (`RTMGRP_LINK` on Linux, `PF_ROUTE` on macOS). We deliberately
//! use a **periodic interface-address poll** instead: it is portable across Linux/macOS with no
//! platform-specific socket code. This adds up to one [`POLL_INTERVAL`] of latency and cannot
//! detect changes to the default route or clock jumps on wake with unchanged addresses.
//!
//! The monitor compares filtered IP prefixes per interface. Moving the same IP from Ethernet to
//! Wi-Fi or changing its subnet mask changes the path even when the host's IP list stays the same.
//! When [`LinkSnapshot::changed`] reports a difference, the daemon calls
//! [`Device::rebind`](tailscale::Device::rebind).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

/// How often the monitor re-snapshots the host's interface addresses. A change is acted on within
/// one interval. 5s balances responsiveness (re-home a few seconds after a network switch) against
/// the cost of an `if-addrs` enumeration (cheap, but not free to do in a tight loop).
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Go v1.106.0 `net/netmon/netmon.go:281-355,691-708` compares prefixes by interface name,
/// independent of enumeration order. Keep the host bits, prefix length and duplicate entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct LinkSnapshot {
    prefixes: Vec<(String, IpAddr, u8)>,
}

impl LinkSnapshot {
    fn from_interfaces(addrs: impl IntoIterator<Item = InterfaceAddr>) -> Self {
        let mut prefixes: Vec<_> = addrs
            .into_iter()
            .filter(|a| is_path_relevant(&a.ip))
            .map(|a| (a.name, a.ip, a.prefix_len))
            .collect();
        prefixes.sort_unstable();
        Self { prefixes }
    }

    fn ips(&self) -> impl Iterator<Item = &IpAddr> {
        self.prefixes.iter().map(|(_, ip, _)| ip)
    }

    pub(super) fn changed(&self, other: &LinkSnapshot) -> bool {
        self != other
    }

    /// Compare with the last successfully applied path, so an unchanged poll retries a failure.
    pub(super) async fn rebind_if_changed<E>(
        &mut self,
        now: Self,
        rebind: impl AsyncFnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        if self.changed(&now) {
            rebind().await?;
            *self = now;
        }
        Ok(())
    }
}

/// Whether an interface address is a real *underlay* network-path signal: not loopback, not IPv6
/// link-local, and **not our own tailnet address**. (IPv4 link-local `169.254/16` is left in — a
/// DHCP-failure APIPA address is still a host-path state worth reacting to.)
///
/// The tailnet address (CGNAT `100.64.0.0/10`, ULA `fd7a:115c:a1e0::/48`) is excluded deliberately:
/// it is the engine's OWN overlay address, which comes/goes as a *consequence* of the engine's state
/// (bring-up, the engine's own rebind), not a cause of a host network change. Including it would let
/// a tailnet-IP flap drive a spurious (though non-disruptive) rebind and muddy the "host path changed"
/// log signal. We want only the underlay — the physical interfaces the engine binds its sockets to.
fn is_path_relevant(addr: &IpAddr) -> bool {
    if addr.is_loopback() {
        return false;
    }
    match addr {
        // IPv6 link-local (`fe80::/10`) is per-interface housekeeping, not a routable path signal.
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => false,
        // Our own tailnet overlay address — a consequence of engine state, not a host-path change.
        IpAddr::V4(v4) if is_tailnet_v4(v4) => false,
        IpAddr::V6(v6) if is_tailnet_v6(v6) => false,
        _ => true,
    }
}

/// Whether an IPv4 address is inside Tailscale's CGNAT range `100.64.0.0/10` — i.e. the engine's own
/// overlay address rather than a host underlay one. First octet 100, second octet's top 2 bits
/// `0b01` (64..=127).
fn is_tailnet_v4(v4: &std::net::Ipv4Addr) -> bool {
    v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40
}

/// Whether an IPv6 address is inside Tailscale's ULA range `fd7a:115c:a1e0::/48`. Matched on the full
/// /48 prefix (all three leading segments), not just /32, so an unrelated underlay ULA in
/// `fd7a:115c::/32` isn't over-filtered.
fn is_tailnet_v6(v6: &std::net::Ipv6Addr) -> bool {
    v6.segments()[0] == 0xfd7a && v6.segments()[1] == 0x115c && v6.segments()[2] == 0xa1e0
}

/// Snapshot the host's current interface prefixes.
/// On a failure to enumerate interfaces, returns an empty snapshot + logs — an enumeration error
/// must not crash the monitor; the next poll retries, and an empty-vs-nonempty transition simply
/// reads as a change (a conservative rebind, not a missed one).
pub(super) fn snapshot() -> LinkSnapshot {
    match live_interface_addrs() {
        Ok(addrs) => LinkSnapshot::from_interfaces(addrs),
        Err(e) => {
            tracing::warn!(error = %e, "linkmon: failed to enumerate interfaces; treating as empty snapshot");
            LinkSnapshot::default()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// "Is the host's network up at all?" — the input behind Go's `network-status` warnable.
//
// Go's health tracker is told this by the link monitor: `ipnlocal` feeds every link change to
// `health.Tracker.SetAnyInterfaceUp` (health/health.go), which raises `NetworkStatusWarnable`
// ("network-status", `ImpactsConnectivity: true`, health/warnings.go) while it is false. The answer
// itself is `netmon.State.AnyInterfaceUp` (net/netmon/state.go) — `HaveV4 || HaveV6` over the
// *usable* addresses of the host's up, non-Tailscale interfaces.
//
// This is a stricter test than [`is_path_relevant`] above, and the two are deliberately separate:
// the rebind signal wants any change in the addresses magicsock could bind to (an APIPA address
// appearing is a real path change worth re-binding on), while this one asks Go's narrower question —
// could this address conceivably carry Internet traffic at all.
// ---------------------------------------------------------------------------------------------

/// Whether the host has any interface that could conceivably reach the Internet — Go
/// `netmon.State.AnyInterfaceUp` (`net/netmon/state.go`), which is `HaveV4 || HaveV6` as `getState`
/// computes them.
///
/// Go's *order* is what this reproduces, and the order is the whole of it: an address is classified
/// only after its **interface** has survived two gates. `getState` walks interfaces, not addresses —
///
/// ```text
/// if !ifUp || isTSInterfaceName || isTailscaleInterface(ni.Name, pfxs) {
///     return
/// }
/// ```
///
/// — so a **down** interface contributes nothing however routable its addresses look (Linux and
/// macOS both keep a configured address on a link that has gone down, which is exactly the host a
/// captive-portal probe is for), and the Tailscale interface is skipped by **identity**, not by the
/// ranges its addresses happen to sit in. Only what survives both reaches `isUsableV4`/`isUsableV6`.
///
/// The up-ness this can read is `if_addrs`' `oper_status`, which on POSIX is `IFF_RUNNING` where
/// Go's `ni.IsUp()` reads `IFF_UP`: a link that is administratively up but has lost carrier counts
/// as up for Go and not for us. `if_addrs` exposes no raw flags, the difference is in the
/// conservative direction for this question (no carrier really is no Internet), and it is the same
/// bit `tailnetd debug --ifconfig` already prints as the interface's `up` flag — so the dump and
/// this decision cannot disagree about which interfaces counted.
///
/// Pure, so the whole truth table is unit-testable on a host whose real interfaces are unknown (and
/// without opening a socket); [`any_interface_up`] is the live caller.
pub(super) fn any_interface_up_from(addrs: impl IntoIterator<Item = InterfaceAddr>) -> bool {
    // `if_addrs` reports one row per ADDRESS, repeating its interface's name and state on each row.
    // Go's decision is per INTERFACE and needs all of that interface's addresses at once (its
    // `isTailscaleInterface` reads them), so regroup first and decide after. `oper_up` is a property
    // of the interface, so every row of one interface carries the same value and the OR is a join,
    // not a widening.
    let mut ifaces: BTreeMap<String, (bool, Vec<IpAddr>)> = BTreeMap::new();
    for addr in addrs {
        let entry = ifaces.entry(addr.name).or_default();
        entry.0 |= addr.oper_up;
        entry.1.push(addr.ip);
    }
    ifaces.into_iter().any(|(name, (up, ips))| {
        up && !is_tailscale_interface(&name, &ips)
            && ips.iter().any(|ip| is_usable_v4(ip) || is_usable_v6(ip))
    })
}

/// Whether an interface is the tailnet's own, by identity — Go `netmon.isTailscaleInterface`
/// (`net/netmon/state.go`). Go asks three things in order: the interface name the tun creator
/// registered (`SetTailscaleInterfaceProps`), then — on darwin only — a `utun*` device carrying a
/// Tailscale IP, then the well-known names (`Tailscale` on Windows, a `tailscale` prefix elsewhere).
///
/// The first arm has no analogue here: nothing registers a tun name, because the engine at this pin
/// publishes none. Upstream is in the same position whenever its own caller has not called
/// `SetTailscaleInterfaceProps`, and falls through to the other two — which is what this does.
///
/// Identity, not address range, is the test on purpose. The overlay's ranges are not proof of an
/// overlay: an ISP doing carrier-grade NAT hands a *real* interface a `100.64.0.0/10` address, and
/// that address is a path to the Internet. Go classifies it as one, and so must this.
fn is_tailscale_interface(name: &str, ips: &[IpAddr]) -> bool {
    // Go's darwin arm (`runtime.GOOS == "darwin"`): the macOS tun is a `utunN` device, a name it
    // shares with every other tunnel on the box, so it is identified by the addresses it carries.
    // This daemon's engine creates exactly such a device (see `crate::hostreap`).
    if cfg!(any(target_os = "macos", target_os = "ios"))
        && name.starts_with("utun")
        && ips.iter().any(is_tailscale_ip)
    {
        return true;
    }
    // Go: `name == "Tailscale" || strings.HasPrefix(name, "tailscale")`.
    name == "Tailscale" || name.starts_with("tailscale")
}

/// Go `tsaddr.IsTailscaleIP`: an address in the tailnet's own ranges — CGNAT `100.64.0.0/10` for
/// IPv4, the `fd7a:115c:a1e0::/48` ULA for IPv6. (Go carves the ChromeOS VM range `100.115.92.0/23`
/// back out of the IPv4 half; it is left in here, since it only narrows which `utun*` device counts
/// as the tun and no host this daemon runs on puts that range on one.)
fn is_tailscale_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailnet_v4(v4),
        IpAddr::V6(v6) => is_tailnet_v6(v6),
    }
}

/// Go `netmon.isUsableV4`: an IPv4 address that could conceivably provide Internet connectivity.
/// Globally routable and private addresses always count; loopback never does; link-local `169.254/16`
/// counts only inside the two cloud environments Go names (`hostinfo.AWSLambda`,
/// `hostinfo.AzureAppService`), and this daemon has no `hostinfo` env-type probe, so it takes Go's
/// default arm — not usable.
///
/// Note what is deliberately NOT here: the tailnet's own CGNAT range. Go's `isUsableV4` does not
/// exclude it — the overlay is dropped one step earlier, with the whole interface
/// ([`is_tailscale_interface`]) — so a `100.64.0.0/10` address on a real underlay interface stays
/// what it is, a usable path.
fn is_usable_v4(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

/// Go `netmon.isUsableV6`: a global-unicast IPv6 address (`2000::/3`), or a Unique Local Address
/// (`fc00::/7`, which some environments route with address translation) that is not inside
/// Tailscale's own ULA range. Everything else — link-local, loopback, the overlay's own ULA — is not
/// a sign the host has Internet.
///
/// The ULA carve-out is upstream's own asymmetry, not ours: `isUsableV6` spells out
/// `!tsaddr.TailscaleULARange().Contains(ip)` where [`is_usable_v4`] excludes no tailnet range at
/// all. Both are kept exactly as Go has them.
fn is_usable_v6(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V6(v6) => {
            let global_unicast = (v6.segments()[0] & 0xe000) == 0x2000;
            let ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
            global_unicast || (ula && !is_tailnet_v6(v6))
        }
        IpAddr::V4(_) => false,
    }
}

/// Snapshot whether the live host has any usable interface (the [`any_interface_up_from`] source).
///
/// `None` means *unknown*, not "down": an enumeration failure is not evidence that the network is
/// gone, and Go's tracker treats `anyInterfaceUp` it was never told about as healthy
/// (`health.Tracker.selfCheckLocked` only raises `NetworkStatusWarnable` for a value that was set and
/// is false). The caller must read `None` the same way.
pub(super) fn any_interface_up() -> Option<bool> {
    match live_interface_addrs() {
        Ok(addrs) => Some(any_interface_up_from(addrs)),
        Err(e) => {
            tracing::warn!(error = %e, "linkmon: failed to enumerate interfaces; network status unknown");
            None
        }
    }
}

/// The host's `(interface name, address)` pairs — the slice of Go's `netmon.State` that
/// [`crate::ipforward::ip_forwarding_broken`] reads (`InterfaceIPs` and the `Interface` names).
pub(super) fn interface_ips() -> std::io::Result<Vec<(String, IpAddr)>> {
    Ok(live_interface_addrs()?
        .into_iter()
        .map(|a| (a.name, a.ip))
        .collect())
}

// ---------------------------------------------------------------------------------------------
// `tailnetd debug --ifconfig` / `--monitor`: rendering the host's network state.
//
// Go's daemon-side debug subcommand (`cmd/tailscaled/debug.go`, `runMonitor`) dumps a
// `net/netmon.State` as indented JSON and — with `--monitor` — re-dumps it on every link change.
// `netmon.State` is the *whole* interface picture, not the filtered path signal the monitor diffs,
// so the two are rendered together here: `InterfaceIPs`/`Interface` are every address the host has,
// while `PathRelevantIPs` lists the distinct IPs retained by [`is_path_relevant`]. Match those
// IPs to `InterfaceIPs` to see the interface names and prefix lengths the monitor compares.
// ---------------------------------------------------------------------------------------------

/// One interface address as [`NetworkState::from_interfaces`] and [`any_interface_up_from`] consume
/// it: the OS facts those two need, decoupled from `if_addrs` so both stay pure (and therefore
/// unit-testable on a host whose real interfaces are unknown).
///
/// The address is deliberately *not* separated from the interface it sits on. Go's network-status
/// answer gates on the interface — is it up, is it the tailnet's own — before it looks at any
/// address, so a caller handed a bare [`IpAddr`] cannot reach Go's answer at all.
#[derive(Debug, Clone)]
pub(crate) struct InterfaceAddr {
    /// Interface name (`en0`, `eth0`, `lo`).
    pub(crate) name: String,
    /// The address itself.
    pub(crate) ip: IpAddr,
    /// CIDR prefix length of the address on that interface.
    pub(crate) prefix_len: u8,
    /// Kernel interface index, when the platform reports one.
    pub(crate) index: Option<u32>,
    /// Whether the interface is operationally up (RFC 2863 `IfOperStatus::Up`).
    pub(crate) oper_up: bool,
    /// Whether the interface is point-to-point (a tunnel/PPP link).
    pub(crate) point_to_point: bool,
}

/// Enumerate the host's interface addresses in the shape this module's pure functions take — one
/// `if_addrs` call, converted once for the monitor, health checks and debug dump.
fn live_interface_addrs() -> std::io::Result<Vec<InterfaceAddr>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|i| InterfaceAddr {
            prefix_len: match &i.addr {
                if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                if_addrs::IfAddr::V6(v6) => v6.prefixlen,
            },
            ip: i.ip(),
            index: i.index,
            oper_up: i.is_oper_up(),
            point_to_point: i.is_p2p(),
            name: i.name,
        })
        .collect())
}

/// Per-interface metadata in the dump — the analogue of the `Interface` map in Go's `netmon.State`,
/// whose values embed a `net.Interface` (`Index`, `MTU`, `Name`, `HardwareAddr`, `Flags`).
///
/// Only the fields this fork can actually observe are emitted: `if_addrs` reports the name, the
/// index, the operational state and the point-to-point bit, and loopback is a property of the
/// address. MTU and the hardware address are NOT enumerated by `if_addrs`, and `broadcast`/
/// `multicast` are not either — so they are absent rather than guessed. Go serialises `Flags` as the
/// integer `net.Flags` bitmask; here it is the readable list of the flags we can vouch for, which is
/// why this dump is Go-*shaped* rather than byte-identical to Go's.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct InterfaceInfo {
    #[serde(rename = "Index", skip_serializing_if = "Option::is_none")]
    index: Option<u32>,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Flags")]
    flags: Vec<&'static str>,
}

/// The host's network state as `tailnetd debug --ifconfig`/`--monitor` prints it — the port of the
/// `netmon.State` value Go's `runMonitor` dumps.
///
/// Go's field names are kept (`InterfaceIPs`, `Interface`, `HaveV4`, `HaveV6`) so a dump from either
/// daemon reads the same way. Four Go fields are deliberately ABSENT rather than emitted empty:
/// `IsExpensive` (metered-link detection), `DefaultRouteInterface` (a route-table query),
/// `HTTPProxy` and `PAC` (system proxy configuration). This daemon probes none of those, and a
/// present-but-empty `HTTPProxy` would read as "no proxy is configured" — a claim it cannot make.
///
/// `PathRelevantIPs` is the one key with no Go counterpart. It lists the filtered IPs in
/// [`LinkSnapshot`]. Their interface names and prefix lengths appear in `InterfaceIPs`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct NetworkState {
    /// Every address of every interface, `"ip/prefixlen"`, keyed by interface name (Go's
    /// `InterfaceIPs map[string][]netip.Prefix`). Unfiltered — loopback and link-local included.
    #[serde(rename = "InterfaceIPs")]
    interface_ips: BTreeMap<String, Vec<String>>,
    /// Per-interface metadata, keyed by interface name (Go's `Interface map[string]Interface`).
    #[serde(rename = "Interface")]
    interfaces: BTreeMap<String, InterfaceInfo>,
    /// Whether the host has a usable IPv4 path — computed over the FILTERED set, like Go's, so the
    /// node's own tailnet address never makes an offline host look v4-connected.
    #[serde(rename = "HaveV4")]
    have_v4: bool,
    /// Whether the host has a usable IPv6 path (filtered set, as `HaveV4`).
    #[serde(rename = "HaveV6")]
    have_v6: bool,
    /// The path signal, serialized as a flat list of IPs for compatibility.
    #[serde(rename = "PathRelevantIPs", serialize_with = "serialize_snapshot")]
    path: LinkSnapshot,
}

/// Keep the debug JSON sorted and deduplicated even when two interfaces share an IP.
fn serialize_snapshot<S: serde::Serializer>(
    snapshot: &LinkSnapshot,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(snapshot.ips().collect::<BTreeSet<_>>())
}

impl NetworkState {
    /// Render the state from an interface-address list. Pure: the OS is not touched, so a test can
    /// hand it a fabricated host and assert the whole dump.
    ///
    /// Addresses are grouped by interface name. Per-interface facts (index, flags) arrive once per
    /// *address*, so they are MERGED across an interface's addresses — an interface whose second
    /// address happens to be reported without an index must not lose the index its first address
    /// carried, and `loopback` is set when any of the interface's addresses is a loopback address.
    pub(crate) fn from_interfaces(addrs: impl IntoIterator<Item = InterfaceAddr>) -> Self {
        /// Accumulated per-interface flags, materialised into [`InterfaceInfo`] at the end.
        #[derive(Default)]
        struct Acc {
            index: Option<u32>,
            up: bool,
            loopback: bool,
            point_to_point: bool,
        }

        let mut interface_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
        let addrs: Vec<_> = addrs.into_iter().collect();

        for addr in &addrs {
            interface_ips
                .entry(addr.name.clone())
                .or_default()
                .push(format!("{}/{}", addr.ip, addr.prefix_len));
            let entry = acc.entry(addr.name.clone()).or_default();
            entry.index = entry.index.or(addr.index);
            entry.up |= addr.oper_up;
            entry.loopback |= addr.ip.is_loopback();
            entry.point_to_point |= addr.point_to_point;
        }

        let interfaces = acc
            .into_iter()
            .map(|(name, a)| {
                let mut flags = Vec::new();
                if a.up {
                    flags.push("up");
                }
                if a.loopback {
                    flags.push("loopback");
                }
                if a.point_to_point {
                    flags.push("pointtopoint");
                }
                (
                    name.clone(),
                    InterfaceInfo {
                        index: a.index,
                        name,
                        flags,
                    },
                )
            })
            .collect();

        // The SAME filter the rebind decision uses — the dump must not disagree with the monitor.
        let path = LinkSnapshot::from_interfaces(addrs);
        let have_v4 = path.ips().any(IpAddr::is_ipv4);
        let have_v6 = path.ips().any(IpAddr::is_ipv6);
        Self {
            interface_ips,
            interfaces,
            have_v4,
            have_v6,
            path,
        }
    }

    /// Snapshot the live host (the `--ifconfig`/`--monitor` source). An enumeration failure yields an
    /// EMPTY state plus a warning rather than an error, exactly as [`snapshot`] does: a debug dump
    /// that says "no interfaces" is a usable diagnosis; a monitor that exits on one bad poll is not.
    pub(crate) fn current() -> Self {
        match live_interface_addrs() {
            Ok(addrs) => Self::from_interfaces(addrs),
            Err(e) => {
                tracing::warn!(error = %e, "linkmon: failed to enumerate interfaces; reporting an empty network state");
                Self::from_interfaces([])
            }
        }
    }

    /// The names of the interfaces that reported at least one address, in deterministic order.
    ///
    /// The compact half of the dump: `bugreport --diagnose` prints one line naming the interfaces
    /// and whether the host has a usable path, where `tailnetd debug --ifconfig` prints the whole
    /// JSON state. Both read the same snapshot, so they can never disagree about what the host has.
    pub(crate) fn interface_names(&self) -> Vec<&str> {
        self.interfaces.keys().map(String::as_str).collect()
    }

    /// Whether the host has a usable IPv4 underlay path — the FILTERED answer (see the field docs),
    /// so the node's own overlay address never makes an offline host look connected.
    pub(crate) fn have_v4(&self) -> bool {
        self.have_v4
    }

    /// Whether the host has a usable IPv6 underlay path (filtered, as [`have_v4`](Self::have_v4)).
    pub(crate) fn have_v6(&self) -> bool {
        self.have_v6
    }

    /// Whether the *path signal* differs between two states — the same decision
    /// [`LinkSnapshot::changed`] drives the rebind with, so `--monitor` prints a new state exactly
    /// when the running daemon would have rebound.
    pub(crate) fn path_changed(&self, other: &NetworkState) -> bool {
        self.path.changed(&other.path)
    }

    /// The dump as JSON, indented with FOUR spaces — Go's `json.MarshalIndent(st, "", "    ")`.
    /// Serialization of a plain in-memory tree cannot fail, but a formatter error is still surfaced
    /// as an error string rather than a panic in a diagnostic tool.
    pub(crate) fn to_json(&self) -> String {
        let mut out = Vec::new();
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
        let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
        match serde::Serialize::serialize(self, &mut ser) {
            Ok(()) => String::from_utf8_lossy(&out).into_owned(),
            Err(e) => format!("{{\"error\": \"failed to render network state: {e}\"}}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    impl LinkSnapshot {
        fn from_addrs(addrs: impl IntoIterator<Item = IpAddr>) -> Self {
            Self::from_interfaces(addrs.into_iter().map(|ip| up_on("eth0", ip)))
        }
    }

    #[tokio::test]
    async fn failed_rebind_retries_the_same_path_until_success() {
        let ip = v4(192, 0, 2, 1);
        let mut last = LinkSnapshot::from_interfaces([iface("eth0", ip, 24)]);
        let now = LinkSnapshot::from_interfaces([iface("eth0", ip, 25)]);
        let mut attempts = 0;
        for expected in [Err("transient"), Ok(()), Ok(())] {
            let result = last
                .rebind_if_changed(now.clone(), async || {
                    attempts += 1;
                    if attempts == 1 {
                        Err("transient")
                    } else {
                        Ok(())
                    }
                })
                .await;
            assert_eq!(result, expected);
        }
        assert_eq!(attempts, 2);
        assert_eq!(last, now);
    }

    #[test]
    fn identical_snapshots_do_not_change() {
        let a = LinkSnapshot::from_addrs([v4(192, 168, 1, 5), v4(10, 0, 0, 2)]);
        let b = LinkSnapshot::from_addrs([v4(10, 0, 0, 2), v4(192, 168, 1, 5)]); // different order
        assert!(
            !a.changed(&b),
            "same addr set (any order) must not be a change"
        );
    }

    #[test]
    fn added_removed_or_changed_addr_is_a_change() {
        let base = LinkSnapshot::from_addrs([v4(192, 168, 1, 5)]);
        // Added.
        assert!(base.changed(&LinkSnapshot::from_addrs([
            v4(192, 168, 1, 5),
            v4(10, 0, 0, 9)
        ])));
        // Removed (→ empty).
        assert!(base.changed(&LinkSnapshot::default()));
        // Changed (the Wi-Fi IP moved).
        assert!(base.changed(&LinkSnapshot::from_addrs([v4(192, 168, 1, 6)])));
    }

    #[test]
    fn loopback_and_v6_link_local_are_filtered_noise() {
        // A snapshot that differs ONLY by loopback / v6-link-local entries is NOT a change.
        let real = LinkSnapshot::from_addrs([v4(192, 168, 1, 5)]);
        let with_noise = LinkSnapshot::from_addrs([
            v4(192, 168, 1, 5),
            v4(127, 0, 0, 1),                                       // loopback
            IpAddr::V6(Ipv6Addr::LOCALHOST),                        // ::1 loopback
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), // link-local
        ]);
        assert!(
            !real.changed(&with_noise),
            "loopback + v6 link-local must be filtered, so they don't trigger a spurious rebind"
        );
    }

    #[test]
    fn own_tailnet_address_is_filtered() {
        // The node's own overlay address (100.64/10 CGNAT, fd7a:115c:a1e0::/48 ULA) is a consequence
        // of engine state, not an underlay path change — so it must not be in the snapshot, and a
        // tailnet-IP-only difference must not be a change.
        let underlay = LinkSnapshot::from_addrs([v4(192, 168, 1, 5)]);
        let with_tailnet = LinkSnapshot::from_addrs([
            v4(192, 168, 1, 5),
            v4(100, 64, 0, 7),  // CGNAT tailnet IP
            v4(100, 127, 0, 1), // still 100.64/10 (second octet 127 → top bits 0b01)
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)), // tailnet ULA
        ]);
        assert!(
            !underlay.changed(&with_tailnet),
            "the node's own tailnet address must be filtered from the path signal"
        );
        // But a real public/private underlay IP at 100.x that is NOT in 100.64/10 is kept (e.g.
        // 100.128.0.1 → second octet's top bits 0b10, outside CGNAT).
        let with_real_100 = LinkSnapshot::from_addrs([v4(192, 168, 1, 5), v4(100, 128, 0, 1)]);
        assert!(
            underlay.changed(&with_real_100),
            "a non-CGNAT 100.x address is a real underlay addr and must count"
        );
        // The ULA filter is /48 (fd7a:115c:a1e0::), NOT /32: an unrelated underlay ULA sharing only
        // fd7a:115c::/32 must be KEPT (it's not the tailnet's overlay range).
        let with_other_ula = LinkSnapshot::from_addrs([
            v4(192, 168, 1, 5),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xbeef, 0, 0, 0, 0, 1)),
        ]);
        assert!(
            underlay.changed(&with_other_ula),
            "a /32-but-not-/48 ULA is a real underlay addr and must count (not over-filtered)"
        );
    }

    #[test]
    fn empty_to_nonempty_is_a_change() {
        let empty = LinkSnapshot::default();
        assert!(empty.changed(&LinkSnapshot::from_addrs([v4(192, 168, 1, 5)])));
        assert!(LinkSnapshot::from_addrs([v4(192, 168, 1, 5)]).changed(&empty));
    }

    #[test]
    fn live_snapshot_does_not_panic() {
        // Smoke test: enumerating the test host's interfaces returns a snapshot without panicking
        // (the result content is host-dependent, so only the no-panic + total-fn contract is asserted).
        let _ = snapshot();
    }

    // --- Go's `netmon.State.AnyInterfaceUp` (the `network-status` warnable's input) -------------

    /// One address on an interface, as `if_addrs` reports it: the name and the operational state
    /// come with the address, because Go's answer gates on them before it looks at the address.
    fn addr_on(name: &str, ip: IpAddr, oper_up: bool) -> InterfaceAddr {
        InterfaceAddr {
            name: name.to_string(),
            ip,
            prefix_len: if ip.is_ipv4() { 24 } else { 64 },
            index: Some(3),
            oper_up,
            point_to_point: false,
        }
    }

    /// One address on an ordinary, up, non-Tailscale interface.
    fn up_on(name: &str, ip: IpAddr) -> InterfaceAddr {
        addr_on(name, ip, true)
    }

    #[test]
    fn a_host_with_a_usable_address_has_its_network_up() {
        // Go `isUsableV4`: globally routable and private IPv4 both count.
        assert!(any_interface_up_from([up_on("en0", v4(192, 0, 2, 5))]));
        assert!(any_interface_up_from([up_on("en0", v4(10, 0, 0, 7))]));
        // Go `isUsableV6`: global unicast `2000::/3`, and a ULA outside Tailscale's own range.
        assert!(any_interface_up_from([up_on(
            "en0",
            "2001:db8::1".parse().unwrap()
        )]));
        assert!(any_interface_up_from([up_on(
            "en0",
            "fd00::1".parse().unwrap()
        )]));
        // One usable address among unusable ones is enough — Go ORs across every address.
        assert!(any_interface_up_from([
            up_on("lo0", IpAddr::from([127, 0, 0, 1])),
            up_on("en0", v4(169, 254, 3, 4)),
            up_on("en0", v4(203, 0, 113, 9)),
        ]));
    }

    #[test]
    fn a_host_with_nothing_usable_has_its_network_down() {
        // Each of these is a case Go's `isUsableV4`/`isUsableV6` rejects, so a host that has only
        // these is `!AnyInterfaceUp()` — which is what raises `network-status` and, in `Running`,
        // makes captive-portal detection worth running.
        assert!(
            !any_interface_up_from([]),
            "no addresses at all: the network is down"
        );
        assert!(
            !any_interface_up_from([
                up_on("lo0", IpAddr::from([127, 0, 0, 1])),
                up_on("lo0", "::1".parse().unwrap()),
            ]),
            "loopback is never evidence of Internet access"
        );
        assert!(
            !any_interface_up_from([up_on("en0", v4(169, 254, 12, 34))]),
            "an APIPA address means DHCP failed; Go counts it only inside AWS Lambda / Azure App \
             Service, and this daemon has no env-type probe, so it takes Go's default arm"
        );
        assert!(
            !any_interface_up_from([up_on("en0", "fe80::1".parse().unwrap())]),
            "IPv6 link-local is per-interface housekeeping, not a path"
        );
        assert!(
            !any_interface_up_from([up_on("en0", "fd7a:115c:a1e0::1".parse().unwrap())]),
            "the tailnet ULA is excluded by range inside Go's isUsableV6, whatever interface it is \
             found on"
        );
    }

    #[test]
    fn an_address_on_a_down_interface_is_not_a_path() {
        // Go checks the interface BEFORE its addresses: `if !ifUp || ... { return }` (getState,
        // net/netmon/state.go). Enumerating an address is not evidence the link is up — Linux and
        // macOS both keep a configured address on an interface that has gone down — and a host whose
        // only address sits on a dead link is precisely the one upstream probes for a portal.
        let unplugged = v4(192, 0, 2, 10);
        assert!(
            !any_interface_up_from([addr_on("eth0", unplugged, false)]),
            "a routable address on a down interface must not make the host look online"
        );
        assert!(
            any_interface_up_from([addr_on("eth0", unplugged, true)]),
            "the same address on the same interface, up: the only difference is the bit Go gates on"
        );
        assert!(
            !any_interface_up_from([
                addr_on("eth0", unplugged, false),
                addr_on("wlan0", v4(169, 254, 12, 34), true),
            ]),
            "the up interface has only APIPA and the good address is on the down one: still down"
        );
    }

    #[test]
    fn a_carrier_nat_address_is_a_path_but_the_overlays_own_is_not() {
        // Go drops the tailnet's addresses by skipping the Tailscale INTERFACE, not by range:
        // `isUsableV4` rejects loopback and link-local and nothing else. So the same `100.64.0.0/10`
        // range means opposite things on the two interfaces below, and only the interface's identity
        // tells them apart — an ISP doing carrier-grade NAT gives a real WAN interface an address in
        // it, and that is a path to the Internet.
        assert!(
            any_interface_up_from([up_on("en0", v4(100, 64, 3, 9))]),
            "a CGNAT address handed to a real interface is the host's only path, not the overlay"
        );
        assert!(
            !any_interface_up_from([
                up_on("tailscale0", v4(100, 64, 3, 9)),
                up_on("tailscale0", "fd7a:115c:a1e0::1".parse().unwrap()),
            ]),
            "the same range on the tailnet's own interface is the overlay, which rides on a path \
             rather than being one"
        );
    }

    #[test]
    fn the_tailscale_interface_is_recognised_by_the_names_go_knows() {
        let tailnet_v4 = v4(100, 64, 3, 9);
        for name in ["tailscale0", "tailscale1", "Tailscale"] {
            assert!(
                !any_interface_up_from([up_on(name, tailnet_v4)]),
                "{name}: Go's `name == \"Tailscale\" || strings.HasPrefix(name, \"tailscale\")`"
            );
        }
        // Go's darwin arm identifies the macOS tun — which shares the `utunN` name with every other
        // tunnel — by the addresses it carries, and only there. Elsewhere a `utun` is just a device.
        let macos_tun = [up_on("utun4", tailnet_v4)];
        assert_eq!(
            any_interface_up_from(macos_tun),
            !cfg!(any(target_os = "macos", target_os = "ios")),
            "a utun holding a Tailscale IP is the tun on darwin, and nothing special elsewhere"
        );
        assert!(
            any_interface_up_from([up_on("utun4", v4(192, 0, 2, 10))]),
            "a utun with no Tailscale IP is somebody else's tunnel, on every platform"
        );
    }

    #[test]
    fn the_usable_address_test_is_stricter_than_the_rebind_signal() {
        // The two filters in this module answer different questions and must not be collapsed: an
        // APIPA address IS a host-path change worth rebinding on, and is NOT a sign the host can
        // reach the Internet. A node in exactly that state is one upstream probes for a portal.
        let apipa = v4(169, 254, 12, 34);
        assert!(
            is_path_relevant(&apipa),
            "the rebind signal keeps APIPA: the path changed"
        );
        assert!(
            !any_interface_up_from([up_on("en0", apipa)]),
            "Go's usable-address test drops it: there is no Internet here"
        );
    }

    #[test]
    fn live_network_status_does_not_panic() {
        // Smoke test only — the answer is host-dependent (and `None` on a host whose interfaces
        // cannot be enumerated), so just pin that the live reader is total and opens no socket.
        let _ = any_interface_up();
    }

    // --- the `tailnetd debug --ifconfig` / `--monitor` renderer -------------------------------
    //
    // `NetworkState` is what Go's `runMonitor` dumps (`netmon.State`), so the properties worth
    // pinning are the ones a diagnosis is read off: every address appears unfiltered, the path
    // signal is the FILTERED set, and the two disagree exactly where the filter says they should.

    fn iface(name: &str, ip: IpAddr, prefix_len: u8) -> InterfaceAddr {
        InterfaceAddr {
            name: name.to_string(),
            ip,
            prefix_len,
            index: Some(3),
            oper_up: true,
            point_to_point: false,
        }
    }

    #[test]
    fn network_state_renders_every_address_but_filters_the_path_signal() {
        let state = NetworkState::from_interfaces([
            iface("en0", v4(192, 0, 2, 5), 24),
            iface(
                "en0",
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                64,
            ),
            iface("lo0", v4(127, 0, 0, 1), 8),
            // The node's own tailnet address: present on the host, filtered from the path signal.
            iface("utun3", v4(100, 64, 0, 7), 32),
        ]);
        let json = state.to_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

        // Unfiltered: loopback, link-local and the tailnet address are all in `InterfaceIPs`, as
        // `ip/prefixlen` strings keyed by interface (Go's `map[string][]netip.Prefix`).
        assert_eq!(
            parsed["InterfaceIPs"]["en0"],
            serde_json::json!(["192.0.2.5/24", "fe80::1/64"])
        );
        assert_eq!(
            parsed["InterfaceIPs"]["lo0"],
            serde_json::json!(["127.0.0.1/8"])
        );
        assert_eq!(
            parsed["InterfaceIPs"]["utun3"],
            serde_json::json!(["100.64.0.7/32"])
        );

        // Filtered: only the underlay address the monitor would rebind on.
        assert_eq!(parsed["PathRelevantIPs"], serde_json::json!(["192.0.2.5"]));
        // …which is also what HaveV4/HaveV6 are computed over: the v6 link-local does not make this
        // host v6-capable, and the tailnet address does not make an offline host look connected.
        assert_eq!(parsed["HaveV4"], serde_json::json!(true));
        assert_eq!(parsed["HaveV6"], serde_json::json!(false));

        // Per-interface metadata: the index and the flags this fork can actually vouch for.
        assert_eq!(parsed["Interface"]["lo0"]["Name"], serde_json::json!("lo0"));
        assert_eq!(parsed["Interface"]["lo0"]["Index"], serde_json::json!(3));
        assert_eq!(
            parsed["Interface"]["lo0"]["Flags"],
            serde_json::json!(["up", "loopback"]),
            "loopback is a property of the address, so it lands on the interface carrying it"
        );
        assert_eq!(
            parsed["Interface"]["en0"]["Flags"],
            serde_json::json!(["up"])
        );

        // Go indents with four spaces (`json.MarshalIndent(st, "", "    ")`).
        assert!(
            json.contains("\n    \"InterfaceIPs\""),
            "four-space indent, as Go's dump; got:\n{json}"
        );
    }

    #[test]
    fn network_state_merges_per_interface_facts_across_addresses() {
        // Index and flags arrive once per ADDRESS; an interface's second address must not be able to
        // drop what the first one established (nor the other way round).
        let state = NetworkState::from_interfaces([
            InterfaceAddr {
                index: None,
                oper_up: false,
                ..iface("ppp0", v4(192, 0, 2, 8), 32)
            },
            InterfaceAddr {
                index: Some(9),
                oper_up: true,
                point_to_point: true,
                ..iface("ppp0", v4(198, 51, 100, 8), 32)
            },
        ]);
        let parsed: serde_json::Value = serde_json::from_str(&state.to_json()).expect("valid JSON");
        assert_eq!(
            parsed["Interface"]["ppp0"]["Index"],
            serde_json::json!(9),
            "an index reported by any address of the interface is kept"
        );
        assert_eq!(
            parsed["Interface"]["ppp0"]["Flags"],
            serde_json::json!(["up", "pointtopoint"])
        );
        assert_eq!(
            parsed["InterfaceIPs"]["ppp0"],
            serde_json::json!(["192.0.2.8/32", "198.51.100.8/32"]),
            "both addresses are listed, in the order the OS reported them"
        );
    }

    #[test]
    fn moving_the_same_ip_between_interfaces_changes_the_path() {
        let ip = v4(192, 0, 2, 5);
        let wired = NetworkState::from_interfaces([iface("eth0", ip, 24)]);
        let wifi = NetworkState::from_interfaces([iface("wlan0", ip, 24)]);
        assert!(wired.path_changed(&wifi));

        // During handoff both interfaces can have the address at once.
        let both = NetworkState::from_interfaces([iface("eth0", ip, 24), iface("wlan0", ip, 24)]);
        assert!(wired.path_changed(&both));
        assert!(both.path_changed(&wifi));
        let dump: serde_json::Value = serde_json::from_str(&both.to_json()).unwrap();
        assert_eq!(dump["PathRelevantIPs"], serde_json::json!(["192.0.2.5"]));
    }

    #[test]
    fn prefix_length_matters_but_enumeration_order_does_not() {
        let ip = v4(192, 0, 2, 5);
        let other = iface("eth0", v4(198, 51, 100, 7), 24);
        let base = NetworkState::from_interfaces([iface("eth0", ip, 24), other.clone()]);
        let reordered = NetworkState::from_interfaces([other.clone(), iface("eth0", ip, 24)]);
        let resized = NetworkState::from_interfaces([other, iface("eth0", ip, 25)]);
        assert!(!base.path_changed(&reordered));
        assert!(base.path_changed(&resized));
    }

    #[test]
    fn duplicate_prefix_counts_as_a_change() {
        // Go v1.106.0 net/netmon/netmon.go:692-695 checks the lengths before sorting.
        let ip = v4(192, 0, 2, 5);
        let single = LinkSnapshot::from_addrs([ip]);
        let repeated = LinkSnapshot::from_addrs([ip, ip]);
        assert!(single.changed(&repeated));
    }

    #[test]
    fn network_state_change_follows_the_path_signal_not_the_dump() {
        // `--monitor` re-dumps exactly when the daemon would rebind, so the comparison is the path
        // signal's — a difference confined to the filtered-out addresses is NOT a change.
        let base = NetworkState::from_interfaces([iface("en0", v4(192, 0, 2, 5), 24)]);
        let plus_noise = NetworkState::from_interfaces([
            iface("en0", v4(192, 0, 2, 5), 24),
            iface("lo0", v4(127, 0, 0, 1), 8),
            iface("utun3", v4(100, 64, 0, 7), 32),
        ]);
        assert!(
            !base.path_changed(&plus_noise),
            "loopback + the node's own tailnet address are not a path change"
        );
        assert_ne!(
            base.to_json(),
            plus_noise.to_json(),
            "…even though the dumps differ, which is why the dump is not the comparison"
        );
        // A real underlay address appearing IS a change.
        let moved = NetworkState::from_interfaces([iface("en0", v4(198, 51, 100, 5), 24)]);
        assert!(base.path_changed(&moved));
    }

    #[test]
    fn network_state_of_a_host_with_no_interfaces_is_still_a_valid_dump() {
        // The enumeration-failure arm of `current()` renders this, and a monitor must survive it.
        let empty = NetworkState::from_interfaces([]);
        let parsed: serde_json::Value = serde_json::from_str(&empty.to_json()).expect("valid JSON");
        assert_eq!(parsed["InterfaceIPs"], serde_json::json!({}));
        assert_eq!(parsed["Interface"], serde_json::json!({}));
        assert_eq!(parsed["HaveV4"], serde_json::json!(false));
        assert_eq!(parsed["HaveV6"], serde_json::json!(false));
        assert_eq!(parsed["PathRelevantIPs"], serde_json::json!([]));
        // An empty host differs from a host with an address — the "interfaces vanished" transition
        // a monitor has to notice.
        assert!(empty.path_changed(&NetworkState::from_interfaces([iface(
            "en0",
            v4(192, 0, 2, 5),
            24
        )])));
    }

    #[test]
    fn live_network_state_does_not_panic() {
        // Smoke test, as for `snapshot`: the content is host-dependent, so only the total-function
        // contract and the JSON validity are asserted.
        let state = NetworkState::current();
        serde_json::from_str::<serde_json::Value>(&state.to_json()).expect("valid JSON");
    }
}
