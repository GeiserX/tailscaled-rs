//! The dial that the SOCKS5 proxy, the HTTP proxy and `tnet nc` share.
//!
//! It connects only through the tailnet: to a Tailscale address, to an address in an accepted subnet
//! route, and to everything else only through the exit node. With an exit node set, a connection goes
//! through it, and fails if it is gone. There is no way from here to a socket of the host: the
//! connection is made in the network stack of this process, in TUN mode too. So a change of the routes
//! or of the exit node while a dial runs can make it fail, but it cannot send it out directly.
//!
//! The check of the routes before the connect is there for the error text. Without it, the packets to
//! an address without a route are dropped, and the client waits for the time limit.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tailscale::netstack::TcpStream;
use tailscale::{Device, StatusNode};

use crate::ipn::Backend;

/// The time for the lookup and the connect together.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Why there is no connection.
#[derive(Debug)]
pub(crate) enum DialError {
    /// The name has no address in the tailnet or in its DNS.
    NoAddress { exit_node: bool },
    /// A loopback address, such as `127.0.0.1`, or one that is no single host, such as a multicast one.
    /// Another address of the host counts as any other address.
    HostOnly,
    /// IPv6 is off in this node, as it is in userspace mode.
    NoIpv6,
    /// No route in the tailnet leads to the address, and no exit node is set.
    NoRoute,
    /// An exit node is set, but the node cannot use it now.
    ExitNodeGone,
    /// No answer within [`DIAL_TIMEOUT`].
    Timeout,
    /// What the engine said.
    Engine(tailscale::Error),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAddress { exit_node: true } => {
                f.write_str("neither the tailnet nor the exit node has an address for this name")
            }
            Self::NoAddress { exit_node: false } => f.write_str(
                "the tailnet has no address for this name; to reach names outside the tailnet, choose an \
                 exit node with `tnet set --exit-node`",
            ),
            Self::HostOnly => f.write_str(
                "this is a loopback address or no single host, and only the tailnet can be reached from here",
            ),
            Self::NoIpv6 => f.write_str("this node does not use IPv6"),
            Self::NoRoute => f.write_str(
                "no route in the tailnet leads to this address; to reach addresses outside the tailnet, \
                 choose an exit node with `tnet set --exit-node`",
            ),
            Self::ExitNodeGone => f.write_str(
                "the chosen exit node cannot be used now, and nothing is sent without it",
            ),
            Self::Timeout => write!(f, "no answer within {} s", DIAL_TIMEOUT.as_secs()),
            Self::Engine(e) => e.fmt(f),
        }
    }
}

impl From<tailscale::Error> for DialError {
    fn from(e: tailscale::Error) -> Self {
        Self::Engine(e)
    }
}

/// Warn once at the start if the proxy of `flag` listens on `bound` and other hosts can reach that.
pub(crate) fn warn_if_open_to_others(flag: &str, bound: &str) {
    if is_open_to_others(bound) {
        tracing::warn!(
            "{flag} listens on {bound} and has no password: everybody who can reach this port can reach \
             the tailnet, and the internet through the exit node; to allow only this host, give the flag \
             a port alone"
        );
    }
}

fn is_open_to_others(bound: &str) -> bool {
    !bound
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().to_canonical().is_loopback())
}

/// The engine for a dial, or `None` if the node is not up. A command can hold the lock for long, and a client must not
/// wait without a limit.
pub(crate) async fn device(
    backend: &tokio::sync::Mutex<Backend>,
) -> Result<Option<Arc<Device>>, DialError> {
    let backend = tokio::time::timeout(DIAL_TIMEOUT, backend.lock()).await;
    Ok(backend.map_err(|_| DialError::Timeout)?.device_handle())
}

/// Connect to `host`, a name or an IP address, through the tailnet.
pub(crate) async fn dial(dev: &Device, host: &str, port: u16) -> Result<TcpStream, DialError> {
    let connect = connect_checked(
        || resolve(host, port, |to| look_up(dev, to)),
        |ip| check(dev, ip),
        |to| async move { Ok(dev.tcp_connect(to).await?) },
    );
    let result = tokio::time::timeout(DIAL_TIMEOUT, connect)
        .await
        .unwrap_or(Err(DialError::Timeout));
    if let Err(
        reason @ (DialError::NoRoute | DialError::NoAddress { .. } | DialError::ExitNodeGone),
    ) = &result
    {
        say_why(reason);
    }
    result
}

/// Look up once, check that address and connect to it. Not to the name: a second lookup could give
/// another address than the one that was checked.
async fn connect_checked<S, L, C, D>(
    mut lookup: impl FnMut() -> L,
    check: impl FnOnce(IpAddr) -> C,
    connect: impl FnOnce(SocketAddr) -> D,
) -> Result<S, DialError>
where
    L: Future<Output = Result<SocketAddr, DialError>>,
    C: Future<Output = Result<(), DialError>>,
    D: Future<Output = Result<S, DialError>>,
{
    let to = lookup().await?;
    check(to.ip()).await?;
    connect(to).await
}

/// SOCKS5 has no field for a text, so the log of the daemon says why. Without the target, which is the
/// user's business, and at most once a minute, because a browser asks often.
fn say_why(reason: &DialError) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
        *last = Some(Instant::now());
        tracing::info!("a proxy or `tnet nc` refused a connection: {reason}");
    }
}

/// The address of `host`. A name is looked up as MagicDNS does it: the nodes of the tailnet, then its
/// DNS. With an exit node set, that question goes to the exit node, or it fails.
async fn resolve<L>(
    host: &str,
    port: u16,
    lookup: impl FnOnce(String) -> L,
) -> Result<SocketAddr, DialError>
where
    L: Future<Output = Result<SocketAddr, DialError>>,
{
    // The engine does the same with a name.
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((ip.to_canonical(), port).into());
    }
    if is_localhost(host) {
        return Err(DialError::HostOnly);
    }
    let to = lookup(format!("{host}:{port}")).await?;
    Ok((to.ip().to_canonical(), to.port()).into())
}

/// The address that the engine would connect to for the name in `to`.
async fn look_up(dev: &Device, to: String) -> Result<SocketAddr, DialError> {
    dev.resolve_dial("tcp", &to).await.map_err(|e| match e {
        tailscale::Error::Internal(tailscale::InternalErrorKind::BadRequest) => {
            match (dev.exit_node(), dev.active_exit_node()) {
                (None, _) => DialError::NoAddress { exit_node: false },
                (Some(_), None) => DialError::ExitNodeGone,
                (Some(_), Some(_)) => DialError::NoAddress { exit_node: true },
            }
        }
        e => e.into(),
    })
}

/// RFC 6761 section 6.3: these names are always loopback addresses, so no DNS server is asked.
fn is_localhost(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or(name);
    last.eq_ignore_ascii_case("localhost")
}

async fn check(dev: &Device, ip: IpAddr) -> Result<(), DialError> {
    let own = dev.tailscale_ips().await?;
    if ip.is_ipv6() && own.1.is_none() {
        return Err(DialError::NoIpv6);
    }
    if ip == own.0 || Some(ip) == own.1.map(IpAddr::V6) {
        return Ok(());
    }
    let status = dev.status().await?;
    let exit = match dev.exit_node() {
        None => ExitNode::NotSet,
        Some(_) => status
            .active_exit_node
            .as_ref()
            .and_then(|id| status.peers.iter().find(|p| p.stable_id == *id))
            .map_or(ExitNode::Gone, ExitNode::Peer),
    };
    refusal(ip, &status.peers, dev.accept_routes(), exit).map_or(Ok(()), Err)
}

#[derive(Clone, Copy)]
enum ExitNode<'a> {
    NotSet,
    /// Set, but no peer matches.
    Gone,
    Peer(&'a StatusNode),
}

/// Why `ip` cannot be reached through the tailnet, or `None` if a route leads there.
fn refusal(
    ip: IpAddr,
    peers: &[StatusNode],
    accept_routes: bool,
    exit: ExitNode<'_>,
) -> Option<DialError> {
    let no_single_host = ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_loopback() || no_single_host {
        return Some(DialError::HostOnly);
    }
    let routed = peers.iter().filter(|p| !p.expired).any(|peer| {
        peer.allowed_routes.iter().any(|route| {
            route.prefix_len() != 0
                && route.contains(&ip)
                && (accept_routes || is_own_address(peer, route))
        })
    });
    if routed {
        return None;
    }
    match exit {
        ExitNode::NotSet => Some(DialError::NoRoute),
        ExitNode::Peer(peer)
            if !peer.expired
                && peer
                    .allowed_routes
                    .iter()
                    .any(|r| r.prefix_len() == 0 && r.contains(&ip)) =>
        {
            None
        }
        ExitNode::Gone | ExitNode::Peer(_) => Some(DialError::ExitNodeGone),
    }
}

/// Whether `route` is an address of the peer itself and not a subnet route, as the engine decides it
/// (Go `cidrIsSubnet`, `wgengine/wgcfg/nmcfg/nmcfg.go`).
fn is_own_address(peer: &StatusNode, route: &ipnet::IpNet) -> bool {
    route.prefix_len() == route.max_prefix_len()
        && (crate::ipn::doctor::is_tailnet_ip(route.addr())
            || peer.tailscale_ips.contains(&route.addr()))
}

/// A backend, and its lock, which a command holds.
#[cfg(test)]
pub(crate) async fn busy_backend(
    name: &str,
) -> (
    Arc<tokio::sync::Mutex<Backend>>,
    tokio::sync::OwnedMutexGuard<Backend>,
) {
    let dir = std::env::temp_dir().join(format!("tailnetd-busy-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let backend = Backend::load(&dir).await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let backend = Arc::new(tokio::sync::Mutex::new(backend));
    let held = backend.clone().lock_owned().await;
    (backend, held)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(own: &str, routes: &[&str]) -> StatusNode {
        let mut node = crate::ipn::test_status_node();
        node.tailscale_ips = vec![own.parse().unwrap()];
        node.allowed_routes = std::iter::once(format!("{own}/32"))
            .chain(routes.iter().map(ToString::to_string))
            .map(|r| r.parse().unwrap())
            .collect();
        node
    }

    /// The reason in one word, `ok` for a way through the tailnet.
    fn ask(
        ip: &str,
        peers: &[StatusNode],
        accept_routes: bool,
        exit: ExitNode<'_>,
    ) -> &'static str {
        match refusal(ip.parse().unwrap(), peers, accept_routes, exit) {
            None => "ok",
            Some(DialError::HostOnly) => "host",
            Some(DialError::NoRoute) => "no route",
            Some(DialError::ExitNodeGone) => "exit node gone",
            Some(other) => panic!("{other}"),
        }
    }

    #[test]
    fn only_a_way_through_the_tailnet_is_allowed() {
        let exit = peer("100.64.0.9", &["0.0.0.0/0", "::/0"]);
        let router = peer("100.64.0.2", &["192.168.1.0/24", "198.51.100.7/32"]);
        let peers = [router, exit.clone()];
        let on = ExitNode::Peer(&exit);
        use ExitNode::{Gone, NotSet};
        for (ip, accept, exit, want) in [
            ("100.64.0.2", false, NotSet, "ok"),
            ("100.64.0.2", false, Gone, "ok"),
            ("100.64.0.77", false, NotSet, "no route"),
            // An accepted route, also when the host has the same network.
            ("192.168.1.5", true, NotSet, "ok"),
            ("192.168.1.5", true, Gone, "ok"),
            ("192.168.1.5", false, NotSet, "no route"),
            ("198.51.100.7", true, NotSet, "ok"),
            ("198.51.100.7", false, NotSet, "no route"),
            ("10.0.0.1", true, NotSet, "no route"),
            // A peer that offers an exit node is not one until it is chosen.
            ("1.1.1.1", true, NotSet, "no route"),
            ("1.1.1.1", true, on, "ok"),
            ("1.1.1.1", true, Gone, "exit node gone"),
            ("2606:4700::1", true, on, "ok"),
            ("192.168.1.5", false, on, "ok"),
        ] {
            assert_eq!(ask(ip, &peers, accept, exit), want, "{ip} accept={accept}");
        }
        for ip in [
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            for exit in [NotSet, Gone, on] {
                assert_eq!(ask(ip, &peers, true, exit), "host", "{ip}");
            }
        }
    }

    #[test]
    fn a_node_that_cannot_be_used_leads_nowhere() {
        let mut router = peer("100.64.0.2", &["192.168.1.0/24"]);
        router.expired = true;
        let mut expired = peer("100.64.0.9", &["0.0.0.0/0", "::/0"]);
        expired.expired = true;
        // The admin took the approval of the exit node away.
        let plain = peer("100.64.0.9", &[]);
        let peers = [router];
        assert_eq!(
            ask("192.168.1.5", &peers, true, ExitNode::NotSet),
            "no route"
        );
        for exit in [&expired, &plain] {
            let exit = ExitNode::Peer(exit);
            assert_eq!(ask("1.1.1.1", &peers, true, exit), "exit node gone");
        }
    }

    #[tokio::test]
    async fn the_connection_goes_to_the_address_that_was_checked() {
        let allowed: SocketAddr = "192.168.1.5:80".parse().unwrap();
        let refused: SocketAddr = "1.1.1.1:80".parse().unwrap();
        let peers = [peer("100.64.0.2", &["192.168.1.0/24"])];
        // Each lookup of the name gives the next address.
        for (answers, want) in [
            ([allowed, refused], Some(allowed)),
            ([refused, allowed], None),
        ] {
            let mut answers = answers.into_iter();
            let mut connected = Vec::new();
            let result = connect_checked(
                || std::future::ready(Ok(answers.next().unwrap())),
                |ip| {
                    let why = refusal(ip, &peers, true, ExitNode::NotSet);
                    std::future::ready(why.map_or(Ok(()), Err))
                },
                |to| {
                    connected.push(to);
                    std::future::ready(Ok(()))
                },
            )
            .await;
            assert_eq!(result.is_ok(), want.is_some());
            assert_eq!(connected, Vec::from_iter(want));
            assert_eq!(answers.len(), 1, "looked up more than once");
        }
    }

    #[test]
    fn localhost_names_are_known_without_a_question() {
        for name in ["localhost", "LocalHost.", "db.localhost", "a.b.LOCALHOST."] {
            assert!(is_localhost(name), "{name}");
        }
        for name in ["localhost.example.com", "mylocalhost", "", "."] {
            assert!(!is_localhost(name), "{name}");
        }
    }

    /// The engine takes the space around a name away, so it must not hide a name from the check here.
    #[tokio::test]
    async fn space_around_a_name_changes_nothing() {
        for host in [
            " localhost ",
            "\tdb.localhost.",
            "127.0.0.1 ",
            " 100.64.0.9",
        ] {
            let answer = resolve(host, 80, |to| async move { panic!("asked for {to}") }).await;
            let is_ip = host.trim().parse::<IpAddr>().ok();
            assert_eq!(answer.ok().map(|to| to.ip()), is_ip, "{host:?}");
        }
        let to: SocketAddr = "100.64.0.9:80".parse().unwrap();
        let answer = resolve(" web ", 80, |name| async move {
            assert_eq!(name, "web:80");
            Ok(to)
        });
        assert_eq!(answer.await.unwrap(), to);
    }

    #[test]
    fn only_a_loopback_listener_is_closed_to_others() {
        for bound in [
            "127.0.0.1:1055",
            "127.0.0.2:1",
            "[::1]:1055",
            "[::ffff:127.0.0.1]:1",
        ] {
            assert!(!is_open_to_others(bound), "{bound}");
        }
        for bound in [
            "0.0.0.0:1055",
            "[::]:1055",
            "192.168.1.5:1055",
            "100.64.0.9:1",
            "?",
        ] {
            assert!(is_open_to_others(bound), "{bound}");
        }
    }

    #[test]
    fn the_reason_names_the_way_out() {
        assert!(
            DialError::NoRoute
                .to_string()
                .contains("tnet set --exit-node")
        );
        assert!(
            DialError::ExitNodeGone
                .to_string()
                .contains("nothing is sent without it")
        );
    }
}
