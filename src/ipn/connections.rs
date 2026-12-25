//! The open connections of Serve, Funnel and Services that the daemon carries itself.
//!
//! Each change of the serve config starts all accept loops again. The connections are kept here and not
//! in the loops, so that a change ends the ones that lost their permission and no others.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::task::JoinSet;

use super::{
    MAX_SERVE_CONNECTIONS, STATUS_QUERY_TIMEOUT,
    serve::{self, ServeConfig},
};
use crate::localapi::{ServiceConfig, TcpPortHandler, WebServerConfig};

/// How many connections of one port a single source may have. The others stay free for everybody else.
pub(super) const MAX_PER_SOURCE: usize = MAX_SERVE_CONNECTIONS / 4;

/// Who opened a connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Source {
    /// A node of the tailnet, whichever of its addresses it uses.
    Node(String),
    /// An IPv4 address, or the /64 of an IPv6 address: one host can use every address in it. `None`
    /// when the address is not known.
    Address(Option<IpAddr>),
}

impl Source {
    pub(super) fn address(ip: Option<IpAddr>) -> Self {
        Self::Address(ip.map(|ip| match ip.to_canonical() {
            IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (!0 << 64)).into(),
            v4 => v4,
        }))
    }

    /// The node that a tailnet connection from `ip` came from. A host behind a subnet router counts as
    /// the router, because the router can send from every address that it routes.
    pub(super) async fn peer(device: &tailscale::Device, ip: IpAddr) -> Self {
        let node = async {
            // Port 0: this is a source on the tailnet, not a connection that Serve forwarded.
            if let Ok(Some(who)) = device.whois((ip, 0).into()).await {
                return Some(who.node.stable_id);
            }
            let routers = device.peers_with_route(ip).await.ok()?;
            routers.into_iter().map(|node| node.stable_id).min()
        };
        match tokio::time::timeout(STATUS_QUERY_TIMEOUT, node).await {
            Ok(Some(id)) => Self::Node(id.0),
            _ => Self::address(Some(ip)),
        }
    }
}

/// What a connection may reach. The connection ends when the config no longer has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Route {
    Tcp {
        port: u16,
        target: String,
    },
    Funnel(serve::FunnelRoute),
    Service {
        name: String,
        port: u16,
        handler: TcpPortHandler,
        web: Option<WebServerConfig>,
    },
}

impl Route {
    pub(super) fn service(name: &str, service: &ServiceConfig, port: u16) -> Option<Self> {
        let suffix = format!(":{port}");
        Some(Self::Service {
            name: name.into(),
            port,
            handler: service.tcp.get(&port.to_string())?.clone(),
            web: (service.web.iter())
                .find(|(key, _)| key.ends_with(&suffix))
                .map(|(_, web)| web.clone()),
        })
    }

    /// Whether `cfg`, an [`effective`](serve::effective) config, has this route. A service that is
    /// being drained keeps its connections.
    pub(super) fn is_in(&self, cfg: &ServeConfig) -> bool {
        match self {
            Self::Tcp { port, target } => cfg
                .tcp
                .get(&port.to_string())
                .is_some_and(|h| serve::is_plain_tcp_forward(h) && h.tcp_forward == *target),
            // With the name that the route was opened for: the node can have a new one by now.
            Self::Funnel(route) => serve::planned_funnel_routes(cfg, &route.host)
                .values()
                .any(|planned| planned == route),
            Self::Service { name, port, .. } => (cfg.services.get(name))
                .and_then(|service| Self::service(name, service, *port))
                .is_some_and(|now| now == *self),
        }
    }
}

/// The open connections by route.
#[derive(Default)]
pub(super) struct Connections(Mutex<Vec<(Route, Arc<Port>)>>);

impl Connections {
    /// The connections of `route`, with the ones that are still open from an earlier accept loop.
    pub(super) fn port(&self, route: Route) -> Arc<Port> {
        let mut ports = lock(&self.0);
        if let Some((_, port)) = ports.iter().find(|(known, _)| *known == route) {
            return port.clone();
        }
        let port = Arc::<Port>::default();
        ports.push((route, port.clone()));
        port
    }

    /// Close the connections of every route that `keep` refuses. They are closed when this returns.
    /// Stop the accept loops first, so that they add no others.
    pub(super) async fn close_unless(&self, keep: impl Fn(&Route) -> bool) {
        let ended: Vec<_> = lock(&self.0)
            .extract_if(.., |(route, _)| !keep(route))
            .collect();
        for (route, port) in ended {
            let mut tasks = std::mem::take(&mut *lock(&port.tasks));
            if !tasks.is_empty() {
                tracing::debug!(?route, "serve: closing the connections, the route is gone");
            }
            tasks.shutdown().await;
        }
    }
}

/// The open connections of one route.
#[derive(Default)]
pub(super) struct Port {
    open: Mutex<Open>,
    tasks: Mutex<JoinSet<()>>,
}

#[derive(Default)]
struct Open {
    all: usize,
    /// Only sources that have a connection.
    by_source: HashMap<Source, usize>,
}

/// The place of one connection. Dropping it frees the place, however the connection ends.
struct Place {
    port: Arc<Port>,
    source: Source,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = lock(&self.port.open);
        open.all -= 1;
        if let Some(count) = open.by_source.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                open.by_source.remove(&self.source);
            }
        }
    }
}

impl Port {
    /// Run `connection` in a task of its own, or drop it, which closes it, when the port or `source`
    /// has too many. Returns whether it runs.
    pub(super) fn run(
        self: &Arc<Self>,
        source: Source,
        connection: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let Some(place) = self.place(source) else {
            return false;
        };
        let mut tasks = lock(&self.tasks);
        while let Some(ended) = tasks.try_join_next() {
            if let Err(error) = ended {
                tracing::error!(%error, "serve: a connection failed");
            }
        }
        tasks.spawn(async move {
            let _place = place;
            connection.await;
        });
        true
    }

    fn place(self: &Arc<Self>, source: Source) -> Option<Place> {
        let mut open = lock(&self.open);
        if open.all >= MAX_SERVE_CONNECTIONS {
            tracing::warn!("serve: connection cap reached; dropping connection");
            return None;
        }
        let count = open.by_source.get(&source).copied().unwrap_or_default();
        if count >= MAX_PER_SOURCE {
            tracing::debug!(?source, "serve: too many connections of one source");
            return None;
        }
        open.all += 1;
        open.by_source.insert(source.clone(), count + 1);
        Some(Place {
            port: self.clone(),
            source,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use tokio::sync::oneshot;

    /// Wait until `port` has `all` connections open.
    async fn until(port: &Port, all: usize) {
        let there = async {
            while lock(&port.open).all != all {
                tokio::task::yield_now().await;
            }
        };
        let there = tokio::time::timeout(std::time::Duration::from_secs(5), there).await;
        assert!(there.is_ok(), "{} are open", lock(&port.open).all);
    }

    #[tokio::test]
    async fn one_source_leaves_room_for_the_others() {
        let connections = Connections::default();
        let route = || Route::Tcp {
            port: 1,
            target: "a:1".into(),
        };
        let port = connections.port(route());
        let [a, b, c] = ["a", "b", "c"].map(|id| Source::Node(id.into()));
        let (end, ended) = oneshot::channel::<()>();
        let (fail, failed) = oneshot::channel::<()>();
        assert!(port.run(a.clone(), async { drop(ended.await) }));
        assert!(port.run(a.clone(), async {
            failed.await.expect("a panic on purpose")
        }));
        while lock(&port.open).by_source[&a] < MAX_PER_SOURCE {
            assert!(port.run(a.clone(), pending()));
        }
        assert!(!port.run(a.clone(), pending()), "its share is used up");
        assert!(port.run(b.clone(), pending()), "another source gets in");

        // A connection that ends gives its place back, and so does one that panics.
        for free in [end, fail] {
            drop(free);
            until(&port, MAX_PER_SOURCE).await;
            assert!(port.run(a.clone(), pending()));
            assert!(!port.run(a.clone(), pending()));
        }

        // The accept loops start again and find the same places taken.
        let again = connections.port(route());
        assert!(!again.run(a.clone(), pending()));

        // All sources together stay below the limit of the port.
        let full = (0..).find(|n| !again.run(Source::Node(n.to_string()), pending()));
        assert_eq!(full, Some(MAX_SERVE_CONNECTIONS - MAX_PER_SOURCE - 1));
        assert!(!again.run(c.clone(), pending()));

        // An abort frees them all, and no source stays in the table.
        connections.close_unless(|_| false).await;
        let open = lock(&port.open);
        assert_eq!((open.all, open.by_source.len()), (0, 0));
    }

    #[test]
    fn a_public_source_is_an_ipv4_address_or_an_ipv6_network() {
        let source = |ip: &str| Source::address(Some(ip.parse().unwrap()));
        assert_eq!(source("2001:db8:1:2::1"), source("2001:db8:1:2:ffff::9"));
        assert_ne!(source("2001:db8:1:2::1"), source("2001:db8:1:3::1"));
        assert_eq!(source("::ffff:192.0.2.1"), source("192.0.2.1"));
        assert_ne!(source("::ffff:192.0.2.1"), source("::ffff:192.0.2.2"));
        assert_ne!(source("192.0.2.1"), source("192.0.2.2"));
        assert_ne!(source("192.0.2.1"), Source::address(None));
    }
}
