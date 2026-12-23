//! The network map as Go's LocalAPI shows it: `derpmap`, `user-profile`, `cert-status` and
//! `debug?action=current-netmap`, and `routecheck` for the routes in it.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::localapi::{
    DerpHomeParamsView, DerpMapView, DerpNodeView, DerpRegionView, ReachableRouterView, Response,
    RouteCheckView, UserProfileView,
};

/// The node attribute that holds this node's bearer token for log uploads. Go removes it from the
/// network map before anything can show it (`stripLogUploadAuth`, `ipn/ipnlocal/logauth.go`).
const LOG_UPLOAD_AUTH: &str = "log-upload-auth";

/// The port Go assumes for a DERP node that names none, and leaves out of its JSON then.
const DEFAULT_STUN_PORT: u16 = 3478;

/// `derpmap` (Go `serveDERPMap`, `ipn/localapi/localapi.go:1117-1126`): `None`, Go's `null`, before
/// the first network map.
pub(super) async fn derp_map(dev: &tailscale::Device) -> Response {
    let map = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.derp_map()).await;
    Response::DerpMap {
        derp_map: map
            .ok()
            .and_then(Result::ok)
            .flatten()
            .map(|map| derp_map_view(&map)),
    }
}

/// `user-profile` (Go `serveUserProfile`, `ipn/localapi/localapi.go:1217-1241`).
pub(super) async fn user_profile(dev: Option<&tailscale::Device>, id: i64) -> Response {
    if id <= 0 {
        return Response::Error {
            message: "invalid 'id' parameter".to_string(),
        };
    }
    let profile = match dev {
        Some(dev) => tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.user_profile(id))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten(),
        None => None,
    };
    match profile {
        Some(profile) => Response::UserProfile(user_profile_view(profile)),
        None => Response::Error {
            message: "no user with that UserID".to_string(),
        },
    }
}

/// `cert-status` (Go `serveCertStatus`, `ipn/localapi/cert.go:26-46`).
#[cfg(feature = "acme")]
pub(super) fn cert_status(dev: Option<&tailscale::Device>, domain: &str) -> Response {
    // The certificate cache belongs to the engine.
    let Some(dev) = dev else {
        return Response::Error {
            message: "node is not up".to_string(),
        };
    };
    match serde_json::from_str(&dev.cert_status(domain).to_go_json()) {
        Ok(status) => Response::CertStatus(status),
        Err(e) => Response::Error {
            message: format!("reading the certificate status: {e}"),
        },
    }
}

/// Go has no `cert-status` in a build without ACME.
#[cfg(not(feature = "acme"))]
pub(super) fn cert_status(_dev: Option<&tailscale::Device>, _domain: &str) -> Response {
    Response::Error {
        message: "feature not included in this build".to_string(),
    }
}

/// `routecheck` (Go `serveRouteCheck`, `feature/routecheck/localapi.go:29-68`): the last report, or
/// with `probe` a new one. Without a node there is no report.
pub(super) async fn route_check(
    dev: Option<&tailscale::Device>,
    probe: bool,
    timeout: Option<std::time::Duration>,
) -> Response {
    let report = match dev {
        Some(dev) if probe => dev.route_check_probe(timeout).await,
        Some(dev) => Ok(dev.route_check()),
        None => Ok(None),
    };
    match report {
        Ok(report) => Response::RouteCheck {
            report: report.map(|report| route_check_view(&report)),
        },
        Err(e) => Response::Error {
            message: e.to_string(),
        },
    }
}

fn route_check_view(report: &tailscale::RouteCheckReport) -> RouteCheckView {
    let router = |r: &tailscale::ReachableRouter| ReachableRouterView {
        id: r.node_id,
        name: r.name.clone(),
        addr: r.addr,
        routes: r.routes.clone(),
    };
    RouteCheckView {
        done: report.done,
        reachable: report.reachable.iter().map(router).collect(),
    }
}

/// The self node, `None` before the first network map.
pub(super) async fn self_node(
    dev: &tailscale::Device,
) -> Result<Option<tailscale::NodeInfo>, tailscale::Error> {
    // `Device::self_node` waits for the first network map, so do not ask without one.
    if dev.status().await?.self_node.is_none() {
        return Ok(None);
    }
    dev.self_node().await.map(Some)
}

/// `debug control-knobs` (Go `control-knobs`, `ipn/localapi/debug.go:210-218`): the attributes of the
/// self node that Go keeps in its `controlknobs.Knobs`. All are off before the first network map.
pub(super) async fn control_knobs(dev: Option<&tailscale::Device>) -> Response {
    let read = async {
        let node = match dev {
            Some(dev) => self_node(dev).await?,
            None => None,
        };
        Ok::<_, tailscale::Error>(node.map_or_else(Default::default, |node| {
            ts_control::ControlKnobs::from_cap_map(&node.cap_map)
        }))
    };
    match tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, read).await {
        Ok(Ok(knobs)) => Response::ControlKnobs {
            knobs: control_knobs_view(knobs),
        },
        Ok(Err(e)) => Response::Error {
            message: format!("reading the control knobs: {e}"),
        },
        Err(_) => Response::Error {
            message: "reading the control knobs took too long".to_string(),
        },
    }
}

/// Go `Knobs.AsDebugJSON` (`control/controlknobs/controlknobs.go:227-244`): each knob by its name.
fn control_knobs_view(knobs: ts_control::ControlKnobs) -> BTreeMap<String, Option<bool>> {
    // Every field is named, so a knob that the engine gains cannot be left out here.
    let ts_control::ControlKnobs {
        disable_upnp,
        randomize_client_port,
        one_cgnat,
        force_background_stun,
        disable_delta_updates,
        peer_mtu_enable,
        disable_dns_forwarder_tcp_retries,
        silent_disco,
        linux_force_iptables,
        linux_force_nftables,
        probe_udp_lifetime,
        appc_store_routes,
        user_dial_use_routes,
        disable_split_dns_when_no_custom_resolvers,
        disable_local_dns_override_via_nrpt,
        disable_captive_portal_detection,
        disable_skip_status_queue,
        disable_hosts_file_updates,
        force_register_magicdns_ipv4_only,
        emit_runtime_metrics,
        disable_udp_gro,
        disable_udp_gso,
        disable_tun_udp_gro,
        disable_tun_tcp_gro,
        never_gso_equal_tail,
        cache_network_maps,
        scope_quad100_on_macos,
    } = knobs;
    [
        ("DisableUPnP", disable_upnp),
        ("RandomizeClientPort", randomize_client_port),
        ("ForceBackgroundSTUN", force_background_stun),
        ("DisableDeltaUpdates", disable_delta_updates),
        ("PeerMTUEnable", peer_mtu_enable),
        (
            "DisableDNSForwarderTCPRetries",
            disable_dns_forwarder_tcp_retries,
        ),
        ("SilentDisco", silent_disco),
        ("LinuxForceIPTables", linux_force_iptables),
        ("LinuxForceNfTables", linux_force_nftables),
        ("ProbeUDPLifetime", probe_udp_lifetime),
        ("AppCStoreRoutes", appc_store_routes),
        ("UserDialUseRoutes", user_dial_use_routes),
        (
            "DisableSplitDNSWhenNoCustomResolvers",
            disable_split_dns_when_no_custom_resolvers,
        ),
        (
            "DisableLocalDNSOverrideViaNRPT",
            disable_local_dns_override_via_nrpt,
        ),
        (
            "DisableCaptivePortalDetection",
            disable_captive_portal_detection,
        ),
        ("DisableSkipStatusQueue", disable_skip_status_queue),
        ("DisableHostsFileUpdates", disable_hosts_file_updates),
        (
            "ForceRegisterMagicDNSIPv4Only",
            force_register_magicdns_ipv4_only,
        ),
        ("EmitRuntimeMetrics", emit_runtime_metrics),
        ("DisableUDPGRO", disable_udp_gro),
        ("DisableUDPGSO", disable_udp_gso),
        ("DisableTUNUDPGRO", disable_tun_udp_gro),
        ("DisableTUNTCPGRO", disable_tun_tcp_gro),
        ("NeverGSOEqualTail", never_gso_equal_tail),
        ("CacheNetworkMaps", cache_network_maps),
        ("ScopeQuad100OnMacOS", scope_quad100_on_macos),
    ]
    .into_iter()
    .map(|(name, on)| (name, Some(on)))
    .chain([("OneCGNAT", one_cgnat)])
    .map(|(name, on)| (name.to_string(), on))
    .collect()
}

/// `debug netmap` (Go `current-netmap`, `ipn/localapi/debug.go:252-264`): the parts of Go's
/// `netmap.NetworkMap` that the engine has, under Go's names.
pub(super) async fn netmap(dev: &tailscale::Device) -> Response {
    match tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, read_netmap(dev)).await {
        Ok(Ok(Some(netmap))) => Response::Netmap { netmap },
        Ok(Ok(None)) => Response::Error {
            message: "no netmap".to_string(),
        },
        Ok(Err(e)) => Response::Error {
            message: format!("reading the netmap: {e}"),
        },
        Err(_) => Response::Error {
            message: "reading the netmap took too long".to_string(),
        },
    }
}

async fn read_netmap(dev: &tailscale::Device) -> Result<Option<Value>, tailscale::Error> {
    let status = dev.status().await?;
    // The lookups below wait for the first network map, so do not start them without one.
    if status.self_node.is_none() {
        return Ok(None);
    }
    let self_node = dev.self_node().await?;
    let mut peers = Vec::with_capacity(status.peers.len());
    for peer in &status.peers {
        let Some(ip) = peer.tailscale_ips.first() else {
            continue;
        };
        // A peer that left since `status` is not in the map any more.
        if let Some(node) = dev.peer_by_tailnet_ip(*ip).await? {
            peers.push(node);
        }
    }
    peers.sort_by_key(|node| node.id);
    let derp_map = dev.derp_map().await?.map(|map| derp_map_view(&map));
    let users: BTreeMap<String, UserProfileView> = status
        .users
        .into_iter()
        .map(|(id, user)| (id.to_string(), user_profile_view(user)))
        .collect();
    Ok(Some(json!({
        "SelfNode": node_json(&self_node),
        "NodeKey": self_node.node_key.to_string(),
        "Peers": peers.iter().map(node_json).collect::<Vec<_>>(),
        "DERPMap": derp_map,
        "Domain": status.current_tailnet.map(|t| t.name).unwrap_or_default(),
        "UserProfiles": users,
    })))
}

/// Go `tailcfg.Node` (`tailcfg/tailcfg.go:385-572`), with a field left out at its zero value where
/// Go leaves it out.
fn node_json(node: &tailscale::NodeInfo) -> Value {
    let extra = &node.extra;
    let strings =
        |items: &[ipnet::IpNet]| -> Vec<String> { items.iter().map(ToString::to_string).collect() };
    let mut out = Map::new();
    let mut put = |name: &str, value: Value| {
        out.insert(name.to_string(), value);
    };
    put("ID", json!(node.id));
    put("StableID", json!(node.stable_id.0));
    put("Name", json!(extra.name));
    put("User", json!(node.user_id));
    put("Key", json!(node.node_key.to_string()));
    put("Addresses", json!(strings(&node.addresses)));
    put("AllowedIPs", json!(strings(&node.accepted_routes)));
    // The rest is `omitzero` or `omitempty` in Go.
    let mut put = |name: &str, value: Value| {
        let zero = match &value {
            Value::Null => true,
            Value::Bool(b) => !b,
            Value::Number(n) => n.as_f64() == Some(0.0),
            Value::String(s) => s.is_empty(),
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
        };
        if !zero {
            out.insert(name.to_string(), value);
        }
    };
    put("Sharer", json!(extra.sharer));
    put("KeyExpiry", json!(node.node_key_expiry.map(rfc3339)));
    put("Machine", json!(node.machine_key.map(|k| k.to_string())));
    put("DiscoKey", json!(node.disco_key.map(|k| k.to_string())));
    let endpoints = node.underlay_addresses.iter().map(ToString::to_string);
    put("Endpoints", json!(endpoints.collect::<Vec<_>>()));
    put("HomeDERP", json!(node.derp_region.map(|r| r.0)));
    let hostinfo = extra.hostinfo.as_deref();
    let hostinfo: Option<Value> = hostinfo.and_then(|h| serde_json::from_str(h).ok());
    put("Hostinfo", json!(hostinfo));
    if extra.created != chrono::DateTime::<chrono::Utc>::default() {
        put("Created", json!(rfc3339(extra.created)));
    }
    put("Cap", json!(u16::from(node.cap)));
    put("Tags", json!(node.tags));
    put("PrimaryRoutes", json!(strings(&extra.primary_routes)));
    put("LastSeen", json!(node.last_seen.map(rfc3339)));
    put("MachineAuthorized", json!(extra.machine_authorized));
    put("Capabilities", json!(extra.capabilities));
    put("CapMap", cap_map_json(&node.cap_map));
    put("UnsignedPeerAPIOnly", json!(node.unsigned_peer_api_only));
    put("DataPlaneAuditLogID", json!(extra.data_plane_audit_log_id));
    put("Expired", json!(node.expired));
    put(
        "SelfNodeV4MasqAddrForThisPeer",
        json!(extra.self_node_v4_masq_addr_for_this_peer),
    );
    put(
        "SelfNodeV6MasqAddrForThisPeer",
        json!(extra.self_node_v6_masq_addr_for_this_peer),
    );
    put("IsWireGuardOnly", json!(node.is_wireguard_only));
    put("IsJailed", json!(extra.is_jailed));
    // A pointer in Go, so `false` is written.
    if let Some(online) = node.online {
        out.insert("Online".to_string(), json!(online));
    }
    Value::Object(out)
}

/// Go `tailcfg.NodeCapMap`, whose values are raw JSON, or `null` for a capability without any.
fn cap_map_json(caps: &BTreeMap<String, Vec<String>>) -> Value {
    caps.iter()
        .filter(|(cap, _)| *cap != LOG_UPLOAD_AUTH)
        .map(|(cap, values)| {
            let values: Vec<Value> = values
                .iter()
                .filter_map(|v| serde_json::from_str(v).ok())
                .collect();
            let values = (!values.is_empty()).then_some(values);
            (cap.clone(), json!(values))
        })
        .collect::<Map<_, _>>()
        .into()
}

fn rfc3339(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn user_profile_view(user: tailscale::UserProfile) -> UserProfileView {
    UserProfileView {
        id: user.id,
        login_name: user.login_name,
        display_name: user.display_name.unwrap_or_default(),
        profile_pic_url: user.profile_pic_url.unwrap_or_default(),
        groups: user.groups,
    }
}

fn derp_map_view(map: &tailscale::FoldedDerpMap) -> DerpMapView {
    DerpMapView {
        home_params: map.home_params.as_ref().map(|params| DerpHomeParamsView {
            region_score: params
                .region_score
                .iter()
                .flatten()
                .map(|(id, score)| (id.0.to_string(), *score))
                .collect(),
        }),
        regions: map.go_regions.as_ref().map(|regions| {
            regions
                .iter()
                .map(|(id, region)| (id.0.to_string(), derp_region_view(region)))
                .collect()
        }),
        omit_default_regions: map.omit_default_regions,
    }
}

fn derp_region_view(region: &tailscale::GoDerpRegion) -> DerpRegionView {
    DerpRegionView {
        region_id: region.region_id.0.get().into(),
        region_code: region.region_code.clone(),
        region_name: region.region_name.clone(),
        latitude: region.latitude,
        longitude: region.longitude,
        avoid: region.avoid,
        no_measure_no_home: region.no_measure_no_home,
        nodes: region.nodes.iter().map(derp_node_view).collect(),
    }
}

fn derp_node_view(node: &tailscale::GoDerpNode) -> DerpNodeView {
    use tailscale::DerpStunPort;
    /// Go's `IPv4`/`IPv6`: an address, `"none"` to use neither it nor DNS, or empty for DNS.
    fn ip<T: ToString>(usage: &tailscale::DerpIpUsage<T>) -> String {
        match usage {
            tailscale::DerpIpUsage::FixedAddr(ip) => ip.to_string(),
            tailscale::DerpIpUsage::Disable => "none".to_string(),
            tailscale::DerpIpUsage::UseDns => String::new(),
        }
    }
    DerpNodeView {
        name: node.name.clone(),
        region_id: node.region_id.0.get().into(),
        host_name: node.host_name.clone(),
        cert_name: node.cert_name.clone(),
        ipv4: ip(&node.ipv4),
        ipv6: ip(&node.ipv6),
        stun_port: match node.stun_port {
            DerpStunPort::Disabled => -1,
            // The engine does not say whether control named the default port or none.
            DerpStunPort::Port(DEFAULT_STUN_PORT) => 0,
            DerpStunPort::Port(port) => port.into(),
        },
        stun_only: node.stun_only,
        derp_port: node.derp_port,
        insecure_for_tests: node.insecure_for_tests,
        stun_test_ip: node
            .stun_test_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        can_port_80: node.can_port_80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Control's bearer token for log uploads must not reach a caller.
    #[test]
    fn the_route_check_report_has_gos_field_names() {
        let report = tailscale::RouteCheckReport {
            done: "2026-12-01T10:00:00.5Z".parse().unwrap(),
            reachable: vec![tailscale::ReachableRouter {
                node_id: 7,
                stable_id: tailscale::StableNodeId("nR".into()),
                name: "r.tail.ts.net.".into(),
                addr: "100.64.0.7".parse().unwrap(),
                routes: vec!["10.0.0.0/8".parse().unwrap()],
            }],
        };
        let view = serde_json::to_value(super::route_check_view(&report)).unwrap();
        let router = serde_json::json!({
            "id": 7, "name": "r.tail.ts.net.", "addr": "100.64.0.7", "routes": ["10.0.0.0/8"],
        });
        assert_eq!(view["reachable"], serde_json::json!([router]));
        assert!(
            view["done"]
                .as_str()
                .unwrap()
                .starts_with("2026-12-01T10:00:00.5")
        );
    }

    #[test]
    fn the_log_upload_token_is_not_shown() {
        let caps = BTreeMap::from([
            (LOG_UPLOAD_AUTH.to_string(), vec![r#""placeholder""#.into()]),
            ("https".to_string(), Vec::new()),
            ("ports".to_string(), vec![r#"{"a":1}"#.to_string()]),
        ]);
        assert_eq!(
            cap_map_json(&caps),
            json!({"https": null, "ports": [{"a": 1}]})
        );
    }
}
