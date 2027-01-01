//! The LocalAPI as it goes over the socket. After an update, an old `tnet` can talk to a new
//! `tailnetd`, or the other way round, and scripts write the requests themselves. The names come from
//! the Rust names, so a rename in the code changes them.
//!
//! `tests/golden/localapi-requests.txt` and `localapi-replies.txt` have one line for each key of each
//! variant. How to update them: `tests/support/golden.rs`. A `-` line in the diff is a key that the
//! other side still sends or expects.
//!
//! A new variant does not compile until it is in the lists here, and a new field not until it has a
//! value here. The byte order of the keys is not held, because no reader depends on it.

#[path = "support/golden.rs"]
mod golden;

use std::collections::BTreeMap;
use std::fmt::Debug;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tailscale::NetfilterMode;
use tailscaled_rs::localapi::*;
use tailscaled_rs::prefs::{LinuxNetfilterEdit, Prefs, is_synology};

/// The name of each variant, from a `match` that has to name them all.
macro_rules! variants {
    ($all:ident, $name:ident, $enum:ident: $($variant:ident)*) => {
        const $all: &[&str] = &[$(stringify!($variant)),*];
        fn $name(value: &$enum) -> &'static str {
            match value { $($enum::$variant { .. } => stringify!($variant)),* }
        }
    };
}

variants! { REQUESTS, request_name, Request:
    Status Watch ResumeIpnBus Up Set Version GetPrefs ProfileList Metrics LockStatus LockLog LockInit
    LockModify LockAffectedSigs LockSign LockSignAuthKey LockRecoveryStart LockRecoveryCosign
    LockRecoveryFinish LockDisable LockLocalDisable DnsStatus DnsQuery DnsOsConfig Netcheck
    SuggestExitNode Services SyspolicyList SyspolicyReload CheckIpForwarding CheckPrefs Cert BugReport
    GetServeConfig SetServeConfig SwitchProfile CreateProfile SwitchToEmptyProfile DeleteProfile Nc
    Down Logout Ip Whois IdToken Ping FileCp FileList FileGet FileGetDir FileTargets DebugCapture
    DebugCaptureStream DebugRebind DebugReStun DebugStateDir DebugPortmap ReloadConfig Shutdown SetDns
    CertDomains DebugOptionalFeatures DerpMap UserProfile CertStatus DebugNetmap DebugControlKnobs
    RouteCheck
}

variants! { REPLIES, reply_name, Response:
    Status Notify Ip Whois Ping PingUnanswered Files FilesGot FileTargets Version StateDir IdToken Prefs
    Profiles Metrics Lock LockSigs LockAuthKey LockRecovery LockLog DnsStatus DnsQuery DnsOsConfig
    Netcheck ExitNodeSuggestion Services Policy IpForwardingCheck Cert BugReport ServeConfig ReloadConfig
    PortmapLog FileCpTarget FileCpStarted FileCpProgress Ok RevertGuard CertDomains OptionalFeatures
    DerpMap UserProfile CertStatus Netmap ControlKnobs RouteCheck Error
}

variants! { CONFLICTS, conflict_name, ConflictPolicy: Skip Overwrite Rename }
variants! { PROTOS, proto_name, WhoisProto: Tcp Udp }
variants! { UNANSWERED, unanswered_name, PingUnansweredReason: TimedOut NoPath LocalIp }
variants! { NETFILTER, netfilter_name, NetfilterMode: Off NoDivert On }
variants! { MOUNTS, mount_name, WebMount: Proxy Text Redirect }

fn s(text: &str) -> String {
    text.to_owned()
}

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

fn list(text: &str) -> Vec<String> {
    vec![text.to_owned()]
}

fn map<T>(key: &str, value: T) -> BTreeMap<String, T> {
    BTreeMap::from([(key.to_owned(), value)])
}

/// `tests/contract_prefs.rs` holds these.
fn stored_prefs() -> Prefs {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/prefs.json");
    let text = std::fs::read_to_string(path).expect("the prefs golden");
    serde_json::from_str(&text).expect("the prefs golden")
}

/// Every request, each field at a value that is not its default.
fn requests() -> Vec<Request> {
    let netfilter = || LinuxNetfilterEdit {
        snat_subnet_routes: Some(true),
        stateful_filtering: Some(true),
        netfilter_mode: Some(NetfilterMode::NoDivert),
    };
    let lock_key = || LockTrustedKey {
        key: s("tlpub:1"),
        votes: 1,
        metadata: map("name", s("key")),
    };
    vec![
        Request::Status { peers: false },
        Request::Watch {
            initial_state: true,
            initial_netmap: true,
            prefs: true,
            policy: true,
            suggested_exit_node: true,
            initial_status: true,
            peer_changes: true,
            peer_patches: true,
            suspend_when_behind: true,
            engine_updates: true,
            initial_drive_shares: true,
            initial_outgoing_files: true,
            initial_health: true,
            health_actions: true,
            initial_client_version: true,
            peer_wireguard_state: true,
        },
        Request::ResumeIpnBus { session: s("s1") },
        Request::Up {
            authkey: some("key"),
            control_url: some("https://control.example"),
            hostname: some("host"),
            tun: Some(true),
            tun_name: some("tun9"),
            tun_mtu: Some(1400),
            exit_node: Some(some("100.64.0.9")),
            advertise_exit_node: Some(true),
            advertise_routes: Some(list("192.0.2.0/24")),
            advertise_tags: Some(list("tag:web")),
            accept_routes: Some(true),
            accept_dns: Some(true),
            shields_up: Some(true),
            ssh: Some(true),
            operator: Some(some("alice")),
            exit_node_allow_lan_access: Some(true),
            linux_netfilter: netfilter(),
            advertise_connector: Some(true),
            report_posture: Some(true),
            reset: true,
            force_reauth: true,
            ephemeral: Some(true),
            client_id: some("id"),
            client_secret: some("secret"),
            id_token: some("token"),
            audience: some("audience"),
            auth_exchange_attempts: Some(3),
            expected_profile: some("work"),
        },
        Request::Set {
            hostname: some("host"),
            accept_routes: Some(true),
            accept_dns: Some(true),
            shields_up: Some(true),
            exit_node: Some(some("100.64.0.9")),
            advertise_exit_node: Some(true),
            advertise_routes: Some(list("192.0.2.0/24")),
            advertise_tags: Some(list("tag:web")),
            ssh: Some(true),
            advertise_connector: Some(true),
            auto_update: Some(true),
            update_check: Some(true),
            operator: Some(some("alice")),
            nickname: Some(some("nick")),
            report_posture: Some(true),
            webclient: Some(true),
            exit_node_allow_lan_access: Some(true),
            linux_netfilter: netfilter(),
            expected_profile: some("work"),
        },
        Request::Version,
        Request::GetPrefs,
        Request::ProfileList,
        Request::Metrics,
        Request::LockStatus,
        Request::LockLog { limit: 50 },
        Request::LockInit {
            trusted_keys: vec![lock_key()],
            disablement_values: list("aa"),
            support_disablement: some("bb"),
        },
        Request::LockModify {
            add: vec![lock_key()],
            remove: list("tlpub:2"),
        },
        Request::LockAffectedSigs { key: s("tlpub:1") },
        Request::LockSign {
            node_key: s("nodekey:1"),
            rotation_key: some("tlpub:1"),
        },
        Request::LockSignAuthKey { auth_key: s("key") },
        Request::LockRecoveryStart {
            remove: list("tlpub:2"),
            fork_from: some("AUM"),
        },
        Request::LockRecoveryCosign { recovery: s("aa") },
        Request::LockRecoveryFinish { recovery: s("aa") },
        Request::LockDisable {
            secret_hex: s("aa"),
        },
        Request::LockLocalDisable,
        Request::DnsStatus,
        Request::DnsQuery {
            name: s("a.example"),
            qtype: 28,
        },
        Request::DnsOsConfig,
        Request::Netcheck {
            bind_address: Some([192, 0, 2, 1].into()),
            bind_port: Some(4000),
        },
        Request::SuggestExitNode,
        Request::Services,
        Request::SyspolicyList,
        Request::SyspolicyReload,
        Request::CheckIpForwarding,
        Request::CheckPrefs {
            exit_node: Some(some("100.64.0.9")),
            advertise_exit_node: Some(true),
            advertise_routes: Some(list("192.0.2.0/24")),
            ssh: Some(true),
            auto_update: Some(true),
            prefs: Some(Box::new(stored_prefs())),
        },
        Request::Cert {
            domain: s("a.example"),
            min_validity_secs: Some(60),
        },
        Request::BugReport {
            note: some("note"),
            diagnose: true,
        },
        Request::GetServeConfig,
        Request::SetServeConfig {
            config: serve_config(),
            if_match: some("etag"),
            knows_services: true,
        },
        Request::SwitchProfile { target: s("work") },
        Request::CreateProfile { id: s("work") },
        Request::SwitchToEmptyProfile {
            nickname: some("work"),
        },
        Request::DeleteProfile { target: s("work") },
        Request::Nc {
            host: s("peer"),
            port: 22,
        },
        Request::Down {
            reason: Some("lunch".into()),
        },
        Request::Logout {
            reason: Some("lunch".into()),
        },
        Request::Ip,
        Request::Whois {
            ip: s("100.64.0.9"),
            port: Some(22),
            proto: Some(WhoisProto::Udp),
        },
        Request::IdToken {
            audience: s("audience"),
        },
        Request::Ping {
            ip: s("100.64.0.9"),
            timeout_ms: Some(1000),
            ping_type: some("disco"),
            size: 100,
        },
        Request::FileCp {
            path: s("/tmp/a"),
            peer: s("peer"),
            name: some("a"),
            progress: true,
            target_only: true,
            stable_id: some("n1"),
        },
        Request::FileList { wait_sec: Some(5) },
        Request::FileGet {
            name: s("a"),
            dest: s("/tmp/a"),
            delete_after: true,
        },
        Request::FileGetDir {
            dir: s("/tmp"),
            conflict: ConflictPolicy::Rename,
        },
        Request::FileTargets,
        Request::DebugCapture {
            path: s("/tmp/a"),
            seconds: Some(5),
        },
        Request::DebugCaptureStream,
        Request::DebugRebind,
        Request::DebugReStun,
        Request::DebugStateDir,
        Request::DebugPortmap {
            duration_ms: 1000,
            ty: s("pmp"),
            gateway_and_self: some("192.0.2.1/192.0.2.2"),
            log_http: true,
        },
        Request::ReloadConfig,
        Request::Shutdown,
        Request::SetDns {
            name: s("a.example"),
            value: s("text"),
        },
        Request::CertDomains,
        Request::DebugOptionalFeatures,
        Request::DerpMap,
        Request::UserProfile { id: 7 },
        Request::CertStatus {
            domain: s("a.example"),
        },
        Request::DebugNetmap,
        Request::DebugControlKnobs,
        Request::RouteCheck {
            probe: true,
            timeout_ms: Some(1000),
        },
    ]
}

/// The same type as the config that holds it, so only one key.
fn foreground() -> ServeConfig {
    ServeConfig {
        allow_funnel: map("a.example:443", true),
        ..ServeConfig::default()
    }
}

fn serve_config() -> ServeConfig {
    let port = || TcpPortHandler {
        https: true,
        http: true,
        tcp_forward: s("127.0.0.1:80"),
        terminate_tls: s("a.example"),
        proxy_protocol: 2,
        text: some("text"),
        redirect: Some(RedirectSpec {
            to: s("https://b.example"),
            status: 301,
        }),
        mounts: BTreeMap::from([
            (s("/proxy"), WebMount::Proxy { to: s("3000") }),
            (s("/text"), WebMount::Text { body: s("text") }),
            (
                s("/redirect"),
                WebMount::Redirect {
                    to: s("https://b.example"),
                    status: 302,
                },
            ),
        ]),
    };
    let web = || {
        let handler = HttpHandler {
            path: s("/srv"),
            proxy: s("http://127.0.0.1:80"),
            text: s("text"),
            redirect: s("https://b.example"),
        };
        WebServerConfig {
            handlers: map("/", handler),
        }
    };
    ServeConfig {
        tcp: map("443", port()),
        allow_funnel: map("a.example:443", true),
        web: map("a.example:443", web()),
        services: map(
            "svc:a",
            ServiceConfig {
                tcp: map("443", port()),
                web: map("a.example:443", web()),
                tun: true,
            },
        ),
        drained_services: [s("svc:b")].into(),
        foreground: map("session", foreground()),
    }
}

fn prefs_view() -> PrefsView {
    PrefsView {
        hostname: some("host"),
        exit_node: some("100.64.0.9"),
        auto_exit_node: some("any"),
        advertise_exit_node: true,
        advertise_routes: list("192.0.2.0/24"),
        advertise_tags: list("tag:web"),
        accept_routes: true,
        accept_dns: true,
        shields_up: true,
        ssh: true,
        ssh_running: true,
        tun: true,
        advertise_connector: true,
        auto_update: Some(true),
        update_check: true,
        operator: some("alice"),
        nickname: some("nick"),
        report_posture: true,
        webclient: true,
        exit_node_allow_lan_access: true,
        snat_subnet_routes: true,
        stateful_filtering: true,
        netfilter_mode: NetfilterMode::NoDivert,
    }
}

fn peer() -> PeerReport {
    PeerReport {
        name: s("peer"),
        ipv4: s("100.64.0.9"),
        is_exit_node: true,
        stable_id: s("n1"),
        online: Some(true),
        ipv6: some("fd7a::9"),
        allowed_routes: list("192.0.2.0/24"),
        last_seen: some("2026-01-02T03:04:05Z"),
        cur_addr: some("192.0.2.1:41641"),
        peer_relay: some("192.0.2.2:4000:vni:1"),
        relay: some("fra"),
        ssh_host_keys: list("ssh-ed25519 AAAA"),
        location: Some(LocationView {
            country: s("Germany"),
            country_code: s("DE"),
            city: s("Frankfurt"),
            city_code: s("FRA"),
            latitude: 50.5,
            longitude: 8.5,
            priority: 1,
        }),
        active: true,
        suggest_exit_node: true,
        protocol: some("wg-v1"),
        last_protocol: some("wg-v1-ts-pqh-v1"),
    }
}

fn status() -> StatusReport {
    StatusReport {
        state: s("Running"),
        want_running: true,
        self_ipv4: some("100.64.0.1"),
        self_name: some("host"),
        auth_url: some("https://login.example"),
        error: some("error"),
        login: Some(LoginReport {
            finished: true,
            error: some("error"),
        }),
        prefs: prefs_view(),
        self_ipv6: some("fd7a::1"),
        self_exit_node_approved: Some(true),
        active_exit_node: some("peer"),
        active_exit_node_id: some("n1"),
        active_exit_node_online: Some(true),
        active_exit_node_ips: list("100.64.0.2/32"),
        magic_dns_suffix: some("tail.example"),
        peers: vec![peer()],
        version: some("1.2.3"),
        have_node_key: true,
        health: list("warning"),
    }
}

fn policy() -> PolicyReport {
    PolicyReport {
        scope: s("Device"),
        settings: vec![PolicySetting {
            key: s("Hostname"),
            origin: s("file"),
            value: some("host"),
            error: some("error"),
        }],
    }
}

fn notify() -> NotifyView {
    // The engine's types, some of which cannot be built outside the engine.
    let health = json!({"Warnings": {"code": {
        "WarnableCode": "code", "Severity": "high", "Title": "title", "Text": "text",
        "BrokenSince": "2026-01-02T03:04:05Z", "Args": {"error": "e"}, "DependsOn": ["other"],
        "ImpactsConnectivity": true, "PrimaryAction": {"URL": "https://a.example", "Label": "label"},
        "ETag": "etag",
    }}});
    let client_version = json!({
        "RunningLatest": true, "LatestVersion": "1.2.3", "UrgentSecurityUpdate": true, "Notify": true,
        "NotifyURL": "https://a.example", "NotifyText": "text",
    });
    NotifyView {
        version: some("1.2.3"),
        session_id: some("s1"),
        state: some("Running"),
        suspended: true,
        error: some("error"),
        browse_to_url: some("https://login.example"),
        net_map: Some(vec![peer()]),
        self_change: Some(SelfReport {
            stable_id: s("n0"),
            name: s("host"),
            ipv4: s("100.64.0.1"),
            ipv6: s("fd7a::1"),
            key_expiry: some("2026-01-02T03:04:05Z"),
        }),
        prefs: Some(Box::new(prefs_view())),
        policy: Some(policy()),
        suggested_exit_node: some("n1"),
        initial_status: Some(Box::new(status())),
        peers_changed: Some(vec![peer()]),
        peers_removed: Some(list("n2")),
        peer_changed_patch: Some(vec![PeerPatchView {
            stable_id: s("n1"),
            online: Some(Some(true)),
            last_seen: Some(some("2026-01-02T03:04:05Z")),
        }]),
        health: Some(serde_json::from_value(health).expect("a health state")),
        outgoing_files: Some(vec![OutgoingFileView {
            id: s("f1"),
            peer_id: s("n1"),
            name: s("a"),
            started: s("2026-01-02T03:04:05Z"),
            declared_size: 10,
            sent: 5,
            finished: true,
            succeeded: true,
        }]),
        engine: Some(Box::new(EngineStatusView {
            r_bytes: 1,
            w_bytes: 2,
            num_live: 3,
            live_derps: 4,
            live_peers: map(
                "nodekey:1",
                PeerStatusLiteView {
                    node_key: s("nodekey:1"),
                    tx_bytes: 1,
                    rx_bytes: 2,
                    last_handshake: s("2026-01-02T03:04:05Z"),
                },
            ),
        })),
        client_version: Some(Box::new(
            serde_json::from_value(client_version).expect("a client version"),
        )),
        peer_state: Some(map(
            "n1",
            PeerStateView {
                peer_wireguard_state: s("active"),
                peer_wireguard_state_at: s("2026-01-02T03:04:05Z"),
            },
        )),
    }
}

fn derp_map() -> DerpMapView {
    let node = DerpNodeView {
        name: s("1a"),
        region_id: 1,
        host_name: s("derp.example"),
        cert_name: s("cert.example"),
        ipv4: s("192.0.2.1"),
        ipv6: s("2001:db8::1"),
        stun_port: 3478,
        stun_only: true,
        derp_port: 443,
        insecure_for_tests: true,
        stun_test_ip: s("192.0.2.2"),
        can_port_80: true,
    };
    DerpMapView {
        home_params: Some(DerpHomeParamsView {
            region_score: map("1", 0.5),
        }),
        regions: Some(map(
            "1",
            DerpRegionView {
                region_id: 1,
                region_code: s("fra"),
                region_name: s("Frankfurt"),
                latitude: 50.5,
                longitude: 8.5,
                avoid: true,
                no_measure_no_home: true,
                nodes: vec![node],
            },
        )),
        omit_default_regions: true,
    }
}

/// Every reply, each field at a value that is not its default.
fn replies() -> Vec<Response> {
    vec![
        Response::Status(status()),
        Response::Notify(notify()),
        Response::Ip {
            ipv4: some("100.64.0.1"),
            ipv6: some("fd7a::1"),
        },
        Response::Whois(WhoisReport {
            found: true,
            node_name: some("peer"),
            node_ipv4: some("100.64.0.9"),
            user: some("alice@example.com"),
            capabilities: list("cap"),
            cap_map: map("cap", list("value")),
            tags: list("tag:web"),
            node_key_expiry: some("2026-01-02T03:04:05Z"),
            online: Some(true),
            last_seen: some("2026-01-02T03:04:05Z"),
        }),
        Response::Ping(Box::new(PingReport {
            rtt_ms: 1.5,
            ip: s("100.64.0.9"),
            node_ip: s("100.64.0.9"),
            node_name: s("peer"),
            endpoint: some("192.0.2.1:41641"),
            peer_relay: some("192.0.2.2:4000:vni:1"),
            derp_region_id: 1,
            derp_region_code: s("fra"),
            peerapi_port: 4000,
            peerapi_url: some("http://100.64.0.9:4000"),
        })),
        Response::PingUnanswered(PingUnanswered {
            ip: s("100.64.0.9"),
            reason: PingUnansweredReason::NoPath,
            message: s("message"),
        }),
        Response::Files {
            files: vec![WaitingFileReport {
                name: s("a"),
                size: 10,
            }],
        },
        Response::FilesGot {
            results: vec![FileGotReport {
                name: s("a"),
                size: 10,
                written: some("/tmp/a"),
                error: some("error"),
            }],
        },
        Response::FileTargets {
            targets: vec![FileTargetReport {
                ip: s("100.64.0.9"),
                name: s("peer"),
                online: Some(true),
            }],
        },
        Response::Version {
            version: s("1.2.3"),
        },
        Response::StateDir {
            dir: s("/var/lib/tailnetd"),
        },
        Response::IdToken { token: s("token") },
        Response::Prefs(prefs_view()),
        Response::Profiles {
            profiles: vec![ProfileEntry {
                id: s("work"),
                name: s("Work"),
                current: true,
            }],
        },
        Response::Metrics { text: s("text") },
        Response::Lock(LockReport {
            enabled: true,
            head: s("AUM"),
            disabled: true,
            public_key: s("tlpub:1"),
            node_key: s("nodekey:1"),
            node_key_signed: true,
            node_key_signature: s("aa"),
            trusted_keys: vec![LockTrustedKey {
                key: s("tlpub:1"),
                votes: 1,
                metadata: map("name", s("key")),
            }],
            state_id: 9,
        }),
        Response::LockSigs {
            signatures: list("aa"),
        },
        Response::LockAuthKey { auth_key: s("key") },
        Response::LockRecovery { recovery: s("aa") },
        Response::LockLog(LockLogReport {
            enabled: true,
            entries: vec![LockLogEntry {
                hash: s("AUM"),
                change: s("add-key"),
                signer_key_ids: list("aa"),
                raw: s("bb"),
            }],
        }),
        Response::DnsStatus(DnsStatusReport {
            magic_dns: true,
            search_domains: list("tail.example"),
            resolvers: list("192.0.2.53"),
            routes: map("corp.example", list("192.0.2.54")),
            fallback_resolvers: list("192.0.2.55"),
            cert_domains: list("a.example"),
            extra_records: vec![(s("a.example"), s("192.0.2.1"))],
            exit_node_filtered_set: list(".local"),
        }),
        Response::DnsQuery(DnsQueryReport {
            name: s("a.example"),
            qtype: 28,
            rcode: 3,
            resolvers_consulted: list("192.0.2.53"),
            response_hex: s("aa"),
        }),
        Response::DnsOsConfig(DnsOsConfigReport {
            nameservers: list("192.0.2.53"),
            search_domains: list("tail.example"),
            match_domains: list("corp.example"),
        }),
        Response::Netcheck(Box::new(NetcheckReport {
            now: s("2026-01-02T03:04:05Z"),
            udp: true,
            ipv6: true,
            ipv4: true,
            ipv6_can_send: true,
            ipv4_can_send: true,
            os_has_ipv6: true,
            icmpv4: true,
            mapping_varies_by_dest_ip: Some(true),
            upnp: Some(true),
            pmp: Some(true),
            pcp: Some(true),
            preferred_derp: 1,
            region_latency: map("1", 10),
            region_v4_latency: map("1", 10),
            region_v6_latency: map("1", 10),
            global_v4_counters: Some(map("192.0.2.1:41641", 1)),
            global_v6_counters: Some(map("[2001:db8::1]:41641", 1)),
            global_v4: s("192.0.2.1:41641"),
            global_v6: s("[2001:db8::1]:41641"),
            captive_portal: Some(true),
        })),
        Response::ExitNodeSuggestion {
            suggestion: Some(ExitNodeSuggestionView {
                id: s("n1"),
                name: s("peer"),
            }),
        },
        Response::Services {
            services: vec![ServiceReport {
                name: s("svc:a"),
                display_name: s("A"),
                addrs: list("100.100.0.1"),
                ports: vec![ServicePortRange {
                    proto: 6,
                    first: 443,
                    last: 444,
                }],
                actions: vec![ServiceActionReport {
                    action_type: s("http"),
                    port: 443,
                    display_name: s("Open"),
                    attributes: map("path", json!("/")),
                }],
            }],
        },
        Response::Policy(policy()),
        Response::IpForwardingCheck {
            warning: s("warning"),
        },
        Response::Cert {
            cert_pem: s("cert"),
            key_pem: s("key"),
        },
        Response::BugReport {
            marker: s("BUG-1"),
            checks: list("check"),
        },
        Response::ServeConfig {
            config: serve_config(),
            etag: s("etag"),
        },
        Response::ReloadConfig {
            reloaded: true,
            note: some("text"),
        },
        Response::PortmapLog { line: s("line") },
        Response::FileCpTarget { stable_id: s("n1") },
        Response::FileCpStarted {
            name: s("a"),
            ip: s("100.64.0.9"),
            stable_id: s("n1"),
            size: 10,
            offline: true,
        },
        Response::FileCpProgress { sent: 5 },
        Response::Ok {
            message: s("message"),
        },
        Response::RevertGuard {
            reverts: vec![RevertedPref {
                key: s("ssh"),
                value: s("true"),
            }],
        },
        Response::CertDomains {
            domains: list("a.example"),
        },
        Response::OptionalFeatures(OptionalFeaturesReport {
            features: map("ssh", true),
            disabled: list("ssh"),
        }),
        Response::DerpMap {
            derp_map: Some(derp_map()),
        },
        Response::UserProfile(UserProfileView {
            id: 7,
            login_name: s("alice@example.com"),
            display_name: s("Alice"),
            profile_pic_url: s("https://a.example/a.png"),
            groups: list("group:a"),
        }),
        Response::CertStatus(CertStatusView {
            valid: true,
            error: s("error"),
            missing: true,
            expired: true,
            not_before: s("2026-01-02T03:04:05Z"),
            not_after: s("2026-04-02T03:04:05Z"),
        }),
        Response::Netmap {
            netmap: json!("anything"),
        },
        Response::ControlKnobs {
            knobs: map("Knob", Some(true)),
        },
        Response::RouteCheck {
            report: Some(RouteCheckView {
                done: "2026-01-02T03:04:05Z".parse().expect("a time"),
                reachable: vec![ReachableRouterView {
                    id: 7,
                    name: s("router"),
                    addr: [100, 64, 0, 9].into(),
                    routes: vec!["192.0.2.0/24".parse().expect("a route")],
                }],
            }),
        },
        Response::Error {
            message: s("message"),
        },
    ]
}

/// The path to each value in `value`, as the keys and indexes to follow.
fn paths(value: &Value, here: &[String], found: &mut Vec<Vec<String>>) {
    let children: Vec<(String, &Value)> = match value {
        Value::Object(object) => object.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Value::Array(array) => (0..).map(|i: usize| i.to_string()).zip(array).collect(),
        _ => return,
    };
    for (key, child) in children {
        let path = [here, &[key]].concat();
        found.push(path.clone());
        paths(child, &path, found);
    }
}

fn pointer(path: &[String]) -> String {
    let escaped = path.iter().map(|k| k.replace('~', "~0").replace('/', "~1"));
    escaped.map(|k| format!("/{k}")).collect()
}

fn read<T: DeserializeOwned + Serialize>(value: &Value) -> Result<Value, serde_json::Error> {
    // By way of text, as on the socket.
    serde_json::from_str::<T>(&value.to_string()).map(|t| serde_json::to_value(t).expect("JSON"))
}

/// What the reader makes of `whole` without the key at `path`, in words.
fn without<T: DeserializeOwned + Serialize>(whole: &Value, path: &[String]) -> String {
    let (key, parent) = path.split_last().expect("a path has a key");
    let parent = pointer(parent);
    let mut cut = whole.clone();
    let object = cut.pointer_mut(&parent).and_then(Value::as_object_mut);
    object.expect("a key is in an object").remove(key);
    let Ok(back) = read::<T>(&cut) else {
        return "required".into();
    };
    // The writer can put a default there.
    if let Some(given) = back.pointer(&pointer(path)) {
        return format!("optional, then {given}");
    }
    // Left out and `null` can mean two things: leave the setting alone, and clear it.
    let mut null = whole.clone();
    *null.pointer_mut(&pointer(path)).expect("the key") = Value::Null;
    if read::<T>(&null).is_ok_and(|back| back == null) {
        return "optional, null is another value".into();
    }
    "optional".into()
}

/// One line for each key of each message.
fn describe<T: Debug + DeserializeOwned + Serialize>(
    tag: &str,
    messages: &[T],
    name: fn(&T) -> &'static str,
    all: &[&str],
) -> String {
    let named: Vec<&str> = messages.iter().map(name).collect();
    assert_eq!(
        named, all,
        "one message for each variant, in the same order"
    );
    let mut lines = Vec::new();
    for message in messages {
        // Serde leaves some keys out at their default, and then the golden file would not show them.
        let mut debug = format!("{message:?}");
        for known in [
            "Status { peers: false }".to_owned(),
            format!("{:?}", stored_prefs()),
            format!("{:?}", foreground()),
        ] {
            debug = debug.replace(&known, "");
        }
        for unset in [
            "None", ": false", ": \"\"", ": []", ": {}", ": 0,", ": 0 ", ": 0.0",
        ] {
            assert!(
                !debug.contains(unset),
                "a field has no value (`{unset}`): {debug}"
            );
        }
        let whole = serde_json::to_value(message).expect("JSON");
        assert_eq!(read::<T>(&whole).expect("it reads itself"), whole);
        let mut newer = whole.clone();
        newer["a_key_from_a_later_version"] = json!(1);
        assert_eq!(read::<T>(&newer).expect("an unknown key"), whole);

        let variant = whole[tag].as_str().expect("a tag");
        lines.push(variant.to_owned());
        let mut found = Vec::new();
        paths(&whole, &[], &mut found);
        for path in found.iter().filter(|p| p[0] != tag) {
            let mut line = variant.to_owned() + " ";
            let mut at = &whole;
            let mut in_array = false;
            for key in path {
                in_array = at.is_array();
                line += &match at {
                    Value::Array(_) => format!("[{key}]"),
                    _ if key.chars().all(|c| c.is_alphanumeric() || c == '_') => format!(".{key}"),
                    _ => format!(".{key:?}"),
                };
                at = at
                    .pointer(&pointer(std::slice::from_ref(key)))
                    .expect("a path");
            }
            match at {
                Value::Object(_) | Value::Array(_) => {}
                leaf => line += &format!(" = {leaf}"),
            }
            if !in_array {
                line += &format!("  {}", without::<T>(&whole, path));
            }
            lines.push(line);
        }
    }
    lines.join("\n") + "\n"
}

/// The values of an enum inside a message, which the messages above show only one of.
fn values<T: Copy + DeserializeOwned + Serialize>(
    of: &str,
    values: &[T],
    name: fn(&T) -> &'static str,
    all: &[&str],
) -> String {
    let named: Vec<&str> = values.iter().map(name).collect();
    assert_eq!(named, all, "every value of {of}, in the same order");
    let mut lines = String::new();
    for value in values {
        let json = serde_json::to_value(value).expect("JSON");
        assert_eq!(read::<T>(&json).expect("it reads itself"), json);
        lines += &format!("{of} can be {json}\n");
    }
    lines
}

const HEADER: &str = "\
# One line for each message, by its tag, and one for each key with an example.
# required: the reader refuses the message without it. optional: the writer leaves it out if it has
# nothing to say. optional, then X: the reader takes X without it, and the writer always sends it.
";

#[test]
fn golden_localapi_requests() {
    use ConflictPolicy::*;
    let mut text = HEADER.to_owned()
        + &describe("cmd", &requests(), request_name, REQUESTS)
        + &values(
            "file_get_dir .conflict",
            &[Skip, Overwrite, Rename],
            conflict_name,
            CONFLICTS,
        )
        + &values(
            "whois .proto",
            &[WhoisProto::Tcp, WhoisProto::Udp],
            proto_name,
            PROTOS,
        )
        + &values(
            "up .linux_netfilter.netfilter_mode",
            &[
                NetfilterMode::Off,
                NetfilterMode::NoDivert,
                NetfilterMode::On,
            ],
            netfilter_name,
            NETFILTER,
        );
    if is_synology() {
        // The one default that depends on the host. The file has the default of the other hosts.
        let [off, on] = ["off", "on"].map(|mode| {
            format!("check_prefs .prefs.netfilter_mode = \"nodivert\"  optional, then \"{mode}\"\n")
        });
        assert!(text.contains(&off), "{text}");
        text = text.replace(&off, &on);
    }
    golden::check("localapi-requests.txt", &text);
}

#[test]
fn golden_localapi_replies() {
    use PingUnansweredReason::*;
    let text = HEADER.to_owned()
        + &describe("kind", &replies(), reply_name, REPLIES)
        + &values(
            "ping_unanswered .reason",
            &[TimedOut, NoPath, LocalIp],
            unanswered_name,
            UNANSWERED,
        );
    golden::check("localapi-replies.txt", &text);
}

/// The golden files show the mounts of `serve_config`, so it must have one of each kind.
#[test]
fn the_serve_config_has_every_kind_of_mount() {
    let config = serve_config();
    let mut kinds: Vec<&str> = config.tcp["443"].mounts.values().map(mount_name).collect();
    kinds.sort_unstable();
    let mut all = MOUNTS.to_vec();
    all.sort_unstable();
    assert_eq!(kinds, all);
}
