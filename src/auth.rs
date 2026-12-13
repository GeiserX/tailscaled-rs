//! LocalAPI peer authorization (the `ipnauth` analogue).
//!
//! The control socket is a Unix domain socket. We authorize each connection by the **peer
//! process credentials** (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED`/`getpeereid` on macOS — both
//! surfaced by `tokio::net::UnixStream::peer_cred()`), mirroring Tailscale's model:
//!
//! - **Anyone who can reach the socket may read** (`status`) — read commands are not gated.
//! - **Only root (uid 0) or the same user that owns the daemon may write** (`up` / `down`, which
//!   mutate node lifecycle and prefs).
//!
//! Note that "anyone may read" is bounded in practice by the `0700` state directory the socket
//! lives in (see [`crate::ensure_state_dir_secure`] and the socket-dir hardening in
//! [`crate::server`]): a different user typically cannot even traverse to the socket. The uid gate
//! here is the second layer — it is what still denies *writes* if the socket is ever reachable.
//!
//! This is deliberately the MVP policy. The richer Tailscale "operator user" GID matrix is a later
//! phase; the seam for it is [`AuthPolicy`] (constructed once at startup, threaded into the server)
//! plus the peer's `gid` — see the note on [`AuthPolicy::for_peer`]. Growing to an operator tier
//! means extending [`AuthPolicy`] and adding an `Access` variant, not rewriting the call sites.

/// What a caller is allowed to do over the LocalAPI, decided from its peer credentials.
///
/// Two-variant rather than a `{read, write}` struct because read is currently unconditional — the
/// distinction that matters is only "may this caller mutate?". A future operator tier adds a
/// variant here (e.g. `Operator`) rather than a third bool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// May issue read-only commands (`status`) but not mutate.
    ReadOnly,
    /// Fully authorized: may issue lifecycle/prefs mutations (`up`, `down`) as well as reads.
    ReadWrite,
}

impl Access {
    /// Whether this access level may issue mutating commands.
    pub(crate) fn can_write(self) -> bool {
        matches!(self, Access::ReadWrite)
    }
}

/// The authorization policy, constructed **once** at daemon startup and threaded into the server.
///
/// Today it holds only the daemon's effective uid (the "owner" a peer is compared against). This
/// is the deliberate extension seam: the Phase-2 operator-GID matrix adds fields here (an operator
/// gid, an allowlist, …) and a richer [`Access`] variant, without changing the per-connection call
/// sites in [`crate::server`].
#[derive(Debug, Clone, Copy)]
pub struct AuthPolicy {
    /// The daemon's effective uid — the "owner" that, alongside root, is granted write.
    owner_euid: u32,
}

impl AuthPolicy {
    /// Build the policy from the current process. Call once at startup, not per connection.
    ///
    /// Uses the daemon's **effective** uid. This is correct for the "same user that owns the
    /// daemon" policy as long as the daemon is not run setuid (euid == ruid); a setuid deployment
    /// would make "owner" the setuid target rather than the launching user — revisit `peer_cred`'s
    /// ruid then.
    pub fn from_current_process() -> Self {
        Self {
            owner_euid: current_euid(),
        }
    }

    /// Construct a policy with an explicit owner uid. Test-only today (the unit tests below drive
    /// the uid-policy decision without a real process); `#[cfg(test)]`-gated so it is not dead code
    /// in the production build. A future config-driven construction would lift the gate.
    #[cfg(test)]
    pub(crate) fn with_owner_euid(owner_euid: u32) -> Self {
        Self { owner_euid }
    }

    /// Decide a peer's [`Access`] from its uid under this policy.
    ///
    /// Policy: root (uid 0) or the owner uid → `ReadWrite`; everyone else → `ReadOnly`. Pure, so it
    /// is unit-testable without a socket.
    pub(crate) fn access_for_uid(&self, peer_uid: u32) -> Access {
        if peer_uid == 0 || peer_uid == self.owner_euid {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        }
    }

    /// Resolve the [`Access`] for a connected LocalAPI peer, plus its uid for logging.
    ///
    /// Reads the peer's uid via `stream.peer_cred()` **once** and applies [`Self::access_for_uid`].
    /// Returns `(access, Some(uid))` so the caller can log the exact uid that drove the decision
    /// (no second `peer_cred()` syscall, and the log can never disagree with the authorization). If
    /// the credential lookup fails, we fail **closed** (`ReadOnly`, `None` uid) — an unidentifiable
    /// caller must never get write.
    ///
    /// The peer's `gid` (`cred.gid()`) is intentionally not consulted yet; it is the input the
    /// future operator-GID tier will add here.
    pub fn for_peer(&self, stream: &tokio::net::UnixStream) -> (Access, Option<u32>) {
        match stream.peer_cred() {
            Ok(cred) => {
                let uid = cred.uid();
                (self.access_for_uid(uid), Some(uid))
            }
            Err(e) => {
                tracing::warn!(error = %e, "auth: peer_cred lookup failed; defaulting to read-only");
                (Access::ReadOnly, None)
            }
        }
    }
}

/// The effective uid of the current process (the daemon's owner), used for the same-user check.
///
/// Crate-private, and the only `geteuid` site in the daemon: [`AuthPolicy`] compares it against the
/// LocalAPI peer's uid, and `bugreport --diagnose` reports it in its `permissions` check (Go
/// `doctor/permissions`). Nothing outside those two goes near libc for it.
pub(crate) fn current_euid() -> u32 {
    // SAFETY: geteuid() always succeeds, takes no arguments, and has no preconditions.
    unsafe { libc::geteuid() }
}

/// Whether a given LocalAPI command requires write permission.
///
/// Some reads expose private data and also require write access. The answer comes from
/// [`write_gate`], so a verb's class and its refusal text cannot drift apart.
pub(crate) fn requires_write(request: &crate::localapi::Request) -> bool {
    write_gate(request).is_some()
}

/// The text a caller without write access receives when `request` is refused.
///
/// Use the Go v1.106.0 handler's 403 text without the HTTP trailing newline. Name the
/// endpoint for `start` and `reload-config` (Go says only `"access denied"`) and for `dial`
/// (only this daemon gates it). Read commands fall back to `"access denied"`.
pub fn denied_message(request: &crate::localapi::Request) -> &'static str {
    write_gate(request).unwrap_or("access denied")
}

/// The one classification table: `None` for a read, `Some(message)` for a write.
///
/// Each arm follows the access check of the Go v1.106.0 handler the verb maps to. A read is a verb
/// whose Go handler checks `PermitRead` or nothing (on Unix every caller that reaches the socket
/// has `PermitRead`, `ipn/ipnserver/server.go:218,351-353`). A write is one whose handler checks
/// `PermitWrite`. The match is exhaustive over [`crate::localapi::Request`], so a new command forces
/// an explicit authorization decision, and its refusal text, at compile time.
fn write_gate(request: &crate::localapi::Request) -> Option<&'static str> {
    use crate::localapi::Request;
    match request {
        // Reads: never gated. `ip`/`whois`/`ping` are diagnostics that mutate no state, so they are
        // classified exactly like `status`/`watch` (ping sends overlay traffic but changes nothing).
        Request::Status { .. }
        // Both watch paths (bare status-stream and masked notify-stream) are reads — the mask fields
        // only select which feed streams, never whether it mutates — so match the struct variant
        // ignoring them. `resume_ipn_bus` is likewise read-gated (Go `ipn/localapi/localapi.go:934`).
        | Request::Watch { .. }
        | Request::ResumeIpnBus { .. }
        | Request::Ip
        | Request::Whois { .. }
        | Request::Ping { .. }
        | Request::Version
        | Request::GetPrefs
        | Request::LockStatus
        // `lock log` reads the node's already-synced AUM chain locally (no control round-trip, no
        // mutation) — a read, classified exactly like `lock status`.
        | Request::LockLog { .. }
        | Request::DnsStatus
        | Request::Netcheck
        // `SuggestExitNode` computes a best-exit-node suggestion from the netmap + latency and mutates
        // NOTHING (engaging the node is a separate `set --exit-node`), so it is a read like
        // `status`/`netcheck`. Go's `SuggestExitNode` LocalAPI handler is likewise a GET.
        | Request::SuggestExitNode
        // `service list` only decodes the Service set control already delivered in the netmap. Go's
        // `serveServices` is a GET that reads `nm.Services()` and mutates nothing, so it is a read
        // like `status`/`dns status`.
        | Request::Services
        // `syspolicy list`/`reload` (Go `tailscale syspolicy`) only read the effective MDM/system
        // policy. Go gates BOTH on `PermitRead` — its LocalAPI `policy/` handler checks only
        // `PermitRead`, even for the POST/reload, because "reload" re-reads the external policy
        // sources and mutates NO node state. So both are reads, like `status`/`dns status`.
        | Request::SyspolicyList
        | Request::SyspolicyReload
        // `check-ip-forwarding` reads OS sysctls (a subnet-router readiness diagnostic). Go gates
        // `serveCheckIPForwarding` on `PermitRead`, so it is a read like `status`.
        | Request::CheckIpForwarding
        | Request::BugReport { .. }
        | Request::GetServeConfig
        // `file cp --targets` only enumerates peers we could send to. Go gates `serveFileTargets` on
        // `PermitRead` (`feature/taildrop/localapi.go:472-475`).
        | Request::FileTargets
        // `cert-domains` returns the sorted DNS.CertDomains list from the current netmap. Go gates
        // `serveCertDomains` on `PermitRead` (`ipn/localapi/localapi.go:1131-1135`).
        | Request::CertDomains
        // `debug-optional-features` reports compiled-in and env-disabled features. Go's
        // `serveDebugOptionalFeatures` has no write check (`ipn/localapi/debug.go:565-572`).
        | Request::DebugOptionalFeatures => None,
        // Writes: lifecycle/prefs mutations. `tailscale up` drives Go's `start`
        // (`ipn/localapi/localapi.go:966-968`, a bare "access denied"); `set` and `down` PATCH
        // `prefs` (`ipn/localapi/localapi.go:1018-1020`).
        Request::Up { .. } => Some("start access denied"),
        Request::Set { .. } | Request::Down { .. } => Some("prefs write access denied"),
        Request::Logout { .. } => Some("logout access denied"),
        // Go gates the WHOLE `profiles/` tree on `PermitWrite` before it looks at the method, so the
        // GET list is a write too: it names every login on the machine
        // (`ipn/localapi/localapi.go:1547-1551`).
        Request::ProfileList
        | Request::SwitchProfile { .. }
        | Request::CreateProfile { .. }
        | Request::SwitchToEmptyProfile
        | Request::DeleteProfile { .. } => Some("profiles access denied"),
        // Go's `dial` (`ipn/localapi/localapi.go:1323`) has no access check, so Go lets any caller
        // that reaches the socket dial the tailnet. This daemon keeps `nc` a write: it opens an
        // outbound connection as the node, and loosening it belongs with the socket-reach and
        // operator model, not here. The refusal names Go's endpoint.
        Request::Nc { .. } => Some("dial access denied"),
        // Go: `serve config denied` on the POST (`ipn/localapi/serve.go:45-48`).
        Request::SetServeConfig { .. } => Some("serve config denied"),
        // Taildrop. Go gates `file-put` (`feature/taildrop/localapi.go:67-70`) and the whole `files/`
        // tree (`feature/taildrop/localapi.go:397-401`) on `PermitWrite`. That includes the GET list
        // (`FileList`), which reveals the names of files waiting in the inbox. `FileCp` initiates a
        // send; `FileGet`/`FileGetDir` write files as the daemon's uid and delete them from the
        // receive store.
        Request::FileCp { .. }
        | Request::FileList { .. }
        | Request::FileGet { .. }
        | Request::FileGetDir { .. } => Some("file access denied"),
        // `IdToken` MINTS a bearer credential: control signs an OIDC JWT whose subject is this node's
        // identity, which a relying party (e.g. cloud workload-identity federation) accepts as proof
        // this machine is who it claims. Go's LocalAPI gates `serveIDToken` on `PermitWrite` (not
        // `PermitRead`, unlike `whois`), so a local user who is not root / not the daemon's uid must
        // not be able to mint a node credential (`ipn/localapi/localapi.go:353-356`).
        Request::IdToken { .. } => Some("id-token access denied"),
        // `Metrics` scrapes this node's Prometheus counters. Go gates `serveMetrics` on `PermitWrite`
        // — explicitly "out of paranoia that the metrics might contain something sensitive"
        // (`ipn/localapi/localapi.go:683-690`).
        Request::Metrics => Some("metric access denied"),
        // `DebugCapture` installs a dataplane capture hook and writes a pcap as the daemon's uid — it
        // taps all plaintext traffic (`feature/capture/capture.go:30-33`). `DebugRebind` re-creates
        // the engine's UDP sockets and `DebugReStun` forces a STUN re-probe: live-datapath mutations.
        // `DebugStateDir` only reads one path, but Go gates the ENTIRE `debug` route on `PermitWrite`
        // (`ipn/localapi/debug.go:168-171`), and it discloses the daemon's on-disk layout.
        // `DebugPortmap` asks the LAN gateway to forward traffic inward
        // (`feature/debugportmapper/debugportmapper.go:34-37`).
        Request::DebugCapture { .. }
        | Request::DebugRebind
        | Request::DebugReStun
        | Request::DebugStateDir
        | Request::DebugPortmap { .. } => Some("debug access denied"),
        // `ReloadConfig` re-reads the `--config` file and RECONFIGURES the running node. Go gates
        // `reloadConfig` on `PermitWrite` with a bare "access denied"
        // (`ipn/localapi/localapi.go:736-739`).
        Request::ReloadConfig => Some("reload-config access denied"),
        // `Cert` provisions a TLS cert and returns its PRIVATE KEY. Go gates `serveCert` on
        // `PermitWrite || PermitCert` (`ipn/localapi/cert.go:48-51`); this daemon has no
        // `PermitCert` tier yet, so it is a write.
        Request::Cert { .. } => Some("cert access denied"),
        // Tailnet lock mutations change tailnet-wide trust (`ipn/localapi/tailnetlock.go:55-58,
        // 83-86, 213-216`).
        Request::LockInit { .. } => Some("lock init access denied"),
        Request::LockSign { .. } => Some("lock sign access denied"),
        Request::LockDisable { .. } => Some("tailnet-lock modify access denied"),
        // `DnsQuery` resolves a name through the node's resolver. Go requires write "for privacy
        // reasons": the answers reveal what the tailnet's DNS knows
        // (`ipn/localapi/localapi.go:1754-1767`).
        Request::DnsQuery { .. } => Some("dns-query access denied"),
        // `shutdown` STOPS THE DAEMON. Go's `serveShutdown` refuses a caller without write access
        // with `shutdown access denied` before it looks at any policy
        // (`ipn/localapi/localapi.go:1914-1917`). This is the write-access rung of that refusal
        // ladder, checked before the `AllowTailscaledRestart` policy rung so an unauthorized caller
        // cannot read the policy state off which refusal it gets (see
        // `crate::server::shutdown_verdict`).
        Request::Shutdown => Some("shutdown access denied"),
        // `check-prefs` validates a prospective prefs change without applying it. Go gates
        // `serveCheckPrefs` on `PermitWrite` (it is the pre-flight for a write)
        // (`ipn/localapi/localapi.go:1060-1063`).
        Request::CheckPrefs { .. } => Some("checkprefs access denied"),
        // `set-dns` publishes a TXT record into the tailnet's `ts.net` zone via control. Go gates
        // `serveSetDNS` on `PermitWrite` with `"access denied"` (`ipn/localapi/localapi.go:1098-1102`).
        Request::SetDns { .. } => Some("access denied"),
    }
}

/// Returned by [`authorize`] when a request is refused: the caller lacked the required access.
///
/// A distinct (zero-field) type rather than `()` so the `Result` error carries meaning and so the
/// signature reads as a real authorization verdict (and satisfies `clippy::result_unit_err`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denied;

/// Authorize a request under a caller's [`Access`]: `Ok(())` if permitted, `Err(Denied)` otherwise.
///
/// Pure and side-effect-free so the security-critical deny decision is directly unit-testable
/// without a socket or a second uid. The server maps `Err(Denied)` to a
/// [`crate::localapi::Response::Error`] carrying [`denied_message`] for the request.
pub fn authorize(request: &crate::localapi::Request, access: Access) -> Result<(), Denied> {
    if requires_write(request) && !access.can_write() {
        Err(Denied)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localapi::Request;

    fn up() -> Request {
        Request::Up {
            authkey: None,
            control_url: None,
            hostname: None,
            tun: None,
            tun_name: None,
            tun_mtu: None,
            exit_node: None,
            advertise_exit_node: None,
            advertise_routes: None,
            advertise_tags: None,
            accept_routes: None,
            accept_dns: None,
            shields_up: None,
            ssh: None,
            operator: None,
            exit_node_allow_lan_access: None,
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
        }
    }

    fn set() -> Request {
        Request::Set {
            hostname: None,
            accept_routes: None,
            accept_dns: None,
            shields_up: None,
            exit_node: None,
            advertise_exit_node: None,
            advertise_routes: None,
            advertise_tags: None,
            ssh: None,
            advertise_connector: None,
            auto_update: None,
            update_check: None,
            operator: None,
            nickname: None,
            report_posture: None,
            webclient: None,
            exit_node_allow_lan_access: None,
        }
    }

    fn file_cp() -> Request {
        Request::FileCp {
            path: "/tmp/send.bin".into(),
            peer: "100.64.0.2".into(),
            name: None,
        }
    }

    fn file_get() -> Request {
        Request::FileGet {
            name: "inbound.bin".into(),
            dest: "/tmp/inbound.bin".into(),
            delete_after: true,
        }
    }

    #[test]
    fn root_gets_write() {
        let p = AuthPolicy::with_owner_euid(1000);
        assert_eq!(p.access_for_uid(0), Access::ReadWrite);
    }

    #[test]
    fn owner_uid_gets_write() {
        let p = AuthPolicy::with_owner_euid(1000);
        assert_eq!(p.access_for_uid(1000), Access::ReadWrite);
    }

    #[test]
    fn other_uid_is_read_only() {
        let p = AuthPolicy::with_owner_euid(1000);
        assert_eq!(p.access_for_uid(1001), Access::ReadOnly);
        assert!(!p.access_for_uid(1001).can_write());
    }

    #[test]
    fn requires_write_classifies_commands() {
        assert!(!requires_write(&Request::status()));
        assert!(requires_write(&Request::Down { reason: None }));
        assert!(
            requires_write(&Request::Logout { reason: None }),
            "logout deregisters + wipes the key — a write, gated like down"
        );
        assert!(requires_write(&up()));
        assert!(requires_write(&set()));
        assert!(
            requires_write(&Request::DebugCapture {
                path: "/tmp/x.pcap".into(),
                seconds: Some(5)
            }),
            "debug capture installs a dataplane tap + writes a file — a write"
        );
        assert!(
            requires_write(&Request::DebugRebind),
            "debug rebind re-creates the engine's UDP sockets — a live-datapath mutation, gated like down"
        );
        assert!(
            requires_write(&Request::DebugReStun),
            "debug restun forces a STUN re-probe (live-datapath endpoint mutation) — a write, gated like down"
        );
        assert!(
            requires_write(&Request::DebugStateDir),
            "debug statedir rides Go's `debug` route, which gates on PermitWrite as a whole \
             ('debug access denied') — so it is a write, like debug rebind/restun"
        );
        assert!(
            requires_write(&Request::DebugPortmap {
                duration_ms: 5_000,
                ty: String::new(),
                gateway_and_self: None,
                log_http: false,
            }),
            "debug portmap asks the LAN gateway to forward traffic inward (Go gates \
             serveDebugPortmap on PermitWrite) — a write, so a non-root/non-owner local user can't \
             make the router open a hole"
        );
        assert!(
            requires_write(&Request::ReloadConfig),
            "reload-config re-reads --config + reconfigures the running node (Go gates serveReloadConfig \
             on PermitWrite) — a write, so a non-root/non-owner local user can't reconfigure the node"
        );
        assert!(
            requires_write(&Request::IdToken {
                audience: "https://example.com".into()
            }),
            "id-token mints a node-identity bearer credential — a write (Go gates it PermitWrite, \
             unlike the PermitRead whois), so a non-root/non-owner local user can't mint one"
        );
        assert!(
            requires_write(&Request::Metrics),
            "metrics may expose sensitive operational data — a write (Go gates serveMetrics on \
             PermitWrite 'out of paranoia', not PermitRead), so a non-root/non-owner can't scrape it"
        );
        assert!(!requires_write(&Request::GetServeConfig));
        assert!(
            !requires_write(&Request::DnsStatus),
            "dns status only reads the control-pushed MagicDNS config — a read, gated like status"
        );
        assert!(
            !requires_write(&Request::Netcheck),
            "netcheck only reads the net-report (DERP-region latency) — a read, gated like status"
        );
        assert!(
            !requires_write(&Request::Services),
            "service list only decodes the Service set control already put in the netmap — a read \
             (Go's serveServices is a GET), gated like status"
        );
    }

    #[test]
    fn taildrop_transfers_require_write() {
        // `file cp` initiates a send and `file get` consumes/deletes an inbound file — both mutate,
        // so they classify as writes like `up`/`down`. `file list` (`FileList`) lists the
        // inbox, which Go gates on write with the rest of `files/`
        // (feature/taildrop/localapi.go:397-401), so it is a write too.
        assert!(requires_write(&file_cp()));
        assert!(requires_write(&file_get()));
        assert!(requires_write(&Request::FileList { wait_sec: None }));
        assert!(requires_write(&Request::FileList {
            wait_sec: Some(3600)
        }));
        // `file cp --targets` only enumerates eligible peers — a read, like `status`.
        assert!(!requires_write(&Request::FileTargets));
        assert_eq!(authorize(&Request::FileTargets, Access::ReadOnly), Ok(()));
    }

    #[test]
    fn read_only_diagnostics_do_not_require_write() {
        // `ip`/`whois`/`ping`/`version` mutate no state — they must classify as reads, like
        // `status`/`watch`.
        assert!(
            !requires_write(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: false,
                suggested_exit_node: false,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
            }),
            "bare watch only streams status snapshots — a read, gated exactly like status"
        );
        // A masked watch (the Notify path, incl. the daemon-built prefs feed) is equally a read — the
        // mask never makes it mutate.
        assert!(
            !requires_write(&Request::Watch {
                initial_state: true,
                initial_netmap: false,
                prefs: true,
                policy: true,
                suggested_exit_node: true,
                initial_status: true,
                peer_changes: true,
                peer_patches: true,
                suspend_when_behind: true,
            }),
            "masked watch only streams notifications — still a read"
        );
        assert!(
            !requires_write(&Request::ResumeIpnBus {
                session: "sess-1".into(),
            }),
            "resume_ipn_bus is read-gated like watch (Go ipn/localapi/localapi.go:934)"
        );
        assert!(!requires_write(&Request::Ip));
        assert!(!requires_write(&Request::Whois {
            ip: "100.64.0.1".into(),
            port: None,
            proto: None,
        }));
        assert!(!requires_write(&Request::Ping {
            ip: "100.64.0.1".into(),
            timeout_ms: None,
        }));
        assert!(
            !requires_write(&Request::Version),
            "version only reports a constant — a read, gated like status"
        );
        assert!(
            !requires_write(&Request::GetPrefs),
            "get only reads the persisted prefs — a read, gated like status"
        );
        assert!(
            requires_write(&Request::ProfileList),
            "switch --list rides Go's `profiles/` tree, which gates on PermitWrite as a whole \
             ('profiles access denied') — a write"
        );
        assert!(
            !requires_write(&Request::LockStatus),
            "lock status only reads TKA status — a read"
        );
        assert!(
            !requires_write(&Request::LockLog { limit: 50 }),
            "lock log only reads the locally-synced AUM chain — a read"
        );
        assert!(
            !requires_write(&Request::BugReport {
                note: None,
                diagnose: false
            }),
            "bugreport only reads daemon state into a marker — a read"
        );
        assert!(
            !requires_write(&Request::BugReport {
                note: None,
                diagnose: true
            }),
            "--diagnose only adds read-only checks (Go's Doctor mutates nothing) — still a read"
        );
        assert!(
            !requires_write(&Request::GetServeConfig),
            "serve status only reads the serve config — a read"
        );
        assert!(
            requires_write(&Request::SetServeConfig {
                config: Default::default(),
                if_match: None,
            }),
            "setting the serve config persists state + re-arms listeners — a write"
        );
        assert!(
            requires_write(&Request::SwitchProfile {
                target: "work".into()
            }),
            "switching profiles changes lifecycle + persisted state — a write"
        );
        assert!(
            requires_write(&Request::CreateProfile { id: "work".into() }),
            "creating a profile writes even harder — still a write"
        );
        assert!(
            requires_write(&Request::SwitchToEmptyProfile),
            "`login`'s switch to an empty profile tears the device down — a write"
        );
        assert!(
            requires_write(&Request::DeleteProfile {
                target: "work".into()
            }),
            "removing a profile deletes persisted state — a write"
        );
        assert!(
            requires_write(&Request::Nc {
                host: "peer".into(),
                port: 22
            }),
            "nc opens an outbound connection — a write, gated like up/down"
        );
    }

    #[test]
    fn read_only_caller_may_run_diagnostics() {
        assert_eq!(authorize(&Request::Ip, Access::ReadOnly), Ok(()));
        assert_eq!(
            authorize(
                // Go's flow-scoped form (`whois --proto=tcp ip:port`) is the same `PermitRead`
                // whois as the bare-IP one — the extra fields name a flow, they do not mutate.
                &Request::Whois {
                    ip: "100.64.0.1".into(),
                    port: Some(22),
                    proto: Some(crate::localapi::WhoisProto::Tcp),
                },
                Access::ReadOnly
            ),
            Ok(())
        );
        assert_eq!(
            authorize(
                &Request::Ping {
                    ip: "100.64.0.1".into(),
                    timeout_ms: Some(5000),
                },
                Access::ReadOnly
            ),
            Ok(())
        );
    }

    // The security-critical deny path, tested directly (no socket, no second uid needed). These
    // tests fail if the gate is deleted or inverted — closing the mutation-survives gap the review
    // flagged.
    #[test]
    fn read_only_caller_is_denied_writes() {
        assert_eq!(
            authorize(&Request::Down { reason: None }, Access::ReadOnly),
            Err(Denied)
        );
        assert_eq!(authorize(&up(), Access::ReadOnly), Err(Denied));
        assert_eq!(authorize(&set(), Access::ReadOnly), Err(Denied));
        // Taildrop transfers are writes: a read-only caller must be denied both.
        assert_eq!(authorize(&file_cp(), Access::ReadOnly), Err(Denied));
        assert_eq!(authorize(&file_get(), Access::ReadOnly), Err(Denied));
    }

    #[test]
    fn read_only_caller_may_still_read() {
        assert_eq!(authorize(&Request::status(), Access::ReadOnly), Ok(()));
        // Listing Taildrop send targets is a read — allowed without write.
        assert_eq!(authorize(&Request::FileTargets, Access::ReadOnly), Ok(()));
    }

    #[test]
    fn read_write_caller_may_do_everything() {
        assert_eq!(authorize(&Request::status(), Access::ReadWrite), Ok(()));
        assert_eq!(
            authorize(&Request::Down { reason: None }, Access::ReadWrite),
            Ok(())
        );
        assert_eq!(authorize(&up(), Access::ReadWrite), Ok(()));
        assert_eq!(authorize(&set(), Access::ReadWrite), Ok(()));
        assert_eq!(authorize(&file_cp(), Access::ReadWrite), Ok(()));
        assert_eq!(
            authorize(&Request::FileList { wait_sec: None }, Access::ReadWrite),
            Ok(())
        );
        assert_eq!(
            authorize(
                &Request::FileList {
                    wait_sec: Some(3600)
                },
                Access::ReadWrite
            ),
            Ok(())
        );
        assert_eq!(authorize(&file_get(), Access::ReadWrite), Ok(()));
    }

    // Go v1.106.0 gates these three on `PermitWrite`, GET included, so a read-only caller must be
    // refused each one.
    #[test]
    fn profile_list_requires_write_like_go() {
        // `serveProfiles` checks `PermitWrite` before it looks at the method or the suffix, so the
        // GET list is a write too (ipn/localapi/localapi.go:1547-1551).
        assert!(authorize(&Request::ProfileList, Access::ReadOnly).is_err());
    }

    #[test]
    fn file_list_requires_write_like_go() {
        // `serveFiles` checks `PermitWrite` for the whole `files/` tree, the GET list and wait
        // included (feature/taildrop/localapi.go:397-401).
        assert!(authorize(&Request::FileList { wait_sec: None }, Access::ReadOnly).is_err());
        assert!(
            authorize(
                &Request::FileList {
                    wait_sec: Some(3600)
                },
                Access::ReadOnly
            )
            .is_err()
        );
    }

    #[test]
    fn dns_query_requires_write_like_go() {
        // `serveDNSQuery`: "Require write access for privacy reasons"
        // (ipn/localapi/localapi.go:1754-1767).
        assert!(authorize(&dns_query(), Access::ReadOnly).is_err());
    }

    fn dns_query() -> Request {
        Request::DnsQuery {
            name: "example.com.".into(),
            qtype: 1,
        }
    }

    /// Every verb with the access class Go v1.106.0 gives the handler it maps to, and Go's 403
    /// body. `None` is a read: Go checks `PermitRead`, or nothing, and on Unix every caller that
    /// reaches the socket has `PermitRead` (ipn/ipnserver/server.go:218,351-353). `Some(body)` is a write.
    fn go_gates() -> Vec<(Request, Option<&'static str>)> {
        vec![
            // localapi.go:845-848 `serveStatus`.
            (Request::status(), None),
            // localapi.go:888-891 `serveWatchIPNBus`.
            (
                Request::Watch {
                    initial_state: true,
                    initial_netmap: false,
                    prefs: true,
                    policy: true,
                    suggested_exit_node: true,
                    initial_status: true,
                    peer_changes: true,
                    peer_patches: true,
                    suspend_when_behind: true,
                },
                None,
            ),
            // localapi.go:933-937 `serveResumeIPNBus`.
            (
                Request::ResumeIpnBus {
                    session: "s".into(),
                },
                None,
            ),
            // `tailscale up` drives `start`: localapi.go:966-968 (Go writes a bare "access denied").
            (up(), Some("start access denied")),
            // `tailscale set` and `down` PATCH `prefs`: localapi.go:1018-1020.
            (set(), Some("prefs write access denied")),
            (
                Request::Down { reason: None },
                Some("prefs write access denied"),
            ),
            // `version` and `ip` read `status`: localapi.go:845-848.
            (Request::Version, None),
            (Request::Ip, None),
            // GET `prefs`: localapi.go:1011-1014.
            (Request::GetPrefs, None),
            // The whole `profiles/` tree: localapi.go:1547-1551.
            (Request::ProfileList, Some("profiles access denied")),
            (
                Request::SwitchProfile {
                    target: "work".into(),
                },
                Some("profiles access denied"),
            ),
            (
                Request::CreateProfile { id: "work".into() },
                Some("profiles access denied"),
            ),
            (
                Request::SwitchToEmptyProfile,
                Some("profiles access denied"),
            ),
            (
                Request::DeleteProfile {
                    target: "work".into(),
                },
                Some("profiles access denied"),
            ),
            // localapi.go:683-690 `serveMetrics`.
            (Request::Metrics, Some("metric access denied")),
            // tailnetlock.go:36-39 `serveTKAStatus`; `serveTKALog` (tailnetlock.go:261) has no
            // check of its own.
            (Request::LockStatus, None),
            (Request::LockLog { limit: 50 }, None),
            // tailnetlock.go:83-86, 55-58, 213-216.
            (
                Request::LockInit {
                    secret_hex: String::new(),
                },
                Some("lock init access denied"),
            ),
            (
                Request::LockSign {
                    node_key: String::new(),
                },
                Some("lock sign access denied"),
            ),
            (
                Request::LockDisable {
                    secret_hex: String::new(),
                },
                Some("tailnet-lock modify access denied"),
            ),
            // `dns-config`: localapi.go:1147-1150.
            (Request::DnsStatus, None),
            // `dns-query`: localapi.go:1763-1767.
            (dns_query(), Some("dns-query access denied")),
            // `netcheck` reads `derpmap` (localapi.go:1117, no check); `suggest-exit-node`
            // (localapi.go:1845) and `services` (localapi.go:1937) have no check either.
            (Request::Netcheck, None),
            (Request::SuggestExitNode, None),
            (Request::Services, None),
            // `policy/`: syspolicy_api.go:23-26, reload included.
            (Request::SyspolicyList, None),
            (Request::SyspolicyReload, None),
            // localapi.go:773-776.
            (Request::CheckIpForwarding, None),
            // localapi.go:1060-1063.
            (
                Request::CheckPrefs {
                    exit_node: None,
                    advertise_exit_node: None,
                    advertise_routes: None,
                    ssh: None,
                    auto_update: None,
                    prefs: None,
                },
                Some("checkprefs access denied"),
            ),
            // cert.go:48-51. Go also admits `PermitCert`, which this daemon does not model yet.
            (
                Request::Cert {
                    domain: "node.example.ts.net".into(),
                    min_validity_secs: None,
                },
                Some("cert access denied"),
            ),
            // localapi.go:396-399, `--diagnose` included.
            (
                Request::BugReport {
                    note: None,
                    diagnose: true,
                },
                None,
            ),
            // serve.go:26-29 (GET) and serve.go:45-48 (POST).
            (Request::GetServeConfig, None),
            (
                Request::SetServeConfig {
                    config: Default::default(),
                    if_match: None,
                },
                Some("serve config denied"),
            ),
            // Go's `dial` (localapi.go:1323) has no check; this daemon keeps `nc` a write, see
            // `write_gate`.
            (
                Request::Nc {
                    host: "peer".into(),
                    port: 22,
                },
                Some("dial access denied"),
            ),
            // localapi.go:994-997.
            (
                Request::Logout { reason: None },
                Some("logout access denied"),
            ),
            // localapi.go:557-560.
            (
                Request::Whois {
                    ip: "100.64.0.1".into(),
                    port: None,
                    proto: None,
                },
                None,
            ),
            // localapi.go:353-356.
            (
                Request::IdToken {
                    audience: "https://example.com".into(),
                },
                Some("id-token access denied"),
            ),
            // `servePing` (localapi.go:1276) has no check.
            (
                Request::Ping {
                    ip: "100.64.0.1".into(),
                    timeout_ms: None,
                },
                None,
            ),
            // taildrop/localapi.go:67-70 (`file-put`) and 397-401 (`files/`).
            (file_cp(), Some("file access denied")),
            (
                Request::FileList { wait_sec: None },
                Some("file access denied"),
            ),
            (
                Request::FileList {
                    wait_sec: Some(3600),
                },
                Some("file access denied"),
            ),
            (file_get(), Some("file access denied")),
            (
                Request::FileGetDir {
                    dir: "/tmp/inbox".into(),
                    conflict: Default::default(),
                },
                Some("file access denied"),
            ),
            // taildrop/localapi.go:472-475.
            (Request::FileTargets, None),
            // capture.go:30-33, debug.go:168-171 (`debug` route: rebind, restun, statedir) and
            // debugportmapper.go:34-37.
            (
                Request::DebugCapture {
                    path: "/tmp/x.pcap".into(),
                    seconds: Some(5),
                },
                Some("debug access denied"),
            ),
            (Request::DebugRebind, Some("debug access denied")),
            (Request::DebugReStun, Some("debug access denied")),
            (Request::DebugStateDir, Some("debug access denied")),
            (
                Request::DebugPortmap {
                    duration_ms: 5_000,
                    ty: String::new(),
                    gateway_and_self: None,
                    log_http: false,
                },
                Some("debug access denied"),
            ),
            // `reload-config`: localapi.go:736-739 (Go writes a bare "access denied").
            (Request::ReloadConfig, Some("reload-config access denied")),
            // localapi.go:1914-1917.
            (Request::Shutdown, Some("shutdown access denied")),
            // localapi.go:1098-1102.
            (
                Request::SetDns {
                    name: "_acme-challenge.node.example.ts.net".into(),
                    value: "token".into(),
                },
                Some("access denied"),
            ),
            // localapi.go:1131-1135.
            (Request::CertDomains, None),
            // debug.go:565-572.
            (Request::DebugOptionalFeatures, None),
        ]
    }

    #[test]
    fn every_verb_is_classed_like_go() {
        let mut wrong = Vec::new();
        for (req, go) in go_gates() {
            if requires_write(&req) != go.is_some() {
                wrong.push(format!("{req:?}: Go write = {}", go.is_some()));
            }
            if let Some(body) = go {
                if denied_message(&req) != body {
                    wrong.push(format!(
                        "{req:?}: refusal {:?}, want {body:?}",
                        denied_message(&req)
                    ));
                }
                assert_eq!(authorize(&req, Access::ReadOnly), Err(Denied), "{req:?}");
            } else {
                assert_eq!(authorize(&req, Access::ReadOnly), Ok(()), "{req:?}");
            }
            assert_eq!(authorize(&req, Access::ReadWrite), Ok(()), "{req:?}");
        }
        assert!(
            wrong.is_empty(),
            "differences from Go:\n{}",
            wrong.join("\n")
        );
    }

    #[test]
    fn refusals_name_the_endpoint_not_up_down() {
        // Every refusal used to read "writing (up/down) requires ...", whatever the verb.
        for (req, go) in go_gates() {
            if go.is_some() {
                let msg = denied_message(&req);
                assert!(msg.ends_with("denied"), "{req:?}: {msg}");
                assert!(!msg.contains("up/down"), "{req:?}: {msg}");
            }
        }
        assert_eq!(denied_message(&Request::status()), "access denied");
    }
}
