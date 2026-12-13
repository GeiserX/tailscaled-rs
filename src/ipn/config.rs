//! Engine [`tailscale::Config`] construction from persisted [`Prefs`].
//!
//! This is the single seam where the daemon's reconfigurable *intent* ([`Prefs`] + the on-disk key
//! file) becomes the engine's *immutable* construction config. Split out of [`super`] as a free
//! function ([`build_config`]) that reads only `prefs` + `key_path` (no `Backend` `self`), so it is
//! straightforward to read and test in isolation; [`Backend::build_config`](super::Backend) is a
//! thin shim over it so the internal callers (`begin_up` / `begin_set` / `drive_set` preflight) are
//! unchanged.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use crate::prefs::Prefs;

/// Refuse automatic exit-node selection on the TUN data path.
///
/// Go keeps traffic in the tunnel while an exit node is configured but not resolved: its router
/// config adds `0.0.0.0/0` and `::/0` whenever `ExitNodeID` or `ExitNodeIP` is set, matched or not
/// (`ipn/ipnlocal/local.go:6953-6975`), and auto mode parks on the unmatched
/// `UnresolvedExitNodeID` until a pick lands (`ipn/prefs.go:1194-1201`). This engine installs the
/// host default route only for a *resolved* exit peer that advertises it (engine
/// `ts_runtime/src/tun_actor.rs` `host_routes_from_node`), so on TUN an unresolved selector leaves
/// the OS default route on the local network. Auto mode is unresolved at every start until the
/// first netcheck report, and again whenever no candidate is left, so on TUN it would leak exactly
/// when Go blocks. Netstack mode is unaffected: no OS route exists to fall back on, and the engine
/// drops exit-bound traffic it cannot route. Engine ask #48 removes this refusal.
pub(super) fn refuse_auto_exit_node_on_tun(prefs: &Prefs) -> Result<()> {
    if prefs.tun_enabled
        && prefs
            .auto_exit_node
            .as_deref()
            .is_some_and(|e| !e.is_empty())
    {
        return Err(anyhow!(
            "--exit-node=auto:any is not supported with --tun yet: until an exit node is selected, \
             this build cannot keep OS traffic from leaving through the local network. Pick an \
             exit node by IP or name, or use userspace networking"
        ));
    }
    Ok(())
}

/// Translate [`Prefs`] + the on-disk key file into a [`tailscale::Config`] for the engine. This is
/// the single seam where the daemon's reconfigurable intent becomes the engine's immutable
/// construction config (Phase-3 platform config will grow here), so `up` stays a thin orchestrator
/// over it.
///
/// Control-server precedence (highest wins): `prefs.control_url` > `TS_CONTROL_URL` > engine
/// default (real Tailscale). The base is built from [`tailscale::Config::default_from_env`] so
/// the env var is honored, then the node key is loaded in (mirroring
/// `Config::default_with_key_file`, which is just `{ key_state: load_key_file(..), ..default() }`
/// over the *non*-env default), then prefs override hostname/ephemeral/accept_routes, and finally
/// `prefs.control_url` overrides the control server last so an explicit pref always wins over the
/// environment.
pub(super) async fn build_config(
    prefs: &Prefs,
    key_path: &Path,
    listen_port: Option<u16>,
) -> Result<tailscale::Config> {
    // Final authority for the TUN + auto exit node refusal: `up` and `set` refuse it before
    // persisting, but `tailnetd --tun` can meet an `auto_exit_node` already on disk.
    refuse_auto_exit_node_on_tun(prefs)?;
    // Start from the env-aware default so `TS_CONTROL_URL` (and the other `TS_*` vars) are
    // honored, then fold in the persisted node key — `default_with_key_file` does the same
    // `load_key_file` but over the plain (non-env) default, which would silently ignore the env.
    let mut config = tailscale::Config::default_from_env();
    config.key_state = tailscale::config::load_key_file(key_path, Default::default())
        .await
        .map_err(|e| anyhow!("load key file {}: {e:?}", key_path.display()))?;
    config.requested_hostname = prefs.hostname.clone();
    // Ephemeral defaults to `false` (persistent), matching Go `tailscaled` — a persistent node keeps
    // its registration across reboots and resumes from its key alone. The operator opts INTO an
    // ephemeral node with `tnet up --ephemeral` (short-lived CI/containers); control then GCs it
    // shortly after disconnect, so an ephemeral node will NOT rejoin after a reboot without a fresh
    // auth key — `tailnetd`'s auto-start logging surfaces that honestly. Either way it is a
    // registration-time *intent* carried verbatim from prefs, never flipped silently by the daemon.
    config.ephemeral = prefs.ephemeral;
    config.accept_routes = prefs.accept_routes;
    // Accept-MagicDNS (Go `CorpDNS` / `--accept-dns`, default-on): gate the engine's MagicDNS
    // responder on the control-pushed DNS config. `false` ignores the pushed config.
    config.accept_dns = prefs.accept_dns;
    // Shields-up (Go `ShieldsUp`): block inbound peer connections terminating on this node. The
    // engine wraps the live packet filter in its `ShieldsUpFilter` when this is set.
    config.block_incoming = prefs.shields_up;
    // Exit node: when `auto_exit_node` is set (Go `Prefs.AutoExitNode`, `ipn/prefs.go:101-118`),
    // seed the engine with the unresolved sentinel `StableId("auto:any")`, which matches no peer
    // (`ipn/prefs.go:1194-1201`), until `suggested_exit_node_loop` resolves the best permitted exit
    // node from the live netmap. On the netstack the engine drops exit-bound traffic meanwhile;
    // TUN is refused above because the host default route would not follow. Otherwise parse the concrete selector
    // string (`FromStr` is infallible: bare IP → `Ip`, else `Name`). `None` leaves
    // `config.exit_node` at its default (no exit node = direct egress).
    let has_exit_node = if prefs
        .auto_exit_node
        .as_deref()
        .is_some_and(|e| !e.is_empty())
    {
        config.exit_node = Some(tailscale::ExitNodeSelector::StableId(
            tailscale::StableNodeId(crate::prefs::UNRESOLVED_EXIT_NODE_ID.to_string()),
        ));
        true
    } else if let Some(s) = &prefs.exit_node {
        let sel: tailscale::ExitNodeSelector = s.parse().unwrap();
        config.exit_node = Some(sel);
        true
    } else {
        false
    };
    if has_exit_node {
        // LEAK-SAFETY POSTURE (tsd-iqq.3). An exit node is leak-free ONLY when the OS-wide
        // traffic + DNS actually traverse it. The two modes differ, and this is the one place
        // both are visible, so surface the posture here rather than let an operator assume:
        //
        // - TUN mode (`tun_enabled`): the engine captures OS-wide traffic AND takes over the OS
        //   resolver (points it at the in-datapath MagicDNS responder on `100.100.100.100` and
        //   delegates recursive resolution to the *exit node's* peerAPI DoH over the overlay —
        //   never a host socket, v4-only). So OS-wide exit is leak-safe: no real-origin-IP DNS
        //   leak. Nothing for the daemon to add — the engine's `ts_host_net` does it (and only
        //   in TUN mode; see `ts_runtime::tun_actor`).
        // - Netstack mode (default, no TUN): the OS default route and resolver are UNTOUCHED, so
        //   exit-node selection only affects traffic that apps send *through the daemon* (via
        //   LocalAPI/loopback). It is NOT OS-wide and has no OS-level DNS-leak surface — but an
        //   operator expecting "all my machine's traffic now exits residential" will NOT get
        //   that without TUN. Warn so the expectation gap is visible, not silent.
        if !prefs.tun_enabled {
            tracing::warn!(
                "config: exit node configured in netstack mode (TUN off): only traffic routed THROUGH \
                 this daemon uses the exit — the OS default route and resolver are untouched, \
                 so this is NOT machine-wide egress. Enable TUN (`--tun`, root) for OS-wide, \
                 DNS-leak-free exit."
            );
        }
    }
    config.advertise_exit_node = prefs.advertise_exit_node;
    // Advertised subnet routes: prefs store raw CIDR strings; parse each into `ipnet::IpNet`.
    // A malformed CIDR FAILS LOUDLY (mirroring the `control_url` parse above) rather than being
    // silently dropped — naming the bad value — because an operator who asked to advertise a
    // route and instead got it silently discarded would have a confusing, hard-to-notice gap.
    // (The engine itself is v4-only: it drops any IPv6 prefix internally after this point, so a
    // v6 CIDR is *accepted and parsed* here, then dropped by the engine with no error — we do
    // NOT pre-filter v6, matching the engine's "accept-then-drop" contract.)
    let advertise_routes = prefs
        .advertise_routes
        .iter()
        .map(|s| {
            s.parse::<ipnet::IpNet>()
                .with_context(|| format!("invalid advertise route {s:?}"))
        })
        .collect::<Result<Vec<ipnet::IpNet>>>()?;
    config.advertise_routes = advertise_routes;
    // ACL tags requested at registration (Go `--advertise-tags`). Stored as raw `tag:<name>` strings
    // in prefs (validated at the `up`/`set` boundary), mapped verbatim to the engine's
    // `requested_tags`. Empty = a user-owned node.
    config.requested_tags = prefs.advertise_tags.clone();
    // The Go `up`/`set` pref flags that map 1:1 onto engine `Config` fields. Two groups, and the
    // difference decides how `set` reconciles a RUNNING node (see `SetOptions::needs_rebuild`):
    //
    // (a) ADVERTISED — these cross the control wire. The engine folds `advertise_app_connector` into
    //     `Hostinfo.AppConnector` and `auto_update_apply == Some(true)` into `Hostinfo.AllowsUpdate`,
    //     at registration AND on every map request. They are construction-time `Config` fields with
    //     no runtime setter, so changing one on a live node requires rebuilding the device.
    // (b) CARRIED — the engine stores them (threading each to `ts_control::Config`) but never acts on
    //     them and never sends them; its own field docs say so. The daemon is the layer that would
    //     act on them, and today it doesn't either (see each `Prefs` field's doc for exactly what is
    //     and isn't implemented). They are set here anyway so the engine's pref state is the faithful
    //     mirror of Go's and a future consumer — in either layer — reads the operator's real intent
    //     instead of a default.
    config.advertise_app_connector = prefs.advertise_app_connector;
    config.auto_update_apply = prefs.auto_update_apply;
    config.auto_update_check = prefs.auto_update_check;
    config.operator_user = prefs.operator_user.clone();
    config.node_nickname = prefs.node_nickname.clone();
    config.posture_checking = prefs.posture_checking;
    config.run_web_client = prefs.run_web_client;
    config.exit_node_allow_lan_access = prefs.exit_node_allow_lan_access;
    // Apply a custom control server when prefs carry one; this wins over `TS_CONTROL_URL` and
    // the engine default. A malformed URL fails loudly rather than silently falling back —
    // pointing at the wrong control plane must never be silent. Only `http`/`https` are accepted
    // (defense-in-depth: the value is operator-trusted, but rejecting a stray scheme is cheap).
    if let Some(s) = &prefs.control_url {
        let url = url::Url::parse(s).with_context(|| format!("invalid control_url {s:?}"))?;
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(anyhow!(
                    "invalid control_url {s:?}: scheme {other:?} is not http or https"
                ));
            }
        }
        // Allow the unauthenticated `/key` bootstrap to use plain http when (and only when) the
        // control URL is itself `http://`. The engine defaults `allow_http_key_fetch` to `false`,
        // which force-upgrades the `GET /key` fetch to `https` even for an `http://` control server —
        // so a plain-http control plane (a self-hosted Headscale on `http://host:port` with no TLS,
        // common on a LAN / NodePort) fails registration with a TLS error against the plaintext
        // listener. Go's client honors the control URL's scheme for the key fetch, so this matches
        // upstream. It is scoped to an operator-configured `http://` URL (an explicit, deliberate
        // choice) and has NO effect on the normal `https://` path; an `https://` control URL leaves
        // the fail-closed default in place. (Setting it for `https` would be a harmless no-op, but we
        // gate on the scheme so the relaxation is visible and never silently applies to https.)
        config.allow_http_key_fetch = url.scheme() == "http";
        config.control_server_url = url;
    }
    // TUN-mode data path. Default is the engine's userspace netstack (unprivileged); TUN hands
    // packets to a real kernel interface, which needs (a) a daemon built with the `tun` cargo
    // feature [`tailscale/tun`] and (b) the privilege to create the device. We preflight (a) and the
    // part of (b) Go pre-judges, and FAIL LOUDLY — never silently downgrade to netstack, because the
    // operator asked for OS-wide connectivity and a silent fallback would be a confusing,
    // hard-to-notice half-working state.
    if prefs.tun_enabled {
        #[cfg(not(feature = "tun"))]
        {
            return Err(anyhow!(
                "TUN mode requested (tun_enabled) but this daemon was built without the `tun` \
                 feature; rebuild with `cargo build --features tun` (and run as root) to use it"
            ));
        }
        #[cfg(feature = "tun")]
        {
            // Privilege preflight, macOS only — the same judgment `--tun` resolution makes. Off
            // macOS the uid proves nothing (a non-root daemon with `CAP_NET_ADMIN` can create the
            // device), so the engine's device open decides, as Go's `tryEngine` does; a truly
            // unprivileged open still fails loudly there with the engine's `RootUserRequired`.
            crate::tunflag::kernel_tun_privilege(super::captive::goos(), crate::tunflag::euid())
                .map_err(|e| anyhow!("TUN mode requested (tun_enabled) but {e}"))?;
            // Select the kernel-TUN transport. The engine (v0.6.7+) re-exports `TransportMode`
            // and `TunConfig` from the facade, so the daemon can construct the value directly.
            //
            // Interface name: when the operator did not pass `--tun-name`, we must pick a
            // platform-appropriate default rather than let the engine apply its own. The engine
            // defaults a `None` name to `"tailscale0"` (Linux-style), but on macOS the kernel
            // requires utun interfaces to be named `utun*` — `tailscale0` is rejected by `tun-rs`
            // with "device name must start with utun", and the device (hence the whole overlay
            // data path) fails to come up. So on macOS we default to bare `"utun"`, which the
            // kernel treats as "assign the next free utunN". On Linux we leave `None` so the
            // engine's `tailscale0` default stands. (The real fix belongs in the engine's
            // platform-aware default; tracked as an engine ask — until then this keeps TUN
            // working cross-platform.)
            let tun_name = prefs
                .tun_name
                .clone()
                .or_else(super::state::default_tun_name);
            config.transport_mode = tailscale::TransportMode::Tun(tailscale::TunConfig {
                name: tun_name,
                mtu: prefs.tun_mtu,
            });
        }
    }
    // Tailscale SSH server preflight. Unlike TUN, SSH is NOT an engine `Config` knob — the server
    // is a daemon-spawned task (see `spawn_ssh_task`), so `ssh_enabled` sets NO field on
    // `config`. It only gates the spawn, plus these three fail-loud preflights mirroring TUN's, so
    // an impossible `--ssh` fails the bring-up here rather than silently doing nothing:
    // (a) the host or its operator has ruled the server out — Go's `featureknob.CanRunTailscaleSSH`,
    //     chiefly `TS_DISABLE_SSH_SERVER`, the administrative off-switch an image build or a
    //     configuration-managed host uses to hold the SSH server down regardless of the prefs;
    // (b) built without the `ssh` cargo feature → there is no server to spawn; and
    // (c) running as non-root → the engine's `listen_ssh` must drop privileges to the
    //     policy-mapped local user, which requires root, so the session would fail closed.
    // All three fail loudly here (never a silent no-SSH node when SSH was explicitly requested).
    //
    // (a) is checked FIRST, matching Go, where `checkSSHPrefsLocked` calls `CanRunTailscaleSSH()`
    // before anything else: on a host that is administratively barred from running SSH at all, that
    // is the sentence the operator needs, not an invitation to rebuild with another cargo feature.
    // The `up`/`set` paths run the same gate BEFORE persisting, so this is the merged-pref backstop —
    // it catches an `ssh_enabled` that was persisted before the knob was set on the host, including
    // one that arrived through the config file (`RunSSHServer`) or the daemon's auto-start.
    if prefs.ssh_enabled {
        crate::featureknob::can_run_tailscale_ssh()?;
        #[cfg(not(feature = "ssh"))]
        {
            return Err(anyhow!(
                "SSH requested (ssh_enabled) but this daemon was built without the `ssh` \
                 feature; rebuild with `cargo build --features ssh` (and run as root) to use it"
            ));
        }
        #[cfg(feature = "ssh")]
        {
            // Privilege preflight: the engine's `listen_ssh` drops privileges to the
            // policy-mapped local user and so requires root; surface that here with actionable
            // context before the handshake starts.
            #[cfg(unix)]
            // SAFETY: geteuid() is infallible (no args, no preconditions).
            if unsafe { libc::geteuid() } != 0 {
                return Err(anyhow!(
                    "Tailscale SSH server requires root to drop privileges to the policy-mapped \
                     local user, but the daemon is not running as root. Run tailnetd as root \
                     (the packaged systemd/launchd units do) to use --ssh"
                ));
            }
        }
    }
    // Taildrop receive directory. `Some(dir)` enables RECEIVING (the engine builds its receive
    // store under this path and accepts inbound `PUT /v0/put/<name>` transfers from peers);
    // `None` leaves `config.taildrop_dir` at its default of `None`, where the engine is
    // **fail-closed** — `taildrop_waiting_files` returns an empty list and inbound transfers are
    // refused. Sending (`file_cp`) does NOT depend on this; only receiving does. The raw pref
    // string maps straight to the engine's `Option<PathBuf>` (no parse can fail).
    config.taildrop_dir = prefs.taildrop_dir.as_ref().map(PathBuf::from);
    // WireGuard/disco UDP listen port (Go `tailscaled --port` / `PORT`). A daemon-startup setting, not
    // a pref — it is fixed for the process lifetime, so it is threaded in here rather than stored in
    // `Prefs`. `None` (the default + Go's `0`) lets the OS pick an ephemeral port; `Some(p)` pins the
    // magicsock bind to `p` so the node's UDP endpoint is stable across restarts (what a fixed-pinhole
    // firewall needs). The engine falls back to an ephemeral port if `p` is already taken at startup
    // (a collision must not fail bring-up), so this is a *preference*, not a hard requirement.
    config.wireguard_listen_port = listen_port;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefs::Prefs;

    /// A `build_config` over a throwaway key path with the given control_url override. The key file
    /// is created on first read, so each call gets a unique temp path to stay parallel-safe.
    async fn config_for_control_url(control_url: Option<&str>) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-cfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let prefs = Prefs {
            control_url: control_url.map(String::from),
            ..Default::default()
        };
        let cfg = build_config(&prefs, &key_path, None)
            .await
            .expect("build_config should succeed for a valid control_url");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    /// Run `build_config` with the given `listen_port` over a throwaway key path (the port path does
    /// not touch control, so default prefs suffice). Returns the built engine config.
    async fn config_for_listen_port(listen_port: Option<u16>) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-portcfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let cfg = build_config(&Prefs::default(), &key_path, listen_port)
            .await
            .expect("build_config should succeed");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    /// `build_config` over the given prefs with a throwaway key path. Parallel-safe (unique path per
    /// call, like the helpers above).
    async fn config_for_prefs(prefs: &Prefs) -> tailscale::Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-prefcfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let cfg = build_config(prefs, &key_path, None)
            .await
            .expect("build_config should succeed");
        let _ = std::fs::remove_file(&key_path);
        cfg
    }

    #[tokio::test]
    async fn advertise_connector_reaches_the_engine_config() {
        // Go `tailscale up/set --advertise-connector` → `ipn.Prefs.AppConnector.Advertise`. WIRE
        // pref: the engine folds it into `Hostinfo.AppConnector` at register + every map request.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.advertise_app_connector, "default is not advertising");
        let on = config_for_prefs(&Prefs {
            advertise_app_connector: true,
            ..Prefs::default()
        })
        .await;
        assert!(
            on.advertise_app_connector,
            "the app-connector pref must reach Config.advertise_app_connector"
        );
    }

    #[tokio::test]
    async fn auto_update_apply_reaches_the_engine_config_as_a_tristate() {
        // Go `tailscale set --auto-update` → `ipn.Prefs.AutoUpdate.Apply` (an `opt.Bool`). WIRE pref:
        // `Some(true)` sets `Hostinfo.AllowsUpdate`. All THREE states must survive the seam — an
        // explicit `Some(false)` must not collapse into the unstated `None`.
        let unset = config_for_prefs(&Prefs::default()).await;
        assert_eq!(unset.auto_update_apply, None, "default is unstated");
        let on = config_for_prefs(&Prefs {
            auto_update_apply: Some(true),
            ..Prefs::default()
        })
        .await;
        assert_eq!(on.auto_update_apply, Some(true));
        let off = config_for_prefs(&Prefs {
            auto_update_apply: Some(false),
            ..Prefs::default()
        })
        .await;
        assert_eq!(
            off.auto_update_apply,
            Some(false),
            "an explicit --no-auto-update must stay distinct from never-stated"
        );
    }

    #[tokio::test]
    async fn update_check_reaches_the_engine_config_and_defaults_on() {
        // Go `tailscale set --update-check` → `ipn.Prefs.AutoUpdate.Check`, default TRUE
        // (`ipn.NewPrefs`). Carried pref: stored, never advertised.
        let dflt = config_for_prefs(&Prefs::default()).await;
        assert!(
            dflt.auto_update_check,
            "the Go default (Check: true) must reach the engine Config"
        );
        let off = config_for_prefs(&Prefs {
            auto_update_check: false,
            ..Prefs::default()
        })
        .await;
        assert!(!off.auto_update_check);
    }

    #[tokio::test]
    async fn operator_reaches_the_engine_config() {
        // Go `tailscale up/set --operator` → `ipn.Prefs.OperatorUser`. Carried pref.
        let none = config_for_prefs(&Prefs::default()).await;
        assert_eq!(none.operator_user, None);
        let set = config_for_prefs(&Prefs {
            operator_user: Some("alice".into()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(set.operator_user.as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn nickname_reaches_the_engine_config() {
        // Go `tailscale set --nickname` → `ipn.Prefs.ProfileName`. Carried pref.
        let none = config_for_prefs(&Prefs::default()).await;
        assert_eq!(none.node_nickname, None);
        let set = config_for_prefs(&Prefs {
            node_nickname: Some("laptop".into()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(set.node_nickname.as_deref(), Some("laptop"));
    }

    #[tokio::test]
    async fn report_posture_reaches_the_engine_config() {
        // Go `tailscale up/set --report-posture` → `ipn.Prefs.PostureChecking`. Carried pref: there
        // is deliberately no Hostinfo field, because posture is a c2n PULL this fork does not serve.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.posture_checking);
        let on = config_for_prefs(&Prefs {
            posture_checking: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.posture_checking);
    }

    #[tokio::test]
    async fn webclient_reaches_the_engine_config() {
        // Go `tailscale set --webclient` → `ipn.Prefs.RunWebClient`. Carried pref: no web server is
        // started by either layer.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.run_web_client);
        let on = config_for_prefs(&Prefs {
            run_web_client: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.run_web_client);
    }

    #[tokio::test]
    async fn exit_node_allow_lan_access_reaches_the_engine_config() {
        // Go `tailscale up/set --exit-node-allow-lan-access` → `ipn.Prefs.ExitNodeAllowLANAccess`.
        // Carried pref: an OS-router route-shaping flag with no host-route layer to shape here.
        let off = config_for_prefs(&Prefs::default()).await;
        assert!(!off.exit_node_allow_lan_access);
        let on = config_for_prefs(&Prefs {
            exit_node_allow_lan_access: true,
            ..Prefs::default()
        })
        .await;
        assert!(on.exit_node_allow_lan_access);
    }

    #[tokio::test]
    async fn auto_exit_node_seeds_unresolved_blackhole_selector_until_resolved() {
        // Go `ipn/prefs.go:106-108,1194-1201`: when `AutoExitNode` is set, the engine must start
        // fail-closed (`UnresolvedExitNodeID = "auto:any"`) so traffic cannot leak to the local
        // network before the suggestion loop picks an actual exit node.
        let cfg = config_for_prefs(&Prefs {
            auto_exit_node: Some(crate::prefs::ANY_EXIT_NODE.to_string()),
            ..Prefs::default()
        })
        .await;
        assert_eq!(
            cfg.exit_node,
            Some(tailscale::ExitNodeSelector::StableId(
                tailscale::StableNodeId(crate::prefs::UNRESOLVED_EXIT_NODE_ID.to_string())
            ))
        );
    }

    #[tokio::test]
    async fn auto_exit_node_on_tun_is_refused_because_an_unresolved_pick_would_leak() {
        // Go blackholes an unresolved exit node with host default routes
        // (`ipn/ipnlocal/local.go:6953-6975`); this engine routes the host default only to a
        // resolved exit peer, so the daemon must not start TUN + auto mode.
        let prefs = Prefs {
            tun_enabled: true,
            auto_exit_node: Some(crate::prefs::ANY_EXIT_NODE.to_string()),
            ..Prefs::default()
        };
        let err =
            super::refuse_auto_exit_node_on_tun(&prefs).expect_err("TUN + auto must be refused");
        assert!(
            err.to_string().contains("not supported with --tun"),
            "{err:#}"
        );
        let key_path =
            std::env::temp_dir().join(format!("tailnetd-autotun-{}.key", std::process::id()));
        assert!(build_config(&prefs, &key_path, None).await.is_err());
        let _ = std::fs::remove_file(&key_path);

        // A concrete exit node on TUN, and auto mode on the netstack, are both fine.
        assert!(
            super::refuse_auto_exit_node_on_tun(&Prefs {
                tun_enabled: true,
                exit_node: Some("100.64.0.9".into()),
                ..Prefs::default()
            })
            .is_ok()
        );
        assert!(
            super::refuse_auto_exit_node_on_tun(&Prefs {
                auto_exit_node: Some(crate::prefs::ANY_EXIT_NODE.to_string()),
                ..Prefs::default()
            })
            .is_ok()
        );
    }

    #[tokio::test]
    async fn wire_advertised_prefs_reach_the_control_config_register_and_map_requests_read() {
        // The two prefs that genuinely cross the control wire must survive the LAST seam the daemon
        // can observe: `tailscale::Config` → `ts_control::Config`. That struct is exactly what the
        // engine's registration (`ts_control/src/tokio/register.rs`, `app_connector:
        // Some(config.advertise_app_connector)` / `allows_update: config.auto_update_apply ==
        // Some(true)`) and every streaming map request (`ts_control/src/tokio/client.rs`,
        // `.app_connector(...)` / `.allows_update(...)`) read when they build `HostInfo`. The
        // MapRequest builder itself is private to the engine, so this is the furthest the daemon can
        // assert — and it is the point where a dropped daemon→engine mapping would actually show up.
        let advertising = config_for_prefs(&Prefs {
            advertise_app_connector: true,
            auto_update_apply: Some(true),
            ..Prefs::default()
        })
        .await;
        let control: ts_control::Config = (&advertising).into();
        assert!(
            control.advertise_app_connector,
            "--advertise-connector must reach the control config that fills HostInfo.AppConnector"
        );
        assert_eq!(
            control.auto_update_apply,
            Some(true),
            "--auto-update must reach the control config that fills HostInfo.AllowsUpdate"
        );

        // A default node advertises neither (`AppConnector:false`, `AllowsUpdate` omitted), so the
        // daemon must not silently opt a node into either.
        let plain: ts_control::Config = (&config_for_prefs(&Prefs::default()).await).into();
        assert!(!plain.advertise_app_connector);
        assert_eq!(plain.auto_update_apply, None);

        // `--no-auto-update` is an explicit decline, NOT "never stated": the engine gates
        // `AllowsUpdate` on `== Some(true)`, so both are off the wire, but the pref must stay
        // distinguishable end-to-end (Go's `opt.Bool`).
        let declined: ts_control::Config = (&config_for_prefs(&Prefs {
            auto_update_apply: Some(false),
            ..Prefs::default()
        })
        .await)
            .into();
        assert_eq!(declined.auto_update_apply, Some(false));
    }

    #[tokio::test]
    async fn carried_prefs_reach_the_control_config_but_are_never_advertised() {
        // The six CARRIED prefs are threaded on to `ts_control::Config` too (that is where the engine
        // parks them), so a downstream consumer sees the operator's real intent. Nothing in
        // register.rs / client.rs reads them, which is why `tnet set` does not rebuild for them —
        // pin the threading so a future engine that DOES advertise one is a visible change here.
        let control: ts_control::Config = (&config_for_prefs(&Prefs {
            auto_update_check: false,
            operator_user: Some("alice".into()),
            node_nickname: Some("laptop".into()),
            posture_checking: true,
            run_web_client: true,
            exit_node_allow_lan_access: true,
            ..Prefs::default()
        })
        .await)
            .into();
        assert!(!control.auto_update_check);
        assert_eq!(control.operator_user.as_deref(), Some("alice"));
        assert_eq!(control.node_nickname.as_deref(), Some("laptop"));
        assert!(control.posture_checking);
        assert!(control.run_web_client);
        assert!(control.exit_node_allow_lan_access);
    }

    #[tokio::test]
    async fn listen_port_none_is_ephemeral_some_is_pinned() {
        // `--port`/`PORT` threads through to the engine's wireguard_listen_port: None (default) leaves
        // the OS-chosen ephemeral port; Some(p) pins the magicsock bind. Pin both so a refactor that
        // drops the threading (or maps it to the wrong field) is caught.
        let ephemeral = config_for_listen_port(None).await;
        assert_eq!(
            ephemeral.wireguard_listen_port, None,
            "no --port → ephemeral (None), matching Go's port 0"
        );
        let pinned = config_for_listen_port(Some(41641)).await;
        assert_eq!(
            pinned.wireguard_listen_port,
            Some(41641),
            "--port 41641 must pin the engine's WireGuard listen port"
        );
    }

    /// A TUN pref must reach the engine as the kernel-TUN transport whatever the uid, everywhere but
    /// macOS. The bug this guards: `build_config` used to refuse any non-zero euid, so a Linux daemon
    /// running with `CAP_NET_ADMIN` but no root — which `--tun` resolution already accepts — failed at
    /// bring-up for a device it could create. On macOS a non-root process is still refused, as Go
    /// refuses it.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn tun_pref_is_not_refused_on_uid_off_macos() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-tuncfgtest-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let prefs = Prefs {
            tun_enabled: true,
            ..Default::default()
        };
        let result = build_config(&prefs, &key_path, None).await;
        let _ = std::fs::remove_file(&key_path);
        if super::super::captive::goos() == "darwin" && crate::tunflag::euid() != 0 {
            let Err(err) = result else {
                panic!("macOS refuses a kernel TUN device to a non-root process");
            };
            assert!(
                err.to_string().contains("requires root"),
                "should say root is required; got:\n{err}"
            );
        } else {
            let cfg = result.expect("the uid must not refuse a TUN pref off macOS");
            assert!(
                matches!(cfg.transport_mode, tailscale::TransportMode::Tun(_)),
                "a TUN pref must select the kernel-TUN transport"
            );
        }
    }

    #[tokio::test]
    async fn http_control_url_enables_plaintext_key_fetch() {
        // The bug this guards: a plaintext `http://` control server (self-hosted Headscale, no TLS)
        // could never register because the engine force-upgraded the unauthenticated `/key` bootstrap
        // to https. An `http://` control_url must set `allow_http_key_fetch` so the key fetch honors
        // the scheme (matching Go).
        let cfg = config_for_control_url(Some("http://localhost:8080")).await;
        assert!(
            cfg.allow_http_key_fetch,
            "an http:// control_url must allow the plain-http /key bootstrap"
        );
        assert_eq!(cfg.control_server_url.scheme(), "http");
    }

    #[tokio::test]
    async fn https_control_url_keeps_failclosed_key_fetch() {
        // An `https://` control URL must leave the fail-closed default in place (no relaxation): the
        // key fetch stays over TLS, as it should for a real control plane.
        let cfg = config_for_control_url(Some("https://hs.example.com")).await;
        assert!(
            !cfg.allow_http_key_fetch,
            "an https:// control_url must NOT relax the /key bootstrap"
        );
        assert_eq!(cfg.control_server_url.scheme(), "https");
    }
}
