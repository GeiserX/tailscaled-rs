//! Engine [`tailscale::Config`] construction from persisted [`Prefs`].
//!
//! This is the single seam where the daemon's reconfigurable *intent* ([`Prefs`] + the on-disk key
//! file) becomes the engine's *immutable* construction config. Split out of [`super`] as a free
//! function ([`build_config`]) that reads only `prefs` + `key_path` (no `Backend` `self`), so it is
//! straightforward to read and test in isolation; [`Backend::build_config`](super::Backend) is a
//! thin shim over it so the internal callers (`begin_up` / `begin_set` / `drive_set` preflight) are
//! unchanged.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use crate::prefs::Prefs;

/// Lower bound of the PeerAPI TCP port range (`32768..=65535`), matching Go's `(32 << 10) | ...`
/// in `ipn/ipnlocal/peerapi.go:143`.
const PEERAPI_PORT_MIN: u16 = 32 << 10;

/// Number of deterministic CRC32-IEEE hash attempts before falling back to an ephemeral port
/// (`ipn/ipnlocal/peerapi.go:139`).
const PEERAPI_HASH_TRIES: u8 = 5;

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial), matching Go's
/// `hash/crc32.ChecksumIEEE` used in `ipn/ipnlocal/peerapi.go:143`.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Extract a trailing `:port` from a `HostPort` key (`host:port`) as used in `ServeConfig.web`
/// and `ServeConfig.allow_funnel`.
fn parse_host_port(host_port: &str) -> Option<u16> {
    host_port
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
}

/// Collect every overlay TCP port owned by a [`ServeConfig`](super::serve::ServeConfig) (TCP
/// forwards, Web/HTTPS handlers, Funnel entries, and live foreground serves).
fn collect_serve_ports(cfg: &super::serve::ServeConfig, out: &mut BTreeSet<u16>) {
    for key in cfg.tcp.keys() {
        if let Ok(port) = key.parse::<u16>() {
            out.insert(port);
        }
    }
    for key in cfg.web.keys() {
        if let Some(port) = parse_host_port(key) {
            out.insert(port);
        }
    }
    for (key, &enabled) in &cfg.allow_funnel {
        if enabled && let Some(port) = parse_host_port(key) {
            out.insert(port);
        }
    }
    for fg in cfg.foreground.values() {
        collect_serve_ports(fg, out);
    }
}

/// Overlay TCP ports the daemon itself listens on (serve, funnel, and SSH) that the PeerAPI
/// listener must not collide with.
fn excluded_overlay_ports(prefs: &Prefs, serve: &super::serve::ServeConfig) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    collect_serve_ports(serve, &mut ports);
    if prefs.ssh_enabled {
        ports.insert(22);
    }
    ports
}

/// Pick a PeerAPI TCP port in `32768..=65535` following Go's `ipn/ipnlocal/peerapi.go:131-150`:
/// 5 deterministic tries via `(32 << 10) | uint16(crc32.ChecksumIEEE(hash_data))` incrementing
/// `hash_data[0]` on each try, followed by a random ephemeral fallback in `32768..=65535`.
fn pick_peerapi_port(seed: [u8; 3], excluded: &BTreeSet<u16>) -> Result<u16> {
    for try_idx in 0..PEERAPI_HASH_TRIES {
        let mut hash_data = seed;
        hash_data[0] = hash_data[0].wrapping_add(try_idx);
        let try_port = PEERAPI_PORT_MIN | (crc32_ieee(&hash_data) as u16);
        if !excluded.contains(&try_port) {
            return Ok(try_port);
        }
    }

    // Ephemeral fallback (Go `peerapi.go:149-150`): draw random ports in 32768..=65535, then
    // fall back to a linear scan from a random offset so a dense exclusion set cannot hang.
    let mut start_offset = 0u16;
    for _ in 0..64 {
        let mut buf = [0u8; 2];
        getrandom::fill(&mut buf)
            .map_err(|e| anyhow!("failed to draw random bytes for PeerAPI port: {e}"))?;
        let raw = u16::from_be_bytes(buf);
        start_offset = raw & 0x7FFF;
        let candidate = PEERAPI_PORT_MIN | raw;
        if !excluded.contains(&candidate) {
            return Ok(candidate);
        }
    }

    let range_len = u32::from(u16::MAX - PEERAPI_PORT_MIN) + 1;
    for step in 0..range_len {
        let offset = ((u32::from(start_offset) + step) % range_len) as u16;
        let candidate = PEERAPI_PORT_MIN + offset;
        if !excluded.contains(&candidate) {
            return Ok(candidate);
        }
    }

    Err(anyhow!(
        "no free PeerAPI port available in {PEERAPI_PORT_MIN}..={}",
        u16::MAX
    ))
}

/// Resolve the profile's PeerAPI port for netstack mode: reuse `prefs.peerapi_port` when it is
/// already in `32768..=65535` and does not collide with serve/funnel/SSH ports, otherwise pick a
/// fresh port with [`pick_peerapi_port`] seeded from the last 3 bytes of the profile's node public
/// key and store it back into `prefs.peerapi_port`.
///
/// Intentional difference from Go (`ipn/ipnlocal/peerapi.go:139-143`, `local.go:6026-6046,6827-6888`):
/// Go hashes the last 3 bytes of the assigned tailnet IP after registration and populates
/// `Hostinfo.Services` from bound listeners. The Rust engine puts `peerapi_port` into the initial
/// `Hostinfo` before registration and fails startup if the port is taken, so we hash the profile's
/// node public key instead, persist the chosen port per profile, and avoid the daemon's own
/// serve/funnel/SSH ports.
fn resolve_peerapi_port(
    prefs: &mut Prefs,
    node_pub_key: [u8; 32],
    serve: &super::serve::ServeConfig,
) -> Result<u16> {
    let excluded = excluded_overlay_ports(prefs, serve);
    if let Some(port) = prefs.peerapi_port
        && port >= PEERAPI_PORT_MIN
        && !excluded.contains(&port)
    {
        return Ok(port);
    }
    let seed = [node_pub_key[29], node_pub_key[30], node_pub_key[31]];
    let port = pick_peerapi_port(seed, &excluded)?;
    prefs.peerapi_port = Some(port);
    Ok(port)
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
    prefs: &mut Prefs,
    key_path: &Path,
    listen_port: Option<u16>,
    serve_config: &super::serve::ServeConfig,
) -> Result<tailscale::Config> {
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
    // Exit node: prefs store the raw selector string; parse it into the engine's
    // `ExitNodeSelector`. `FromStr` is infallible (a bare IP → `Ip`, anything else → `Name`),
    // so the parse cannot fail — `Err` is `core::convert::Infallible` and `unwrap` here is
    // unreachable, not a fallible-result-swallow. `None` leaves `config.exit_node` at its
    // default (no exit node = direct egress).
    if let Some(s) = &prefs.exit_node {
        let sel: tailscale::ExitNodeSelector = s.parse().unwrap();
        config.exit_node = Some(sel);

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
    // PeerAPI server (Go `ipn/ipnlocal/local.go:6026-6046,6827-6888`, `:8359-8372,8400-8416`,
    // `ipn/ipnlocal/peerapi.go:93-155`). Without PeerAPI, a Go client that selects this node as its
    // exit node sends DNS to a nonexistent PeerAPI DoH URL (`/dns-query`) and peers cannot send
    // Taildrop files (`PUT /v0/put`). Enable PeerAPI in netstack mode only (do not tie it to
    // `taildrop_dir`): the engine's PeerAPI server runs on the userspace netstack (`MagicDnsActor`)
    // and rejects `peerapi_port` in TUN mode so no unbound port is advertised. Keep any previously
    // persisted `prefs.peerapi_port` intact when TUN is active so switching back to netstack reuses
    // it.
    if !prefs.tun_enabled {
        let port = resolve_peerapi_port(
            prefs,
            config.key_state.node_key.public_key().to_bytes(),
            serve_config,
        )?;
        config.peerapi_port = Some(port);
    }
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
        let mut prefs = Prefs {
            control_url: control_url.map(String::from),
            ..Default::default()
        };
        let cfg = build_config(
            &mut prefs,
            &key_path,
            None,
            &super::super::serve::ServeConfig::default(),
        )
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
        let mut prefs = Prefs::default();
        let cfg = build_config(
            &mut prefs,
            &key_path,
            listen_port,
            &super::super::serve::ServeConfig::default(),
        )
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
        let mut prefs = prefs.clone();
        let cfg = build_config(
            &mut prefs,
            &key_path,
            None,
            &super::super::serve::ServeConfig::default(),
        )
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
        let mut prefs = Prefs {
            tun_enabled: true,
            ..Default::default()
        };
        let result = build_config(
            &mut prefs,
            &key_path,
            None,
            &super::super::serve::ServeConfig::default(),
        )
        .await;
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
            assert_eq!(
                cfg.peerapi_port, None,
                "TUN mode must not advertise or enable PeerAPI"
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

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        // Go `hash/crc32.ChecksumIEEE([]byte("123456789")) == 0xcbf43926`.
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn pick_peerapi_port_follows_go_five_tries_and_ephemeral_fallback() {
        // Go `ipn/ipnlocal/peerapi.go:139-150`: 5 hash tries incrementing byte 0, then ephemeral
        // fallback, all within 32768..=65535.
        let seed = [0x64u8, 0x40, 0x01];
        let tries: Vec<u16> = (0..PEERAPI_HASH_TRIES)
            .map(|i| {
                let mut data = seed;
                data[0] = data[0].wrapping_add(i);
                PEERAPI_PORT_MIN | (crc32_ieee(&data) as u16)
            })
            .collect();

        let empty = BTreeSet::new();
        let first = pick_peerapi_port(seed, &empty).unwrap();
        assert_eq!(first, tries[0]);
        assert!(first >= PEERAPI_PORT_MIN);

        // Exclude try 0 -> must select try 1.
        let excl_first: BTreeSet<u16> = [tries[0]].into_iter().collect();
        let second = pick_peerapi_port(seed, &excl_first).unwrap();
        assert_eq!(second, tries[1]);

        // Exclude all 5 deterministic tries -> must fall back to an ephemeral port in range.
        let excl_all_five: BTreeSet<u16> = tries.iter().copied().collect();
        let fallback = pick_peerapi_port(seed, &excl_all_five).unwrap();
        assert!(fallback >= PEERAPI_PORT_MIN);
        assert!(!excl_all_five.contains(&fallback));
    }

    #[test]
    fn excluded_overlay_ports_collects_serve_funnel_foreground_and_ssh() {
        use super::super::serve::{ServeConfig, TcpPortHandler, WebServerConfig};

        let mut fg = ServeConfig::default();
        fg.tcp
            .insert("40100".to_string(), TcpPortHandler::default());
        fg.web
            .insert("node.ts.net:40101".to_string(), WebServerConfig::default());

        let mut serve = ServeConfig::default();
        serve
            .tcp
            .insert("40001".to_string(), TcpPortHandler::default());
        serve
            .web
            .insert("node.ts.net:40002".to_string(), WebServerConfig::default());
        serve
            .allow_funnel
            .insert("node.ts.net:40003".to_string(), true);
        serve
            .allow_funnel
            .insert("node.ts.net:40004".to_string(), false);
        serve.foreground.insert("session-1".to_string(), fg);

        let prefs = Prefs {
            ssh_enabled: true,
            ..Default::default()
        };
        let excluded = excluded_overlay_ports(&prefs, &serve);
        for expected in [22, 40001, 40002, 40003, 40100, 40101] {
            assert!(
                excluded.contains(&expected),
                "expected port {expected} in excluded set {excluded:?}"
            );
        }
        assert!(
            !excluded.contains(&40004),
            "disabled allow_funnel entry must not exclude its port"
        );
    }

    #[tokio::test]
    async fn build_config_netstack_sets_stable_peerapi_port_and_advertises_services() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-peerapi-netstack-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let serve = super::super::serve::ServeConfig::default();
        let mut prefs = Prefs::default();

        // First call picks a nonzero port in 32768..=65535 even without taildrop_dir.
        let cfg1 = build_config(&mut prefs, &key_path, None, &serve)
            .await
            .expect("first build_config");
        let port = cfg1
            .peerapi_port
            .expect("netstack mode must enable PeerAPI");
        assert!(port >= PEERAPI_PORT_MIN, "port {port} must be >= 32768");
        assert_eq!(
            prefs.peerapi_port,
            Some(port),
            "chosen port must be recorded on Prefs for persistence"
        );

        // Second call on the same profile reuses the exact same port; taildrop_dir still maps.
        prefs.taildrop_dir = Some("/tmp/taildrop-inbox".to_string());
        let cfg2 = build_config(&mut prefs, &key_path, None, &serve)
            .await
            .expect("second build_config");
        assert_eq!(
            cfg2.peerapi_port,
            Some(port),
            "PeerAPI port must be stable across calls on the same profile"
        );
        assert_eq!(
            cfg2.taildrop_dir,
            Some(PathBuf::from("/tmp/taildrop-inbox")),
            "taildrop_dir must still map through in netstack mode"
        );

        // Engine-pin check: ts_control::Config::advertised_services() must carry peerapi4:<port>
        // and peerapi-dns-proxy:1 for the built config.
        let control_cfg = ts_control::Config {
            peerapi_port: cfg1.peerapi_port,
            ..Default::default()
        };
        let services = serde_json::to_value(control_cfg.advertised_services())
            .expect("serialize advertised_services");
        let arr = services.as_array().expect("services array");
        assert!(
            arr.iter()
                .any(|s| s["Proto"] == "peerapi4" && s["Port"] == port),
            "advertised_services must include peerapi4:{port}, got {services}"
        );
        assert!(
            arr.iter()
                .any(|s| s["Proto"] == "peerapi-dns-proxy" && s["Port"] == 1),
            "advertised_services must include peerapi-dns-proxy:1, got {services}"
        );

        // If a serve listener later claims the persisted port, build_config moves PeerAPI off it.
        let mut conflicting_serve = super::super::serve::ServeConfig::default();
        conflicting_serve.tcp.insert(
            port.to_string(),
            super::super::serve::TcpPortHandler::default(),
        );
        let cfg3 = build_config(&mut prefs, &key_path, None, &conflicting_serve)
            .await
            .expect("build_config with serve conflict");
        let moved = cfg3
            .peerapi_port
            .expect("netstack mode must still enable PeerAPI after moving off a serve port");
        assert_ne!(
            moved, port,
            "PeerAPI port must move off a colliding serve port"
        );
        assert!(moved >= PEERAPI_PORT_MIN);
        assert_eq!(prefs.peerapi_port, Some(moved));

        let _ = std::fs::remove_file(&key_path);
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn build_config_tun_omits_peerapi_port_and_keeps_taildrop_dir() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let key_path = std::env::temp_dir().join(format!(
            "tailnetd-peerapi-tun-{}-{}.key",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let serve = super::super::serve::ServeConfig::default();
        let mut prefs = Prefs {
            tun_enabled: true,
            taildrop_dir: Some("/tmp/taildrop-tun-inbox".to_string()),
            peerapi_port: Some(41641),
            ..Default::default()
        };
        let result = build_config(&mut prefs, &key_path, None, &serve).await;
        let _ = std::fs::remove_file(&key_path);
        if super::super::captive::goos() == "darwin" && crate::tunflag::euid() != 0 {
            assert!(result.is_err());
        } else {
            let cfg = result.expect("TUN build_config should succeed off macOS");
            assert_eq!(
                cfg.peerapi_port, None,
                "TUN mode must not set peerapi_port (engine rejects it)"
            );
            assert_eq!(
                cfg.taildrop_dir,
                Some(PathBuf::from("/tmp/taildrop-tun-inbox")),
                "taildrop_dir must still map through in TUN mode"
            );
            assert_eq!(
                prefs.peerapi_port,
                Some(41641),
                "TUN mode must preserve any previously persisted peerapi_port on Prefs"
            );
        }
    }
}
