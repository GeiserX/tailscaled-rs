//! Persisted daemon intent — the Rust analogue of Tailscale's `ipn.Prefs`.
//!
//! This is the mutable, on-disk "what the node is trying to do" that the [`crate::ipn`] state
//! machine reconciles against what the control plane actually reports. The engine takes an
//! immutable `tailscale::Config` at construction; this struct is the *reconfigurable* layer above
//! it, rebuilt into a fresh `Config` each time the node is brought up.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_with::{DefaultOnNull, serde_as};

/// Prefix used in CLI `--exit-node` values and syspolicy `ExitNodeID` values to indicate an
/// automatic exit-node expression (Go `ipn.AutoExitNodePrefix`, `ipn/prefs.go:1212`).
pub const AUTO_EXIT_NODE_PREFIX: &str = "auto:";

/// Sentinel stable node ID used when `auto_exit_node` is active but no concrete exit node has
/// been selected yet, so the engine fails closed (blackhole route) until selection completes
/// (Go `ipn.UnresolvedExitNodeID`, `ipn/prefs.go:1201`).
pub const UNRESOLVED_EXIT_NODE_ID: &str = "auto:any";

/// Parse an `"auto:<expr>"` exit-node string into its expression part (Go
/// `ipn.ParseAutoExitNodeString`, `ipn/prefs.go:1224-1229`).
///
/// Returns `Some(expr)` when `s` starts with [`AUTO_EXIT_NODE_PREFIX`] (`"auto:"`) and has a
/// non-empty expression following the prefix (for example `"auto:any"` -> `Some("any")`).
/// Returns `None` for bare `"auto:"`, `""`, or concrete selectors such as `"100.64.0.9"`.
pub fn parse_auto_exit_node_string(s: &str) -> Option<&str> {
    s.strip_prefix(AUTO_EXIT_NODE_PREFIX)
        .filter(|expr| !expr.is_empty())
}

/// Placeholder replacing embedded URL userinfo credentials in CLI diagnostics and suggestions.
/// `tnet` refuses any `--login-server` containing this placeholder before sending a request so
/// pasting a suggested command unchanged cannot overwrite saved credentials.
pub const REDACTED_URL_CREDENTIALS: &str = "<credentials>";

/// Replace embedded userinfo credentials (`user:pass@` or `token@`) in a URL with
/// [`REDACTED_URL_CREDENTIALS`] before echoing it in user-facing diagnostics. URLs without
/// credentials are returned verbatim.
pub fn redact_url_credentials(raw: &str) -> String {
    let has_creds = match url::Url::parse(raw) {
        Ok(parsed) => !parsed.username().is_empty() || parsed.password().is_some(),
        Err(_) => false,
    };
    if let Some(scheme_end) = raw.find("://") {
        let after_scheme = &raw[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}{}@{}",
                &raw[..scheme_end + 3],
                REDACTED_URL_CREDENTIALS,
                &after_scheme[at_pos + 1..]
            );
        }
    }
    if has_creds && let Ok(mut parsed) = url::Url::parse(raw) {
        let _ = parsed.set_username(REDACTED_URL_CREDENTIALS);
        let _ = parsed.set_password(None);
        return parsed.to_string();
    }
    raw.to_owned()
}

/// Replace embedded userinfo credentials in any `scheme://userinfo@host` URL inside `text` with
/// [`REDACTED_URL_CREDENTIALS`].
///
/// The credentials may hold punctuation that also ends a URL in a sentence, such as `,` or `)`. So
/// everything up to the last `@` before the path is taken as credentials. In a rare text that hides
/// too much, which is the safe side.
pub fn redact_url_credentials_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(sep) = rest.find("://") {
        let (before, authority) = rest.split_at(sep + 3);
        out.push_str(before);
        let end = authority
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(authority.len());
        rest = match authority[..end].rfind('@') {
            Some(at) => {
                out.push_str(REDACTED_URL_CREDENTIALS);
                &authority[at..]
            }
            None => authority,
        };
    }
    out.push_str(rest);
    out
}

/// Mask every `tskey-[A-Za-z0-9_-]+` token in `s` as `tskey-XXXX...` (same length), matching Go's
/// `sanitizeWriter` (`cmd/tailscale/cli/cli.go:606-633`).
pub fn mask_tskey_in_output(s: &str) -> String {
    mask_after(s, "tskey-")
}

/// [`mask_tskey_in_output`], also for the keys of Headscale (`hskey-`).
pub(crate) fn mask_auth_keys(s: &str) -> String {
    mask_after(&mask_after(s, "tskey-"), "hskey-")
}

fn mask_after(s: &str, prefix: &str) -> String {
    let mut bytes = s.as_bytes().to_vec();
    let mut pos = 0;
    while let Some(rel) = bytes[pos..]
        .windows(prefix.len())
        .position(|w| w == prefix.as_bytes())
    {
        let start = pos + rel + prefix.len();
        let mut i = start;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                bytes[i] = b'X';
                i += 1;
            } else {
                break;
            }
        }
        pos = i;
    }
    // Replacing ASCII bytes with ASCII `b'X'` always preserves UTF-8 validity.
    String::from_utf8(bytes).expect("ASCII replacement preserves UTF-8")
}

/// Format a stored [`Prefs::auto_exit_node`] expression back into its CLI / `get` wire string
/// (Go `ipn.AutoExitNodePrefix + string(prefs.AutoExitNode)`, `cmd/tailscale/cli/get.go:139`).
pub fn format_auto_exit_node_string(expr: &str) -> String {
    format!("{AUTO_EXIT_NODE_PREFIX}{expr}")
}

/// The [`login_server`](Prefs::login_server) of a node key that no server has confirmed yet. It is no
/// URL, so it names no server. `None` would not do: in the file of an older release it stands for a login
/// on the server of the prefs.
pub(crate) const NO_LOGIN_YET: &str = "";

/// The node's persisted preferences.
///
/// Container-level `#[serde(default)]`: any field missing from an on-disk `prefs.json` falls back
/// to [`Prefs::default`], so adding fields in future releases stays backward-compatible with older
/// files (and forward-compatible — an old daemon ignores unknown fields).
#[serde_as]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// Whether the node should be connected — the spine of `up` vs `down`.
    pub want_running: bool,
    /// Whether the user explicitly logged out (suppresses auto-start on daemon launch).
    pub logged_out: bool,
    /// Control server URL, or `None` to use the engine/`TS_CONTROL_URL` default.
    pub control_url: Option<String>,
    /// Requested hostname, or `None` to use the OS hostname.
    pub hostname: Option<String>,
    /// Register as an ephemeral node (control garbage-collects it shortly after disconnect). **Default
    /// `false`** (persistent), matching Go `tailscaled`: a persistent node keeps its registration across
    /// reboots and resumes from its key alone. `true` opts into an ephemeral node (`tnet up
    /// --ephemeral`) — useful for short-lived CI/containers, but it will NOT rejoin after a reboot
    /// without a fresh auth key (control will have GC'd it). Set at registration via `up`; like Go it is
    /// a registration-time property, not a live-`set` pref.
    pub ephemeral: bool,
    /// Accept (and route traffic to) subnet routes advertised by peers. **Default `false`** on all
    /// platforms — including Windows (unlike Go's `DefaultRouteAll("windows") == true`,
    /// `ipn/prefs.go:819-829`). There is no Windows build of the daemon yet; keeping the default
    /// off prepares for one where the engine refuses accepted subnet routes in Windows TUN mode,
    /// so an untouched Windows TUN node starts cleanly.
    pub accept_routes: bool,
    /// Accept the tailnet's MagicDNS configuration pushed by control (Go `--accept-dns` /
    /// `ipn.Prefs.CorpDNS`). Maps to the engine `Config.accept_dns`. **Default `true`** (Go's
    /// default): the node uses tailnet DNS. Set `false` to ignore the pushed DNS config and keep the
    /// system resolver. Default `true` is honored on upgrade by the container-level `#[serde(default)]`
    /// above (a `prefs.json` written before this field existed has no `accept_dns` key → it falls back
    /// to `Prefs::default()`'s `true`, NOT `false`), so a daemon update never silently switches an
    /// existing node off tailnet DNS.
    pub accept_dns: bool,
    /// Shields-up (Go `--shields-up` / `ipn.Prefs.ShieldsUp`): block all **inbound** connections
    /// from peers that terminate on this node, regardless of the control-pushed packet filter, while
    /// leaving outbound + forwarded subnet/exit transit working. Maps to the engine
    /// `Config.block_incoming`. Default `false` (use the control filter as provided).
    #[serde(default)]
    pub shields_up: bool,
    /// Route this node's traffic out through a peer exit node, selected by IP or MagicDNS name
    /// (the Go `--exit-node` flag). `None` = no exit node (direct egress). Stored as the raw
    /// selector string and parsed into the engine's `ExitNodeSelector` in `build_config`.
    ///
    /// DNS leak-safety: this is leak-free only in TUN mode, where the engine takes over the OS
    /// resolver and routes recursive DNS to the exit node's peerAPI DoH over the overlay (never a
    /// host socket). If the chosen exit node does NOT advertise DNS-proxy capability, recursive
    /// resolution falls back to this node's own configured upstreams — still sent over the overlay,
    /// not the host's real resolver, so it is not an OS-level leak (matches Go's behavior for a
    /// non-DNS-proxy exit). In netstack mode the OS resolver is untouched (see `build_config`).
    pub exit_node: Option<String>,
    /// Automatic exit-node selection expression (Go `ipn.Prefs.AutoExitNode`, `ipn/prefs.go:101-118`).
    ///
    /// When `Some(expr)` (e.g. `Some("any")` from `--exit-node=auto:any`), the daemon picks the
    /// best permitted exit node via `Device::suggest_exit_node_allowed` and re-evaluates on netmap
    /// and policy changes, failing closed with [`UNRESOLVED_EXIT_NODE_ID`] until an exit node is
    /// selected. Mutually exclusive with [`exit_node`](Prefs::exit_node). Unknown non-empty
    /// expressions act as `any` (Go `ipn.AnyExitNode`), matching Go (`ipn/prefs.go:112-117`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_exit_node: Option<String>,
    /// The exit node by its stable node ID (Go `Prefs.ExitNodeID`, `ipn/prefs.go:91-99`), from the
    /// system policy or the config file. Read and write it with
    /// [`exit_node_choice`](Prefs::exit_node_choice) and
    /// [`set_exit_node_choice`](Prefs::set_exit_node_choice).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node_id: Option<String>,
    /// Advertise this node as an exit node so peers can route their traffic out through it (Go
    /// `--advertise-exit-node`). Egress still requires control/admin approval (autoApprovers or a
    /// manual route approval) before peers may use it.
    ///
    /// Advertising is decoupled from actually forwarding: the engine only egresses a peer's traffic
    /// when `forward_exit_egress` is set (which the daemon does not set), so the default
    /// `DirectDialer` structurally refuses exit egress and this node's real IP cannot leak just from
    /// advertising. Forwarded-client DNS on the advertise side is an engine concern (tracked
    /// upstream as `tsr-c39`), not a daemon responsibility.
    pub advertise_exit_node: bool,
    /// Subnet routes (CIDRs) this node advertises to the tailnet so peers can reach the LANs behind
    /// it (Go `--advertise-routes`). Stored as raw CIDR strings, parsed into `ipnet::IpNet` in
    /// `build_config`. Empty = advertise nothing. IPv4, IPv6 and 4via6 prefixes are advertised.
    // Go persists nil route and tag slices as null and considers them equal to empty slices
    // (ipn/prefs.go:170,204,679-684,720-721,1024-1028). Keep writing arrays on disk.
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub advertise_routes: Vec<String>,
    /// ACL tags this node requests at registration (Go `--advertise-tags`), each `tag:<name>`.
    /// Mapped to the engine's `Config.requested_tags`. Empty = request no tags (a user-owned node).
    /// A tagged node is owned by the tailnet policy rather than a user; control must approve the tags.
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub advertise_tags: Vec<String>,
    /// Run the Tailscale SSH server on this node (Go `--ssh`): accept tailnet SSH connections on
    /// `<tailnet-ip>:22`, authorized by the control-pushed SSH policy (fail-closed). Requires a
    /// daemon built with the `ssh` cargo feature AND running as root (to drop privileges to the
    /// policy-mapped local user); the daemon fails loudly otherwise. Default `false` — SSH is a
    /// remote-shell surface, opt-in at both build and runtime.
    pub ssh_enabled: bool,
    /// Advertise this node as an **app connector** (Go `tailscale up/set --advertise-connector` /
    /// `ipn.Prefs.AppConnector.Advertise`). Maps to the engine `Config.advertise_app_connector`.
    ///
    /// **This one crosses the control wire.** The engine sets `Hostinfo.AppConnector` from it at
    /// registration *and* on every map request, so control persistently sees the advertised role.
    /// It advertises the *capability* only — the app-connector data path (control-pushed connector
    /// domains, the 4via6 domain→route mapping, the per-domain DNS observation that learns target
    /// IPs) is a separate subsystem that the engine has since v0.69.0 and this daemon does not use
    /// yet, so `true` is refused. Default `false`.
    ///
    /// The readback follows from that: because nothing observes a domain, nothing is ever appended
    /// to [`advertise_routes`](Prefs::advertise_routes), and there is no `appctype.RouteInfo` store
    /// for a `appc-route-info` LocalAPI verb to expose. `tnet appc-routes` reports the two things
    /// prefs alone can answer — Go's `not a connector`, and `-n`'s advertised-route count — and
    /// refuses the three learned-route shapes with that reason. Filed as ask #39 in
    /// `docs/ENGINE_ASKS.md`.
    pub advertise_app_connector: bool,
    /// Opt in to admin-console-triggered auto-updates (Go `tailscale set --auto-update` /
    /// `ipn.Prefs.AutoUpdate.Apply`). Tri-state, mirroring Go's `opt.Bool`: `None` = never stated
    /// (Go's `"unset"`, the default), `Some(false)` = explicitly off, `Some(true)` = on. Maps to the
    /// engine `Config.auto_update_apply`.
    ///
    /// **This one crosses the control wire.** The engine sets `Hostinfo.AllowsUpdate = true` at
    /// registration and on every map request when this is `Some(true)` and the daemon says that it can be
    /// updated (`tailscale::ProgramInfo::can_update`), so the admin console knows
    /// the node accepts remote update triggers. It advertises the bool ONLY: this daemon runs no
    /// background updater — `tnet update` is a manual, operator-invoked command — so nothing here
    /// acts on a trigger. Setting it is therefore an explicit operator statement of intent, not a
    /// capability claim the daemon fulfils on its own: *if* a trigger arrives, an operator will run
    /// the update on this node.
    ///
    /// Which is exactly why the opt-in is **refused where that promise is impossible to keep**.
    /// `Some(true)` is accepted only on an installation that can replace its own binary — the same
    /// two conditions `tnet update --yes` refuses on (a package manager owns the binary; this host
    /// has no published release artifact), which together are this fork's
    /// [`feature::CanAutoUpdate`](crate::ipn::selfupdate::auto_update_refusal). Go's
    /// `checkAutoUpdatePrefsLocked` refuses the same opt-in with "Auto-updates are not supported on
    /// this platform."; the rule lives in
    /// [`selfupdate::check_auto_update_pref`](crate::ipn::selfupdate::check_auto_update_pref) and
    /// fires on both the `set` write path and `check-prefs`. `Some(false)` and `None` are legal
    /// everywhere — neither claims anything to the tailnet.
    ///
    /// The deliberate narrowing versus Go: a literal port would refuse the opt-in on EVERY host,
    /// since this daemon has no background updater to honour a trigger with. That would delete a
    /// pref the fork carries on purpose, so the line is drawn at what can be checked rather than
    /// argued — whether an update could physically be applied here at all.
    ///
    /// The trigger itself is a control-to-node (c2n) call — Go's `GET`/`POST /update`
    /// (`feature/clientupdate/clientupdate.go`), which reads this pref as its `Enabled` field. The
    /// engine owns the c2n session and offers no way to register a handler, so there is nothing to
    /// receive it, and it answers with an error, never with a success — which is why the promise above is an operator's to keep, not the daemon's.
    /// Filed as ask #43 in `docs/ENGINE_ASKS.md`.
    pub auto_update_apply: Option<bool>,
    /// Whether a background updater should *check* for available updates (Go `tailscale set
    /// --update-check` / `ipn.Prefs.AutoUpdate.Check`). **Default `true`**, matching Go's
    /// `ipn.NewPrefs()` (`AutoUpdate: {Check: true, Apply: unset}`). Maps to the engine
    /// `Config.auto_update_check`.
    ///
    /// **Carried pref.** This daemon runs no background update-check loop (`tnet update` is the manual
    /// command), and the pref is not part of `Hostinfo`, in Go either. The engine uses it to warn
    /// about newer Tailscale clients, which `status` leaves out because they are not updates of this
    /// daemon. It is persisted and threaded to the engine so the node's pref state is the faithful
    /// mirror of Go's (control can read it over c2n `/debug/prefs`), and so `tnet get` reports
    /// what Go's `tailscale get` would. Default `true` is honored on upgrade by the container-level
    /// `#[serde(default)]` above, exactly like [`accept_dns`](Prefs::accept_dns).
    pub auto_update_check: bool,
    /// The OS username allowed to operate this node over the LocalAPI without root (Go `tailscale
    /// up/set --operator` / `ipn.Prefs.OperatorUser`). `None` (the default) = no operator. Maps to
    /// the engine `Config.operator_user`.
    ///
    /// **Carried pref.** In Go this is purely a daemon-side LocalAPI authorization input; it never
    /// touches the control protocol, and the engine (a library with no local API) never acts on it.
    /// This daemon persists it and reports it, but its LocalAPI write policy is still the
    /// root-or-owner-UID peer-credential check in [`crate::auth`] (THREAT_MODEL §4.1); consuming the
    /// operator user there is a separate, still-unbuilt phase. So setting this today RECORDS the
    /// intent — it neither widens nor narrows who may drive the daemon.
    pub operator_user: Option<String>,
    /// A local display label for this node's login profile (Go `tailscale set --nickname` /
    /// `ipn.Prefs.ProfileName`). `None` (the default) = no nickname. Maps to the engine
    /// `Config.node_nickname`.
    ///
    /// **Carried by the engine, but not inert.** Client-local: Go never advertises it in `Hostinfo`
    /// (it is distinct from the [`hostname`](Prefs::hostname) the node *requests*), and the engine
    /// never acts on it. It nonetheless has a local, immediately visible effect, exactly as in Go's
    /// `ipn/ipnlocal/profiles.go`: setting it also renames the current profile in `profiles.json`,
    /// the display name `tnet switch --list` prints and a `tnet switch <name>` target resolves
    /// against (`Backend::rename_current_profile`).
    pub node_nickname: Option<String>,
    /// Allow the management plane to gather device-posture information (Go `tailscale up/set
    /// --report-posture` / `ipn.Prefs.PostureChecking`). Default `false`. Maps to the engine
    /// `Config.posture_checking`.
    ///
    /// **Carried pref.** Posture is a control-to-node (c2n) *pull*: control asks the node for
    /// posture attributes on demand. Neither the engine nor this daemon implements a c2n posture
    /// responder, so control never pulls and the on-the-wire behavior is byte-for-byte the
    /// posture-disabled case. There is deliberately no `Hostinfo` field to advertise it. Persisted
    /// and threaded through so the pref state is faithful and a future c2n responder has its input.
    ///
    /// The pull is Go's `GET /posture/identity` (`feature/posture/posture.go`). The engine owns the
    /// c2n session and offers no way to register a handler, so the responder cannot live here until
    /// it does. Filed as ask #43 in `docs/ENGINE_ASKS.md`.
    pub posture_checking: bool,
    /// Run a local web client for managing this node (Go `tailscale set --webclient` /
    /// `ipn.Prefs.RunWebClient`). Default `false`. Maps to the engine `Config.run_web_client`.
    ///
    /// **Carried pref.** Go serves a device-management web UI on `100.x:5252`; that server is a
    /// separate subsystem neither the engine nor this daemon implements (see ENGINE_ASKS §21 — it
    /// needs a control-backed browser-session mint the engine does not expose), and it is never
    /// advertised in `Hostinfo`. Persisted and threaded through so the pref state is faithful; no
    /// web server is started.
    pub run_web_client: bool,
    /// Whether local LAN subnets stay directly reachable while this node uses an exit node (Go
    /// `tailscale up/set --exit-node-allow-lan-access` / `ipn.Prefs.ExitNodeAllowLANAccess`).
    /// Default `false`. Maps to the engine `Config.exit_node_allow_lan_access` at construction and
    /// to `Device::set_exit_node_allow_lan_access` on a running node.
    ///
    /// It shapes the host routes: in TUN mode the engine (since v0.68.0) keeps local LAN ranges out
    /// of the exit-node routes when it is `true`. The userspace netstack has no host routes to
    /// shape, as Go documents for a platform with no host router. It is never advertised to control.
    pub exit_node_allow_lan_access: bool,
    /// Whether this node replaces the source address of the traffic that it forwards for the
    /// tailnet with its own (Go `tailscale up/set --snat-subnet-routes`, stored there negated as
    /// `ipn.Prefs.NoSNAT`). Default `true`. See [`linux_netfilter`](Prefs::linux_netfilter).
    pub snat_subnet_routes: bool,
    /// Whether forwarded traffic towards the tailnet must belong to a connection that the tailnet
    /// opened (Go `tailscale up/set --stateful-filtering`, stored there negated as
    /// `ipn.Prefs.NoStatefulFiltering`). Default `false`. Linux only.
    pub stateful_filtering: bool,
    /// How much of the Linux firewall this node manages (Go `tailscale up/set --netfilter-mode` /
    /// `ipn.Prefs.NetfilterMode`). Default `on`, on Synology `off`.
    pub netfilter_mode: tailscale::NetfilterMode,
    /// Directory where inbound Taildrop files are received (Go `tailscale file`). `None` = Taildrop
    /// receiving is off (the engine refuses inbound transfers, fail-closed). When set, it maps to the
    /// engine's `Config.taildrop_dir`; peers can then send files to this node and `tnet file
    /// list`/`get` surface them. Sending (`tnet file cp`) does not require this — only receiving does.
    pub taildrop_dir: Option<String>,
    /// Use a real kernel TUN interface for the node's data path instead of the userspace netstack.
    ///
    /// `false` (default) = the engine's in-process smoltcp netstack: unprivileged, app reaches the
    /// tailnet via the LocalAPI/loopback. `true` = `TransportMode::Tun`, giving the host OS
    /// networking stack direct tailnet access (closer to real `tailscaled`) — but it needs root /
    /// `CAP_NET_ADMIN`, a TUN-capable platform, AND a daemon built with the `tun` cargo feature. If
    /// `true` without that feature, the daemon fails loudly at `up` rather than silently falling back.
    pub tun_enabled: bool,
    /// Desired TUN interface name (e.g. `tailscale0`); `None` lets the OS pick (`utunN` on macOS).
    /// Ignored unless [`tun_enabled`](Prefs::tun_enabled) is `true`.
    pub tun_name: Option<String>,
    /// TUN interface MTU; `None` uses the transport default. Tailscale's overlay MTU is 1280.
    /// Ignored unless [`tun_enabled`](Prefs::tun_enabled) is `true`.
    pub tun_mtu: Option<u16>,
    /// Whether this node has ever actually **logged in** (completed registration / reached `Running`).
    /// The faithful analogue of Go's `Persist.UserProfile.LoginName != ""` — distinct from "has a
    /// prefs file" (the daemon's `ever_configured`, derived from prefs.json existence + flipped by a
    /// bare `set`/`logout`). Used **only** by the accidental-revert guard's fresh-node exemption (Go's
    /// `curPrefs.ControlURL == ""` early-return): a node that has never logged in has no settings worth
    /// guarding, so the first real `up` is unguarded even if a prior `tnet set` already wrote a
    /// prefs.json. Set `true` when the control server confirms the registration, not when a device is
    /// merely up (`ipn::enrolment_loop`); never reset by `set`;
    /// **reset to `false` by `logout`** (logout ends the registration → no longer logged in, matching
    /// Go clearing `Persist.UserProfile.LoginName`); **preserved across `down`** (down keeps the
    /// registration). A file that does not say it reads as `false` here; [`Prefs::load_profile`]
    /// then asks the key file.
    #[serde(default)]
    pub has_logged_in: bool,
    /// The control server that confirmed the login, without credentials. `control_url` can name another
    /// one by now, and a login counts only for its own server (`Backend::reload_config`). `None` before
    /// the first login, after a logout, in the file of an older release, and after a loss of the settings.
    /// [`NO_LOGIN_YET`] if the node key was replaced and no server has confirmed the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_server: Option<String>,
    /// No node key belongs to these prefs yet. A bring-up saves the prefs without it, together with the
    /// control server, before it makes the key. So a key beside prefs that still say it is from other
    /// prefs: a power failure has undone one of the two files ([`Prefs::load_profile`]). Go keeps the
    /// key and the prefs in one value. The file of an older release never says it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_key: bool,
    /// The settings of this profile were lost while its node key was kept, so nothing says which
    /// control server the key belongs to. Set by [`Prefs::load_profile`]. While it is set, a
    /// bring-up needs a named server (`Backend::check_control_server_known`), or the key and an auth
    /// key from the environment would go to the default one. It is saved with the prefs, so a `set`
    /// over the damaged file does not hide the loss. It ends only with the key: a confirmed login
    /// does not say that the saved server is the one that confirmed it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub control_server_lost: bool,
    /// The daemon started this profile because it could not tell which profile was active, or the
    /// profile has neither prefs nor a key any more ([`Prefs::load_profile`]). So nothing says which
    /// control server the user means. While it is set, a bring-up needs a named server, as
    /// for [`control_server_lost`](Prefs::control_server_lost): an auth key from the `--config` file,
    /// the policy or the environment would go to the default one. It ends with the first confirmed
    /// login. Go has no such rule (`Prefs.ControlURLOrDefault`, `ipn/prefs.go:802-815`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub started_after_loss: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            want_running: false,
            logged_out: false,
            control_url: None,
            hostname: None,
            ephemeral: false,
            accept_routes: false,
            accept_dns: true,
            shields_up: false,
            exit_node: None,
            auto_exit_node: None,
            exit_node_id: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            advertise_tags: Vec::new(),
            ssh_enabled: false,
            advertise_app_connector: false,
            // Go `ipn.NewPrefs()`: `AutoUpdate{Check: true, Apply: unset}` — check on, apply unstated.
            auto_update_apply: None,
            auto_update_check: true,
            operator_user: None,
            node_nickname: None,
            posture_checking: false,
            run_web_client: false,
            exit_node_allow_lan_access: false,
            // Go `ipn.NewPrefs()` (`ipn/prefs.go:769-783`).
            snat_subnet_routes: true,
            stateful_filtering: false,
            netfilter_mode: default_netfilter_mode(),
            taildrop_dir: None,
            tun_enabled: false,
            tun_name: None,
            tun_mtu: None,
            has_logged_in: false,
            login_server: None,
            no_key: false,
            control_server_lost: false,
            started_after_loss: false,
        }
    }
}

/// Whether this host is a Synology NAS (Go `distro.Get()`, `version/distro/distro.go:77`).
pub fn is_synology() -> bool {
    cfg!(target_os = "linux") && Path::new("/usr/syno").is_dir()
}

/// Go `defaultNetfilterMode` (`cmd/tailscale/cli/up.go:169-174`).
fn default_netfilter_mode() -> tailscale::NetfilterMode {
    if is_synology() {
        tailscale::NetfilterMode::Off
    } else {
        tailscale::NetfilterMode::On
    }
}

/// Go `preftype.ParseNetfilterMode` (`types/preftype/netfiltermode.go:22-33`).
pub fn parse_netfilter_mode(value: &str) -> Option<tailscale::NetfilterMode> {
    match value {
        "" | "off" => Some(tailscale::NetfilterMode::Off),
        "nodivert" => Some(tailscale::NetfilterMode::NoDivert),
        "on" => Some(tailscale::NetfilterMode::On),
        _ => None,
    }
}

/// Go `NetfilterMode.String` (`types/preftype/netfiltermode.go:35-46`).
pub fn netfilter_mode_str(mode: tailscale::NetfilterMode) -> &'static str {
    match mode {
        tailscale::NetfilterMode::Off => "off",
        tailscale::NetfilterMode::NoDivert => "nodivert",
        tailscale::NetfilterMode::On => "on",
    }
}

/// Go `AdvertisesExitNode` (`ipn/prefs.go:817-822`): offered by the flag, or as the two default
/// routes among the advertised ones, in whatever spelling they were given.
pub fn offers_exit_node(flag: bool, routes: &[String]) -> bool {
    let has = |default: ipnet::IpNet| {
        let mut routes = routes.iter().filter_map(|r| r.parse::<ipnet::IpNet>().ok());
        routes.any(|r| r == default)
    };
    flag || (has(crate::routes::all_ipv4()) && has(crate::routes::all_ipv6()))
}

/// Which exit node a node uses: the one way to read and write the exit-node fields of [`Prefs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitNodeChoice {
    /// Automatic selection, with the expression after `auto:` (Go `Prefs.AutoExitNode`).
    Auto(String),
    /// Exactly the node with this stable ID (Go `Prefs.ExitNodeID`). A node that only has the ID as
    /// its name is not used.
    StableId(String),
    /// The node with this stable ID, or else the node with this name: the config file has one field
    /// for both.
    StableIdOrName(String),
    /// A tailnet IP address or a MagicDNS name.
    IpOrName(String),
}

impl ExitNodeChoice {
    /// The choice that a named `--exit-node` value stands for.
    pub fn from_arg(value: &str) -> Self {
        match parse_auto_exit_node_string(value) {
            Some(expr) => Self::Auto(expr.to_string()),
            None => Self::IpOrName(value.to_string()),
        }
    }

    /// The engine's selector for this choice before a network map is known.
    ///
    /// Automatic mode and [`StableIdOrName`](Self::StableIdOrName) start with an ID that can match no
    /// node or only the right one, and the suggestion loop moves them on. Until then the engine drops
    /// the traffic that belongs to the exit node.
    pub fn initial_selector(&self) -> tailscale::ExitNodeSelector {
        let by_id = |id: &str| {
            tailscale::ExitNodeSelector::StableId(tailscale::StableNodeId(id.to_string()))
        };
        match self {
            Self::Auto(_) => by_id(UNRESOLVED_EXIT_NODE_ID),
            Self::StableId(id) | Self::StableIdOrName(id) => by_id(id),
            Self::IpOrName(selector) => match selector.parse() {
                Ok(selector) => selector,
                Err(e) => match e {},
            },
        }
    }
}

impl std::fmt::Display for ExitNodeChoice {
    /// The value as `--exit-node` and `tnet get` write it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto(expr) => f.write_str(&format_auto_exit_node_string(expr)),
            Self::StableId(v) | Self::StableIdOrName(v) | Self::IpOrName(v) => f.write_str(v),
        }
    }
}

/// The Linux router settings that one `up` or `set` changes. `None` leaves a setting as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinuxNetfilterEdit {
    /// New [`Prefs::snat_subnet_routes`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snat_subnet_routes: Option<bool>,
    /// New [`Prefs::stateful_filtering`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stateful_filtering: Option<bool>,
    /// New [`Prefs::netfilter_mode`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netfilter_mode: Option<tailscale::NetfilterMode>,
}

impl LinuxNetfilterEdit {
    /// Whether the edit names no setting.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Write the named settings to `prefs`.
    pub fn apply(self, prefs: &mut Prefs) {
        if let Some(v) = self.snat_subnet_routes {
            prefs.snat_subnet_routes = v;
        }
        if let Some(v) = self.stateful_filtering {
            prefs.stateful_filtering = v;
        }
        if let Some(v) = self.netfilter_mode {
            prefs.netfilter_mode = v;
        }
    }
}

impl Prefs {
    /// The firewall settings for the engine, which uses them on a Linux node in TUN mode and
    /// ignores them elsewhere. Go never touches the firewall of a Synology
    /// (`ipn/ipnlocal/local.go:6948-6951`).
    pub fn linux_netfilter(&self) -> tailscale::LinuxNetfilter {
        tailscale::LinuxNetfilter {
            mode: if is_synology() {
                tailscale::NetfilterMode::Off
            } else {
                self.netfilter_mode
            },
            snat_subnet_routes: self.snat_subnet_routes,
            stateful_filtering: self.stateful_filtering,
        }
    }

    /// The exit node that these prefs ask for, or `None` for direct traffic.
    pub fn exit_node_choice(&self) -> Option<ExitNodeChoice> {
        let set = |v: &Option<String>| v.clone().filter(|v| !v.is_empty());
        if let Some(expr) = set(&self.auto_exit_node) {
            return Some(ExitNodeChoice::Auto(expr));
        }
        match (set(&self.exit_node_id), set(&self.exit_node)) {
            (Some(id), None) => Some(ExitNodeChoice::StableId(id)),
            (Some(id), Some(_)) => Some(ExitNodeChoice::StableIdOrName(id)),
            (None, Some(selector)) => Some(ExitNodeChoice::IpOrName(selector)),
            (None, None) => None,
        }
    }

    /// The engine's selector for these prefs (see [`ExitNodeChoice::initial_selector`]).
    pub fn initial_exit_node_selector(&self) -> Option<tailscale::ExitNodeSelector> {
        self.exit_node_choice()
            .map(|choice| choice.initial_selector())
    }

    /// Store `choice` in the three fields that hold it, and clear the ones it does not use.
    ///
    /// [`ExitNodeChoice::StableIdOrName`] also fills `exit_node`, so that an older daemon that reads
    /// the file still finds an exit node there and does not send traffic out directly.
    pub fn set_exit_node_choice(&mut self, choice: Option<ExitNodeChoice>) {
        (self.auto_exit_node, self.exit_node_id, self.exit_node) = match choice {
            Some(ExitNodeChoice::Auto(expr)) => (Some(expr), None, None),
            Some(ExitNodeChoice::StableId(id)) => (None, Some(id), None),
            Some(ExitNodeChoice::StableIdOrName(value)) => (None, Some(value.clone()), Some(value)),
            Some(ExitNodeChoice::IpOrName(selector)) => (None, None, Some(selector)),
            None => (None, None, None),
        };
    }

    /// Return the effective `--exit-node` CLI value represented by these prefs: `"auto:<expr>"`
    /// in automatic mode, as Go `cmd/tailscale/cli/get.go:137-145`, else the ID, address or name.
    pub fn effective_exit_node_arg(&self) -> Option<String> {
        self.exit_node_choice().map(|choice| choice.to_string())
    }

    /// The prefs of a new profile.
    pub(crate) fn new_profile() -> Self {
        Self {
            no_key: true,
            ..Self::default()
        }
    }

    /// Load prefs from `path`. A missing file yields [`Prefs::default`]; a malformed file is
    /// treated as default rather than failing the daemon (the node simply starts unconfigured).
    pub async fn load(path: &Path) -> std::io::Result<Self> {
        Ok(Self::read(path).await?.0.unwrap_or_default())
    }

    /// [`load`](Prefs::load) for the profile whose node key is at `key_path`.
    ///
    /// Go keeps the prefs and the node key in one value, so it never has one without the other. Here
    /// they are two files. If `path` is missing or damaged, or is from a release before v0.41.0, it
    /// does not say whether the profile has logged in, and a key file then counts as a login. A
    /// `login` that took such a profile for an unused one would destroy its key.
    ///
    /// An unfinished login is not taken for a finished one: a bring-up saves the prefs, which say
    /// `false`, before it creates the key.
    ///
    /// If `path` is missing or damaged beside a key, its control server is lost too
    /// ([`control_server_lost`](Prefs::control_server_lost)). An old file that is whole still has it.
    /// Without a key, the profile counts as one after a loss
    /// ([`started_after_loss`](Prefs::started_after_loss)). Only the caller can know that it is new.
    pub(crate) async fn load_profile(path: &Path, key_path: &Path) -> std::io::Result<Self> {
        let (prefs, says) = Self::read(path).await?;
        let has_key = tokio::fs::try_exists(key_path).await.unwrap_or(true);
        let lost = prefs.is_none();
        let mut prefs = prefs.unwrap_or_default();
        // Damaged prefs can still say it, but without a key there is no login.
        prefs.has_logged_in = says.unwrap_or(has_key) && (has_key || !lost);
        prefs.control_server_lost = has_key && (lost || prefs.no_key || prefs.control_server_lost);
        prefs.no_key = !has_key;
        prefs.started_after_loss |= lost && !has_key;
        if says.is_none() && prefs.has_logged_in {
            tracing::warn!(
                path = %path.display(),
                "prefs: the file does not say if this profile has logged in; it has a node key, so \
                 it counts as logged in"
            );
        }
        Ok(prefs)
    }

    /// The prefs in `path`, `None` if it is missing or damaged, and what the file itself says about
    /// the login.
    async fn read(path: &Path) -> std::io::Result<(Option<Self>, Option<bool>)> {
        #[derive(Deserialize)]
        struct Login {
            has_logged_in: Option<bool>,
        }
        let bytes = match tokio::fs::read(path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((None, None));
            }
            Err(e) => return Err(e),
        };
        let says = serde_json::from_slice::<Login>(&bytes)
            .ok()
            .and_then(|login| login.has_logged_in);
        let prefs = serde_json::from_slice(&bytes).inspect_err(|e| {
            // Fail safe but not silent: a corrupted prefs file is otherwise
            // indistinguishable from a fresh node. Log it (the node still boots on
            // defaults — a parse error must not stop startup) so the fallback is visible.
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "prefs: file is malformed; falling back to default prefs (node starts unconfigured)"
            );
        });
        Ok((prefs.ok(), says))
    }

    /// Reset every "up-managed" pref (one a `tnet up` flag controls) to its [`Default`] value,
    /// leaving lifecycle/registration prefs untouched. This is the mutation behind `up --reset` (Go
    /// `tailscale up --reset`): the single path where `up` is a true wholesale REPLACE rather than a
    /// PATCH of only the mentioned flags. [`crate::ipn::Backend::begin_up`] calls this **before**
    /// applying the command's overrides, so e.g. `up --reset --ssh` ends with only `ssh_enabled` set
    /// and every other up-managed pref back at its default.
    ///
    /// Deliberately NOT reset: the four `set`-only Go pref flags (`node_nickname`, `run_web_client`,
    /// `auto_update_apply`, `auto_update_check` — Go registers `--nickname`/`--webclient`/
    /// `--auto-update`/`--update-check` on `set` but NOT on `up`, so `up --reset` has no business
    /// clearing them), `want_running` / `logged_out` (lifecycle — `up` sets `want_running`
    /// itself just after), `ephemeral` (settable via `up --ephemeral` but a REGISTRATION-TIME intent
    /// the engine only honors on a fresh register — a no-op on a registered node — and with our PATCH
    /// merge it is never reverted, so resetting it on a live node is meaningless), and `taildrop_dir`
    /// (not an `up`-managed pref). The set reset here is exactly the set the accidental-revert guard
    /// (`crate::ipn::revert_guard`) checks — they must stay in lockstep.
    pub fn reset_up_managed_to_default(&mut self) {
        let d = Self::default();
        self.control_url = d.control_url;
        self.hostname = d.hostname;
        self.accept_routes = d.accept_routes;
        self.accept_dns = d.accept_dns;
        self.shields_up = d.shields_up;
        self.exit_node = d.exit_node;
        self.auto_exit_node = d.auto_exit_node;
        self.exit_node_id = d.exit_node_id;
        self.advertise_exit_node = d.advertise_exit_node;
        self.advertise_routes = d.advertise_routes;
        self.advertise_tags = d.advertise_tags;
        self.ssh_enabled = d.ssh_enabled;
        // The four Go pref flags that `tailscale up` ALSO registers (up.go's `newUpFlagSet`:
        // `--operator`, `--exit-node-allow-lan-access`, `--advertise-connector`, `--report-posture`).
        // `--nickname`/`--webclient`/`--auto-update`/`--update-check` are deliberately absent: Go
        // registers those on `set` only, so an `up` never replaces them and `up --reset` must not
        // clear them (see the exemption list in `revert_guard`'s lockstep test).
        self.operator_user = d.operator_user;
        self.exit_node_allow_lan_access = d.exit_node_allow_lan_access;
        self.snat_subnet_routes = d.snat_subnet_routes;
        self.stateful_filtering = d.stateful_filtering;
        self.netfilter_mode = d.netfilter_mode;
        self.advertise_app_connector = d.advertise_app_connector;
        self.posture_checking = d.posture_checking;
        self.tun_enabled = d.tun_enabled;
        self.tun_name = d.tun_name;
        self.tun_mtu = d.tun_mtu;
    }

    /// Atomically persist prefs to `path`, creating parent directories as needed.
    ///
    /// A crash or a power loss never leaves a cut `prefs.json`, which [`Prefs::load`] would discard. The
    /// save is on the disk before a later one, if the disk keeps to a sync (see `atomicfile::write`).
    pub async fn save(&self, path: &Path) -> std::io::Result<()> {
        self.prepare(path).await?.commit().await
    }

    /// The first step of [`save`](Self::save), which does not change the file yet.
    pub(crate) async fn prepare(
        &self,
        path: &Path,
    ) -> std::io::Result<crate::atomicfile::Prepared> {
        if let Some(dir) = path.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        let bytes = serde_json::to_vec_pretty(self).expect("prefs serialize");
        crate::atomicfile::prepare(path, &bytes).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_down_and_not_logged_out() {
        let p = Prefs::default();
        assert!(!p.want_running, "a fresh node must not auto-connect");
        assert!(!p.logged_out);
        assert!(
            !p.ephemeral,
            "a fresh node defaults to PERSISTENT (Go-faithful) so it survives reboots; \
             ephemeral is opt-in via `up --ephemeral`"
        );
    }

    #[test]
    fn both_default_routes_offer_an_exit_node_in_any_spelling() {
        for (routes, offers) in [
            (vec!["0.0.0.0/0", "::/0"], true),
            (vec!["0:0:0:0:0:0:0:0/0", "10.0.0.0/8", "0.0.0.0/0"], true),
            (vec!["0.0.0.0/0"], false),
            (vec!["::/0"], false),
            (vec!["0.0.0.0/1", "::/1"], false),
            (vec![], false),
        ] {
            let routes: Vec<String> = routes.into_iter().map(Into::into).collect();
            assert_eq!(offers_exit_node(false, &routes), offers, "{routes:?}");
            assert!(offers_exit_node(true, &routes));
        }
    }

    #[test]
    fn auto_update_defaults_mirror_go_new_prefs() {
        // Go `ipn.NewPrefs()` seeds `AutoUpdate{Check: true, Apply: opt.Bool("unset")}`. Mirror both:
        // check ON, apply UNSTATED (tri-state `None`, distinct from an explicit `Some(false)`).
        let p = Prefs::default();
        assert!(
            p.auto_update_check,
            "auto_update_check must default to true (Go NewPrefs AutoUpdate.Check)"
        );
        assert_eq!(
            p.auto_update_apply, None,
            "auto_update_apply must default to UNSTATED (Go opt.Bool \"unset\"), not Some(false)"
        );
    }

    #[tokio::test]
    async fn auto_update_check_migrates_to_true_for_prefs_without_the_field() {
        // Same migration contract as `accept_dns`: a prefs.json written before this field existed has
        // no `auto_update_check` key and MUST load as Go's default `true`, not `false`.
        let dir = std::env::temp_dir().join(format!("tailnetd-prefs-auc-{}", std::process::id()));
        let path = dir.join("prefs.json");
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&path, br#"{"want_running":true}"#)
            .await
            .unwrap();

        let loaded = Prefs::load(&path).await.expect("load old prefs");
        assert!(
            loaded.auto_update_check,
            "an upgraded prefs file with no auto_update_check key must load as true"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn reset_clears_up_flags_but_keeps_set_only_flags() {
        // `up --reset` replaces the prefs Go's `up` flag set owns. The four flags Go registers on
        // BOTH `up` and `set` are reset; the four it registers on `set` ONLY are preserved — an `up`
        // cannot revert a pref it has no flag for.
        let mut p = Prefs {
            operator_user: Some("alice".into()),
            exit_node_allow_lan_access: true,
            advertise_app_connector: true,
            posture_checking: true,
            node_nickname: Some("laptop".into()),
            run_web_client: true,
            auto_update_apply: Some(true),
            auto_update_check: false,
            ..Prefs::default()
        };
        p.reset_up_managed_to_default();

        // up-managed → back to default.
        assert_eq!(p.operator_user, None);
        assert!(!p.exit_node_allow_lan_access);
        assert!(!p.advertise_app_connector);
        assert!(!p.posture_checking);
        // set-only → untouched by `up --reset`.
        assert_eq!(p.node_nickname.as_deref(), Some("laptop"));
        assert!(p.run_web_client);
        assert_eq!(p.auto_update_apply, Some(true));
        assert!(!p.auto_update_check);
    }

    #[test]
    fn accept_dns_defaults_on() {
        // Go's CorpDNS / `--accept-dns` is on by default — a fresh node uses tailnet DNS.
        assert!(
            Prefs::default().accept_dns,
            "accept_dns must default to true (Go CorpDNS default-on)"
        );
    }

    #[tokio::test]
    async fn accept_dns_migrates_to_true_for_prefs_without_the_field() {
        // MIGRATION: a prefs.json written before `accept_dns` existed has no such key. It MUST load as
        // `true` (the Go default) — NOT `false` — so a daemon UPGRADE never silently switches an
        // existing node off tailnet DNS. (Container `#[serde(default)]` fills the missing field from
        // `Prefs::default()`, whose `accept_dns` is true.)
        let dir = std::env::temp_dir().join(format!("tailnetd-prefs-adns-{}", std::process::id()));
        let path = dir.join("prefs.json");
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        // An "old" prefs file: valid JSON, real fields, but no `accept_dns` key.
        tokio::fs::write(
            &path,
            br#"{"want_running":true,"logged_out":false,"accept_routes":true}"#,
        )
        .await
        .unwrap();

        let loaded = Prefs::load(&path).await.expect("load old prefs");
        assert!(loaded.want_running);
        assert!(loaded.accept_routes);
        assert!(
            loaded.accept_dns,
            "an upgraded prefs file with no accept_dns key must load as true, not false"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn missing_file_yields_default() {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-prefs-missing-{}", std::process::id()));
        let path = dir.join("prefs.json");
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let loaded = Prefs::load(&path).await.expect("load missing");
        assert!(!loaded.want_running);
        // A missing file → Prefs::default() → accept_dns on.
        assert!(loaded.accept_dns);
    }

    #[tokio::test]
    async fn save_then_load_round_trips() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prefs-rt-{}", std::process::id()));
        let path = dir.join("prefs.json");
        let _ = tokio::fs::remove_dir_all(&dir).await;

        let p = Prefs {
            want_running: true,
            hostname: Some("node-a".to_string()),
            accept_routes: true,
            ..Prefs::default()
        };
        p.save(&path).await.expect("save");

        let loaded = Prefs::load(&path).await.expect("load");
        assert!(loaded.want_running);
        assert_eq!(loaded.hostname.as_deref(), Some("node-a"));
        assert!(loaded.accept_routes);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn null_advertisement_lists_round_trip_as_empty_without_losing_other_prefs() {
        let prefs: Prefs = serde_json::from_str(
            r#"{"want_running":true,"accept_dns":false,"advertise_routes":null,"advertise_tags":null}"#,
        )
        .expect("null is a valid empty list");
        let saved = serde_json::to_value(prefs).unwrap();
        assert_eq!(saved["want_running"], true);
        assert_eq!(saved["accept_dns"], false);
        assert_eq!(saved["advertise_routes"], serde_json::json!([]));
        assert_eq!(saved["advertise_tags"], serde_json::json!([]));
    }

    #[test]
    fn malformed_advertisement_lists_are_still_rejected() {
        assert!(serde_json::from_str::<Prefs>(r#"{"advertise_routes":"bad"}"#).is_err());
        assert!(serde_json::from_str::<Prefs>(r#"{"advertise_tags":[null]}"#).is_err());
    }

    #[test]
    fn partial_json_defaults_missing_fields() {
        // Container-level `#[serde(default)]` lets an old/partial prefs file deserialize with only
        // the fields it carries; everything else takes the `Default` value.
        let p: Prefs = serde_json::from_str(r#"{"want_running": true}"#).expect("partial parse");
        assert!(p.want_running, "the field that was present must win");
        let d = Prefs::default();
        assert_eq!(p.logged_out, d.logged_out);
        assert_eq!(p.control_url, d.control_url);
        assert_eq!(p.hostname, d.hostname);
        assert_eq!(p.ephemeral, d.ephemeral);
        assert_eq!(p.accept_routes, d.accept_routes);
    }

    #[tokio::test]
    async fn malformed_file_falls_back_to_default() {
        let dir = std::env::temp_dir().join(format!("tailnetd-prefs-bad-{}", std::process::id()));
        let path = dir.join("prefs.json");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::write(&path, b"not json at all").await.unwrap();

        let loaded = Prefs::load(&path).await.expect("load malformed");
        assert!(
            !loaded.want_running,
            "malformed prefs must not leave a node connected"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn parse_auto_exit_node_string_matches_go() {
        // Go `TestParseAutoExitNodeString` (`ipn/prefs_test.go:1246-1295`):
        // prefix must be exact `"auto:"` with a non-empty expression after it.
        assert_eq!(parse_auto_exit_node_string("auto:any"), Some("any"));
        assert_eq!(parse_auto_exit_node_string("auto:mullvad"), Some("mullvad"));
        assert_eq!(parse_auto_exit_node_string("auto:geo:us"), Some("geo:us"));
        assert_eq!(parse_auto_exit_node_string("auto:"), None);
        assert_eq!(parse_auto_exit_node_string("any"), None);
        assert_eq!(parse_auto_exit_node_string("AUTO:any"), None);
        assert_eq!(parse_auto_exit_node_string("100.64.0.9"), None);
        assert_eq!(parse_auto_exit_node_string(""), None);
    }

    #[test]
    fn the_exit_node_choice_survives_a_save_and_a_load() {
        use tailscale::ExitNodeSelector;
        let by_id = |id: &str| ExitNodeSelector::StableId(tailscale::StableNodeId(id.into()));
        for (choice, selector, arg) in [
            (
                ExitNodeChoice::Auto("any".into()),
                by_id(UNRESOLVED_EXIT_NODE_ID),
                "auto:any",
            ),
            (ExitNodeChoice::StableId("n1".into()), by_id("n1"), "n1"),
            (
                ExitNodeChoice::StableIdOrName("n1".into()),
                by_id("n1"),
                "n1",
            ),
            (
                ExitNodeChoice::IpOrName("n1".into()),
                ExitNodeSelector::Name("n1".into()),
                "n1",
            ),
            (
                ExitNodeChoice::IpOrName("100.64.0.9".into()),
                ExitNodeSelector::Ip("100.64.0.9".parse().unwrap()),
                "100.64.0.9",
            ),
        ] {
            // Over every other choice, so that no field of the one before stays behind.
            let mut prefs = Prefs {
                exit_node: Some("old".into()),
                auto_exit_node: Some("old".into()),
                exit_node_id: Some("old".into()),
                ..Prefs::default()
            };
            prefs.set_exit_node_choice(Some(choice.clone()));
            let json = serde_json::to_string(&prefs).unwrap();
            let mut loaded: Prefs = serde_json::from_str(&json).unwrap();
            assert_eq!(loaded.exit_node_choice(), Some(choice.clone()), "{json}");
            assert_eq!(choice.initial_selector(), selector);
            assert_eq!(loaded.effective_exit_node_arg().as_deref(), Some(arg));
            loaded.reset_up_managed_to_default();
            assert_eq!(loaded.exit_node_choice(), None, "`up --reset` clears it");
        }
        let unset = serde_json::to_string(&Prefs::default()).unwrap();
        assert!(!unset.contains("exit_node_id"), "{unset}");
    }

    /// An empty string in any of the three fields is an unset field, as an empty value is in Go.
    #[test]
    fn an_empty_exit_node_field_is_unset() {
        let choice = |json: &str| {
            let prefs: Prefs = serde_json::from_str(json).unwrap();
            prefs.exit_node_choice()
        };
        let id = Some(ExitNodeChoice::StableId("nADMIN".into()));
        let name = Some(ExitNodeChoice::IpOrName("exit".into()));
        let got = [
            choice(r#"{"exit_node":""}"#),
            choice(r#"{"exit_node":"","exit_node_id":"","auto_exit_node":""}"#),
            // Still exactly that ID: no fallback to a node with this name.
            choice(r#"{"exit_node":"","exit_node_id":"nADMIN"}"#),
            choice(r#"{"exit_node":"exit","exit_node_id":"","auto_exit_node":""}"#),
        ];
        assert_eq!(got, [None, None, id, name]);
    }

    #[test]
    fn auto_exit_node_pref_disk_shape_and_reset() {
        // Default omits `auto_exit_node` on disk (Go `json:",omitempty"`, `ipn/prefs.go:118`).
        let default_json = serde_json::to_string(&Prefs::default()).unwrap();
        assert!(
            !default_json.contains("auto_exit_node"),
            "unset auto_exit_node must be omitted on disk: {default_json}"
        );

        // Set round-trips as `"auto_exit_node":"any"` and reports `"auto:any"` via effective helper.
        let mut p = Prefs {
            auto_exit_node: Some("any".to_string()),
            ..Prefs::default()
        };
        assert_eq!(p.effective_exit_node_arg().as_deref(), Some("auto:any"));
        let json = serde_json::to_string(&p).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["auto_exit_node"], serde_json::json!("any"));
        let decoded: Prefs = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.auto_exit_node.as_deref(), Some("any"));

        // `up --reset` clears `auto_exit_node` (Go `ipn/prefs.go:900`).
        p.reset_up_managed_to_default();
        assert_eq!(p.auto_exit_node, None);
    }
}
