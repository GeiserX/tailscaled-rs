//! LocalAPI wire types — the request/response DTOs spoken over the control socket.
//!
//! These are this crate's *own* serde types, deliberately decoupled from the engine's internal
//! types so the IPC surface is stable independent of engine churn. The transport today is
//! newline-delimited JSON over a Unix domain socket (see [`crate::server`]). Peer-credential
//! authorization is implemented (`SO_PEERCRED`, see [`crate::auth`]), matching Tailscale's
//! `LocalAPI` policy: reads are allowed for anyone, writes only for root or the same UID as the
//! daemon.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Maximum disco ping payload size in bytes — Go `magicsock.MaxDiscoPingSize`
/// (`wgengine/magicsock/endpoint.go:1034`: `tstun.MaxPacketSize - 20 - 8`, where
/// `tstun.MaxPacketSize = device.MaxContentSize = 65535 - 32 - 8 = 65495`).
pub const MAX_DISCO_PING_SIZE: u32 = 65_467;

/// For `skip_serializing_if` on a field that is left out at its default value.
fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// What [`Request::FileGetDir`] does when a same-named file already exists in the target directory —
/// the faithful analogue of Go's `--conflict=(skip|overwrite|rename)` (`onConflict` in
/// `cmd/tailscale/cli/file.go`). The default is [`Skip`](ConflictPolicy::Skip), matching Go: never
/// silently clobber an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Refuse to overwrite: leave the conflicting file in the inbox and report an error for it, while
    /// still receiving any non-conflicting files (Go `skip`, the default). The safe choice.
    #[default]
    Skip,
    /// Replace the existing file. The daemon `remove`s the target FIRST and then exclusively creates
    /// it anew, so it never writes *through* a symlink an attacker planted at a known name (Go
    /// `overwrite`, which removes-then-`O_CREATE|O_EXCL` for exactly this reason).
    Overwrite,
    /// Keep both: write to an alternately-numbered name in the style of Chrome Downloads —
    /// `name (1).ext`, `name (2).ext`, … — up to a bounded number of attempts (Go `rename`).
    Rename,
}

/// What a user wrote for the admin. `Debug` does not show it, so it cannot get into a log with the request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReasonText(String);

impl std::fmt::Debug for ReasonText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReasonText(..)")
    }
}

impl std::ops::Deref for ReasonText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ReasonText {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl From<&str> for ReasonText {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

/// A command sent by the CLI to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Report current state and netmap (Go `status`, `ipn/localapi/localapi.go:845-860`).
    ///
    /// `peers` defaults to `true` and is omitted on the wire when `true`, so `{"cmd":"status"}`
    /// keeps its exact legacy wire format. Pass `peers: false` for Go's `status?peers=false`
    /// (`StatusWithoutPeers`), which omits the peer list while keeping self/health/prefs/state.
    Status {
        /// Whether to include the peer list in the reply (Go `def.Bool(r.FormValue("peers"), true)`).
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        peers: bool,
    },
    /// Stream node updates over a long-lived connection (the analogue of `tailscale status --watch`
    /// and `tailscale debug watch-ipn-bus`), not a one-shot. Read-only — gated identically to
    /// [`Status`](Request::Status).
    ///
    /// ## Two wire-compatible shapes on one verb (the back-compat contract)
    ///
    /// `watch` is **dual-path**, switched purely by whether any mask field below is set:
    ///
    /// - **Bare** (`{"cmd":"watch"}`, every mask field `false`/omitted) → the daemon streams
    ///   [`Response::Status`] frames: an initial [`StatusReport`] then one more on every
    ///   connection-state transition. This is the *unchanged* legacy path `tnet status --watch`
    ///   speaks. The [`skip_serializing_if`](serde) attributes on the mask fields drop them when
    ///   `false`, so a freshly-constructed bare watch still serializes to *exactly* `{"cmd":"watch"}`
    ///   — byte-for-byte what older clients/daemons send and expect (pinned by the
    ///   `request_watch_wire_format` test).
    /// - **Masked** (any field `true`) → the daemon instead streams [`Response::Notify`] frames built
    ///   on the engine's IPN bus ([`Device::watch_ipn_bus`](tailscale::Device::watch_ipn_bus)) — the
    ///   faithful analogue of Go's `WatchNotifications` with a `NotifyWatchOpt` mask. Each [`NotifyView`]
    ///   carries only the fields that changed (Go's nil-means-unchanged semantics).
    ///
    /// Keeping both on one `cmd` (rather than minting a second verb) mirrors Go, where the single
    /// `WatchIPNBus` LocalAPI route takes the mask as a parameter; the mask *is* the path selector.
    ///
    /// ## What named booleans cannot do — refuse — and where a refusal goes
    ///
    /// Go's `serveWatchIPNBus` (`ipn/localapi/localapi.go`) takes the whole subscription as ONE
    /// decimal integer (`mask.UnmarshalText([]byte(s))`) and refuses FIVE ways, every one of them
    /// *before* it subscribes to anything. In the order the handler runs them:
    ///
    /// 1. `watch ipn bus access denied` (403) when the handler's `PermitRead` is false. This is its
    ///    very first statement: a caller without read permission is refused before the mask is even
    ///    parsed, and never learns whether its subscription was otherwise valid.
    /// 2. `not a flusher` (500) when the `http.ResponseWriter` it was handed is not an
    ///    `http.Flusher`, so the response cannot be streamed at all.
    /// 3. `bad mask` (400) for a value that will not parse.
    /// 4. `NotifyInProcessNoDisconnect is only valid for in-process IPN bus subscribers` (400).
    /// 5. `ipn.ValidateNotifyWatchOpt`'s `NotifyRateLimit is incompatible with new-style IPN bus
    ///    subscription bits %v` for `NotifyRateLimit` combined with any bit in
    ///    `NotifyRateLimitIncompatibleBits` (`NotifyPeerChanges | NotifyNoNetMap |
    ///    NotifyInitialStatus | NotifyPeerPatches`) — those bits describe stateful delta streams,
    ///    and a rate limiter that delays or merges messages in one breaks the consumer's ability to
    ///    keep a coherent local view.
    ///
    /// Only the last two judge the subscription's CONTENT, and only those two are what
    /// [`watch_usage_refusal`] is the home for. The first two are deliberate non-ports, written
    /// down here so that neither is filed as a gap later:
    ///
    /// - The `PermitRead` 403 has no analogue because this fork gates no read at all.
    ///   `auth::requires_write` classifies every `Request::Watch` as a read and [`crate::auth`]
    ///   argues there why reads are ungated — and the `watch` arm in [`crate::server`] goes
    ///   further, dispatching the stream without calling `auth::authorize` at all, so on this path
    ///   the absence of an access refusal is structural rather than a classification detail. That
    ///   posture is a fork-wide decision argued where it belongs, not something this mask surface
    ///   gets to make; revisiting it is an `auth`/`server` change that would land ahead of the
    ///   content checks, exactly where Go puts it.
    /// - `not a flusher` is an assertion about Go's own `http.ResponseWriter` plumbing (can this
    ///   response be streamed at all?). A LocalAPI stream here is a Unix socket that is written and
    ///   flushed directly, so there is no capability to test and nothing to refuse.
    ///
    /// The fields above are the better wire format in almost every respect — self-describing,
    /// impossible to mis-type as an integer, and back-compatible by construction. What they cannot
    /// do is refuse. An unparseable mask is a serde type error rather than a value the daemon looks
    /// at; an unknown bit is simply a field serde ignores; and a forbidden COMBINATION has no shape
    /// in which a caller can even express it, so there is nothing here to rule on.
    ///
    /// **The ruling: the booleans stay, and each of Go's two content refusals is ported as a
    /// cross-field check on the parsed request** — [`watch_usage_refusal`], in the same shape this
    /// fork already uses for Go's one cross-flag usage refusal (`--exit-node-allow-lan-access can
    /// only be used with --exit-node`): the check moves from "is this bit set in an integer" to
    /// "are these two fields both true", Go's message is kept verbatim, and the wire stays
    /// readable. The alternative — carrying Go's integer mask as an extra field and validating it
    /// exactly as Go does — was rejected: this daemon's LocalAPI is its own protocol over a Unix
    /// socket and has never claimed byte compatibility with Go's HTTP LocalAPI, so an integer mask
    /// would buy no interoperability while committing this fork to keeping two spellings of one
    /// subscription in step forever.
    ///
    /// Nothing offered today can trip either refusal. One operand of the rate-limit refusal IS
    /// offered: [`initial_status`](Request::Watch::initial_status) is `NotifyInitialStatus`, a member
    /// of `NotifyRateLimitIncompatibleBits`. The other operand is not: there is no `rate_limit`
    /// field, so the forbidden pair still has no spelling. The day a `rate_limit` field lands, the
    /// check `rate_limit && initial_status` goes into [`watch_usage_refusal`] with Go's message.
    /// Which of Go's bits each field stands for is a mapping rather than an opinion, so it is
    /// written as [`watch_upstream_mask`] and checked by a test instead of asserted in prose. The
    /// ruling is written down here so whoever adds the next field does not have to re-derive it.
    ///
    /// ### `NotifyInProcessNoDisconnect` is not offered here, on purpose
    ///
    /// Its absence is not a gap to file. The bit's own doc in Go's `ipn/backend.go` says what it
    /// marks: a subscriber that must not be disconnected for falling behind, so instead the PRODUCER
    /// blocks until that subscriber catches up — possibly while holding the backend mutex. That is
    /// only ever tolerable for a subscriber inside the process, which is why Go refuses it at the
    /// LocalAPI boundary. Every subscriber in this fork arrives through that boundary — the daemon
    /// has no in-process IPN bus consumer — so the bit would have nobody to describe. Nor could the
    /// stack below honour it: the engine's per-watcher queue is bounded (`ts_runtime`'s
    /// `NOTIFY_BUFFER`, matching Go's `make(chan *ipn.Notify, 128)`) and its producer never blocks
    /// on a full one, it drops. Offering the bit would be offering a promise nothing under it keeps.
    Watch {
        /// Front-load the current connection state (and, in `NeedsLogin`, the auth URL as
        /// [`NotifyView::browse_to_url`]) as the first [`Response::Notify`] frame. The faithful
        /// analogue of Go's `ipn.NotifyInitialState` (`1 << 1`), threaded through to the engine's
        /// [`NotifyWatchOpt::INITIAL_STATE`](tailscale::NotifyWatchOpt::INITIAL_STATE). `#[serde(default)]`
        /// makes it `false` when omitted (so a bare watch still parses); `skip_serializing_if` drops it
        /// from the wire when `false`, preserving the exact `{"cmd":"watch"}` legacy encoding.
        ///
        /// ## The session id rides on this bit
        ///
        /// Setting it also mints a per-connection session id, sent once as
        /// [`NotifyView::session_id`] on the FIRST frame of the watch and never repeated — the
        /// analogue of Go's `WatchNotificationsAs`, which sets `Notify.SessionID` only when the
        /// watcher asked for `NotifyInitialState`. A client that wants the id must store it from that
        /// first frame. It is fresh for every connection and stable for the life of this one.
        ///
        /// On a device-less daemon the engine has no initial state to front-load, so when no
        /// status/prefs/policy snapshot is going out first either, the daemon sends a frame
        /// carrying only the identity fields, so the id still arrives immediately.
        ///
        /// **The id owns foreground serves.** As in Go, a foreground `serve` keys its config on it
        /// ([`ServeConfig::foreground`]) and the daemon deletes that config when this watch ends, for
        /// any reason: the client exits, crashes, is killed or loses its socket (Go
        /// `ipn/ipnlocal/local.go:4057` `defer b.DeleteForegroundSession(sessionID)`). A
        /// `SetServeConfig` that drops the id's entry ends this watch in turn (Go
        /// `ipn/ipnlocal/serve.go:410-425`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_state: bool,
        /// Obsolete bit (`1 << 3`, Go `ObsoleteNotifyInitialNetMap`, `ipn/backend.go:91-100`).
        /// Kept as a deserializable field so clients sending it receive Go v1.106.0's explicit
        /// refusal (`watch_usage_refusal`) instead of silently falling back to a bare watch.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_netmap: bool,
        /// Stream the node's prefs as [`NotifyView::prefs`]: a front-loaded snapshot on subscribe,
        /// then a fresh frame on every prefs change (`up`/`set`/`logout`/`switch`/`reload-config`).
        /// The faithful analogue of Go's `ipn.NotifyInitialPrefs` + ongoing `Notify.Prefs`. Unlike
        /// `initial_state`/`initial_netmap` this is **daemon-built**, not an engine `NotifyWatchOpt`
        /// bit — this fork's prefs are daemon-owned (the engine has no prefs cell), so the daemon
        /// broadcasts them from its own `persist_prefs` chokepoint. Same `#[serde(default)]` +
        /// `skip_serializing_if` back-compat discipline (a bare watch stays `{"cmd":"watch"}`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        prefs: bool,
        /// Stream the effective system policy as [`NotifyView::policy`]: a front-loaded snapshot on
        /// subscribe, then a fresh snapshot whenever the effective policy actually moves. The
        /// analogue of Go's
        /// `ipn.NotifySysPolicyChanges` (`1 << 17`), which makes the first `Notify` carry the current
        /// effective `setting.Snapshot` in `Notify.Policy` and re-sends it — always in full, never as
        /// a delta — on every subsequent policy change.
        ///
        /// Like [`prefs`](Request::Watch::prefs) and unlike `initial_state`/`initial_netmap` this is
        /// **daemon-built**, not an engine `NotifyWatchOpt` bit: the policy registry lives in the
        /// daemon, not the engine.
        ///
        /// ## What "on change" means in THIS build — read before relying on it
        ///
        /// Go registers real change sources (a Windows registry watcher; a handle a management agent
        /// writes through) and pushes the moment one of them moves — and *only* then: its
        /// `rsop.(*Policy).reloadNow` invokes the change callbacks under
        /// `if old != nil && !old.EqualItems(new)`, so a re-resolve landing on the same items
        /// notifies nobody. This build enforces the same guard.
        ///
        /// This build has exactly one source, the `--syspolicy-file` JSON document, which is read
        /// once at startup and — exactly as in Go, whose `JSONPolicyStore` captures the file at
        /// construction — never re-read. A `syspolicy reload` therefore re-resolves the very rows a
        /// watcher already holds, and emits **no frame**. So the honest contract here is the initial
        /// snapshot, and after it a frame only if the effective policy actually moves; with this
        /// daemon's single captured source, the source being registered at startup is the one moment
        /// that can happen. An administrator who edits the policy file behind the daemon's back is
        /// not seen until the daemon restarts. Promising more than that would be promising a watch
        /// this build cannot perform, and emitting an unchanged frame on every reload would be
        /// promising it while delivering nothing: the field's meaning is *changed*, so a frame that
        /// repeats the watcher's own rows asserts something untrue.
        ///
        /// Even so, this is the difference between a watcher that can see policy and one that
        /// cannot. Policy outranks local prefs on every write here, so a `tnet set` that appears to
        /// do nothing is explained by a policy row, and the front-loaded snapshot is how a watcher
        /// gets that row without a second round trip.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        policy: bool,
        /// Front-load the node's exit-node suggestion as [`NotifyView::suggested_exit_node`] — the
        /// stable node id of the best exit node available to this node. The analogue of Go's
        /// `ipn.NotifyInitialSuggestedExitNode` (`1 << 10`), which only asks for the FIRST notify to
        /// carry `Notify.SuggestedExitNode`.
        ///
        /// Like [`prefs`](Request::Watch::prefs) and [`policy`](Request::Watch::policy) — and unlike
        /// `initial_state`/`initial_netmap` — this is **daemon-built**, not an engine `NotifyWatchOpt`
        /// bit: the engine's bus has no `SuggestedExitNode` field.
        ///
        /// The front-load is computed once, when the watch subscribes, and carries that
        /// computation's answer: the id, or `""` when no candidate is eligible. When nothing is
        /// computed, no front-load is sent. That covers a node with no device (no netmap, Go's
        /// `ErrNoPreferredDERP`) and an engine error. It also covers a device that is not
        /// `Running`, or that does not answer in a bounded time: a `NeedsLogin` engine here would
        /// not answer until the node was authorised, where Go's error arm returns at once. It is
        /// its own frame, after the `initial_status`, `prefs` and `policy` front-loads, and it is
        /// not repeated when a later `up` brings a new device.
        ///
        /// The ongoing half does NOT depend on this bit. Go's `suggestExitNodeLocked` sends a changed
        /// suggestion to `allClients`, so every masked watch receives it whatever its mask. The daemon
        /// recomputes the suggestion on every netmap from the engine and whenever
        /// `AllowedSuggestedExitNodes` resolves to a different set, as Go does, as well as on each
        /// `exit-node suggest`; a frame goes out only when the answer differs from the last one. An
        /// empty id is such a change: it tells the watcher that no exit node is suggested any more.
        /// The remembered id is forgotten, silently, on `logout` and on every profile change (Go's
        /// `resetForProfileChangeLocked`), so a pick from one tailnet is never the baseline on
        /// another.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        suggested_exit_node: bool,
        /// Front-load a [`StatusReport`] as the session's first [`Response::Notify`] frame, in
        /// [`NotifyView::initial_status`]. The analogue of Go's `ipn.NotifyInitialStatus` (`1 << 14`,
        /// `ipn/backend.go:151-163`).
        ///
        /// Per-peer entries (`StatusReport::peers`) are populated only when the watcher also sets
        /// [`peer_changes`](Request::Watch::peer_changes) or
        /// [`peer_patches`](Request::Watch::peer_patches), matching Go v1.106.0
        /// (`ipn/ipnlocal/local.go:4077-4088`). Sent once per session (and replayed on
        /// [`Request::ResumeIpnBus`]).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_status: bool,
        /// Opt into peer-set delta notifications (`ipn.NotifyPeerChanges`, `1 << 12`,
        /// `ipn/backend.go:123-142`) and populate peers in [`NotifyView::initial_status`]
        /// (`ipn/ipnlocal/local.go:4077-4088`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        peer_changes: bool,
        /// Opt into narrow per-field peer patches (`ipn.NotifyPeerPatches`, `1 << 15`,
        /// `ipn/backend.go:165-178`). Implies [`peer_changes`](Request::Watch::peer_changes) and
        /// populates peers in [`NotifyView::initial_status`] (`ipn/ipnlocal/local.go:4077-4088`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        peer_patches: bool,
        /// Suspend the watcher instead of closing it when it falls behind (`ipn.NotifySuspendWhenBehind`,
        /// `1 << 19`, `ipn/backend.go:214-227`). On lag the daemon emits one [`NotifyView`] with
        /// [`NotifyView::suspended`] set and holds the stream open until [`Request::ResumeIpnBus`]
        /// replays the initial snapshot. Requires [`initial_state`](Request::Watch::initial_state)
        /// (`ipn/backend.go:316-319`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        suspend_when_behind: bool,
        /// Send [`NotifyView::engine`] every 2 seconds (`ipn.NotifyWatchEngineUpdates`, `1 << 0`,
        /// Go `ipn/backend.go:86`, `ipn/ipnlocal/local.go:4052,4239-4252`). The first one comes
        /// after 2 seconds, as in Go. Go's poll reaches every other watcher too, which its own
        /// comment calls an accident; here only a watch with this bit gets the frames.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        engine_updates: bool,
        /// Front-load current Taildrive shares (`ipn.NotifyInitialDriveShares`, `1 << 5`,
        /// Go `ipn/backend.go:103`, `cmd/tailscale/cli/debug.go:277`). Refused: there is no
        /// Taildrive here, so there are no shares to report ([`watch_usage_refusal`]).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_drive_shares: bool,
        /// Front-load current Taildrop outgoing files (`ipn.NotifyInitialOutgoingFiles`, `1 << 6`,
        /// Go `ipn/backend.go:104`, `cmd/tailscale/cli/debug.go:278`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_outgoing_files: bool,
        /// Front-load current health state (`ipn.NotifyInitialHealthState`, `1 << 7`,
        /// Go `ipn/backend.go:106`, `cmd/tailscale/cli/debug.go:279`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_health: bool,
        /// Include PrimaryActions in health state (`ipn.NotifyHealthActions`, `1 << 9`,
        /// Go `ipn/backend.go:117`, `cmd/tailscale/cli/debug.go:280`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        health_actions: bool,
        /// Front-load [`NotifyView::client_version`], if control sent one and the update-check pref
        /// is on (`ipn.NotifyInitialClientVersion`, `1 << 11`, Go `ipn/backend.go:121`,
        /// `ipn/ipnlocal/local.go:4134-4138`). A version that control sends later reaches every
        /// masked watch, as in Go (`ipn/ipnlocal/local.go:4738-4749`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        initial_client_version: bool,
        /// Send [`NotifyView::peer_state`]: the current WireGuard session states first, then each
        /// change (`ipn.NotifyPeerWireGuardState`, `1 << 18`, Go `ipn/backend.go:207-212`).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        peer_wireguard_state: bool,
    },
    /// Resume a watch-ipn-bus session suspended for falling behind (Go `serveResumeIPNBus`,
    /// `ipn/localapi/localapi.go:931-947`, `ipn/ipnlocal/local.go:4183-4210`). Read-gated like
    /// `watch`. Returns `Response::Error` if the session does not exist.
    ResumeIpnBus {
        /// The `session_id` delivered on the watch's first `Notify` frame.
        session: String,
    },
    /// Bring the node up (`WantRunning = true`), optionally (re)setting login/config fields.
    Up {
        /// Pre-auth key for non-interactive registration.
        authkey: Option<String>,
        /// Override the control server URL.
        control_url: Option<String>,
        /// Override the requested hostname.
        hostname: Option<String>,
        /// Use a real kernel TUN interface (`TransportMode::Tun`) instead of the userspace netstack.
        /// `None` leaves the persisted pref unchanged; `Some(true/false)` sets it. Requires a daemon
        /// built with the `tun` feature + root; the daemon fails loudly otherwise. `#[serde(default)]`
        /// keeps the wire backward-compatible with clients that omit it.
        #[serde(default)]
        tun: Option<bool>,
        /// Desired TUN interface name (only meaningful with `tun: Some(true)`).
        #[serde(default)]
        tun_name: Option<String>,
        /// TUN interface MTU (only meaningful with `tun: Some(true)`).
        #[serde(default)]
        tun_mtu: Option<u16>,
        /// Exit-node selector override (route this node's egress through a peer exit node), by IP or
        /// MagicDNS name. Double `Option`: outer = "leave pref unchanged" (`None`), inner = the value
        /// (`Some(None)` clears = stop using an exit node; `Some(Some(sel))` sets it).
        ///
        /// `double_option` is load-bearing here: it maps an ABSENT key → `None` (unchanged) but a
        /// present JSON `null` → `Some(None)` (clear). Plain `#[serde(default)]` collapses both to
        /// `None`, which would make the "clear my exit node" command silently deserialize as a no-op
        /// (caught by `request_up_exit_and_advertise_round_trip_and_back_compat`). `skip_serializing_if`
        /// keeps an unchanged field off the wire so it stays backward-compatible with older daemons.
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        exit_node: Option<Option<String>>,
        /// Advertise this node as an exit node (`None` leaves the pref unchanged; `Some(b)` sets it).
        #[serde(default)]
        advertise_exit_node: Option<bool>,
        /// Subnet routes (CIDRs) this node advertises. `None` leaves the pref unchanged; `Some(vec)`
        /// replaces the set (`Some([])` clears).
        #[serde(default)]
        advertise_routes: Option<Vec<String>>,
        /// ACL tags this node requests (Go `--advertise-tags`, each `tag:<name>`). `None` unchanged;
        /// `Some(vec)` replaces (`Some([])` clears). A value with no colon at all is completed to
        /// `tag:<value>` by the daemon (Go does this in its CLI), so a caller may send either form.
        /// `#[serde(default)]` keeps the wire back-compatible.
        #[serde(default)]
        advertise_tags: Option<Vec<String>>,
        /// Accept (and route to) subnet routes advertised by peers (Go `tailscale up
        /// --accept-routes`). `None` leaves the pref unchanged; `Some(b)` sets it. `#[serde(default)]`
        /// keeps the wire backward-compatible with clients that omit it.
        #[serde(default)]
        accept_routes: Option<bool>,
        /// Accept the tailnet's MagicDNS config (Go `tailscale up --accept-dns`, default-on). `None`
        /// leaves the pref unchanged; `Some(b)` sets it. `#[serde(default)]` keeps the wire back-compat.
        #[serde(default)]
        accept_dns: Option<bool>,
        /// Shields-up: block inbound peer connections terminating on this node (Go `--shields-up`).
        /// `None` leaves the pref unchanged; `Some(b)` sets it. `#[serde(default)]` keeps the wire
        /// backward-compatible with clients that omit it.
        #[serde(default)]
        shields_up: Option<bool>,
        /// Run the Tailscale SSH server (`None` leaves the pref unchanged; `Some(b)` sets it).
        /// Requires a daemon built with the `ssh` feature + root; the daemon fails loudly otherwise.
        #[serde(default)]
        ssh: Option<bool>,
        /// Operator: the OS username allowed to drive the daemon without root (Go `tailscale up
        /// --operator`). Double `Option` with `double_option` for the same reason as
        /// [`exit_node`](Request::Up::exit_node): an ABSENT key is "unchanged" (`None`) while a
        /// present `null` is "clear the operator" (`Some(None)`), which a plain `#[serde(default)]`
        /// would collapse into a silent no-op.
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        operator: Option<Option<String>>,
        /// Allow a peer using this node as an exit node to reach this node's local LAN (Go
        /// `tailscale up --exit-node-allow-lan-access`). `None` unchanged; `Some(b)` sets it.
        #[serde(default)]
        exit_node_allow_lan_access: Option<bool>,
        /// Changes to the Linux router settings (Go `--snat-subnet-routes`, `--stateful-filtering`
        /// and `--netfilter-mode`). An absent key leaves its setting unchanged.
        #[serde(
            default,
            skip_serializing_if = "crate::prefs::LinuxNetfilterEdit::is_empty"
        )]
        linux_netfilter: crate::prefs::LinuxNetfilterEdit,
        /// Advertise this node as an app connector (Go `tailscale up --advertise-connector`). `None`
        /// unchanged; `Some(b)` sets it.
        #[serde(default)]
        advertise_connector: Option<bool>,
        /// Allow the management plane to gather device-posture information (Go `tailscale up
        /// --report-posture`). `None` unchanged; `Some(b)` sets it.
        #[serde(default)]
        report_posture: Option<bool>,
        /// Reset every up-managed pref this command does **not** mention back to its default before
        /// applying the named overrides (Go `tailscale up --reset`). This is the one path where `up`
        /// is a true wholesale REPLACE rather than a PATCH. It also SKIPS the accidental-revert guard
        /// (the operator is explicitly opting into "unmentioned settings revert to defaults"), so the
        /// daemon never returns [`Response::RevertGuard`] for a `--reset` up. `#[serde(default)]` keeps
        /// the wire backward-compatible with clients that omit it.
        #[serde(default)]
        reset: bool,
        /// Log in again (Go `tailscale up --force-reauth`). A node that control has accepted keeps its
        /// key and goes on working until the new login is finished; [`StatusReport::login`] tells how
        /// far it is and [`StatusReport::auth_url`] has the URL to visit. Any other node registers
        /// with a new key. This is a **lifecycle action, not a pref**: it changes no persisted
        /// setting, so it is NOT part of the accidental-revert guard / `--reset` lockstep, and a bare
        /// `up --force-reauth` (no other flags) stays a bare up (never trips the guard).
        /// `#[serde(default)]` keeps the wire backward-compatible with clients that omit it.
        #[serde(default)]
        force_reauth: bool,
        /// Register as an ephemeral node (Go `tailscale up --ephemeral`). `None` leaves the pref
        /// unchanged; `Some(b)` sets it. A registration-time intent (default-false/persistent for a
        /// fresh node). `#[serde(default)]` keeps the wire backward-compatible with clients that omit it.
        #[serde(default)]
        ephemeral: Option<bool>,
        /// Workload-identity-federation (WIF) / OAuth registration credentials (Go `tailscale up
        /// --client-id/--client-secret/--id-token/--audience`). Like [`authkey`](Request::Up::authkey)
        /// these are **registration-time-only and NOT prefs** (Go marks them "prefless"): the engine
        /// exchanges an OAuth client secret or an IdP-issued OIDC token for a real auth key during
        /// registration (engine `identity-federation` feature), and nothing is persisted. They are
        /// carried on the wire only when the operator passes them, exposed once from the CLI's
        /// `SecretString`s. Precedence mirrors Go: an explicit `authkey` wins, else `client_secret`
        /// (used as the OAuth secret), else the WIF `id_token`/`audience` exchange. All four default to
        /// absent and `#[serde(default)]` keeps the wire backward-compatible. The daemon refuses them
        /// with a clear error unless built with the `identity-federation` feature (never silently
        /// ignored — honest-omission). `client_secret`/`id_token` are secrets; the CLI holds them in
        /// `SecretString` and the daemon hands them straight to the engine without logging.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
        /// How many times to try the exchange of these credentials when it fails for a moment (Go
        /// `--auth-exchange-attempts`, 1 when absent). Without credentials it does nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_exchange_attempts: Option<u32>,
        /// When set, refuse the `up` unless the daemon's active profile id matches this value
        /// under the same lock that applies the settings, before anything is stored. `tnet login`
        /// sets this to the empty profile returned by [`Request::SwitchToEmptyProfile`] so a
        /// concurrent profile switch between the two requests cannot apply login settings to
        /// another profile. `#[serde(default)]` keeps the wire backward-compatible with older
        /// clients that omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_profile: Option<String>,
    },
    /// Change individual prefs on the node **without** a full up/down cycle (the analogue of Go's
    /// `tailscale set`). Every field is the same "leave unchanged unless named" sentinel as
    /// [`Up`](Request::Up)'s overrides. Unlike `Up`, `Set` never (re)authenticates and never flips
    /// `want_running` — it only patches the named prefs and reconciles the live engine: `exit_node`
    /// is applied **live** (the engine has a runtime setter, no reconnect), while prefs with no live
    /// setter (`hostname` / `accept_routes` / `advertise_*`) take effect by reconfiguring a running
    /// device (or simply persist if the node is down, applying on the next `up`).
    Set {
        /// Requested hostname.
        #[serde(default)]
        hostname: Option<String>,
        /// Accept (and route to) subnet routes advertised by peers.
        #[serde(default)]
        accept_routes: Option<bool>,
        /// Accept the tailnet's MagicDNS config (Go `tailscale set --accept-dns`). `None` unchanged;
        /// `Some(b)` sets it. Applied LIVE on a running device (`Device::set_accept_dns`).
        #[serde(default)]
        accept_dns: Option<bool>,
        /// Shields-up: block inbound peer connections terminating on this node (Go `--shields-up`).
        /// `None` unchanged; `Some(b)` sets it. Takes effect by reconfiguring a running device.
        #[serde(default)]
        shields_up: Option<bool>,
        /// Exit-node selector override — applied LIVE when a device is up (no reconnect). Double
        /// `Option` with `double_option`: absent = unchanged (`None`), present `null` = clear
        /// (`Some(None)`), present value = set (`Some(Some(sel))`). See [`Up`](Request::Up)'s field.
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        exit_node: Option<Option<String>>,
        /// Advertise this node as an exit node (`None` unchanged; `Some(b)` sets it).
        #[serde(default)]
        advertise_exit_node: Option<bool>,
        /// Subnet routes (CIDRs) this node advertises (`None` unchanged; `Some(vec)` replaces,
        /// `Some([])` clears).
        #[serde(default)]
        advertise_routes: Option<Vec<String>>,
        /// ACL tags this node requests (`None` unchanged; `Some(vec)` replaces, `Some([])` clears;
        /// each `tag:<name>`, or a colon-less value the daemon completes to `tag:<value>`).
        #[serde(default)]
        advertise_tags: Option<Vec<String>>,
        /// Run the Tailscale SSH server (`None` unchanged; `Some(b)` sets it). Toggling SSH via
        /// `set` rebuilds the running device (the SSH server task is tied to the device lifecycle).
        #[serde(default)]
        ssh: Option<bool>,
        /// Advertise this node as an app connector (Go `tailscale set --advertise-connector`). `None`
        /// unchanged; `Some(b)` sets it. Reaches control via `Hostinfo.AppConnector`, so changing it
        /// on a running node rebuilds the device (a brief reconnect).
        #[serde(default)]
        advertise_connector: Option<bool>,
        /// Accept admin-console-triggered auto-updates (Go `tailscale set --auto-update`). `None`
        /// unchanged; `Some(b)` sets it. Reaches control via `Hostinfo.AllowsUpdate`, so changing it
        /// on a running node rebuilds the device (a brief reconnect).
        #[serde(default)]
        auto_update: Option<bool>,
        /// Check for available updates in the background (Go `tailscale set --update-check`). `None`
        /// unchanged; `Some(b)` sets it.
        #[serde(default)]
        update_check: Option<bool>,
        /// Operator username (Go `tailscale set --operator`). Double `Option`, same encoding as
        /// [`Up`](Request::Up)'s: absent = unchanged, `null` = clear, value = set.
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        operator: Option<Option<String>>,
        /// Login-profile nickname (Go `tailscale set --nickname`). Double `Option`: absent =
        /// unchanged, `null` = clear, value = set.
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        nickname: Option<Option<String>>,
        /// Allow the management plane to gather device-posture information (Go `tailscale set
        /// --report-posture`). `None` unchanged; `Some(b)` sets it.
        #[serde(default)]
        report_posture: Option<bool>,
        /// Run the local web client (Go `tailscale set --webclient`). `None` unchanged; `Some(b)`
        /// sets it.
        #[serde(default)]
        webclient: Option<bool>,
        /// Allow a peer using this node as an exit node to reach this node's local LAN (Go
        /// `tailscale set --exit-node-allow-lan-access`). `None` unchanged; `Some(b)` sets it.
        #[serde(default)]
        exit_node_allow_lan_access: Option<bool>,
        /// Changes to the Linux router settings (Go `--snat-subnet-routes`, `--stateful-filtering`
        /// and `--netfilter-mode`). An absent key leaves its setting unchanged.
        #[serde(
            default,
            skip_serializing_if = "crate::prefs::LinuxNetfilterEdit::is_empty"
        )]
        linux_netfilter: crate::prefs::LinuxNetfilterEdit,
        /// When set, refuse the `set` unless the daemon's active profile id matches this value
        /// under the same lock that applies the settings, before anything is stored. `tnet login
        /// --nickname` sets this to the empty profile returned by [`Request::SwitchToEmptyProfile`]
        /// so a concurrent profile switch cannot rename another profile. `#[serde(default)]` keeps
        /// the wire backward-compatible with older clients that omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_profile: Option<String>,
    },
    /// Report the daemon's own version (Go `tailscale version --daemon` reads `Status.Version`).
    /// Read-only — gated like [`Status`](Request::Status).
    Version,
    /// Report the node's current preferences (Go `tailscale get` / the `GetPrefs` LocalAPI). Replies
    /// with a [`PrefsView`] projection of the persisted prefs. Read-only — gated like
    /// [`Status`](Request::Status). Distinct from the prefs embedded in a full [`Status`] report: this
    /// is the focused "just the prefs" query `tnet get` uses, with no netmap/peer round-trip.
    GetPrefs,
    /// List the known profiles (Go `tailscale switch --list`). Replies with [`Response::Profiles`].
    /// Read-only — gated like [`Status`](Request::Status).
    ProfileList,
    /// Snapshot the node's client metrics in Prometheus text format (Go `tailscale metrics`). Replies
    /// with [`Response::Metrics`]. A WRITE for authorization purposes — Go gates `serveMetrics` on
    /// `PermitWrite` ("out of paranoia that the metrics might contain something sensitive"), so it is
    /// gated like `up`/`down` (root/same-uid), not like a status read. Requires the node to be up
    /// (metrics come from the live engine).
    Metrics,
    /// Report Tailnet Lock (TKA) status (Go `tailscale lock status`, read-only subset). Replies with
    /// [`Response::Lock`]. Read-only — gated like [`Status`](Request::Status).
    LockStatus,
    /// Read the Tailnet Lock update-chain history (Go `tailscale lock log`, i.e. Go
    /// `LocalClient.NetworkLockLog`). Replies with [`Response::LockLog`]. Read-only — gated like
    /// [`Status`](Request::Status): the engine reads the node's already-synced + verified AUM chain
    /// locally, with no control round-trip and no mutation. `limit` caps how many entries come back,
    /// counted from the chain head (newest) backwards; the CLI defaults it to Go's `--limit` default
    /// of 50.
    LockLog { limit: usize },
    /// Initialize Tailnet Lock for the tailnet (Go `tailscale lock init`; LocalAPI `tka/init`,
    /// `ipn/localapi/tailnetlock.go:83-119`). Replies with [`Response::Ok`]/[`Response::Error`]. A
    /// **write**: it establishes tailnet-wide trust. Requires the node to be up.
    LockInit {
        /// The keys that may sign nodes and change the lock. This node's own key must be one of them.
        /// Only `key` and `votes` count.
        trusted_keys: Vec<LockTrustedKey>,
        /// The hex-encoded values of the disablement secrets. A value does not reveal its secret.
        disablement_values: Vec<String>,
        /// One more disablement secret, hex-encoded, for control to keep. Its value must also be in
        /// `disablement_values`. Never logged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        support_disablement: Option<String>,
    },
    /// Add or remove trusted keys (Go `tailscale lock add` and `lock remove`; LocalAPI `tka/modify`,
    /// `ipn/localapi/tailnetlock.go:123-148`). Replies with [`Response::Ok`]/[`Response::Error`]. A
    /// **write**. Requires the node to be up, and its own key to be trusted.
    LockModify {
        /// The keys to add. Only `key` and `votes` count.
        #[serde(default)]
        add: Vec<LockTrustedKey>,
        /// The keys to remove, `tlpub:<hex>`.
        #[serde(default)]
        remove: Vec<String>,
    },
    /// List the node signatures that end when a trusted key is removed (LocalAPI `tka/affected-sigs`,
    /// `ipn/localapi/tailnetlock.go:292-315`). Replies with [`Response::LockSigs`]. A read, as in Go:
    /// signatures are public. Requires the node to be up.
    LockAffectedSigs {
        /// The key, `tlpub:<hex>`.
        key: String,
    },
    /// Sign a node key, so that the node may connect in the locked tailnet (Go `tailscale lock sign
    /// <node-key>`; LocalAPI `tka/sign`, `ipn/localapi/tailnetlock.go:55-81`). Replies with
    /// [`Response::Ok`]/[`Response::Error`]. A **write**. Requires the node to be up, and its own key
    /// to be trusted.
    LockSign {
        /// The key of the node, `nodekey:<hex>`.
        node_key: String,
        /// The node's tailnet lock key, `tlpub:<hex>`. The node can then change its node key later
        /// without another signature.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rotation_key: Option<String>,
    },
    /// Sign an auth key, so that nodes that log in with it may connect in the locked tailnet (Go
    /// `tailscale lock sign <auth-key>`, `cmd/tailscale/cli/tailnet-lock.go:747-798`). Replies with
    /// [`Response::LockAuthKey`]. A **write**: it adds a trusted key. Requires the node to be up, and
    /// its own key to be trusted. The auth key is never logged.
    LockSignAuthKey {
        /// The auth key.
        auth_key: String,
    },
    /// Start to revoke trusted keys, also for the past (Go `tailscale lock revoke-keys <key>...`;
    /// LocalAPI `tka/generate-recovery-aum`, `ipn/localapi/tailnetlock.go:318-353`). Replies with
    /// [`Response::LockRecovery`]. Nothing is sent to control. A **write**. Requires the node to be up.
    LockRecoveryStart {
        /// The keys to revoke, `tlpub:<hex>`.
        remove: Vec<String>,
        /// The base32 hash of the last change to keep. Without it the engine finds that change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fork_from: Option<String>,
    },
    /// Add this node's signature to a recovery (Go `lock revoke-keys --cosign`; LocalAPI
    /// `tka/cosign-recovery-aum`, `ipn/localapi/tailnetlock.go:355-384`). Replies with
    /// [`Response::LockRecovery`]. Nothing is sent to control. A **write**. Requires the node to be up.
    LockRecoveryCosign {
        /// The recovery, as hex-encoded CBOR.
        recovery: String,
    },
    /// Send a recovery to control (Go `lock revoke-keys --finish`; LocalAPI
    /// `tka/submit-recovery-aum`, `ipn/localapi/tailnetlock.go:386-413`). Replies with
    /// [`Response::Ok`]/[`Response::Error`]. A **write**. Requires the node to be up.
    LockRecoveryFinish {
        /// The recovery, as hex-encoded CBOR.
        recovery: String,
    },
    /// Disable Tailnet Lock for the tailnet by presenting the disablement secret (Go `tailscale lock
    /// disable`). Submits to control; replies with [`Response::Ok`]/[`Response::Error`]. A **write**,
    /// and a tailnet-wide irreversible one — gated like `up`/`down`. Requires the node to be up.
    /// `secret_hex` is the hex-encoded disablement secret (the daemon decodes it to the raw bytes the
    /// engine's `tka_disable` expects). The secret is operator-supplied; it is never logged.
    LockDisable { secret_hex: String },
    /// Disable Tailnet Lock on THIS node only (Go `tailscale lock local-disable`,
    /// `cmd/tailscale/cli/tailnet-lock.go:570-590`; LocalAPI `tka/force-local-disable`,
    /// `ipn/localapi/tailnetlock.go:237-259`; backend `TailnetLockForceLocalDisable`,
    /// `ipn/ipnlocal/tailnet-lock.go:813-835`). The node stops enforcing the lock, so it accepts
    /// traffic from locked-out peers; it does NOT let this node reach a locked tailnet, and nothing is
    /// sent to control. The engine records the current authority's state id as disallowed (so the
    /// same lock is not bootstrapped again on the next sync) and removes the stored chain. Replies with
    /// [`Response::Ok`]/[`Response::Error`]. A **write**, gated like `lock disable` (Go
    /// `tailnet-lock modify access denied`). Requires the node to be up.
    LockLocalDisable,
    /// Report the control-pushed MagicDNS configuration (Go `tailscale dns status`). Replies with
    /// [`Response::DnsStatus`]. Read-only — gated like [`Status`](Request::Status). Requires the node
    /// to be up (the config comes from the live engine's netmap).
    DnsStatus,
    /// Resolve a name through the node's own MagicDNS path (Go `tailscale dns query`). Replies with
    /// [`Response::DnsQuery`]. Read-only — gated like [`Status`](Request::Status). Requires the node
    /// to be up (the query runs through the live engine's MagicDNS forwarder). `qtype` is the numeric
    /// RFC 1035 TYPE (the CLI maps the name → number); the daemon passes it straight to the engine.
    DnsQuery {
        /// The DNS name to resolve.
        name: String,
        /// The numeric DNS query type (1=A, 28=AAAA, 12=PTR, …).
        qtype: u16,
    },
    /// Report the operating system's base DNS configuration: the resolvers and search domains the
    /// host had before this node changed anything (Go `dns-osconfig`,
    /// `ipn/localapi/localapi.go:130,1707-1745`, consumed by `tailscale dns status --all` at
    /// `cmd/tailscale/cli/dns-status.go:161-176`). Replies with [`Response::DnsOsConfig`], or with
    /// Go's `getting OS base config is not supported` error where Go's DNS manager for the same setup
    /// cannot read one. A **write**: Go requires write access "for privacy reasons" (`dns-osconfig dump
    /// access denied`). Does not need the node up.
    DnsOsConfig,
    /// Check the network now (Go `tailscale netcheck`, which probes in the CLI itself): is UDP
    /// blocked, which public address does the node have, and how far are the DERP regions? Replies
    /// with [`Response::Netcheck`]. The node's own last report stays as it is. Read-only without a
    /// bind address and port. With one, the daemon opens that socket for the caller, so that needs
    /// write access.
    Netcheck {
        /// The local address to probe from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind_address: Option<std::net::IpAddr>,
        /// The local UDP port to probe from; 0 lets the system choose.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bind_port: Option<u16>,
    },
    /// Ask the daemon to suggest the best available exit node (Go `tailscale exit-node suggest` →
    /// `LocalClient.SuggestExitNode`). Replies with [`Response::ExitNodeSuggestion`] carrying the
    /// suggested node — or `None` when no eligible candidate passes `AllowedSuggestedExitNodes`
    /// (Go's empty response, not an error).
    /// Read-only — it computes a suggestion from the netmap + latency, mutating
    /// nothing (gated like [`Status`](Request::Status)). Requires the node to be up.
    SuggestExitNode,
    /// Report the Tailscale **Services** (VIPs) this node can reach (Go `tailscale service list` →
    /// the LocalAPI `services` verb). Replies with [`Response::Services`]. Read-only — Go's
    /// `serveServices` is a GET that only reads the netmap, so this is classified like
    /// [`Status`](Request::Status). Requires the node to be up: the Service set is decoded from the
    /// **self node's** capability map, which only exists once control has sent a netmap (Go's handler
    /// answers `503 no netmap` in the same situation).
    Services,
    /// Report the effective system policy / MDM configuration (Go `tailscale syspolicy list`).
    /// Replies with [`Response::Policy`]. Read-only — Go gates BOTH `list` and `reload` on
    /// `PermitRead` (the LocalAPI `policy/` handler checks only `PermitRead`), so this is classified
    /// like [`Status`](Request::Status). Node-up-independent: policy resolution reads OS/registered
    /// policy stores, not the netmap, so it works whether or not the node is up. On a Linux/Unix host
    /// no policy store is registered, so the reply is an empty-but-valid snapshot (the CLI prints "No
    /// policy settings") — matching Go's runtime behavior on those platforms.
    SyspolicyList,
    /// Force a re-read + re-merge of the effective system policy (Go `tailscale syspolicy reload`).
    /// Replies with [`Response::Policy`]. Despite being a "reload", it mutates **no node state** — it
    /// re-reads the external policy sources — so Go gates it on `PermitRead` (same handler as
    /// `list`), and this is classified read-only like [`SyspolicyList`](Request::SyspolicyList). With
    /// no registered policy store (Linux/Unix) the forced re-read re-merges zero sources and yields
    /// the same empty snapshot as `list`.
    SyspolicyReload,
    /// Check whether the OS is configured to forward IP traffic — a subnet-router / exit-node
    /// readiness diagnostic (Go `tailscale`'s `check-ip-forwarding` LocalAPI, called by `up`/`set` on
    /// the advertise-routes path). Replies with [`Response::IpForwardingCheck`] carrying a `warning`
    /// string (empty = all good). Read-only — gated like [`Status`](Request::Status); node-up
    /// independent (it reads OS sysctls, not the netmap). FAITHFUL OS-SPECIFICITY (matches Go): in
    /// netstack mode there is nothing to check (the kernel does not forward — userspace does), so the
    /// warning is always empty; on Linux with a kernel TUN it reads `/proc/sys/net/ipv4/ip_forward`
    /// and `/proc/sys/net/ipv6/conf/all/forwarding`; on macOS/other it is a no-op (empty), exactly as
    /// Go's `netutil.CheckIPForwarding` returns `nil` off Linux/BSD.
    CheckIpForwarding,
    /// Validate a prospective set of prefs WITHOUT applying them (Go `tailscale`'s `check-prefs`
    /// LocalAPI → `LocalBackend.CheckPrefs`, called by `up`/`set` to fail fast). Replies with
    /// [`Response::Ok`] on success or [`Response::Error`] naming the violation(s). A **write** (Go
    /// gates `serveCheckPrefs` on `PermitWrite`), but it MUTATES NOTHING — it only runs the same
    /// validation the bring-up path would. This fork mirrors the subset of Go's rule chain that maps
    /// to its prefs: the exit-node-vs-advertise-exit-node conflict, SSH-server capability,
    /// advertise-route CIDR masking, and the auto-update opt-in an installation that can never
    /// replace its own binary must not make (Go's operator/profile/config-lock rules reference prefs
    /// this fork does not model). The fields are the same "leave unchanged unless named"
    /// sentinels as [`Set`](Request::Set) — a check validates the prospective combined posture.
    CheckPrefs {
        /// Prospective exit-node selector (same double-option semantics as [`Set::exit_node`]).
        #[serde(
            default,
            with = "::serde_with::rust::double_option",
            skip_serializing_if = "Option::is_none"
        )]
        exit_node: Option<Option<String>>,
        /// Prospective advertise-exit-node intent.
        #[serde(default)]
        advertise_exit_node: Option<bool>,
        /// Prospective advertised subnet routes (CIDRs).
        #[serde(default)]
        advertise_routes: Option<Vec<String>>,
        /// Prospective SSH-server enable intent.
        #[serde(default)]
        ssh: Option<bool>,
        /// Prospective auto-update opt-in (Go's `AutoUpdate.Apply` `opt.Bool`): `Some(true)` opts
        /// in, `Some(false)` declines, absent leaves the current preference.
        #[serde(default)]
        auto_update: Option<bool>,
        /// Optional full [`Prefs`](crate::prefs::Prefs) to validate directly (Go `serveCheckPrefs`,
        /// `ipn/localapi/localapi.go:1060-1081`). When `Some`, validation runs against this full
        /// `Prefs` as the base posture instead of the daemon's current persisted prefs (any
        /// individual override fields above still apply on top if also provided). When `None`, the
        /// individual override fields are composed over the daemon's current prefs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefs: Option<Box<crate::prefs::Prefs>>,
    },
    /// Provision (or fetch) a TLS certificate + key for `domain` via the tailnet's ACME flow (Go
    /// `tailscale cert <domain>`). Replies with [`Response::Cert`] carrying the leaf+chain and the
    /// private key as PEM. Requires the node to be up (issuance goes through the live engine's
    /// control connection) AND a daemon built with the `acme` cargo feature; without it the daemon
    /// fails closed with a clear error (never a self-signed cert). Gated like [`Status`](Request::Status)
    /// for read; issuance itself is a control round-trip, not a local mutation of node prefs.
    Cert {
        /// The DNS name to certify — must be one of the tailnet's `CertDomains` (Go validates the
        /// same; an arbitrary domain is refused by control/ACME).
        domain: String,
        /// The caller's minimum acceptable remaining validity, in whole seconds (Go `tailscale cert
        /// --min-validity`, which reaches Go's daemon as the `min_validity` query parameter of
        /// `LocalClient.CertPairWithValidity`). `None` = no minimum (Go's zero duration), which is
        /// what an older client that omits the field sends.
        ///
        /// HONEST SCOPE: Go renews a *cached* cert when less than this much of its lifetime remains.
        /// This fork's engine keeps no cert cache — every call issues fresh — so the engine accepts
        /// the value for signature compatibility and a freshly issued (full-lifetime) cert satisfies
        /// any minimum. The field is wired end to end rather than dropped at the CLI so the day the
        /// engine grows a cache, the operator's request is already arriving here.
        ///
        /// Whole seconds: an ACME certificate's lifetime is measured in days, so sub-second
        /// precision would be noise on the wire (the CLI parses Go's duration grammar and floors).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_validity_secs: Option<u64>,
    },
    /// Produce a shareable diagnostic marker (Go `tailscale bugreport`). Replies with
    /// [`Response::BugReport`]. Read-only. NOTE: Go uploads logs to logtail and returns the log id;
    /// this fork has no log-upload backend, so the marker is a LOCAL diagnostic identifier only (it is
    /// not a server-retrievable log id — see the daemon's `bugreport` builder + the CLI note).
    BugReport {
        /// An optional operator note (Go `bugreport [note]`) appended to the marker. `None` when the
        /// positional was omitted. `#[serde(default)]` + `skip_serializing_if` keep the wire
        /// backward-compatible (an older client sends the bare variant, which deserializes to `None`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        /// Run the extra diagnostic pass (Go `bugreport --diagnose` →
        /// `ipn.BugReportOpts.Diagnose` → `LocalBackend.Doctor`). The daemon then fills
        /// [`Response::BugReport::checks`]; the marker itself is unaffected. `false` (the default)
        /// keeps the wire byte-identical to a request from a client that predates the flag.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        diagnose: bool,
    },
    /// Read the node's serve configuration (Go `GetServeConfig`; `tnet serve status`). Replies with
    /// [`Response::ServeConfig`]. Read-only — gated like [`Status`](Request::Status).
    GetServeConfig,
    /// Replace the node's serve configuration (Go `SetServeConfig`; `tnet serve --tcp` / `reset`).
    /// The daemon persists it and re-arms its serve accept loops to match. A WRITE — gated like
    /// `up`/`down`. May be REFUSED with [`Response::Error`] and nothing persisted: a config that
    /// turns Funnel on while the `shields_up` pref is set, or one that changes the serve type of a
    /// port already being served (see `Backend::set_serve_config_if_match` for both rules).
    SetServeConfig {
        /// The new serve config (replaces the current one wholesale).
        config: ServeConfig,
        /// Go's `If-Match` (`ipn/localapi/serve.go:65-70`): the
        /// [`serve_config_etag`](crate::ipn::serve::serve_config_etag) of the config this write was
        /// built from. When set, the daemon refuses the write if the current config has a different
        /// tag, so a client editing a stale copy cannot drop what another client wrote since (another
        /// foreground session's serve in particular). `None` writes unconditionally, as before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_match: Option<String>,
        /// The client knows [`ServeConfig::services`] and [`ServeConfig::drained_services`], so
        /// leaving them out is a deletion. An older client drops them when it decodes the config it
        /// edits, and its ETag is still current. Without this mark the daemon refuses a write that
        /// would delete every saved service or every drain setting.
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        knows_services: bool,
    },
    /// Switch the active profile (Go `tailscale switch <id>`). The daemon tears down the current
    /// device, swaps to the target profile's prefs/key, and persists the pointer. A WRITE (it changes
    /// node lifecycle + persisted state) — gated like `up`/`down`.
    ///
    /// If the saved prefs of the target want it up, the node starts with it, as in Go. The reply does not
    /// wait for the connection.
    ///
    /// The `Ok` message distinguishes the outcomes in words: already on this profile (nothing changed),
    /// switched to a profile that starts (or why it could not), that still needs a login, or that is
    /// meant to be down.
    ///
    /// A `target` that matches no known profile is **refused** (Go's `switchProfile`: `No profile
    /// named %q`, exit 1) — nothing is torn down on the refusal path. Creating a profile is a
    /// separate request, [`CreateProfile`](Request::CreateProfile); this one only ever *selects* one
    /// that already exists.
    SwitchProfile {
        /// The target profile id (or name; the daemon resolves either).
        target: String,
    },
    /// Create a new, empty profile and switch to it (`tnet switch --new <id>`). A WRITE, gated like
    /// [`SwitchProfile`](Request::SwitchProfile) — it registers a profile, repoints the
    /// current-profile pointer and tears the live device down on the way.
    ///
    /// A **fork extension with no upstream counterpart**: Go creates a profile through the
    /// interactive `tailscale login`, which this fork does not have yet, and Go's `switch` refuses an
    /// unknown target outright. The daemon refuses an `id` that is not a usable profile id, and one
    /// that already names a profile by id **or** by nickname.
    ///
    /// # Why this is its own command and not a flag on `SwitchProfile`
    ///
    /// The LocalAPI socket permits a mixed pair — a newer `tnet` against a daemon that has not been
    /// restarted since an upgrade. Serde ignores unknown *fields*, so had "create it" travelled as a
    /// `create: true` field on `SwitchProfile`, a daemon that predates the flag would have dropped it
    /// and run a plain switch: for an `id` that already names a profile that silently *activates* it
    /// — tearing the live device down and repointing the node — where the operator asked for a
    /// creation the newer daemon refuses. An unknown *command*, by contrast, cannot be silently
    /// reinterpreted: the older daemon's `Request` deserializer fails and it answers `bad request`,
    /// so the older-daemon outcome is a refusal with the node untouched. The version gate is the
    /// deserializer itself, which needs no capability table to keep in step with releases.
    CreateProfile {
        /// The id for the new profile. Must be a usable single-path-component profile id (letters,
        /// digits, `-` or `_`; 1-64 characters) that does not already name a profile.
        id: String,
    },
    /// Switch to a new, empty profile — the first thing `tnet login` does, as Go's `tailscale login`
    /// calls `LocalClient.SwitchToEmptyProfile` before it runs the login (`cmd/tailscale/cli/
    /// login.go`). The profile the node was on is left alone, name and key included, so a following
    /// `--nickname` names the profile being logged in rather than renaming the old one. A WRITE,
    /// gated like [`SwitchProfile`](Request::SwitchProfile).
    ///
    /// The daemon picks the new id (Go's four-hex-digit `newUnusedID`) and lists the profile in
    /// `switch --list` only once it has logged in, as Go saves it only then. A current profile that
    /// has never finished logging in (a node key alone does not count) is not left behind, since Go
    /// never saves one: the daemon stays on it and resets its prefs and name to a new profile's, as
    /// Go's switch gives it `defaultPrefs`.
    ///
    /// Its own command for the reason [`CreateProfile`](Request::CreateProfile) is: a daemon that
    /// predates it answers `bad request`, and `login` stops there with nothing renamed.
    SwitchToEmptyProfile {
        /// The name that `tnet login --nickname` gives the new profile with the next request. If another
        /// profile has it, the switch is refused and the node stays on its profile. Go switches first, and
        /// then refuses the name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nickname: Option<String>,
    },
    /// Delete a profile (Go `tailscale switch remove`). The target may be an id or a display name,
    /// like [`SwitchProfile`](Request::SwitchProfile). Refuses a target that matches no known profile
    /// (Go: `No profile named %q`) and the reserved `default` profile. Naming the profile that is
    /// currently active is a **success** that removes nothing, as in Go (`Already on account %q`,
    /// exit 0); the `Ok` message says so. A WRITE — gated like `up`/`down`.
    DeleteProfile {
        /// The profile id to remove.
        target: String,
    },
    /// Connect to `port` on a tailnet host and splice the connection to the client (Go `tailscale
    /// nc`). After the daemon's one-line acknowledgement, this connection is **hijacked**: the daemon
    /// bidirectionally copies bytes between the LocalAPI socket and the overlay TCP stream until
    /// either side closes (like [`Watch`](Request::Watch), it is terminal for the connection). A WRITE
    /// (it opens an outbound connection) — gated like `up`/`down`.
    Nc {
        /// Destination host: a tailnet IP or MagicDNS name.
        host: String,
        /// Destination TCP port.
        port: u16,
    },
    /// Bring the node down (`WantRunning = false`) without logging out. A WRITE — gated like
    /// `up`/`logout`.
    Down {
        /// The operator's justification for the disconnect (Go `tailscale down --reason`, which
        /// travels as the base64 `X-Tailscale-Reason` LocalAPI header on the prefs edit). `None`
        /// when the flag was omitted — which is also what an older client sending the bare
        /// `{"cmd":"down"}` deserializes to.
        ///
        /// Same SCOPE as [`Logout::reason`](Request::Logout): the reason is what lifts the always-on
        /// refusal (`ipn::alwayson`) on a node whose policy file sets `AlwaysOn.Enabled` **and**
        /// `AlwaysOn.OverrideWithReason` — without it the daemon answers Go's "disconnect not
        /// allowed: reason required" and the node stays up. The reason of a permitted disconnect goes to
        /// the admin (`ipn/audit.rs`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<ReasonText>,
    },
    /// Log the node out (the analogue of Go's `tailscale logout`): deregister the node key with the
    /// control plane, tear the datapath down, and **discard the persisted node key** so the next
    /// `up` re-registers fresh (a new login) rather than resuming the old registration. This is
    /// distinct from [`Down`](Request::Down), which keeps the node key for a seamless resume. A WRITE
    /// — gated like `up`/`down`.
    Logout {
        /// The operator's justification for the logout (Go `tailscale logout --reason`, which travels
        /// as the base64 `X-Tailscale-Reason` LocalAPI header). `None` when the flag was omitted —
        /// which is also what an older client sending the bare `{"cmd":"logout"}` deserializes to.
        ///
        /// SCOPE: in Go the reason is what lets a user disconnect a node whose MDM policy requires a
        /// justification, and the admin gets it. So it is here: a policy file (see [`SyspolicyList`](Request::SyspolicyList)) that sets
        /// `AlwaysOn.Enabled` makes the daemon refuse this logout outright, and one that also sets
        /// `AlwaysOn.OverrideWithReason` makes it refuse a logout with no reason. The reason of a
        /// permitted logout goes to the admin (`ipn/audit.rs`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<ReasonText>,
    },
    /// Report this node's own tailnet addresses (Go `tailscale ip`). Read-only — gated like
    /// [`Status`](Request::Status).
    ///
    /// Always answered with [`Response::Ip`], never refused for want of an engine: this asks a
    /// question about the node, not for work from the engine, and a node with no engine holds no
    /// addresses — an EMPTY pair, which is an answer. That mirrors where Go reads them from, the
    /// `TailscaleIPs` field of a `Status` that answers in every backend state, and it is what lets
    /// the CLI reach Go's `no current Tailscale IPs; state: %v` instead of reporting the request as
    /// failed on a `Stopped`/`NeedsLogin` node.
    Ip,
    /// Resolve a tailnet IP to the peer that owns it (Go `tailscale whois`). Read-only.
    ///
    /// Go's argument is `ip[:port]` and its LocalAPI query is `?proto=&addr=`, so the flow triple is
    /// carried here as three fields: the address in [`ip`](Request::Whois::ip), the optional flow
    /// [`port`](Request::Whois::port), and the optional [`proto`](Request::Whois::proto). Both new
    /// fields are `#[serde(default)]`, so a request written by an older CLI (address only) still
    /// deserializes.
    Whois {
        /// The tailnet IP to resolve. Address only — the port travels in [`port`](Request::Whois::port),
        /// the way Go's `serveWhoIs` splits `addr` into a `netip.AddrPort` before the lookup.
        ip: String,
        /// The flow's port, from Go's `ip[:port]` argument form. `None` when the caller named a bare
        /// IP (Go's `netip.AddrPortFrom(ip, 0)`).
        ///
        /// Go `LocalBackend.WhoIs` resolves a tailnet address by IP and consults the port (and
        /// [`proto`](Request::Whois::proto)) only for a flow that the node itself proxied to this
        /// host. The engine does the same.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        /// The flow's protocol (Go `whois --proto`, `?proto=` on the LocalAPI query). `None` is Go's
        /// empty value: "both". See [`port`](Request::Whois::port) for when it matters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proto: Option<WhoisProto>,
    },
    /// Fetch an OIDC id-token for this node, scoped to `audience` (Go `tailscale id-token <aud>`).
    /// The daemon asks control to mint a signed JWT; replies with [`Response::IdToken`]. A WRITE: it
    /// MINTS a bearer credential identifying this node (Go gates `serveIDToken` on `PermitWrite`, not
    /// the `PermitRead` it uses for `whois`), so it is gated like `up`/`down` — a non-root/non-owner
    /// local user must not be able to mint a node credential. Requires the node to be up (the issuance
    /// goes over the live control connection).
    IdToken {
        /// The OIDC audience (`aud` claim) the token is minted for.
        audience: String,
    },
    /// Ping a peer over the tailnet overlay (Go `tailscale ping`,
    /// `ipn/localapi/localapi.go:1276-1321`); replies with [`Response::Ping`],
    /// [`Response::PingUnanswered`] or an error. Read-only (it sends overlay traffic but changes no
    /// state) — gated like [`Status`](Request::Status).
    Ping {
        /// The tailnet IP to ping.
        ip: String,
        /// Per-attempt timeout in milliseconds (`None` → a sensible default).
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Ping probe type (Go `type` query param: `"disco"`, `"ICMP"`, `"TSMP"`, `"peerapi"`).
        /// Omitted (`None`) defaults to `"disco"` for wire compatibility with older clients; an
        /// explicit empty string `Some("")` is rejected with Go's `"missing 'type' parameter"`.
        #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
        ping_type: Option<String>,
        /// Optional disco ping payload size in bytes (Go `size` query param, max
        /// [`MAX_DISCO_PING_SIZE`], `wgengine/magicsock/endpoint.go:1034`). Non-zero values are
        /// rejected for non-disco pings with Go's exact error text.
        #[serde(default, skip_serializing_if = "is_default")]
        size: u32,
    },
    /// Send a local file to a peer via Taildrop (Go `tailscale file cp`). The daemon opens `path`
    /// itself (tnet + tailnetd are same-host/same-user), resolves `peer` against the netmap, and
    /// streams it over the encrypted overlay to the peer's peerAPI. A WRITE (it initiates a transfer)
    /// — gated like `up`/`down`.
    FileCp {
        /// Local filesystem path of the file to send (read by the daemon).
        path: String,
        /// Destination peer: a tailnet IP or MagicDNS name.
        peer: String,
        /// Optional override for the name the file is sent AS (Go `--name`); `None` → the daemon uses
        /// the path's basename. Validated to a single safe component on the daemon side.
        #[serde(default)]
        name: Option<String>,
        /// Ask for the transfer's progress on this connection. When set, the daemon first answers
        /// [`Response::FileCpStarted`] (the resolved target and the size), then one
        /// [`Response::FileCpProgress`] per second while the byte count moves, then the usual final
        /// [`Response::Ok`]/[`Response::Error`]. This stands in for Go's IPN-bus `OutgoingFiles`
        /// feed, which `tailscale file cp` watches for its progress line and its offline warning
        /// (`cmd/tailscale/cli/file.go:146-172,289-320`; the daemon side reports once a second,
        /// `feature/taildrop/localapi.go:165,317`). Omitted (`false`) keeps the one-line reply, so
        /// the wire stays compatible both ways.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        progress: bool,
        /// Check the target only: resolve the peer and apply every Taildrop target rule, then
        /// answer [`Response::Ok`] or the refusal without opening `path` or sending anything. The
        /// CLI asks this before it reads stdin, because Go checks the target before it reads any
        /// file (`cmd/tailscale/cli/file.go:116-124,176-190`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        target_only: bool,
        /// Send to this stable node id, the one a `target_only` check returned, instead of
        /// resolving `peer` again. Go resolves the target once and sends to its stable id
        /// (`cmd/tailscale/cli/file.go:121,255`, `feature/taildrop/localapi.go:106-117`), so a name or
        /// address that moves to another node in between does not redirect the file. A node with
        /// this id that is no longer a target is refused with "node not found". An older daemon
        /// ignores the field and resolves `peer`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stable_id: Option<String>,
    },
    /// List Taildrop files waiting in this node's receive directory, optionally waiting up to
    /// `wait_sec` seconds for a file to arrive (Go `GET /localapi/v0/files/?waitsec=N`,
    /// `feature/taildrop/localapi.go:419-446`). A WRITE (reveals inbox filenames; gated like
    /// `FileGet`/`FileGetDir` with `"file access denied"`, matching Go's `h.PermitWrite` check at
    /// `feature/taildrop/localapi.go:397-401`).
    ///
    /// When `wait_sec` is `None` or `Some(0)`, returns the current waiting list immediately without
    /// blocking (`feature/taildrop/localapi.go:421`). When `wait_sec` is `Some(n)` with `n > 0`,
    /// blocks on the stream pool until at least one file is waiting, `n` seconds elapse (returning
    /// an empty [`Response::Files`], never an error — `feature/taildrop/localapi.go:432-435`), or
    /// the client disconnects.
    ///
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]` preserves exact wire
    /// compatibility: `Request::FileList { wait_sec: None }` serializes to `{"cmd":"file_list"}`,
    /// and `{"cmd":"file_list"}` deserializes with `wait_sec: None`.
    FileList {
        /// Optional maximum wait duration in seconds (`None` or `Some(0)` = non-blocking).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait_sec: Option<u64>,
    },
    /// Fetch a waiting Taildrop file by name, writing it to `dest`. A WRITE (it consumes/deletes the
    /// inbound file after copying) — gated like `up`/`down`.
    ///
    /// Fork-specific: Go's `tailscale file get <target-directory>` takes a DIRECTORY and drains the
    /// entire inbox (with a `--conflict` policy defaulting to skip/refuse-overwrite). This build's
    /// per-name fetch is not Go's command shape; the Go directory model + conflict policy is tracked
    /// as a follow-up (see `bd` `tsd-file-model`).
    FileGet {
        /// The waiting file's base name (from [`FileList`](Request::FileList)).
        name: String,
        /// Local destination path the daemon writes the file to.
        dest: String,
        /// Delete the file from the receive directory after a successful fetch (Go default).
        #[serde(default)]
        delete_after: bool,
    },
    /// Drain the **entire** Taildrop inbox into a directory — the faithful analogue of Go's
    /// `tailscale file get <target-directory>` (`runFileGetOneBatch`). For each waiting file the
    /// daemon writes `<dir>/<name>` under the [`conflict`](Request::FileGetDir::conflict) policy, then
    /// (on success) removes it from the inbox, so a second drain does not re-fetch it. A WRITE (it
    /// writes files as the daemon's uid and consumes the inbox) — gated like `up`/`down`. The reply is
    /// a per-file [`Response::FilesGot`] so the CLI can render Go-style result lines and set its exit
    /// code from the outcomes. This is distinct from the per-file [`FileGet`](Request::FileGet) (kept
    /// as a fork convenience for fetching one named file to an exact path).
    FileGetDir {
        /// Target directory the inbox is drained into (must already exist and be a directory — the
        /// daemon validates, matching Go's `os.Stat`+`IsDir` check). The special value `/dev/null`
        /// **wipes** the inbox without writing anything (Go's `wipeInbox`).
        dir: String,
        /// What to do when `<dir>/<name>` already exists. Defaults to [`ConflictPolicy::Skip`] (Go's
        /// default — never clobber: refuse the conflicting file and leave it in the inbox).
        #[serde(default)]
        conflict: ConflictPolicy,
    },
    /// List the tailnet peers this node can Taildrop a file *to* (Go `file cp --targets` /
    /// `file-targets` LocalAPI). Read-only — it only enumerates eligible peers, gated like `status`.
    /// The daemon projects the engine's `Device::file_targets()` (which already applies Go's
    /// eligibility filter: a reachable peerAPI **and** same-owner-or-shared, gated on this node holding
    /// the file-sharing capability) into [`Response::FileTargets`].
    FileTargets,
    /// Capture the dataplane's plaintext packets to a pcap file for `seconds`, then stop (Go
    /// `tailscale debug capture`). A WRITE: it installs a dataplane capture hook and writes a file as
    /// the daemon's uid, so it's gated like `up`/`down`. The capture ends early when the client hangs
    /// up, when the node stops, and when another capture starts.
    DebugCapture {
        /// Local path the daemon writes the pcap to (a fresh path, or an existing regular file to
        /// truncate; a non-regular existing target is refused).
        path: String,
        /// How long to capture before stopping (bounds the call so the CLI returns). `None` = 10
        /// seconds (the `tnet` CLI always sends an explicit value).
        #[serde(default)]
        seconds: Option<u64>,
    },
    /// Stream a pcap of the dataplane's plaintext packets to the caller (Go `debug-capture`,
    /// `feature/capture/capture.go:29-58`). A write, like [`DebugCapture`](Self::DebugCapture), but the
    /// daemon opens no path. Replies with one [`Response::Ok`] line and then raw pcap bytes until the
    /// client hangs up or the capture ends, or with a [`Response::Error`] and no takeover.
    DebugCaptureStream,
    /// Force the engine to rebind its UDP sockets (Go `tailscale debug rebind`), rendered by
    /// `tnet debug rebind`. A connectivity-recovery knob — tears down and re-creates magicsock's
    /// underlying sockets to clear a wedged NAT binding or recover after a link change, without a
    /// node restart. A **write** (mutates live datapath state): gated like `down`/`logout`. Needs the
    /// node up. Replies with [`Response::Ok`]/[`Response::Error`].
    DebugRebind,
    /// Force an immediate STUN re-probe / endpoint re-derivation WITHOUT rebinding the socket (Go
    /// `tailscale debug restun` → magicsock `Conn.ReSTUN`), rendered by `tnet debug restun`. Strictly
    /// lighter than [`DebugRebind`](Self::DebugRebind): it keeps the existing UDP socket + its NAT
    /// mapping and only re-runs the STUN sweep now (re-learning this node's reflexive/public address)
    /// instead of waiting out the periodic prober — the knob to reach for when the public endpoint may
    /// have changed but the socket is still fine. A **write** (mutates live datapath state): gated like
    /// `down`/`logout`. Needs the node up. Replies with [`Response::Ok`]/[`Response::Error`].
    DebugReStun,
    /// Report the state directory **the daemon** is using (Go `tailscale debug statedir` → the LocalAPI
    /// `debug` route's `statedir` action, `ipn/localapi/debug.go` @ v1.100.0, which JSON-encodes
    /// `LocalBackend.TailscaleVarRoot()`), rendered by `tnet debug statedir`.
    ///
    /// The round trip is the entire point of the verb. The daemon's state dir is whatever it resolved
    /// at boot — `--statedir`, or the cascade run in *its* environment (as root, with the unit's
    /// `EnvironmentFile`). A CLI that re-runs that cascade in its own environment answers a different
    /// question, and on the configuration people actually hit (root daemon + unprivileged `tnet`) it
    /// answers it wrongly. Only the daemon knows.
    ///
    /// A **read** of one path, but gated as a write: Go gates its whole `debug` route on `PermitWrite`
    /// ("debug access denied"), not per-action, so the faithful classification matches
    /// [`DebugRebind`](Self::DebugRebind). Needs no engine — it answers with the node down, like Go's.
    /// Replies with [`Response::StateDir`].
    DebugStateDir,
    /// Run a port-mapping diagnostic and stream its log back, one [`Response::PortmapLog`] frame
    /// per line (Go `tailscale debug portmap` → the `debug-portmap` LocalAPI route, served by
    /// `feature/debugportmapper`), rendered by `tnet debug portmap`.
    ///
    /// The daemon probes the LAN gateway for NAT-PMP / PCP / UPnP-IGD support and, if any answers,
    /// asks for a UDP mapping — reporting each step as it happens. This is the one verb on this fork
    /// that STREAMS a reply per line rather than answering once, because the run takes up to
    /// [`duration_ms`](Request::DebugPortmap::duration_ms) and its value is in watching it unfold;
    /// Go streams the same text over a flushed `text/plain` body. The daemon closes the connection
    /// when the run ends.
    ///
    /// A **write** for authorization: Go gates `serveDebugPortmap` on `PermitWrite` ("debug access
    /// denied" otherwise), and the run sends packets to the LAN gateway asking it to open a hole, so
    /// it is gated like `up`/`down` (root/same-uid). Node-up independent — the probe talks to the
    /// local router, not through the tailnet, so it answers with the node down.
    DebugPortmap {
        /// How long the whole run may take, in milliseconds. The CLI parses Go's `--duration`
        /// duration string (`5s`) and sends the resolved milliseconds, so the wire carries a plain
        /// number rather than a Go-specific grammar the daemon would have to re-parse.
        duration_ms: u64,
        /// Which protocol to exercise: `""` (all — the default), `"pmp"`, `"pcp"` or `"upnp"`.
        /// Anything else is refused with [`Response::Error`] carrying Go's `unknown portmap debug
        /// type` (Go answers 400 with that same text).
        #[serde(default)]
        ty: String,
        /// `"<gateway>/<self>"` — override gateway auto-detection with an explicit pair (Go's
        /// `gateway_and_self` query parameter, which its CLI builds from `--gateway-addr` +
        /// `--self-addr`). `None` auto-detects from the host routing table.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway_and_self: Option<String>,
        /// Log raw HTTP for the UPnP leg (Go's `--log-http`). Carried for parity; this fork's UPnP
        /// leg is discovery-only, so it currently adds no output.
        #[serde(default)]
        log_http: bool,
    },
    /// Re-read the daemon's `--config` file and adopt the changed fields into the running node (Go
    /// `tailscaled`'s `reload-config` LocalAPI route → `LocalBackend.ReloadConfig` → `setConfigLocked`,
    /// v1.100.0). Rendered by `tnet reload-config`. The daemon re-loads the same declarative config it
    /// was started with, merges it over the prefs (layered — an unset config field leaves its pref
    /// untouched), persists the result, and — if the node is up — rebuilds the running engine from the
    /// updated prefs to actually adopt the change (a brief reconnect, like a rebuild-only `set`); if the
    /// node is down, the merged prefs apply on the next `up`. A **write** — gated like `up`/`down`: Go
    /// gates `serveReloadConfig` on `PermitWrite`, and it reconfigures the running node. Fails with a
    /// clear error ONLY when the config file is now malformed (rejected with the running node
    /// untouched — the fail-fast contract); that is the [`Response::Error`] arm. A daemon started
    /// WITHOUT `--config` is NOT an error: there is nothing to reload, so it replies
    /// [`Response::ReloadConfig`] `{ reloaded: false }` — Go's `(false, nil)` — and the CLI decides
    /// what that means to an operator. So the reply is [`Response::ReloadConfig`] (Go's `ok` bool) on
    /// both non-failing paths, and [`Response::Error`] only on a genuine failure. The `AuthKey` of
    /// the file is used only for a node without a login on its control server, or if it is a new one and
    /// the server has ended the login (see the daemon's `reload_config`).
    ReloadConfig,
    /// Stop the daemon (Go's LocalAPI `shutdown` route → `serveShutdown`, `ipn/localapi/localapi.go`
    /// @ `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8`; the client half is
    /// `LocalClient.ShutdownTailscaled`, `POST /localapi/v0/shutdown`). Rendered by `tnet shutdown`.
    ///
    /// The point of the verb is that stopping the daemon otherwise needs privileges *beyond* LocalAPI
    /// write access — signalling the process, or asking the service manager — and neither of those
    /// can be granted or withheld by a policy file. This one can: it is the power to stop the daemon,
    /// handed out (or not) by the administrator who writes the policy, without handing out root.
    ///
    /// ## The refusal ladder, in this order
    ///
    /// Go refuses in four places and the ORDER is the contract, because a caller has to be able to
    /// tell "you may not" from "nobody may":
    ///
    /// 1. **method** — Go answers `405 only POST allowed` on a non-`POST`. This transport has no
    ///    methods (one JSON frame per request, no verb/route split), so there is no request this
    ///    rung can reject and it is the one refusal with no counterpart here. Nothing is lost: the
    ///    rung exists in Go to stop a `GET /localapi/v0/shutdown` from a browser/curl reflex, and a
    ///    `{"cmd":"shutdown"}` frame cannot be sent by accident in that way.
    /// 2. **write access** — a caller that may not write gets `shutdown access denied`
    ///    ([`Response::Error`]), from the same [`crate::auth`] gate `up`/`down` use. This rung comes
    ///    **before** the policy check on purpose: an unauthorised caller must not be able to read the
    ///    policy state off the difference between the two messages.
    /// 3. **policy** — a caller that MAY write is still refused, with `shutdown access denied by
    ///    policy`, unless the system policy sets `AllowTailscaledRestart`
    ///    ([`PKEY_ALLOW_TAILSCALED_RESTART`](crate::ipn::syspolicy::PKEY_ALLOW_TAILSCALED_RESTART))
    ///    to true. The default is false, so the verb is opt-in: a daemon with no policy file refuses
    ///    every `shutdown`, which is the pre-existing behaviour of this fork and stays the default.
    /// 4. **the stop itself** — the daemon answers [`Response::Ok`] FIRST (so the caller learns it
    ///    was accepted, exactly as Go writes and flushes its 200 before publishing the event), then
    ///    asks its own accept loop to stop. What follows is the ordinary graceful shutdown: the
    ///    listener is dropped, in-flight connections drain, the socket is unlinked and the backend is
    ///    torn down — the same path a SIGTERM takes, so the state file and any live device close the
    ///    way they always do. It is deliberately NOT a `process::exit`.
    ///
    /// The daemon then exits **non-zero**, and that is the last rung of the port rather than a
    /// detail: Go's subscriber closes the listener, `hs.Serve` fails on it, the context was never
    /// cancelled so `run()` does not take its `context.Canceled` escape, and `log.Fatal` ends
    /// tailscaled with a failure status that its packaged unit's `Restart=on-failure` acts on. The
    /// restart is the verb's whole purpose — it is why Go names the key `AllowTailscaledRestart` and
    /// not `AllowShutdown` — and the units this fork ships restart on failure too, so the exit status
    /// is what carries the intent across. See [`crate::server::StoppedByLocalApi`].
    Shutdown,
    /// Publish a `TXT` DNS record for this node into the tailnet's `ts.net` zone via control's
    /// `/machine/set-dns` RPC (Go `set-dns`, `ipn/localapi/localapi.go:1098-1115`). Write-gated
    /// (`"access denied"`). Requires the node to be up.
    SetDns {
        /// Full record name (e.g. `_acme-challenge.host.tailnet.ts.net`).
        name: String,
        /// Record value (e.g. the ACME DNS-01 challenge digest).
        value: String,
    },
    /// Return the sorted list of TLS certificate domains (`DNS.CertDomains`) from the current
    /// netmap, or an empty list if no netmap has been received yet (Go `cert-domains`,
    /// `ipn/localapi/localapi.go:1128-1143`). Read-only.
    CertDomains,
    /// Report which optional features are compiled into this build and which were disabled at
    /// runtime via `TS_DISABLE_FEATURE` (Go `debug-optional-features`,
    /// `ipn/localapi/debug.go:565-572`). Read-only (Go has no access check); node-up independent.
    DebugOptionalFeatures,
    /// The DERP map in use (Go `derpmap`, `ipn/localapi/localapi.go:1117-1126`); replies with
    /// [`Response::DerpMap`]. Read-only (Go has no access check).
    DerpMap,
    /// The profile of one user of the tailnet (Go `user-profile`,
    /// `ipn/localapi/localapi.go:1217-1241`); replies with [`Response::UserProfile`]. Read-only.
    UserProfile {
        /// The user's id, as a peer carries it.
        id: i64,
    },
    /// The state of the cached TLS certificate for a domain, without fetching one (Go `cert-status`,
    /// `ipn/localapi/cert.go:26-46`); replies with [`Response::CertStatus`]. Read-only.
    CertStatus {
        /// The DNS name of the certificate.
        domain: String,
    },
    /// The current network map, for debugging (Go `debug?action=current-netmap`,
    /// `ipn/localapi/debug.go:252-264`); replies with [`Response::Netmap`]. Needs write access, as
    /// everything on Go's `debug` route does.
    DebugNetmap,
    /// What control asks of this node through its attributes (Go `debug?action=control-knobs`,
    /// `ipn/localapi/debug.go:210-218`); replies with [`Response::ControlKnobs`]. Needs write access,
    /// as everything on Go's `debug` route does.
    DebugControlKnobs,
    /// Which routers answer, of the routes that more than one peer offers (Go `routecheck`,
    /// `feature/routecheck/localapi.go`); replies with [`Response::RouteCheck`]. Read-only (Go has
    /// no access check).
    RouteCheck {
        /// Probe the routers now and wait for the new report.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        probe: bool,
        /// How long each router has to answer, at most 60 seconds. Go's default is 5 seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

impl Request {
    /// Construct a full status request (`peers: true`), serializing to `{"cmd":"status"}`.
    pub const fn status() -> Self {
        Self::Status { peers: true }
    }
}

/// The upstream `ipn.NotifyWatchOpt` mask a [`Request::Watch`] spells — the integer a Go client
/// would have put in `?mask=` for the same *masked* subscription — or `None` for any other verb.
///
/// Each mask field of [`Request::Watch`] maps to one bit from Go v1.106.0 `ipn/backend.go:82-228`.
/// `Some(0)` is a bare watch (legacy [`Response::Status`] stream).
///
/// The destructuring below names every field instead of using `..` on purpose: adding a mask field
/// stops compiling here until its Go bit and any refusal in [`watch_usage_refusal`] are declared.
pub fn watch_upstream_mask(req: &Request) -> Option<u64> {
    let Request::Watch {
        initial_state,
        initial_netmap,
        prefs,
        policy,
        suggested_exit_node,
        initial_status,
        peer_changes,
        peer_patches,
        suspend_when_behind,
        engine_updates,
        initial_drive_shares,
        initial_outgoing_files,
        initial_health,
        health_actions,
        initial_client_version,
        peer_wireguard_state,
    } = req
    else {
        // Every other verb is a one-shot; only a subscription has a mask.
        return None;
    };
    let mut mask = 0;
    if *engine_updates {
        // ipn.NotifyWatchEngineUpdates (ipn/backend.go:86).
        mask |= 1 << 0;
    }
    if *initial_state {
        // ipn.NotifyInitialState (ipn/backend.go:88).
        mask |= 1 << 1;
    }
    if *prefs {
        // ipn.NotifyInitialPrefs (ipn/backend.go:89).
        mask |= 1 << 2;
    }
    if *initial_netmap {
        // ipn.ObsoleteNotifyInitialNetMap (ipn/backend.go:100), refused in v1.106.
        mask |= 1 << 3;
    }
    if *initial_drive_shares {
        // ipn.NotifyInitialDriveShares (ipn/backend.go:103).
        mask |= 1 << 5;
    }
    if *initial_outgoing_files {
        // ipn.NotifyInitialOutgoingFiles (ipn/backend.go:104).
        mask |= 1 << 6;
    }
    if *initial_health {
        // ipn.NotifyInitialHealthState (ipn/backend.go:106).
        mask |= 1 << 7;
    }
    if *health_actions {
        // ipn.NotifyHealthActions (ipn/backend.go:117).
        mask |= 1 << 9;
    }
    if *suggested_exit_node {
        // ipn.NotifyInitialSuggestedExitNode (ipn/backend.go:119).
        mask |= 1 << 10;
    }
    if *initial_client_version {
        // ipn.NotifyInitialClientVersion (ipn/backend.go:121).
        mask |= 1 << 11;
    }
    if *peer_changes {
        // ipn.NotifyPeerChanges (ipn/backend.go:142).
        mask |= 1 << 12;
    }
    if *initial_status {
        // ipn.NotifyInitialStatus (ipn/backend.go:163).
        mask |= 1 << 14;
    }
    if *peer_patches {
        // ipn.NotifyPeerPatches (ipn/backend.go:178).
        mask |= 1 << 15;
    }
    if *policy {
        // ipn.NotifySysPolicyChanges (ipn/backend.go:205).
        mask |= 1 << 17;
    }
    if *peer_wireguard_state {
        // ipn.NotifyPeerWireGuardState (ipn/backend.go:212).
        mask |= 1 << 18;
    }
    if *suspend_when_behind {
        // ipn.NotifySuspendWhenBehind (ipn/backend.go:227).
        mask |= 1 << 19;
    }
    Some(mask)
}

/// The refusal a [`Request::Watch`] subscription owes *before* the daemon subscribes it to anything,
/// or `None` when the subscription is usable. Ported from Go v1.106.0 `serveWatchIPNBus`
/// (`ipn/localapi/localapi.go:888-913`) and `ipn.ValidateNotifyWatchOpt` (`ipn/backend.go:309-325`).
///
/// Go v1.106.0's content refusals in handler order:
/// 1. `NotifyInProcessNoDisconnect` (`1 << 16`) — not spellable on this wire.
/// 2. `ObsoleteNotifyRateLimit` (`1 << 8`) — not spellable on this wire.
/// 3. `ObsoleteNotifyInitialNetMap` (`1 << 3`, `initial_netmap`) — refused verbatim.
/// 4. `NotifySuspendWhenBehind` (`1 << 19`, `suspend_when_behind`) without `NotifyInitialState`
///    (`1 << 1`, `initial_state`) — refused verbatim.
///
/// After Go's refusals, this daemon also refuses the feeds it has no producer for
/// ([`WATCH_FEEDS_WITHOUT_PRODUCER`]). Go delivers them; accepting the bit here would stream only
/// unrelated frames, so a `--count` caller would report success without the data it asked for.
pub fn watch_usage_refusal(req: &Request) -> Option<String> {
    let mask = watch_upstream_mask(req)?;
    // Go ipn/backend.go:313-315: ObsoleteNotifyInitialNetMap.
    if mask & (1 << 3) != 0 {
        return Some(
            "the NotifyInitialNetMap IPN bus subscription bit is no longer supported; \
             seed from NotifyInitialStatus instead"
                .into(),
        );
    }
    // Go ipn/backend.go:316-319: NotifySuspendWhenBehind requires NotifyInitialState.
    if mask & (1 << 19) != 0 && mask & (1 << 1) == 0 {
        return Some("NotifySuspendWhenBehind requires NotifyInitialState".into());
    }
    let missing: Vec<&str> = WATCH_FEEDS_WITHOUT_PRODUCER
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if !missing.is_empty() {
        return Some(format!(
            "this daemon does not produce {} notifications yet",
            missing.join(", ")
        ));
    }
    None
}

/// Go `ipn.NotifyWatchOpt` bits a [`Request::Watch`] can spell but this daemon has no producer
/// for, with their Go names (`ipn/backend.go:103`). [`watch_usage_refusal`] refuses them instead of
/// accepting a subscription that would never carry the feed. The engine has no Taildrive.
pub const WATCH_FEEDS_WITHOUT_PRODUCER: [(u64, &str); 1] = [(1 << 5, "NotifyInitialDriveShares")];

/// Go `tailcfg.DERPMap` (`tailcfg/derpmap.go`), under Go's own field names. The keys of the maps are
/// region ids as text, in the order Go's encoder writes them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpMapView {
    /// Go `HomeParams`.
    #[serde(
        rename = "HomeParams",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub home_params: Option<DerpHomeParamsView>,
    /// Go `Regions`, `None` for Go's `nil`.
    #[serde(rename = "Regions")]
    pub regions: Option<std::collections::BTreeMap<String, DerpRegionView>>,
    /// Go `OmitDefaultRegions`.
    #[serde(
        rename = "omitDefaultRegions",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub omit_default_regions: bool,
}

/// Go `tailcfg.DERPHomeParams`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpHomeParamsView {
    /// Go `RegionScore`.
    #[serde(
        rename = "RegionScore",
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub region_score: std::collections::BTreeMap<String, f64>,
}

/// Go `tailcfg.DERPRegion`. The fields are Go's.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
#[allow(missing_docs)]
pub struct DerpRegionView {
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    pub region_code: String,
    pub region_name: String,
    #[serde(skip_serializing_if = "is_default")]
    pub latitude: f64,
    #[serde(skip_serializing_if = "is_default")]
    pub longitude: f64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub avoid: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_measure_no_home: bool,
    pub nodes: Vec<DerpNodeView>,
}

/// Go `tailcfg.DERPNode`. The fields are Go's.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
#[allow(missing_docs)]
pub struct DerpNodeView {
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: i64,
    pub host_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert_name: String,
    #[serde(rename = "IPv4", skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(rename = "IPv6", skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(rename = "STUNPort", skip_serializing_if = "is_default")]
    pub stun_port: i32,
    #[serde(rename = "STUNOnly", skip_serializing_if = "std::ops::Not::not")]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", skip_serializing_if = "is_default")]
    pub derp_port: u16,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub insecure_for_tests: bool,
    #[serde(rename = "STUNTestIP", skip_serializing_if = "String::is_empty")]
    pub stun_test_ip: String,
    #[serde(rename = "CanPort80", skip_serializing_if = "std::ops::Not::not")]
    pub can_port_80: bool,
}

/// Go `tailcfg.UserProfile` (`tailcfg/tailcfg.go:322-334`), under Go's own field names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UserProfileView {
    /// Go `ID`.
    #[serde(rename = "ID")]
    pub id: i64,
    /// Go `LoginName`, such as `alice@example.com`.
    pub login_name: String,
    /// Go `DisplayName`.
    pub display_name: String,
    /// Go `ProfilePicURL`.
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
    /// Go `Groups`: the groups that control reports to this node.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Go `tailcfg.C2NTLSCertInfo`, under Go's own field names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct CertStatusView {
    /// The certificate is valid now.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub valid: bool,
    /// Why there is no certificate, unless it is missing or expired.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// No certificate for the domain is in the cache.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
    /// The certificate has expired.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub expired: bool,
    /// Start of the certificate's validity, as RFC 3339.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub not_before: String,
    /// End of the certificate's validity, as RFC 3339.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub not_after: String,
}

/// What one ping measured (Go `ipnstate.PingResult`, `ipn/ipnstate/ipnstate.go`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PingReport {
    /// Round-trip time in milliseconds.
    pub rtt_ms: f64,
    /// The pinged address.
    pub ip: String,
    /// The tailnet address of the node that answered. It differs from `ip` for an address behind a
    /// subnet router.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_ip: String,
    /// The name of the node that answered.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    /// The `ip:port` that answered over a **direct** path. `None` for a relayed answer, and for a
    /// ping type that does not report its path. `tnet ping --until-direct` waits for this.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The peer-relay path that answered, in Go's `"{ip}:{port}:vni:{vni}"` form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<String>,
    /// The DERP region that carried the answer, or zero.
    #[serde(default, skip_serializing_if = "is_default")]
    pub derp_region_id: u32,
    /// The short code of `derp_region_id`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub derp_region_code: String,
    /// The peer's PeerAPI port, when a TSMP answer names it, or zero.
    #[serde(default, skip_serializing_if = "is_default")]
    pub peerapi_port: u16,
    /// The PeerAPI address that answered a `peerapi` ping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peerapi_url: Option<String>,
}

/// A ping that ended without a measurement (see [`Response::PingUnanswered`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingUnanswered {
    /// The pinged address.
    pub ip: String,
    /// Why there is no measurement.
    pub reason: PingUnansweredReason,
    /// The reason in words.
    pub message: String,
}

/// Why a ping has no measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PingUnansweredReason {
    /// No reply came in time.
    TimedOut,
    /// No reply came in time, and there was no path to send the ping on.
    NoPath,
    /// The address is this node's own (Go `PingResult.IsLocalIP`).
    LocalIp,
}

/// The daemon's reply to a [`Request`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// A status snapshot.
    Status(StatusReport),
    /// A single IPN-bus notification frame — the streamed reply to a **masked** [`Request::Watch`]
    /// (one with `initial_state`/`initial_netmap` set), the faithful analogue of Go's
    /// `WatchNotifications` feed. Only ever sent on the masked watch path; the bare watch path streams
    /// [`Status`](Response::Status) instead.
    Notify(NotifyView),
    /// This node's own tailnet addresses (reply to [`Request::Ip`]).
    Ip {
        /// Tailnet IPv4, if assigned.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ipv4: Option<String>,
        /// Tailnet IPv6, if assigned.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ipv6: Option<String>,
    },
    /// The result of a [`Request::Whois`]: the owning peer's identity, or `found: false` if the IP
    /// matched no known tailnet node.
    Whois(WhoisReport),
    /// The answer to a [`Request::Ping`]: how long it took and the path it came by.
    Ping(Box<PingReport>),
    /// A [`Request::Ping`] that ended without a measurement, for a reason that is not a failure of
    /// the request. A failure (no matching peer, a refused parameter) is an
    /// [`Error`](Response::Error) with the reason in Go's words.
    PingUnanswered(PingUnanswered),
    /// The waiting Taildrop files (reply to [`Request::FileList`]).
    Files {
        /// Files in the receive directory, each `(name, size_bytes)`.
        files: Vec<WaitingFileReport>,
    },
    /// Per-file outcomes of draining the inbox (reply to [`Request::FileGetDir`]). One entry per file
    /// the daemon attempted, in inbox order, so the CLI can print Go-style result/error lines and
    /// decide its exit code (non-zero if any file failed, or if nothing moved while files waited).
    FilesGot {
        /// One outcome per attempted file.
        results: Vec<FileGotReport>,
    },
    /// The peers this node can Taildrop to (reply to [`Request::FileTargets`]), sorted by the engine
    /// (MagicDNS name). Empty when the node holds no file-sharing capability (fail-closed) or has no
    /// eligible peers.
    FileTargets {
        /// One entry per eligible target peer.
        targets: Vec<FileTargetReport>,
    },
    /// The daemon's own version (reply to [`Request::Version`]) — the analogue of Go's
    /// `ipnstate.Status.Version`, used by `tnet version --daemon`.
    Version {
        /// The daemon binary's version (its crate version, `CARGO_PKG_VERSION`).
        version: String,
    },
    /// The daemon's state directory (reply to [`Request::DebugStateDir`]), printed by `tnet debug
    /// statedir`. Mirrors Go's `statedir` debug action, which encodes `TailscaleVarRoot()` as a bare
    /// JSON string — including the empty one.
    StateDir {
        /// The daemon's state directory, or `""` when it has none. Empty is the wire analogue of Go's
        /// empty `TailscaleVarRoot()`, which the CLI renders as Go's `no statedir is set` error rather
        /// than as a blank line. This fork's daemon always has one (it needs a place for `prefs.json`),
        /// so the empty case is the ported error path, not a state it reaches on its own.
        dir: String,
    },
    /// The OIDC id-token minted by control (reply to [`Request::IdToken`]), printed by
    /// `tnet id-token`.
    IdToken {
        /// The signed JWT (an OIDC id-token scoped to the requested audience).
        token: String,
    },
    /// The node's current preferences (reply to [`Request::GetPrefs`]) — a [`PrefsView`] projection
    /// of the persisted prefs, rendered by `tnet get`.
    Prefs(PrefsView),
    /// The known profiles (reply to [`Request::ProfileList`]), rendered by `tnet switch --list`.
    Profiles {
        /// One entry per known profile (the implicit default plus any named profiles).
        profiles: Vec<ProfileEntry>,
    },
    /// The node's client metrics in Prometheus text exposition format (reply to
    /// [`Request::Metrics`]), printed/written by `tnet metrics`.
    Metrics {
        /// The Prometheus text (`# TYPE <name> <kind>\n<name> <value>\n` per metric).
        text: String,
    },
    /// Tailnet Lock (TKA) status (reply to [`Request::LockStatus`]), rendered by `tnet lock status`.
    Lock(LockReport),
    /// The result of a [`Request::LockAffectedSigs`].
    LockSigs {
        /// Each signature as hex-encoded CBOR.
        signatures: Vec<String>,
    },
    /// The result of a [`Request::LockSignAuthKey`].
    LockAuthKey {
        /// The signed auth key. Nodes log in with it.
        auth_key: String,
    },
    /// The result of a [`Request::LockRecoveryStart`] or a [`Request::LockRecoveryCosign`].
    LockRecovery {
        /// The recovery with this node's signature, as hex-encoded CBOR.
        recovery: String,
    },
    /// Tailnet Lock (TKA) update-chain history (reply to [`Request::LockLog`]), rendered by
    /// `tnet lock log`.
    LockLog(LockLogReport),
    /// The control-pushed MagicDNS configuration (reply to [`Request::DnsStatus`]), rendered by
    /// `tnet dns status`.
    DnsStatus(DnsStatusReport),
    /// The outcome of a MagicDNS-path resolution (reply to [`Request::DnsQuery`]), rendered by
    /// `tnet dns query`.
    DnsQuery(DnsQueryReport),
    /// The operating system's base DNS configuration (reply to [`Request::DnsOsConfig`]).
    DnsOsConfig(DnsOsConfigReport),
    /// The node's network-conditions report (reply to [`Request::Netcheck`]), rendered by
    /// `tnet netcheck`.
    Netcheck(Box<NetcheckReport>),
    /// The suggested exit node (reply to [`Request::SuggestExitNode`]), rendered by `tnet exit-node
    /// suggest`. `suggestion` is `None` when no eligible candidate passes the
    /// `AllowedSuggestedExitNodes` policy filter (Go's empty `apitype.ExitNodeSuggestionResponse`
    /// with a nil error — an honest empty result, not an error).
    ///
    /// A **struct** variant (not a newtype over `Option`): the `Response` enum is internally tagged
    /// (`tag = "kind"`), which cannot merge its tag into a bare `Option`/`null` content, so the
    /// optional payload is carried as a named field instead.
    ExitNodeSuggestion {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        suggestion: Option<ExitNodeSuggestionView>,
    },
    /// The Tailscale Services (VIPs) this node can reach (reply to [`Request::Services`]), rendered
    /// by `tnet service list`. Sorted by [`ServiceReport::name`], one entry per Service (Go returns a
    /// `map[tailcfg.ServiceName]tailcfg.ServiceDetails`, which the CLI sorts by name before printing;
    /// sorting daemon-side makes the wire itself deterministic). Empty when control has granted this
    /// node no Services — an honest empty result, not an error. A **struct** variant (not a newtype
    /// over the `Vec`): the `Response` enum is internally tagged (`tag = "kind"`), which cannot merge
    /// its tag into a bare sequence, so the payload is carried as a named field — the same shape
    /// `Files`/`FileTargets` use.
    Services {
        /// One entry per Service this node can reach.
        services: Vec<ServiceReport>,
    },
    /// The effective system policy snapshot (reply to [`Request::SyspolicyList`] /
    /// [`Request::SyspolicyReload`]), rendered by `tnet syspolicy list` / `reload`.
    Policy(PolicyReport),
    /// The OS IP-forwarding readiness result (reply to [`Request::CheckIpForwarding`]). `warning` is
    /// empty when forwarding is fine (or N/A — netstack/macOS); a non-empty string is the
    /// human-readable warning the CLI prints (Go's `{"Warning": "..."}` shape, lower-cased on our
    /// snake_case wire). Mirrors Go's `serveCheckIPForwarding` anonymous `{Warning string}`.
    IpForwardingCheck {
        /// Empty = forwarding OK / not applicable; non-empty = the warning to surface.
        warning: String,
    },
    /// An issued TLS certificate (reply to [`Request::Cert`]), written out by `tnet cert`. Both fields
    /// are PEM text: `cert_pem` is the leaf + intermediate chain, `key_pem` is the private key. The
    /// key is sensitive — the CLI writes it `0600` and the daemon never logs it.
    Cert {
        /// The leaf certificate + intermediate chain, PEM-encoded.
        cert_pem: String,
        /// The private key, PEM-encoded. Sensitive: written `0600`, never logged.
        key_pem: String,
    },
    /// A local diagnostic marker (reply to [`Request::BugReport`]), printed by `tnet bugreport`.
    BugReport {
        /// The marker string (a local identifier + daemon version + node state). NOT a server-side
        /// log id — this fork uploads nothing.
        marker: String,
        /// The `--diagnose` pass, one `name: detail` line per check, ready to print (see
        /// [`crate::ipn::doctor`]). EMPTY unless the request set
        /// [`diagnose`](Request::BugReport::diagnose) — Go's `Doctor` likewise runs only then.
        /// Returned rather than logged because this fork uploads no logs: the lines are for the
        /// operator to read and paste, not for support to fetch. `#[serde(default)]` + skip keeps
        /// the wire backward-compatible with a client that predates the flag.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        checks: Vec<String>,
    },
    /// The node's serve configuration (reply to [`Request::GetServeConfig`]), rendered by
    /// `tnet serve status`. Carries Go's `Etag` header (`ipn/localapi/serve.go:32-44`) as a
    /// sibling `etag` field while flattening the config fields at the top level so the wire stays
    /// compatible with clients that read `TCP`/`Web`/`AllowFunnel`/`Foreground` directly.
    ServeConfig {
        /// The current serve configuration.
        #[serde(flatten)]
        config: ServeConfig,
        /// Hex SHA-256 of the normalized serve config JSON (Go `generateServeConfigETag`,
        /// `ipn/ipnlocal/serve.go:333-340`). Clients send it back in
        /// [`Request::SetServeConfig::if_match`]. Empty when omitted by an older daemon.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        etag: String,
    },
    /// The result of a [`Request::ReloadConfig`] — what Go's
    /// `LocalBackend.ReloadConfig` hands back to its CLI, a bare `ok` bool, and an optional note.
    ///
    /// Go splits this verb across two layers, and so do we. The backend answers only "did I reload a
    /// config?"; `cmd/tailscale/cli/debug.go`'s `reloadConfig` owns BOTH operator-facing lines
    /// (`config reloaded` on ok, `config mode not in use` + exit 1 otherwise). So the stdout
    /// and the exit code of `tnet reload-config` are those of `tailscale debug reload-config`. The note
    /// is ours: the login has ended and the file has no new `AuthKey`. The CLI prints it to
    /// stderr.
    ///
    /// Note what is NOT here: which reconcile ran (rebuild / bring-down / persisted-only). Go has no
    /// such field, so it stays daemon-side, in the log line the server emits.
    ReloadConfig {
        /// Go's `ok`: `true` when the config file was re-read and adopted; `false` when the daemon is
        /// not in config mode (started without `--config`, or with an `optional:` source that was not
        /// found) and there was therefore nothing to reload. `false` is a REFUSAL, not a failure —
        /// nothing was mutated, and no error occurred.
        reloaded: bool,
        /// Why the node still needs a login. Not in Go.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// One line of a `debug portmap` run's log (a streamed reply to [`Request::DebugPortmap`]).
    /// The daemon emits these as the run narrates itself and then closes the connection; the CLI
    /// prints each `line` after neutralizing control characters (parts of a line are built from
    /// what a device on the local network answered), so the output is byte-identical to what
    /// `tailscale debug portmap` writes to stdout for any line of plain printable text.
    PortmapLog {
        /// One log line, without its trailing newline.
        line: String,
    },
    /// The reply to a [`Request::FileCp`] with `target_only`: Taildrop may send to the target, and
    /// this is the node it resolved to. The CLI sends to this stable id afterwards, as Go sends to
    /// the stable id `getTargetStableID` returned (`cmd/tailscale/cli/file.go:121,255`).
    FileCpTarget {
        /// The resolved peer's stable node id.
        stable_id: String,
    },
    /// The first reply to a [`Request::FileCp`] that asked for `progress`: the target is resolved,
    /// Taildrop may send to it, and the transfer is about to start. Carries what Go's `file cp`
    /// learns before it pushes: the address and stable id it prints under `--verbose`
    /// (`cmd/tailscale/cli/file.go:219`) and whether the peer is reportedly offline, which picks
    /// the wording of its no-progress warning (`file.go:230-241`).
    FileCpStarted {
        /// The name the file is sent as.
        name: String,
        /// The peer's tailnet address the transfer goes to.
        ip: String,
        /// The peer's stable node id.
        stable_id: String,
        /// The number of bytes to send.
        size: u64,
        /// Whether the netmap does not report the peer online (Go `!PeerStatus.Online`,
        /// `file.go:481`). Go sends anyway, and so does the daemon.
        offline: bool,
    },
    /// How many bytes of a [`Request::FileCp`] with `progress` the engine has taken from the file
    /// so far, sent at most once a second and only when the count moved (Go `OutgoingFile.Sent`,
    /// `feature/taildrop/localapi.go:317-320`).
    FileCpProgress {
        /// Bytes taken so far.
        sent: u64,
    },
    /// A command succeeded.
    Ok {
        /// Human-readable detail.
        message: String,
    },
    /// An `up` was rejected because it would silently revert one or more non-default prefs the
    /// command did not mention (the Rust analogue of Go's `checkForAccidentalSettingReverts`). The
    /// daemon does NOT mutate any state — this is a pre-flight rejection. Each entry names the pref
    /// the operator would have unintentionally reset and its CURRENT (about-to-be-lost) value, so the
    /// CLI can render Go's "re-run mentioning the current value of all non-default settings" message
    /// with a copy-pasteable command. Carrying structured `(pref, value)` pairs rather than a
    /// pre-rendered string keeps the daemon free of CLI flag spellings (the daemon has no notion of
    /// `--advertise-routes`); the CLI owns the pref→flag mapping. Bypass with `up --reset` (or by
    /// mentioning the listed flags).
    RevertGuard {
        /// The prefs that would be accidentally reverted, each as `(pref_key, current_value)`. The
        /// `pref_key` is a stable, CLI-agnostic identifier (e.g. `"advertise_routes"`,
        /// `"accept_routes"`, `"exit_node"`, `"ssh"`, `"advertise_exit_node"`, `"hostname"`,
        /// `"control_url"`, `"tun"`) the CLI maps to its flag; `current_value` is the value the
        /// operator must re-mention to keep (already rendered to a flag-value string by the daemon's
        /// pref projection — e.g. `"10.0.0.0/8,192.168.1.0/24"`, `"true"`, an exit-node selector).
        /// Credentials in a `"control_url"` are shown as `<credentials>`. The daemon refuses an `up`
        /// that sends this placeholder back.
        reverts: Vec<RevertedPref>,
    },
    /// The sorted list of certificate domains (`DNS.CertDomains`) from the current netmap, or empty
    /// when no netmap has been received yet (reply to [`Request::CertDomains`], Go
    /// `ipn/localapi/localapi.go:1128-1143`).
    CertDomains {
        /// Sorted certificate domain names.
        domains: Vec<String>,
    },
    /// Optional features compiled into this build and runtime-disabled features (reply to
    /// [`Request::DebugOptionalFeatures`], Go `ipn/localapi/debug.go:565-572` /
    /// `apitype.OptionalFeatures`).
    OptionalFeatures(OptionalFeaturesReport),
    /// The DERP map (reply to [`Request::DerpMap`]).
    DerpMap {
        /// `None`, Go's `null`, before the first network map.
        derp_map: Option<DerpMapView>,
    },
    /// A user's profile (reply to [`Request::UserProfile`]).
    UserProfile(UserProfileView),
    /// A certificate's state (reply to [`Request::CertStatus`]).
    CertStatus(CertStatusView),
    /// The network map (reply to [`Request::DebugNetmap`]).
    Netmap {
        /// Go's `netmap.NetworkMap` as JSON, which is not a stable format.
        netmap: serde_json::Value,
    },
    /// The control knobs by Go's names (reply to [`Request::DebugControlKnobs`]).
    ControlKnobs {
        /// Each on or off. `OneCGNAT` has a third value, Go's `null`: control did not say. Before the
        /// first network map all are off, as in Go.
        knobs: std::collections::BTreeMap<String, Option<bool>>,
    },
    /// The routers that answered (reply to [`Request::RouteCheck`]).
    RouteCheck {
        /// `None`, Go's `204`, while there is no report.
        report: Option<RouteCheckView>,
    },
    /// A command failed.
    Error {
        /// Human-readable detail.
        message: String,
    },
}

/// Optional features compiled into this build and runtime-disabled features — Go
/// `apitype.OptionalFeatures` (`client/tailscale/apitype/apitype.go:99-112`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionalFeaturesReport {
    /// Map of optional feature names to whether they are enabled in this build.
    pub features: BTreeMap<String, bool>,
    /// Sorted, normalized feature names listed in `TS_DISABLE_FEATURE`, whether or not this build
    /// contains them (Go `feature.EnvDisabled()`, `feature/disable.go:74-78`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
}

/// One pref that an unguarded `up` would have silently reverted to its default, returned inside
/// [`Response::RevertGuard`]. See that variant for the full rationale.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevertedPref {
    /// Stable, CLI-agnostic pref identifier (e.g. `"advertise_routes"`). The CLI maps this to its
    /// user-facing flag name; the daemon deliberately does not know flag spellings. `exit_node_id` is
    /// an exit node that an `up` would refuse now, so the operator must name another one.
    pub key: String,
    /// The current value that would be lost, rendered as the string the operator must re-supply to
    /// keep it (e.g. `"10.0.0.0/8"`, `"true"`, an exit-node selector). For a boolean pref this is
    /// `"true"`/`"false"`; for a list it is the comma-joined set; for an optional string it is the
    /// value itself.
    pub value: String,
}

/// The transport protocol of the flow a [`Request::Whois`] asks about — Go `tailscale whois
/// --proto`, documented upstream as `protocol; one of "tcp" or "udp"; empty means both`.
///
/// Go passes the flag's string straight through to `?proto=` unvalidated (an unrecognized value
/// simply matches nothing in its proxied-flow table). This fork parses it into a closed enum
/// instead — see [`FromStr`](WhoisProto::from_str) — because a silently-ignored `--proto=TCP` typo
/// would look like an address that no node owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhoisProto {
    /// Go `--proto=tcp`.
    Tcp,
    /// Go `--proto=udp`.
    Udp,
}

impl std::fmt::Display for WhoisProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl std::str::FromStr for WhoisProto {
    type Err = String;

    /// Parse Go's two documented values. Case-sensitive and exact, like every other proto string Go
    /// compares against (`ProxyMapper.WhoIsIPPort` keys its table on the literal `"tcp"`/`"udp"`),
    /// so `TCP` is a refusal rather than a silent alias. The empty string is NOT accepted here: it is
    /// Go's "both", which this fork models as `None` at the call site, not as a variant.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(format!(
                "invalid --proto {other:?}: expected \"tcp\" or \"udp\" (empty means both)"
            )),
        }
    }
}

/// The identity behind a tailnet IP, returned by [`Request::Whois`]. The Rust analogue of tsnet's
/// `WhoIsResponse` (subset).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhoisReport {
    /// Whether the IP resolved to a known tailnet node.
    pub found: bool,
    /// The owning node's display name (FQDN if known, else hostname).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// The owning node's tailnet IPv4 (`None` for an IPv6-only node).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_ipv4: Option<String>,
    /// The owning user's login/display name when control supplied a `UserProfile` for the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The node's control-granted capabilities (capability name → args). This is the **node-level**
    /// cap map (Go `Node.CapMap` — node attributes like `can-funnel`); just the names are kept (the
    /// args are dropped for the summary). Distinct from [`cap_map`](WhoisReport::cap_map).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// The **flow-scoped** peer-capability grants for the `looked-up-node → this-node` flow — Go
    /// `apitype.WhoIsResponse.CapMap` (`tailcfg.PeerCapMap`): the capabilities control's packet-filter
    /// rules authorize for traffic from the looked-up node to this node, keyed by capability name
    /// with raw (JSON-encoded) value strings the daemon never parses (kept here, unlike
    /// [`capabilities`](WhoisReport::capabilities), since the grant *values* are the point). Empty
    /// when no grant matches the flow. `#[serde(default)]` +
    /// `skip_serializing_if` keep the wire backward-compatible (an older daemon/client omits the
    /// field, which deserializes to an empty map).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cap_map: std::collections::BTreeMap<String, Vec<String>>,
    /// The node's control-granted ACL tags (e.g. `tag:server`), if any. `#[serde(default)]` +
    /// `skip_serializing_if` keep the wire backward-compatible (an older daemon/client simply omits
    /// the field, which deserializes to an empty set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// When the node's key expires, in strict RFC3339 (`2026-09-01T12:00:00+00:00`, via
    /// `DateTime::to_rfc3339` — Go-`ipnstate`-compatible), or `None` if the key has no expiry.
    /// Surfaced so `whois`/`whoami` can show an upcoming/elapsed key expiry (Go carries it in its
    /// `whois --json`). Back-compatible (omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_key_expiry: Option<String>,
    /// The node's liveness: `Some(true)` = control-connected (online), `Some(false)` = offline,
    /// `None` = unknown (the same control-plane signal `status` uses for peers). Back-compatible
    /// (omitted when unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// When the node was last seen by control, in strict RFC3339 (`2026-06-11T05:19:14+00:00`, via
    /// `DateTime::to_rfc3339` — Go-`ipnstate`-compatible), or `None` if never/unknown. Like `status`,
    /// this is only *meaningful* (and only rendered) when the node is offline — an online node's
    /// last-seen is "now". Back-compatible (omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

/// The effective system-policy snapshot, returned by [`Request::SyspolicyList`] /
/// [`Request::SyspolicyReload`] and rendered by `tnet syspolicy list` / `reload`. The Rust analogue
/// of Go's `util/syspolicy/setting.Snapshot`: a scope plus the merged set of policy settings.
///
/// On a Linux/Unix host no policy store is registered, so [`settings`](PolicyReport::settings) is
/// empty and the CLI prints "No policy settings" — matching Go's runtime behavior (Go registers a
/// store only on Windows). The struct still carries the full shape so a future managed-platform
/// source (or the wire from a host that DID resolve settings) round-trips faithfully.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReport {
    /// The scope the snapshot was resolved for, as Go's `PolicyScope.String()` spells it — `"Device"`
    /// on every non-Windows host (Go's `setting.DefaultScope()` is the device scope, which is what
    /// the CLI always requests). Carried so the renderer/JSON can show which scope was queried.
    pub scope: String,
    /// The merged policy settings, sorted by key for stable rendering (Go sorts with
    /// `slices.Sorted(policy.Keys())` before printing). Empty on a host with no registered policy
    /// store. Each entry is one resolved policy key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<PolicySetting>,
}

/// One resolved policy setting inside a [`PolicyReport`] — the Rust analogue of Go's
/// `setting.RawItem` keyed by its policy name. Carries the value, the originating store, and any
/// resolution error, mirroring the four CLI columns (Name / Origin / Value / Error).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySetting {
    /// The policy key (Go `pkey.Key` — e.g. `"LoginURL"`, `"ExitNodeID"`). The "Name" column.
    pub key: String,
    /// The originating policy store, as Go's `Origin.String()` renders it (e.g. `"Platform
    /// (Device)"`), or empty when the setting has no recorded origin. The "Origin" column.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    /// The resolved value rendered as a string (Go prints the `any` value with `%v`). `None` when the
    /// setting resolved to an error instead of a value (then [`error`](PolicySetting::error) is set).
    /// The "Value" column.
    ///
    /// One key's value is deliberately **not** here: the daemon renders a configured `AuthKey` as
    /// the literal `<redacted>`, because it is a registration credential and this report is a
    /// reporting surface (`tnet syspolicy list`, and every `Watch` policy frame). The row still says
    /// the key is configured and which store supplied it; the key itself never leaves the daemon.
    /// See `ipn::syspolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The resolution error for this key, if any (Go prints it wrapped in `{...}` in the "Error"
    /// column). Mutually exclusive with [`value`](PolicySetting::value) in Go's renderer. `None` when
    /// the setting resolved cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One Tailscale **Service** (a VIP service) this node can reach, in a [`Response::Services`] reply.
/// The Rust analogue of Go's `tailcfg.ServiceDetails`, which control delivers to each node as the
/// value of a `services/<opaque>` entry in the **self node's** capability map (Go
/// `tailcfg.NodeAttrPrefixServices`; decoded daemon-side by `ipn::diag::services_from_cap_map`,
/// the port of Go's `netmap.NetworkMap.Services()`).
///
/// A Service is not a peer: it is a virtual service with its own addresses, and which Services a
/// node can see is decided by the tailnet's ACLs. Rendered by `tnet service list`, and consulted by
/// `tnet ip <service-VIP>` (Go `ip.go`'s Service fallback).
///
/// Container-level `#[serde(default)]` so a wire document missing any field deserializes to the
/// [`ServiceReport::default`] value rather than hard-erroring. Not `Eq`: an action's
/// [`attributes`](ServiceActionReport::attributes) carry arbitrary JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceReport {
    /// The Service's canonical name, `svc:<dns-label>` (Go `ServiceDetails.Name`). This is the map
    /// key Go's `services` verb returns, taken from the value's own `Name` field — never parsed out
    /// of the capability key, whose suffix is opaque and server-chosen.
    pub name: String,
    /// An optional human-readable label (Go `ServiceDetails.DisplayName`). Empty when control sent
    /// none; clients fall back to [`name`](ServiceReport::name).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// The Service's virtual IP addresses (Go `ServiceDetails.Addrs`), re-rendered from the parsed
    /// address so a differently-spelled literal normalizes. IPv4 first when the tailnet has IPv4
    /// enabled — Go's table prints `Addrs[0]`, which is the v6 address on a v6-only tailnet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    /// The protocol/port combinations the Service accepts (Go `ServiceDetails.Ports`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<ServicePortRange>,
    /// How a client may interact with this Service (Go `ServiceDetails.Actions`). Empty when control
    /// sent none, in which case clients infer the interaction from the ports instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ServiceActionReport>,
}

/// One action a client may invoke against a [`ServiceReport`] — the Rust analogue of Go's
/// `tailcfg.ServiceAction`. Drives the TYPE column of `tnet service list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceActionReport {
    /// The action's type slug (Go `ServiceAction.Type`, e.g. `ssh`, `http`, `postgresql`). Carried as
    /// an opaque string, not an enum: Go tells clients to *ignore* types they do not recognize, so a
    /// type this build has never heard of must survive the wire rather than fail it.
    pub action_type: String,
    /// The target TCP port for this action (Go `ServiceAction.Port`).
    pub port: u16,
    /// An optional label for client menus (Go `ServiceAction.DisplayName`). Empty when absent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// Optional per-action metadata (Go `ServiceAction.Attributes`), keyed by attribute name with the
    /// raw JSON value kept verbatim — this daemon neither interprets nor validates it, exactly as Go
    /// carries `RawMessage`. Preserved so `tnet service list --json` emits what control sent.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub attributes: std::collections::BTreeMap<String, serde_json::Value>,
}

/// A protocol + inclusive port range on a [`ServiceReport`] — the Rust analogue of Go's
/// `tailcfg.ProtoPortRange`.
///
/// On the wire between control and the node this is a **string**, not an object: Go's type
/// implements `encoding.TextMarshaler`, so a Service's `Ports` arrive as `"tcp:443"`, `"udp:1-100"`,
/// `"443"` or `"*"`. The daemon parses that text form once ([`FromStr`]) and hands the CLI the
/// decoded triple, so the renderer can both re-emit Go's spelling ([`Display`]) and answer the
/// question Go's TYPE column asks — "is this a single TCP port?" — without re-parsing strings.
///
/// `proto == 0` means "all protocols" (Go's `int(0)`); otherwise it is an IP protocol number
/// (6 = TCP, 17 = UDP). A `first..=last` span of `0..=65535` means "all ports".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServicePortRange {
    /// IP protocol number (Go `ProtoPortRange.Proto`). `0` = all protocols.
    pub proto: u8,
    /// Inclusive first port (Go `Ports.First`).
    pub first: u16,
    /// Inclusive last port (Go `Ports.Last`).
    pub last: u16,
}

/// Go `ipproto.preferredNames` — the protocol-number → name table `ipproto.Proto.MarshalText` emits
/// and `UnmarshalText` accepts (case-insensitively). Mirrored so a rendered [`ServicePortRange`]
/// matches Go's bytes and a parse accepts every name Go accepts. Numbers absent from the table
/// render as their decimal value, as Go's does.
const PROTO_NAMES: &[(u8, &str)] = &[
    (51, "ah"),
    (33, "dccp"),
    (8, "egp"),
    (50, "esp"),
    (47, "gre"),
    (1, "icmp"),
    (2, "igmp"),
    (9, "igp"),
    (4, "ipv4"),
    (58, "ipv6-icmp"),
    (132, "sctp"),
    (6, "tcp"),
    (17, "udp"),
];

/// The IP protocol number of TCP, the only protocol Go infers a Service action type for.
const PROTO_TCP: u8 = 6;

impl ServicePortRange {
    /// The full `0..=65535` "all ports" span (Go `PortRangeAny`).
    fn ports_is_any(&self) -> bool {
        self.first == 0 && self.last == 65535
    }

    /// Whether this range names exactly one TCP port, and which — the shape Go's
    /// `serviceActionTypes` infers a well-known action from (`Proto` unset or TCP, `First == Last`).
    /// `None` for anything else, which Go skips.
    pub fn single_tcp_port(&self) -> Option<u16> {
        if self.proto != 0 && self.proto != PROTO_TCP {
            return None;
        }
        if self.first != self.last {
            return None;
        }
        Some(self.first)
    }
}

impl std::fmt::Display for ServicePortRange {
    /// Mirrors Go `ProtoPortRange.String()`: `"*"` for all-protocols + all-ports; otherwise
    /// `[<proto>:]<ports>`, where the proto token is present only when `proto != 0` and the ports
    /// token is a single port, `*` for the any-span, or `first-last`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.proto == 0 && self.ports_is_any() {
            return f.write_str("*");
        }
        if self.proto != 0 {
            match PROTO_NAMES.iter().find(|(n, _)| *n == self.proto) {
                Some((_, name)) => write!(f, "{name}:")?,
                None => write!(f, "{}:", self.proto)?,
            }
        }
        if self.ports_is_any() {
            f.write_str("*")
        } else if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl std::str::FromStr for ServicePortRange {
    type Err = String;

    /// Parse Go's text form `[<proto>:]<ports>` — the inverse of the [`Display`] impl, ported from
    /// `tailcfg.parseProtoPortRange` + `ParseHostPortRange`.
    ///
    /// Go lower-cases the whole token first, splits on the LAST colon, and treats a colon-less token
    /// as `*:<ports>` (all protocols). `<proto>` is `*` (all), a `PROTO_NAMES` name, or a decimal
    /// number; `<ports>` is `*` (the any span), a single port, or `low-high` with `low <= high`.
    /// Fail-closed: anything else is an error, so a Service carrying a port range this build cannot
    /// read is dropped whole rather than rendered as a guess — which is Go's behaviour too (its
    /// `json.Unmarshal` of the enclosing `ServiceDetails` fails and the Service is skipped).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err("empty string".to_string());
        }
        let lower = s.to_ascii_lowercase();
        if lower == "*" {
            return Ok(Self {
                proto: 0,
                first: 0,
                last: 65535,
            });
        }
        // Go: a token with no colon is rewritten to `*:<ports>`, then split on the LAST colon.
        let (proto_str, ports) = match lower.rsplit_once(':') {
            Some((p, ports)) => (p, ports),
            None => ("*", lower.as_str()),
        };
        if proto_str.is_empty() {
            return Err("empty protocol".to_string());
        }
        if proto_str.contains(',') {
            return Err("host cannot contain a comma (\",\")".to_string());
        }
        let proto = if proto_str == "*" {
            0
        } else {
            match PROTO_NAMES.iter().find(|(_, name)| *name == proto_str) {
                Some((n, _)) => *n,
                None => proto_str
                    .parse::<u8>()
                    .map_err(|_| format!("unknown protocol {proto_str:?}"))?,
            }
        };
        let (first, last) = if ports == "*" {
            (0, 65535)
        } else {
            match ports.split_once('-') {
                None => {
                    let p = ports
                        .parse::<u16>()
                        .map_err(|_| format!("invalid port {ports:?}"))?;
                    (p, p)
                }
                Some((lo, hi)) => {
                    let lo = lo
                        .parse::<u16>()
                        .map_err(|_| format!("invalid port range {ports:?}"))?;
                    let hi = hi
                        .parse::<u16>()
                        .map_err(|_| format!("invalid port range {ports:?}"))?;
                    if lo > hi {
                        return Err(format!("invalid port range {ports:?}"));
                    }
                    (lo, hi)
                }
            }
        };
        Ok(Self { proto, first, last })
    }
}

/// A single waiting Taildrop file, returned by [`Request::FileList`]. Mirrors the engine's
/// `WaitingFile` (Go `apitype.WaitingFile`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WaitingFileReport {
    /// The file's base name.
    pub name: String,
    /// The file's size in bytes.
    pub size: u64,
}

/// The outcome of receiving one inbox file during a [`Request::FileGetDir`] drain. On success
/// `written` names the actual path the file landed at (which differs from `<dir>/<name>` under the
/// `rename` policy) and `error` is `None`; on failure `error` carries the reason and `written` is
/// `None` (the file is left in the inbox). `name` is always the inbox base name so the CLI can
/// attribute the line either way.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileGotReport {
    /// The inbox file's base name.
    pub name: String,
    /// Bytes written (meaningful only on success).
    #[serde(default)]
    pub size: u64,
    /// The path the file was written to on success (may be a numbered variant under `rename`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<String>,
    /// The failure reason when this file could not be received (then it stays in the inbox).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One Taildrop-able peer (reply element of [`Request::FileTargets`]), projected from the engine's
/// `FileTarget`. Mirrors the columns Go's `file cp --targets` prints: the peer's tailnet IP, its
/// MagicDNS/computed name, and its online status.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileTargetReport {
    /// The peer's primary tailnet IP (Go prints `Node.Addresses[0]`).
    pub ip: String,
    /// The peer's display/MagicDNS name (Go `Node.ComputedName`).
    pub name: String,
    /// Online status: `Some(true)` online, `Some(false)` offline, `None` unknown (Go distinguishes
    /// the three; offline/unknown peers are still listed — an offline send simply times out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
}

/// How far a login on a node that is already up is (see [`StatusReport::login`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LoginReport {
    /// Whether the login has ended, one way or the other.
    pub finished: bool,
    /// Why it ended without a new key, in control's words. The node keeps the key it had. Go sends
    /// this as `ipn.Notify.ErrMessage`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A snapshot of daemon + netmap state.
///
/// Container-level `#[serde(default)]`: every field is omittable on the wire and falls back to
/// [`StatusReport::default`], so a JSON document missing any field (e.g. an older client's status
/// line) deserializes instead of hard-erroring. Fields keep their `skip_serializing_if` so the
/// emitted wire still drops empty optionals.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct StatusReport {
    /// The IPN state name. One of the seven [`crate::ipn::State`] variants (the authoritative
    /// list is [`crate::ipn::State::as_str`]): `NoState`, `NeedsLogin`, `NeedsMachineAuth`,
    /// `InUseOtherUser`, `Starting`, `Running`, `Stopped`. (`InUseOtherUser` exists for
    /// Go-`ipn.State` parity and is never reported; see `ipn::State`.)
    pub state: String,
    /// The persisted `WantRunning` intent.
    pub want_running: bool,
    /// This node's tailnet IPv4, once a netmap has been received.
    pub self_ipv4: Option<String>,
    /// This node's display name, once known.
    pub self_name: Option<String>,
    /// The interactive-login authorization URL, set while the engine reports
    /// `DeviceState::NeedsLogin(url)` — i.e. an `up` with no usable auth key needs a human to
    /// authorize the node in a browser. `state` is then `NeedsLogin`, or `Running` while a node logs
    /// in again and its old key still works, as in Go. The CLI prints this so `tnet up` (no
    /// `--authkey`) yields a clickable login link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// A terminal registration-failure reason, set only when the engine reported
    /// `DeviceState::Failed(RegistrationError)` — a **permanent** failure (e.g. a bad/expired/unknown
    /// auth key) that the engine's own retries cannot fix. `None` in every other state.
    ///
    /// This is the Rust analogue of Go's `ipnstate.Status.ErrMessage`: rather than fabricate an
    /// eighth `ipn.State`, terminal failure is carried as a separate field so the reported `state`
    /// stays one of the seven canonical `ipn.State` names. It is deliberately distinct from
    /// [`auth_url`](StatusReport::auth_url): an `auth_url` means interactive login is *pending and
    /// will succeed once the user authorizes* (transient), whereas `error` means registration
    /// *hard-failed and re-running with the same key will loop forever* (terminal — the operator must
    /// re-authenticate). The CLI prints this and, on an interactive `up`, bails early instead of
    /// dwelling the full auth-URL poll window implying that login will help.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The login that `up --force-reauth` started on a node that keeps its key until the login is
    /// finished. `None` when there was none since the node came up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<LoginReport>,
    /// A snapshot of the node's persisted configuration intent (its [`Prefs`](crate::prefs::Prefs)),
    /// so `tnet status` can show the full posture — exit node, advertised routes/exit, accept-routes,
    /// SSH, TUN — the way Go `tailscale status` reflects the active prefs. Read straight from the
    /// daemon's prefs (no engine round-trip), so it is always present. The container-level
    /// `#[serde(default)]` keeps the wire backward-compatible with clients that predate this field.
    pub prefs: PrefsView,
    /// This node's tailnet IPv6, once a netmap has been received (Go `Status.TailscaleIPs[1]`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_ipv6: Option<String>,
    /// Whether the tailnet approved this node as an exit node (Go `Self.ExitNodeOption`). `None` before
    /// the first netmap. `prefs` says whether the node offers one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_exit_node_approved: Option<bool>,
    /// The exit node traffic is **currently** egressing through, resolved to the peer's display name
    /// where possible (friendlier than a raw id) for the human `tnet status` line. `None` when no exit
    /// node is engaged. Distinct from the *configured* `prefs.exit_node` selector: this is what is
    /// actually live (the route updater's fail-closed answer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_exit_node: Option<String>,
    /// The raw **StableNodeID** of the currently-active exit node — the value Go's `status --json`
    /// puts in `ExitNodeStatus.ID` (a `tailcfg.StableNodeID`, e.g. `"nABC123"`, which keys the `Peer`
    /// map), NOT a display name. Carried separately from [`active_exit_node`](StatusReport::active_exit_node)
    /// (the resolved name, for the human line) so the `--json` shape stays Go-tooling-compatible: a
    /// script doing `jq -r .ExitNodeStatus.ID` can match it against `Peer` keys. `None` when no exit
    /// node is engaged. `#[serde(default)]` + skip keeps the wire backward-compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_exit_node_id: Option<String>,
    /// Whether control says that this exit node is online (Go `ExitNodeStatus.Online`). It is here and
    /// not only in [`peers`](StatusReport::peers), because a status without peers has it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_exit_node_online: Option<bool>,
    /// The addresses of this exit node as prefixes (Go `ExitNodeStatus.TailscaleIPs`, a
    /// `[]netip.Prefix`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub active_exit_node_ips: Vec<String>,
    /// The tailnet's MagicDNS suffix (e.g. `tail0123.ts.net`), Go `Status.MagicDNSSuffix`. `None`
    /// before the first netmap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns_suffix: Option<String>,
    /// Known peers in the netmap.
    pub peers: Vec<PeerReport>,
    /// The daemon's own version (its crate version), Go `Status.Version`. Carried so `status --json`
    /// can surface it the way Go does (and the way `tnet version --daemon` already reports it
    /// separately). The container-level `#[serde(default)]` + `skip_serializing_if` keep the wire
    /// backward-compatible with clients that predate this field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether this node holds a persisted node key (Go `Status.HaveNodeKey`). The daemon computes
    /// this directly from the on-disk key (`has_persisted_node_key`), the analogue of Go's
    /// `hasNodeKeyLocked` — NOT a proxy for the IPN state. (An *expired* node still holds its key on
    /// disk, so it must report `true` even while the state is `NeedsLogin`; only `logout`/`force-reauth`
    /// discard the key.) The container-level `#[serde(default)]` keeps the wire backward-compatible.
    pub have_node_key: bool,
    /// Health-check problems currently raised on this node (Go `ipnstate.Status.Health`), as the
    /// human-readable texts Go's `health.Tracker.Strings()` emits. Empty means "nothing known to be
    /// wrong" — the same meaning as Go's empty slice.
    ///
    /// This list covers captive portals, removal of the device by control and, with a netmap,
    /// Go's accept-routes-off line (`ipn/ipnlocal/local.go:1588-1591`). The
    /// container-level `#[serde(default)]` plus `skip_serializing_if` keep the wire backward-compatible
    /// with clients that predate this field, and keep a healthy node's status line unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health: Vec<String>,
}

/// A read-only projection of the node's persisted [`Prefs`](crate::prefs::Prefs) for `status`
/// output. Mirrors the policy-relevant fields an operator wants to see at a glance (the analogue of
/// the prefs Go's `tailscale status` surfaces), without exposing the full prefs struct or any secret.
///
/// Container-level `#[serde(default)]` (matching [`crate::prefs::Prefs`]): every field is omittable
/// on the wire and falls back to [`PrefsView::default`], so a JSON projection missing any field
/// deserializes instead of hard-erroring. Fields keep their `skip_serializing_if` so empty
/// optionals/collections are still dropped from the emitted wire.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrefsView {
    /// The requested hostname (Go `--hostname` / `Prefs.Hostname`), or `None` to use the OS hostname.
    /// Surfaced so `tnet get` can show it (Go's `get` lists hostname). Back-compat: omitted when None.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The configured exit node (IP, MagicDNS name or stable node ID), or `None` if no exit node is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    /// Automatic exit-node selection expression (Go `Prefs.AutoExitNode`, `ipn/prefs.go:118`),
    /// e.g. `Some("any")` for `--exit-node=auto:any`. Omitted on the wire when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_exit_node: Option<String>,
    /// Whether this node advertises itself as an exit node.
    pub advertise_exit_node: bool,
    /// Subnet routes (CIDRs) this node advertises to the tailnet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<String>,
    /// ACL tags (`tag:<name>`) this node requests at registration.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advertise_tags: Vec<String>,
    /// Whether this node accepts subnet routes advertised by peers.
    pub accept_routes: bool,
    /// Whether this node accepts the tailnet's MagicDNS configuration (Go `--accept-dns` / `CorpDNS`).
    /// Default-on in the persisted [`Prefs`]; here it is always populated by `prefs_view()` from the
    /// live pref (PrefsView is a fresh, fully-populated reply from a lockstep-versioned daemon — never
    /// a partial/upgraded payload), so the container `#[serde(default)]` (→ `false`) only applies to an
    /// impossible missing-field case. No field-level `true` default, to avoid disagreeing with the
    /// derived `Default`.
    pub accept_dns: bool,
    /// Whether shields-up is on (block inbound peer connections terminating on this node).
    pub shields_up: bool,
    /// Whether the Tailscale SSH server is *enabled* by the persisted pref (`ssh_enabled`). This is
    /// the configured *intent*, NOT proof the server is actually accepting connections — see
    /// [`ssh_running`](PrefsView::ssh_running) for liveness.
    pub ssh: bool,
    /// Whether the Tailscale SSH server task is actually *live* (spawned and not yet finished), as
    /// opposed to merely enabled by the [`ssh`](PrefsView::ssh) pref. The server task can die at
    /// bind time (e.g. it never resolved a tailnet IPv4, or `listen_ssh` returned an error), in which
    /// case `ssh` stays `true` but `ssh_running` reads `false` — so an operator is not misled into
    /// thinking SSH is serving when the task has exited. Always `false` when SSH is not enabled, when
    /// the node is down, or in a daemon built without the `ssh` feature (no task is ever spawned).
    /// The container-level `#[serde(default)]` keeps the wire backward-compatible with clients that
    /// predate this field.
    pub ssh_running: bool,
    /// Whether the node uses the kernel-TUN data path (vs the userspace netstack).
    pub tun: bool,
    /// Whether this node advertises itself as an app connector (Go `Prefs.AppConnector.Advertise`).
    pub advertise_connector: bool,
    /// Whether the node accepts admin-console-triggered auto-updates (Go `Prefs.AutoUpdate.Apply`).
    /// Tri-state like Go's `opt.Bool`: `None` = never stated, `Some(false)`/`Some(true)` = explicit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<bool>,
    /// Whether a background update *check* is enabled (Go `Prefs.AutoUpdate.Check`, default-on).
    /// Like [`accept_dns`](PrefsView::accept_dns) this is always populated by `prefs_view()` from the
    /// live pref, so the derived `Default` (`false`) never disagrees with the pref's `true` default in
    /// practice — it only covers an impossible missing-field payload.
    pub update_check: bool,
    /// The OS username allowed to operate the daemon without root (Go `Prefs.OperatorUser`), or
    /// `None` for no operator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// The login profile's nickname (Go `Prefs.ProfileName`), or `None` when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    /// Whether the management plane may gather device-posture information (Go `Prefs.PostureChecking`).
    pub report_posture: bool,
    /// Whether the local web client is enabled (Go `Prefs.RunWebClient`).
    pub webclient: bool,
    /// Whether a peer using this node as an exit node may reach this node's local LAN (Go
    /// `Prefs.ExitNodeAllowLANAccess`).
    pub exit_node_allow_lan_access: bool,
    /// Whether the source address of forwarded traffic is replaced (Go `!Prefs.NoSNAT`).
    pub snat_subnet_routes: bool,
    /// Whether forwarded traffic is filtered by connection (Go `!Prefs.NoStatefulFiltering`).
    pub stateful_filtering: bool,
    /// How much of the Linux firewall the node manages (Go `Prefs.NetfilterMode`).
    pub netfilter_mode: tailscale::NetfilterMode,
}

impl PrefsView {
    /// Return the effective `--exit-node` value (`"auto:<expr>"` when `auto_exit_node` is set,
    /// matching Go `cmd/tailscale/cli/get.go:137-145`, else the concrete `exit_node` selector).
    pub fn effective_exit_node(&self) -> Option<String> {
        if let Some(expr) = self.auto_exit_node.as_deref()
            && !expr.is_empty()
        {
            return Some(crate::prefs::format_auto_exit_node_string(expr));
        }
        self.exit_node.clone()
    }
}

/// The node's serve configuration (the TCP-forward subset of Go `ipn.ServeConfig`), carried by
/// [`Request::SetServeConfig`] / [`Response::ServeConfig`]. Persistence + the served/not-served logic
/// live in `crate::ipn::serve`.
///
/// **Wire shape.** Plain TCP forward + `AllowFunnel` round-trip byte-for-byte with Go (PascalCase,
/// `omitempty`), e.g. `{"TCP":{"8443":{"TCPForward":"127.0.0.1:5000"}}}`. As of the `Web`-map work
/// (`tsd-6p4`, Stage A), the Go top-level [`web`](ServeConfig::web) map
/// (`Web map[HostPort]*WebServerConfig`) is ALSO modelled, so a *web* serve config written by an
/// upstream `tailscaled` (`{"TCP":{"443":{"HTTPS":true}},"Web":{"host:443":{"Handlers":{"/":
/// {"Proxy":"…"}}}}}`) now deserializes its handler bodies here instead of silently dropping them.
/// The legacy per-handler [`text`](TcpPortHandler::text)/[`redirect`](TcpPortHandler::redirect)/
/// [`mounts`](TcpPortHandler::mounts) fields are RETAINED for read-compat with serve-config files this
/// fork already wrote (Stage A is additive — the translation reads both; Stage B moves the CLI to
/// write only the `Web` map). Go's [`foreground`](ServeConfig::foreground) map is modelled too, but
/// it is never persisted: see that field.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServeConfig {
    /// Per-tailnet-port handler, keyed by the tailnet listen port AS A STRING. The key is a string
    /// (not `u16`) deliberately: this DTO is carried inside the internally-tagged [`Request`] enum,
    /// whose deserialization buffers through `serde_json::Value` — and a `Value` map only has string
    /// keys, so an integer-keyed map fails to round-trip there ("invalid type: string, expected u16").
    /// A string key also matches Go's wire JSON (`{"TCP":{"8443":{...}}}`) byte-for-byte. The daemon
    /// parses the key to a port number where it needs one.
    #[serde(
        default,
        rename = "TCP",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub tcp: std::collections::BTreeMap<String, TcpPortHandler>,
    /// Ports for which Funnel (public-internet ingress) is enabled (Go `ipn.ServeConfig.AllowFunnel`,
    /// `map[HostPort]bool`). Keyed by the Go `HostPort` form `host:port` (the node's MagicDNS name +
    /// `:` + port, e.g. `host.tailnet.ts.net:443`) so the wire matches Go byte-for-byte. A value of
    /// `true` means funnel is on for that host:port; the key is removed when funnel is turned off
    /// (so an off port never appears). Empty = no funnel (and the field is omitted from the wire).
    #[serde(
        default,
        rename = "AllowFunnel",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub allow_funnel: std::collections::BTreeMap<String, bool>,
    /// Web handlers keyed by the Go `HostPort` form `host:port` (the node's MagicDNS name + `:` + port,
    /// e.g. `host.tailnet.ts.net:443`) — Go `ipn.ServeConfig.Web` (`map[HostPort]*WebServerConfig`). A
    /// `TCP[port]` handler with `HTTPS`/`HTTP` set points at the `Web[host:port]` entry, which holds the
    /// per-mount-path [`HttpHandler`]s (proxy / text / redirect / path). Empty = no web serve (omitted
    /// from the wire). This is the Go-faithful location for web-handler bodies; the legacy
    /// `TcpPortHandler.{text,redirect,mounts}` fields are kept only for read-compat (see the struct doc).
    #[serde(
        default,
        rename = "Web",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub web: std::collections::BTreeMap<String, WebServerConfig>,
    /// Go ipn/serve.go:63-65. Each service owns a separate VIP and port namespace.
    #[serde(
        default,
        rename = "Services",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub services: std::collections::BTreeMap<String, ServiceConfig>,
    /// Local equivalent of Go's AdvertiseServices preference (ipn/ipnlocal/serve.go:529-559).
    /// Persist exceptions alongside the handlers so one ETag covers both changes.
    #[serde(
        default,
        rename = "DrainedServices",
        skip_serializing_if = "std::collections::BTreeSet::is_empty"
    )]
    pub drained_services: std::collections::BTreeSet<String>,
    /// Foreground serves, keyed by the IPN-bus session id of the watch that owns each one (Go
    /// `ipn.ServeConfig.Foreground`, `map[string]*ServeConfig`, `ipn/serve.go:71-77`). A foreground
    /// `tnet serve`/`funnel` (no `--bg`) opens a watch, reads its
    /// [`session_id`](NotifyView::session_id), and puts its serve here under that id. The daemon
    /// keeps these entries in memory only: they are dropped when the owning watch ends, an entry
    /// whose session is not live is dropped on write (Go `serve.go:1843-1846`), and none survive a
    /// daemon restart. A nested config is not expected to carry its own `Foreground` block (Go's
    /// field doc); the daemon ignores one if it does. Empty = no foreground serve (omitted from the
    /// wire).
    #[serde(
        default,
        rename = "Foreground",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub foreground: std::collections::BTreeMap<String, ServeConfig>,
}

/// Go ipn.ServiceConfig (ipn/serve.go:35-51). No nested foreground or Funnel.
/// Unknown fields are ignored like the other serve types, so one newer field
/// cannot make the whole saved serve config fail to load.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Port numbers use string keys for the same reason as ServeConfig::tcp.
    #[serde(
        default,
        rename = "TCP",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub tcp: std::collections::BTreeMap<String, TcpPortHandler>,
    /// Service FQDN and port to HTTP handlers.
    #[serde(
        default,
        rename = "Web",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub web: std::collections::BTreeMap<String, WebServerConfig>,
    /// Preserve L3 intent on decode so it can be explicitly refused.
    #[serde(default, rename = "Tun", skip_serializing_if = "core::ops::Not::not")]
    pub tun: bool,
}

/// One served tailnet port (Go `ipn.TCPPortHandler`); only `tcp_forward` is served by this build.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TcpPortHandler {
    /// Serve HTTPS on this port: the engine terminates TLS for the node's MagicDNS name and
    /// reverse-proxies each request to [`tcp_forward`](TcpPortHandler::tcp_forward) (the proxy
    /// backend). Served via engine delegation (`crate::ipn::serve::build_web_serve_state` →
    /// `Device::set_serve_config`); needs an issuable cert (the `acme` feature + a SaaS tailnet).
    #[serde(default, rename = "HTTPS", skip_serializing_if = "core::ops::Not::not")]
    pub https: bool,
    /// Serve HTTP on this port, reverse-proxying to [`tcp_forward`](TcpPortHandler::tcp_forward).
    /// Like [`https`](TcpPortHandler::https) but records HTTP intent; the engine serves both via the
    /// same native reverse-proxy path.
    #[serde(default, rename = "HTTP", skip_serializing_if = "core::ops::Not::not")]
    pub http: bool,
    /// `IP:port` to forward/proxy inbound TCP to. For a plain TCP forward (no `https`/`http`) this is
    /// the raw splice target; for an `https`/`http` web entry it is the reverse-proxy backend. Empty
    /// = not a forward.
    #[serde(
        default,
        rename = "TCPForward",
        skip_serializing_if = "String::is_empty"
    )]
    pub tcp_forward: String,
    /// If non-empty, terminate TLS for this SNI before forwarding (NOT served — needs a TLS server).
    #[serde(
        default,
        rename = "TerminateTLS",
        skip_serializing_if = "String::is_empty"
    )]
    pub terminate_tls: String,
    /// PROXY-protocol version to prepend before forwarding (Go `omitzero`; 0 = none).
    #[serde(default, rename = "ProxyProtocol", skip_serializing_if = "is_default")]
    pub proxy_protocol: i32,
    /// Serve a fixed plaintext body on this port instead of proxying (Go `HTTPHandler.Text`; engine
    /// [`ServeTarget::Text`](tailscale::ServeTarget::Text)). Web entry; TLS-terminated. `None` = not a
    /// text handler. Mutually exclusive with [`tcp_forward`](TcpPortHandler::tcp_forward) as the
    /// served target (a port serves one of: proxy / text / redirect / mounts).
    #[serde(default, rename = "Text", skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Serve an HTTP redirect on this port (engine [`ServeTarget::Redirect`](tailscale::ServeTarget::Redirect)).
    /// Web entry; TLS-terminated. `None` = not a redirect. (Go's CLI has no redirect path at v1.100.0,
    /// but the engine serves it, so this is a faithful engine-backed extension.)
    #[serde(default, rename = "Redirect", skip_serializing_if = "Option::is_none")]
    pub redirect: Option<RedirectSpec>,
    /// HTTP path-prefix mounts on this port (Go `WebServerConfig.Handlers`, keyed by mount path →
    /// engine [`ServeTarget::Path`](tailscale::ServeTarget::Path)). When non-empty, the port serves a
    /// path-prefix mux (longest-match wins; unmatched = fail-closed 404). A single `/` mount is
    /// equivalent to a bare proxy/text/redirect on the port. Empty = no mounts.
    #[serde(
        default,
        rename = "Mounts",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub mounts: std::collections::BTreeMap<String, WebMount>,
}

/// An HTTP redirect handler (Go `HTTPHandler.Redirect`; engine
/// [`ServeTarget::Redirect`](tailscale::ServeTarget::Redirect)). `status` must be in `300..=399` and
/// `to` must not contain CR/LF (response-splitting guard) — both enforced by the engine's
/// `validate()` and checked daemon-side before the engine call.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedirectSpec {
    /// The `Location:` target, sent **verbatim**. There is no variable expansion: the engine's
    /// `serve_redirect` writes one fixed response for every request on the port and never parses the
    /// request, so it has no per-request value to substitute. A `${HOST}` / `${REQUEST_URI}`
    /// placeholder reaches the client as those literal characters — write a literal URL. (`tnet serve
    /// redirect` refuses both placeholders up front; a config that already carries one is still
    /// served verbatim rather than silently dropped.)
    #[serde(rename = "To")]
    pub to: String,
    /// The redirect HTTP status (e.g. 301, 302). Must be in `300..=399`.
    #[serde(rename = "Status")]
    pub status: u16,
}

/// The set of HTTP handlers for one web `host:port` (Go `ipn.WebServerConfig`), keyed by mount path
/// (`/`, `/foo`, …) → [`HttpHandler`]. The value type of [`ServeConfig::web`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebServerConfig {
    /// Mount-point → handler (Go `WebServerConfig.Handlers`, `map[string]*HTTPHandler`). A single `/`
    /// entry is a bare handler on the port; multiple are a longest-match path mux.
    #[serde(
        default,
        rename = "Handlers",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub handlers: std::collections::BTreeMap<String, HttpHandler>,
}

/// One HTTP handler at a mount point (Go `ipn.HTTPHandler`). Exactly one of `proxy`/`text`/`path`/
/// `redirect` is set. Field names + `omitempty` match Go's wire JSON so a handler authored by an
/// upstream `tailscaled` round-trips. `redirect` is Go's **string** form (`"https://…"`, or
/// `"<code>:https://…"` to pick the status) — NOT this fork's older `RedirectSpec{To,Status}` object
/// (which stays only on the legacy [`TcpPortHandler::redirect`] read-compat field); the translation
/// parses this string into the engine's `ServeTarget::Redirect{to,status}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpHandler {
    /// Absolute path to a directory/file to serve (Go `HTTPHandler.Path`). Engine
    /// [`ServeTarget::Path`] is a path-MUX, not a filesystem server — a filesystem `Path` handler has
    /// no engine analogue at this pin and is recognized-but-not-served; carried for wire fidelity.
    #[serde(default, rename = "Path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Reverse-proxy backend (`http://localhost:3000/`, `localhost:3030`, `3030`) — Go
    /// `HTTPHandler.Proxy`; engine [`ServeTarget::Proxy`](tailscale::ServeTarget::Proxy).
    #[serde(default, rename = "Proxy", skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    /// Fixed plaintext body to serve (Go `HTTPHandler.Text`; engine
    /// [`ServeTarget::Text`](tailscale::ServeTarget::Text)).
    #[serde(default, rename = "Text", skip_serializing_if = "String::is_empty")]
    pub text: String,
    /// HTTP redirect target (Go `HTTPHandler.Redirect`). The Go string form: a bare URL redirects 302,
    /// or `"<httpcode>:<url>"` picks the status. Empty = not a redirect. Parsed into
    /// [`ServeTarget::Redirect`](tailscale::ServeTarget::Redirect) by the translation.
    #[serde(default, rename = "Redirect", skip_serializing_if = "String::is_empty")]
    pub redirect: String,
}

/// One handler mounted at a path prefix on a web port (the value of [`TcpPortHandler::mounts`]).
/// Mirrors the engine's non-`Path` [`ServeTarget`](tailscale::ServeTarget) arms (a mount cannot itself
/// be a nested path mux — the engine bounds `Path` nesting to one level).
///
/// **Legacy/read-compat only.** This fork-native (`{kind,…}`) shape predates the Go `Web` map; it is
/// retained so a serve-config.json this fork already wrote still deserializes. New configs use
/// [`HttpHandler`] under [`ServeConfig::web`]. See the [`ServeConfig`] doc.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum WebMount {
    /// Reverse-proxy the decrypted stream to a local `host:port` backend.
    Proxy {
        /// `host:port` to dial for the proxied backend.
        to: String,
    },
    /// Serve a fixed plaintext body, then close.
    Text {
        /// The exact bytes to write.
        body: String,
    },
    /// HTTP redirect response.
    Redirect {
        /// The `Location:` target.
        to: String,
        /// The redirect status (`300..=399`).
        status: u16,
    },
}

/// Tailnet Lock (TKA) status in a [`Response::Lock`] reply (Go `ipnstate.TailnetLockStatus`,
/// `ipn/ipnlocal/tailnet-lock.go:588-675`). Go's `VisiblePeers` and `FilteredPeers` are not here: the
/// engine does not say which peers the lock shuts out.
///
/// Container-level `#[serde(default)]`: every field is omittable on the wire and falls back to
/// [`LockReport::default`], so a JSON document missing any field deserializes instead of
/// hard-erroring. `head` keeps its `skip_serializing_if` so an empty hash is dropped on the wire.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LockReport {
    /// Whether this node holds a verified lock and enforces it.
    pub enabled: bool,
    /// The base32 `AUMHash` of the newest change this node holds (empty when not enabled).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub head: String,
    /// Whether control believes Tailnet Lock should be disabled (a disablement is pending).
    pub disabled: bool,
    /// This node's tailnet lock key, `tlpub:<hex>`. Present with or without a lock: `lock init` and
    /// `lock add` take it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    /// This node's node key, `nodekey:<hex>`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_key: String,
    /// Whether the lock authorizes this node's key.
    pub node_key_signed: bool,
    /// The signature that control sent for this node's key, as hex-encoded CBOR. Empty for none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_key_signature: String,
    /// The keys that may sign nodes and change the lock.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_keys: Vec<LockTrustedKey>,
    /// Go `StateID`: the first half of the number that `lock init` gave this lock.
    pub state_id: u64,
}

/// What to tell the operator when the login of an expired node needs a new node key, and Tailnet Lock is on
/// for this node or its stored state cannot be read. The engine sends no key without a signature.
pub const KEY_NEEDS_SIGNATURE: &str = "this login needs a new node key with a signature, \
     because Tailnet Lock is on for this node or its stored state cannot be read. Run `tnet up --auth-key` \
     with an auth key that is signed for Tailnet Lock, or, only if your tailnet no longer uses Tailnet Lock, \
     `tnet lock local-disable`";

/// The end of the error when this node may not sign (Go `tsconst.TailnetLockNotTrustedMsg`,
/// `tsconst/tsconst.go:18`). `tnet lock sign` looks for it.
pub const LOCK_NOT_TRUSTED: &str = "this node is not trusted by Tailnet Lock";

/// One trusted key of a [`LockReport`] (Go `ipnstate.TKAKey`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LockTrustedKey {
    /// The public key, `tlpub:<hex>`.
    pub key: String,
    /// The weight of its signature.
    pub votes: u32,
    /// Free-form notes, for example that the key belongs to a signed auth key.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub metadata: std::collections::BTreeMap<String, String>,
}

/// Tailnet Lock (TKA) update-chain history in a [`Response::LockLog`] reply (Go `tailscale lock
/// log`). Mirrors the engine's `Vec<TkaLogEntry>`, plus the lock-enabled flag from `tka_status` so
/// the CLI can tell "lock is off" apart from "lock is on but no chain has synced here yet" — an
/// empty entry list alone cannot distinguish the two.
///
/// Container-level `#[serde(default)]`: every field is omittable on the wire and falls back to
/// [`LockLogReport::default`], so a JSON document missing any field deserializes instead of
/// hard-erroring. `entries` keeps its `skip_serializing_if` so an empty history is dropped on the wire.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LockLogReport {
    /// Whether this node holds a verified lock, as [`LockReport::enabled`] says.
    pub enabled: bool,
    /// The update-chain entries, **head-first** (newest → oldest), already truncated to the
    /// requested limit by the engine.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<LockLogEntry>,
}

/// One update-chain entry in a [`LockLogReport`] — the daemon's wire form of the engine's
/// `TkaLogEntry` (Go `ipnstate.NetworkLockUpdate`). The engine's byte fields are pre-rendered to
/// their text forms *daemon-side* so the wire DTO stays plain strings (the same pattern
/// [`DnsStatusReport`] uses for resolver addresses) and the CLI never has to name an engine type.
///
/// Container-level `#[serde(default)]` for the same forward-compat reason as [`LockLogReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LockLogEntry {
    /// The AUM's chain-link hash (Go `NetworkLockUpdate.Hash`) in Go's text form: RFC 4648 standard
    /// base32, no padding — the same encoding [`LockReport::head`] carries, so the newest entry's
    /// hash is directly comparable with the head `tnet lock status` prints.
    pub hash: String,
    /// The change kind (Go `NetworkLockUpdate.Change`), e.g. `add-key` / `remove-key` / `checkpoint`.
    pub change: String,
    /// The id of each trusted key that signed this AUM, hex-encoded and `tlpub:`-prefixed — the form
    /// Go prints tailnet-lock key ids in. Empty for an unsigned AUM (the genesis checkpoint).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signer_key_ids: Vec<String>,
    /// The AUM's canonical CBOR serialization (Go `NetworkLockUpdate.Raw`), hex-encoded. The daemon
    /// never decodes it; `tnet lock log --json=1` does, in the CLI as Go does, to expand it into Go's
    /// schema-1 fields. The human output does not decode it, so it prints no per-kind key detail.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw: String,
}

/// The control-pushed MagicDNS configuration in a [`Response::DnsStatus`] reply (Go `tailscale dns
/// status`, the MagicDNS-configuration sections). Mirrors the engine's `tailscale::DnsConfig`, but
/// stored as this crate's own wire types (resolvers pre-rendered to strings: `addr:port`, or the URL
/// of an encrypted resolver) so the CLI renders our DTO and never the engine's type. The host's own
/// DNS configuration is a separate request ([`Request::DnsOsConfig`]), and the accept-dns pref is
/// read through [`Request::GetPrefs`].
///
/// Container-level `#[serde(default)]`: every field is omittable on the wire and falls back to
/// [`DnsStatusReport::default`], so a JSON document missing any field deserializes instead of
/// hard-erroring. The collection fields keep their `skip_serializing_if` so empty collections are
/// still dropped from the emitted wire.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DnsStatusReport {
    /// Whether MagicDNS is enabled tailnet-wide (engine `DnsConfig::magic_dns`, Go `Proxied`).
    pub magic_dns: bool,
    /// The tailnet DNS search suffix(es) (engine `search_domains`), lowercased, no trailing dot.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub search_domains: Vec<String>,
    /// Global upstream resolvers in preference order (engine `resolvers`), each as an `addr:port`
    /// string, or as its URL when it speaks DNS over HTTPS, HTTP or TLS.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<String>,
    /// Split-DNS routes (engine `routes`): DNS suffix → the upstream resolvers, as in `resolvers`,
    /// that answer that suffix. An empty value list is a negative route (names under the suffix are
    /// not resolved).
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub routes: std::collections::BTreeMap<String, Vec<String>>,
    /// Fallback resolvers (engine `fallback_resolvers`), preferred over [`resolvers`](DnsStatusReport::resolvers)
    /// for names matching no route, in the same form.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallback_resolvers: Vec<String>,
    /// DNS names control will assist provisioning TLS certs for (engine `cert_domains`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cert_domains: Vec<String>,
    /// Control-pushed static host records (engine `extra_records`), each as `(name, addr)` with the
    /// address rendered to a string.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_records: Vec<(String, String)>,
    /// DNS suffixes this node (when acting as an exit-node DNS proxy) must not answer (engine
    /// `exit_node_filtered_set`), lowercased, no trailing dot.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exit_node_filtered_set: Vec<String>,
}

/// The operating system's base DNS configuration, in Go's `apitype.DNSOSConfig` shape
/// (`client/tailscale/apitype/apitype.go:84-88`): nameserver IPs as strings, and search and match
/// domains without their trailing dot (`ipn/localapi/localapi.go:1727-1743`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DnsOsConfigReport {
    /// The host's resolvers (Go `Nameservers`).
    pub nameservers: Vec<String>,
    /// The host's search domains (Go `SearchDomains`).
    pub search_domains: Vec<String>,
    /// The suffixes the resolvers are limited to; empty means they serve every name (Go
    /// `MatchDomains`).
    pub match_domains: Vec<String>,
}

/// The outcome of a MagicDNS-path resolution in a [`Response::DnsQuery`] reply (Go `tailscale dns
/// query`). Projected from the engine's `tailscale::DnsQueryResult`. Like Go's `LocalClient.QueryDNS`,
/// the engine returns the **raw DNS response datagram** (header + question + any answer records), NOT
/// parsed records — this fork's wire codec has no answer-record decoder, so the CLI renders the RCODE,
/// the resolvers consulted, and a decode of the fixed DNS header (id/flags/counts) plus the raw bytes
/// as hex, and deliberately does NOT pretty-print individual A/AAAA/CNAME records (the honest-omission
/// boundary; documented in the renderer). The query name + numeric qtype are echoed back for context.
///
/// Container-level `#[serde(default)]` so a wire document missing any field deserializes to the
/// [`DnsQueryReport::default`] value rather than hard-erroring.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DnsQueryReport {
    /// The queried name, echoed back.
    pub name: String,
    /// The numeric DNS query type that was asked (1=A, 28=AAAA, …), echoed back.
    pub qtype: u16,
    /// The RCODE from the response header's low 4 bits (engine `DnsQueryResult::rcode`): 0=NoError,
    /// 2=SERVFAIL, 3=NXDOMAIN, 5=Refused, ….
    pub rcode: u8,
    /// The upstream resolver(s) consulted, each as an `addr:port` string (engine
    /// `resolvers_consulted`). Empty for a locally-answered query (an authoritative tailnet name, a
    /// NODATA, or a fail-closed NXDOMAIN — nothing egressed).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers_consulted: Vec<String>,
    /// The raw DNS response datagram (engine `DnsQueryResult::response`), as lowercase hex. The CLI
    /// decodes the fixed 12-byte header from this; the answer records are NOT decoded (see the struct
    /// doc). Empty only if the engine returned no bytes.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub response_hex: String,
}

/// Go `netcheck.Report` (`net/netcheck/netcheck.go:91-131`), under Go's own field names. A `None` is
/// something that was not checked.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct NetcheckReport {
    /// When the report was made, RFC 3339.
    pub now: String,
    /// A STUN server answered over UDP.
    #[serde(rename = "UDP")]
    pub udp: bool,
    /// A server answered over IPv6.
    #[serde(rename = "IPv6")]
    pub ipv6: bool,
    /// A server answered over IPv4.
    #[serde(rename = "IPv4")]
    pub ipv4: bool,
    /// An IPv6 packet could be sent.
    #[serde(rename = "IPv6CanSend")]
    pub ipv6_can_send: bool,
    /// An IPv4 packet could be sent.
    #[serde(rename = "IPv4CanSend")]
    pub ipv4_can_send: bool,
    /// The system could bind a socket to `::1`.
    #[serde(rename = "OSHasIPv6")]
    pub os_has_ipv6: bool,
    /// A server answered an ICMPv4 echo.
    #[serde(rename = "ICMPv4")]
    pub icmpv4: bool,
    /// The public IPv4 address differs from one server to the next.
    #[serde(rename = "MappingVariesByDestIP")]
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// The router speaks UPnP.
    #[serde(rename = "UPnP")]
    pub upnp: Option<bool>,
    /// The router speaks NAT-PMP.
    #[serde(rename = "PMP")]
    pub pmp: Option<bool>,
    /// The router speaks PCP.
    #[serde(rename = "PCP")]
    pub pcp: Option<bool>,
    /// The nearest DERP region, 0 when it is not known.
    #[serde(rename = "PreferredDERP")]
    pub preferred_derp: u32,
    /// Nanoseconds to each DERP region that answered. The keys are text, so that they sort as in
    /// Go's JSON.
    pub region_latency: BTreeMap<String, u64>,
    /// The same over IPv4.
    #[serde(rename = "RegionV4Latency")]
    pub region_v4_latency: BTreeMap<String, u64>,
    /// The same over IPv6.
    #[serde(rename = "RegionV6Latency")]
    pub region_v6_latency: BTreeMap<String, u64>,
    /// How many servers saw each public IPv4 address. Go's `null` when none did.
    #[serde(rename = "GlobalV4Counters")]
    pub global_v4_counters: Option<BTreeMap<String, u64>>,
    /// How many servers saw each public IPv6 address.
    #[serde(rename = "GlobalV6Counters")]
    pub global_v6_counters: Option<BTreeMap<String, u64>>,
    /// The public IPv4 address and port, empty when there is none.
    #[serde(rename = "GlobalV4")]
    pub global_v4: String,
    /// The public IPv6 address and port, empty when there is none.
    #[serde(rename = "GlobalV6")]
    pub global_v6: String,
    /// Something on the network answers in place of the servers, such as a login page.
    pub captive_portal: Option<bool>,
}

/// The suggested exit node in a [`Response::ExitNodeSuggestion`] reply (Go `tailscale exit-node
/// suggest`). Mirrors the engine's `tailscale::ExitNodeSuggestion` as this crate's own wire type:
/// the suggested node's stable id (pass to `tnet set --exit-node=<id>` to engage it) + its display
/// name (for surfacing to the operator).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitNodeSuggestionView {
    /// The suggested exit node's stable node id (engine `ExitNodeSuggestion::id`, Go
    /// `apitype.ExitNodeSuggestionResponse.ID`). This is the `--exit-node=<id>` selector to engage it.
    pub id: String,
    /// The suggested exit node's display name (engine `ExitNodeSuggestion::name`, Go
    /// `apitype.ExitNodeSuggestionResponse.Name`), for the human-facing suggestion line.
    pub name: String,
}

/// One profile in a [`Response::Profiles`] reply (Go `tailscale switch --list`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileEntry {
    /// The profile id (`"default"` for the legacy/top-level profile).
    pub id: String,
    /// Display name (falls back to the id when unset).
    pub name: String,
    /// Whether this is the currently-active profile.
    pub current: bool,
}

/// One IPN-bus notification, the body of a [`Response::Notify`] frame — the LocalAPI wire shape of
/// the engine's [`tailscale::Notify`] and the faithful analogue of Go's `ipn.Notify` as streamed by
/// `WatchNotifications`.
///
/// ## Nil-means-unchanged
///
/// Every field is `Option` and **set only when that thing changed in this event**; a `None` field
/// means "unchanged since the last frame", exactly like Go's `*ipn.Notify` whose fields are nil
/// pointers unless updated. A consumer keeps its own running view and applies each frame's non-`None`
/// fields over it. The daemon never emits an all-`None` frame (the engine's bus skips empty
/// notifications), so at least one field is always populated.
///
/// ## What Phase 1 carries — and what it deliberately does not
///
/// The engine's [`Notify`](tailscale::Notify) carries `state`, `net_map`, `browse_to_url`,
/// `self_change`, `suspended`, `peers_changed`, `peers_removed`, `peer_changed_patch` and
/// `peer_state` — so this
/// view maps all of them (with `state`'s terminal-failure reason split out into
/// [`error`](NotifyView::error), mirroring how [`StatusReport`] already separates `state` from
/// `error`). Five further fields are **daemon-built**, sourced from state the engine does not hold
/// at all: [`prefs`](NotifyView::prefs) (this fork's prefs are daemon-owned),
/// [`policy`](NotifyView::policy) (the system-policy registry lives in the daemon) and
/// [`suggested_exit_node`](NotifyView::suggested_exit_node) (the daemon computes the suggestion, and
/// filters it through the administrator's allow-list, on top of the engine's ranking) and
/// [`outgoing_files`](NotifyView::outgoing_files) (the daemon runs the sends), plus the one-shot
/// [`initial_status`](NotifyView::initial_status) snapshot. All five are Go `Notify` fields —
/// `Prefs`, `Policy`, `SuggestedExitNode`, `OutgoingFiles` and `InitialStatus` — so
/// carrying them here is a port, not an invention; only the plumbing that feeds them differs.
///
/// [`health`](NotifyView::health) is projected by the daemon from the engine's structured health
/// state (Go `Notify.Health`); it carries the engine's warnings only (see its field doc).
/// [`engine`](NotifyView::engine) and [`client_version`](NotifyView::client_version) are read from
/// the engine next to its bus, and [`peer_state`](NotifyView::peer_state) comes over it.
///
/// The remaining Go `Notify` fields (`FilesWaiting`, `DriveShares`, …) are intentionally **absent**: the
/// fork's engine does not surface them on its bus, so faithfully reflecting what the engine actually
/// knows means omitting them rather than fabricating empty values.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotifyView {
    /// The version of the daemon that produced this frame (Go `Notify.Version`). Set on EVERY frame
    /// the daemon writes, as Go's `sendToLocked` fills it on the way out, because the notify field
    /// set is not a stable API and a consumer needs to know which backend it is reading. It is the
    /// same string [`Response::Version`] answers with. `None` only on a frame built but not yet sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The watch's session id (Go `Notify.SessionID`): set on the FIRST frame of a watch that asked
    /// for [`initial_state`](Request::Watch::initial_state), and on no other frame. Opaque to the
    /// client, fresh per connection, stable for its lifetime. Its [`ServeConfig::foreground`]
    /// entry is removed when this connection ends. A watch whose first frame is the terminal
    /// overflow notice (see [`error`](NotifyView::error)) never had a session, so that frame carries
    /// no id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The new connection state, if it changed this frame: one of the seven `ipn.State` names
    /// (`NoState` / `NeedsLogin` / `NeedsMachineAuth` / `InUseOtherUser` / `Starting` / `Running` /
    /// `Stopped`) — the SAME string [`StatusReport::state`] uses, derived from the engine's
    /// `DeviceState` via the shared `state_from_device` mapping so the two surfaces can never drift.
    /// `None` when this frame did not carry a state change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// True when the watcher fell behind with [`Request::Watch::suspend_when_behind`] set and the
    /// daemon stopped sending updates until [`Request::ResumeIpnBus`] resumes the session
    /// (Go `Notify.Suspended`, `ipn/backend.go:354-357`, `ipn/ipnlocal/local.go:4462-4475`).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub suspended: bool,
    /// Either a permanent registration-failure reason accompanying [`state`](NotifyView::state), or
    /// a terminal watch-overflow notice with `state == None` — matching Go's `ipn.Notify.ErrMessage`
    /// (`ipn/ipnlocal/local.go:3960,4451-4459`).
    ///
    /// - **Registration failure** (`state == Some("NeedsLogin")`, `error == Some(..)`): populated
    ///   only for a **permanent** failure (bad/expired/unknown key), from the same
    ///   `state_from_device` mapping [`StatusReport`] uses, so a hard failure (`error` set, no
    ///   `browse_to_url`) reads distinctly from an interactive-login prompt (`browse_to_url` set,
    ///   no `error`). The watch stays open.
    /// - **Slow-consumer overflow** (`state == None`, `error == Some("IPN bus consumer fell behind;
    ///   closing watch")`): the engine's 128-deep per-watcher queue filled and discarded its stale
    ///   backlog. This is the watch's final frame; the daemon closes the stream right after it so
    ///   the client can discard its stale view and re-subscribe with a fresh snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// An interactive-login / consent URL the operator should open (Go `Notify.BrowseToURL`), if this
    /// frame carried one. Two sources feed it in the engine: the registration-time auth URL derived
    /// from `NeedsLogin` (set alongside `state`), and a mid-session `MapResponse.PopBrowserURL`
    /// (re-auth on an already-running node, streamed standalone). `None` when this frame carried no
    /// URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browse_to_url: Option<String>,
    /// The **full** current peer set, if the netmap changed this frame (Go `Notify.NetMap`). Each
    /// entry reuses the same [`PeerReport`] projection [`StatusReport::peers`] uses, from the identical
    /// `StatusNode` → `PeerReport` mapping (see [`crate::ipn`]'s status projection), so the watch feed
    /// and a one-shot `status` describe peers identically. NOT a delta — always the entire set (the
    /// engine has no incremental peer-patch feed). `None` when this frame carried no netmap change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_map: Option<Vec<PeerReport>>,
    /// This node's own view (Go `Notify.SelfChange`), carried on every frame whose
    /// [`net_map`](NotifyView::net_map) is set — including the `initial_netmap` front-load, as Go's
    /// initial notify fills `SelfChange` under `NotifyInitialNetMap`.
    ///
    /// A frame carrying it means **"the netmap moved"**, not "self is definitely different": like Go,
    /// the daemon re-sends the self node with every netmap update rather than diffing it, so a
    /// consumer can treat each one as the current truth and never has to wonder whether a change was
    /// suppressed. It exists so a consumer that only cares about this node — its addresses, its
    /// MagicDNS name, when its key expires — can react to the stream without polling `status` on a
    /// second connection.
    ///
    /// `None` when the frame carried no netmap change, and also when the engine had no self node to
    /// give for that netmap (Go leaves `SelfChange` nil when `SelfNode` is invalid). A frame never
    /// carries `self_change` without `net_map`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_change: Option<SelfReport>,
    /// The node's current prefs, if the `prefs` mask bit was set (Go `Notify.Prefs`). A front-loaded
    /// snapshot on subscribe, then a fresh frame on every prefs change. Reuses the same [`PrefsView`]
    /// projection [`StatusReport::prefs`] / `GetPrefs` use, so the watch feed and a one-shot read
    /// describe prefs identically. DAEMON-built (not an engine `Notify` field — this fork's prefs are
    /// daemon-owned). `None` when this frame carried no prefs change (or the `prefs` bit was unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefs: Option<Box<PrefsView>>,
    /// The effective system policy, if the `policy` mask bit was set (Go `Notify.Policy`, gated by
    /// `ipn.NotifySysPolicyChanges`). A front-loaded snapshot on subscribe, then a fresh one on every
    /// policy change — always the **full** snapshot, never a delta, exactly as Go documents
    /// `Notify.Policy`.
    ///
    /// It is the very [`PolicyReport`] [`Response::Policy`] carries, produced by the same
    /// `Backend::policy_snapshot` call `syspolicy list`/`reload` answer from — the flat list of
    /// per-key origin/value/error rows this fork already reports, not a second rendering of the same
    /// snapshot. One producer, so a rule the report adopts (redacting a credential-bearing key, for
    /// instance) reaches this stream by construction; that matters here more than on the CLI,
    /// because a notify stream is read by more processes than a CLI is.
    ///
    /// DAEMON-built (not an engine `Notify` field — the engine has no policy registry). See
    /// [`Request::Watch::policy`] for what "on change" can and cannot mean in this build. `None` when
    /// this frame carried no policy change (or the `policy` bit was unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyReport>,
    /// The stable node id of the node's exit-node suggestion, if this frame is the
    /// `suggested_exit_node` front-load or the suggestion changed (Go `Notify.SuggestedExitNode`, a bare
    /// `tailcfg.StableNodeID`). It is the `--exit-node=<id>` selector that would engage the node — a
    /// recommendation, never an engagement.
    ///
    /// The id alone, as Go carries it: the display name belongs to the one-shot `exit-node suggest`
    /// reply ([`ExitNodeSuggestionView`]), which answers a question, where this announces a fact.
    ///
    /// DAEMON-built (the engine's bus has no `SuggestedExitNode` field). `None` when this frame
    /// carried no suggestion, which means "unchanged". `Some("")` means the suggestion was withdrawn:
    /// no candidate is eligible any more (Go sends the empty `StableNodeID` the same way). See
    /// [`Request::Watch::suggested_exit_node`] for when frames are sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_exit_node: Option<String>,
    /// A whole status snapshot, if the `initial_status` mask bit was set (Go `Notify.InitialStatus`,
    /// gated by `ipn.NotifyInitialStatus`). Present on the session's FIRST frame only, and never
    /// again: later changes arrive as `state` / `net_map` / `prefs` frames, which a watcher applies
    /// over this snapshot.
    ///
    /// It is the very [`StatusReport`] [`Response::Status`] carries, produced by the same
    /// `Backend::status` call, so `watch` and `status` cannot drift. Peers are included, as Go's
    /// `WantPeers: true` includes them; on a node that is not `Running` the list is empty because
    /// there is no netmap, exactly as a one-shot `status` reports it.
    ///
    /// ## Ordering: subscribe to the bus, wait for its baseline, then snapshot
    ///
    /// Go assembles `InitialStatus` under `b.mu` in the same critical section that registers the
    /// watcher, so no event can reach the watcher before its snapshot and none can fall between the
    /// two. This daemon has no single lock spanning its backend and the engine bus. It gets the
    /// same "nothing falls between" result by ordering instead:
    ///
    /// - The lifecycle, prefs, policy and exit-node-suggestion subscriptions are taken first, so an
    ///   `up`/`down`, a prefs write, a policy change or a new suggestion landing after the snapshot
    ///   is still delivered.
    /// - With a device, the engine's IPN bus is subscribed next, widened to
    ///   `INITIAL_STATE | INITIAL_NETMAP`. The daemon waits for that subscription's initial frame.
    ///   The engine sends it once its bus task has read its state and peer cells, so every change
    ///   after that point is queued for this watcher. `watch_ipn_bus` returning is not that
    ///   point: it only means the task was spawned.
    /// - Only then is the snapshot taken. It goes out on the session's first frame, together with
    ///   the part of the engine's initial frame the client asked for (`state` for `initial_state`,
    ///   `net_map` for `initial_netmap`, nothing otherwise), the prefs, the policy and the suggestion.
    ///
    /// So a connection-state or peer-set change landing after the snapshot is streamed as its own
    /// frame. One landing between the engine's baseline and the snapshot can show up twice: in the
    /// snapshot, then again as a frame. That is harmless, because frames carry whole values, not
    /// deltas. For the same reason, the `state`/`net_map` sharing the first frame can be older than
    /// the snapshot; the frame that moves them on follows.
    ///
    /// The window this order still leaves: with no device, or when the bus subscribe fails, there
    /// is no bus to order against, so the snapshot is the device-less state, sent at once. The
    /// device that a later `up` installs gets a fresh bus subscription with the client's own mask,
    /// as every masked watch does. A client that did not set `initial_state` / `initial_netmap`
    /// is not sent that device's state or peers as of that subscription, only the changes after
    /// it. Setting those bits closes that window too. If the bus overflows before the widened
    /// baseline can be read, the daemon does not fabricate a snapshot: it sends one terminal
    /// [`error`](NotifyView::error) frame (carrying `session_id` if `initial_state` was requested)
    /// and closes the stream so the client can open a fresh watch. A slow reader that falls behind
    /// later on the stream receives that same terminal error frame and EOF (Go
    /// `ipn/ipnlocal/local.go:4451-4459`).
    ///
    /// DAEMON-built (not an engine `Notify` field). `None` on every frame but the first, and on
    /// every frame when the bit was unset.
    ///
    /// Boxed only to keep [`Response`] small (a whole report inline would make every frame carry
    /// its size); serde encodes a `Box` exactly like its contents, so the wire is unaffected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_status: Option<Box<StatusReport>>,
    /// Peers added or replaced since the last notification (Go `Notify.PeersChanged`,
    /// `ipn/backend.go:422-433`). Populated when [`Request::Watch::peer_changes`] or
    /// [`Request::Watch::peer_patches`] is set; each entry uses the same [`PeerReport`] shape as
    /// [`StatusReport::peers`]. Watchers without `peer_patches` receive narrow per-field mutations
    /// promoted into full entries here (`ipn/backend.go:131-138`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_changed: Option<Vec<PeerReport>>,
    /// Stable node IDs of peers removed since the last notification (Go `Notify.PeersRemoved`,
    /// `ipn/backend.go:435-439`). Populated when [`Request::Watch::peer_changes`] or
    /// [`Request::Watch::peer_patches`] is set; each ID matches [`PeerReport::stable_id`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_removed: Option<Vec<String>>,
    /// Narrow per-field peer patches since the last notification (Go `Notify.PeerChangedPatch`,
    /// `ipn/backend.go:402-420`). Populated only when [`Request::Watch::peer_patches`] is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_changed_patch: Option<Vec<PeerPatchView>>,
    /// Structured health state of the **engine** (Go `Notify.Health`, `ipn/backend.go:512-515`,
    /// `health/state.go:22-55`). Front-loaded when [`Request::Watch::initial_health`] is set
    /// (`ipn/ipnlocal/local.go:4126-4128`) and emitted on subsequent frames whenever the engine's
    /// visible health state changes.
    ///
    /// Engine warnings only: the daemon-owned warnings in [`StatusReport::health`] ("Tailscale is
    /// stopped." and the captive-portal warning) are not in this frame. With no device attached it
    /// is `{"Warnings": null}`, which does not mean the node is healthy; read `tnet status` for the
    /// full list.
    ///
    /// Uses [`tailscale::HealthState`] directly so the JSON shape matches Go's
    /// `{"Warnings": { ... } | null}` with `WarnableCode`, `Severity`, `Title`, `Text`,
    /// `BrokenSince`, `Args`, `DependsOn`, `ImpactsConnectivity`, `PrimaryAction` and `ETag`.
    /// When [`Request::Watch::health_actions`] is `false`, any `PrimaryAction` is appended to
    /// `Text` and cleared, matching Go's `appendHealthActions`
    /// (`ipn/ipnlocal/local.go:3974-3978,4217-4237`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<tailscale::HealthState>,
    /// The Taildrop files this node is sending or has sent, oldest first (Go `Notify.OutgoingFiles`,
    /// `ipn/backend.go:481-483`). Always the whole list. Front-loaded, also when empty, for
    /// [`Request::Watch::initial_outgoing_files`]; after that every masked watch gets it when a
    /// transfer starts, moves (at most once a second) or ends, as Go sends it to all clients
    /// (`feature/taildrop/ext.go:425-449`).
    ///
    /// Go v1.106.0 documents the front-load (`ipn/backend.go:104`) but its
    /// `buildInitialNotifyLocked` never fills it. The list is kept in memory: it keeps the newest
    /// finished transfers, and starts empty after a profile switch.
    ///
    /// DAEMON-built (the engine's bus has no such field). `None` means "unchanged".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outgoing_files: Option<Vec<OutgoingFileView>>,
    /// What the WireGuard engine counts (Go `Notify.Engine`, `ipn/backend.go:470`), every 2 seconds
    /// on a watch that set [`Request::Watch::engine_updates`]. All zero while the node is down.
    ///
    /// DAEMON-built (the engine is asked for it). `None` on every other frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<Box<EngineStatusView>>,
    /// The Tailscale version that control offers this node (Go `Notify.ClientVersion`,
    /// `ipn/backend.go:500-502`), in Go's JSON shape. Only while the update-check pref is on.
    ///
    /// It is about Tailscale's own client, whose version this node reports to control. It says
    /// nothing about a newer release of this daemon; `tnet update` looks for one.
    ///
    /// DAEMON-built (the engine's bus has no such field). `None` means "unchanged".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_version: Option<Box<tailscale::ClientVersion>>,
    /// WireGuard session states by stable node id (Go `Notify.PeerState`, `ipn/backend.go:466-468`),
    /// only on a watch that set [`Request::Watch::peer_wireguard_state`]. The first frame has every
    /// state that is not `none`; a later one has what changed, `none` included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_state: Option<std::collections::BTreeMap<String, PeerStateView>>,
}

impl NotifyView {
    /// Put what `newer` says on this frame, over what it already says.
    pub(crate) fn merge(&mut self, newer: Self) {
        // Every field is named, so a new one cannot be left out here.
        let Self {
            version,
            session_id,
            state,
            suspended,
            error,
            browse_to_url,
            net_map,
            self_change,
            prefs,
            policy,
            suggested_exit_node,
            initial_status,
            peers_changed,
            peers_removed,
            peer_changed_patch,
            health,
            outgoing_files,
            engine,
            client_version,
            peer_state,
        } = newer;
        fn put<T>(field: &mut Option<T>, newer: Option<T>) {
            if newer.is_some() {
                *field = newer;
            }
        }
        put(&mut self.version, version);
        put(&mut self.session_id, session_id);
        put(&mut self.state, state);
        put(&mut self.error, error);
        put(&mut self.browse_to_url, browse_to_url);
        put(&mut self.net_map, net_map);
        put(&mut self.self_change, self_change);
        put(&mut self.prefs, prefs);
        put(&mut self.policy, policy);
        put(&mut self.suggested_exit_node, suggested_exit_node);
        put(&mut self.initial_status, initial_status);
        put(&mut self.peers_changed, peers_changed);
        put(&mut self.peers_removed, peers_removed);
        put(&mut self.peer_changed_patch, peer_changed_patch);
        put(&mut self.health, health);
        put(&mut self.outgoing_files, outgoing_files);
        put(&mut self.engine, engine);
        put(&mut self.client_version, client_version);
        put(&mut self.peer_state, peer_state);
        self.suspended |= suspended;
    }
}

/// What the WireGuard engine counts (Go `ipn.EngineStatus`, `ipn/backend.go:64-70`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct EngineStatusView {
    /// Bytes received from all active peers.
    pub r_bytes: u64,
    /// Bytes sent to all active peers.
    pub w_bytes: u64,
    /// How many peers completed a handshake: the size of [`live_peers`](Self::live_peers).
    pub num_live: usize,
    /// How many DERP connections are open.
    pub live_derps: usize,
    /// The peers that completed a handshake, by public node key (`nodekey:…`).
    pub live_peers: std::collections::BTreeMap<String, PeerStatusLiteView>,
}

/// The counters of one live peer (Go `ipnstate.PeerStatusLite`, `ipn/ipnstate/ipnstate.go:214-230`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PeerStatusLiteView {
    /// The peer's public node key.
    pub node_key: String,
    /// Bytes sent to this peer.
    pub tx_bytes: u64,
    /// Bytes received from this peer.
    pub rx_bytes: u64,
    /// When the last handshake completed, RFC 3339 in UTC.
    pub last_handshake: String,
}

/// The WireGuard session state of one peer (Go `ipn.PeerState`, `ipn/backend.go:581-594`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PeerStateView {
    /// `none`, `handshake`, `established` or `expired`.
    pub peer_wireguard_state: String,
    /// When the peer entered that state, RFC 3339 in UTC.
    pub peer_wireguard_state_at: String,
}

/// One Taildrop transfer from this node (Go `ipn.OutgoingFile`, `ipn/backend.go:673-682`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OutgoingFileView {
    /// Unique per transfer.
    pub id: String,
    /// The receiving peer's stable node id.
    pub peer_id: String,
    /// The name the file is sent as.
    pub name: String,
    /// When the transfer started, RFC 3339 in UTC.
    pub started: String,
    /// The file's size in bytes.
    pub declared_size: i64,
    /// Bytes pulled toward the peer so far.
    pub sent: i64,
    /// The transfer is over.
    pub finished: bool,
    /// For a finished transfer: it arrived.
    pub succeeded: bool,
}

/// Deserialize an `Option<Option<T>>` field so that an omitted JSON key yields `None` (via
/// `#[serde(default)]`), an explicit `null` yields `Some(None)` (cleared), and a value yields
/// `Some(Some(v))` (updated).
fn deserialize_some_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Narrow per-field peer delta carried in [`NotifyView::peer_changed_patch`] (Go
/// `tailcfg.PeerChange`, `ipn/backend.go:170-173,402-420`).
///
/// Each patchable field is tri-state: omitted (`None`) when unchanged, `null` (`Some(None)`) when
/// cleared, and a value (`Some(Some(v))`) when updated.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PeerPatchView {
    /// The peer's stable node ID (matches [`PeerReport::stable_id`]).
    pub stable_id: String,
    /// Updated online status, if changed (`None` = unchanged, `Some(None)` = cleared,
    /// `Some(Some(b))` = updated).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_option"
    )]
    pub online: Option<Option<bool>>,
    /// Updated last-seen RFC3339 timestamp, if changed (`None` = unchanged, `Some(None)` = cleared,
    /// `Some(Some(ts))` = updated).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_some_option"
    )]
    pub last_seen: Option<Option<String>>,
}

impl PeerPatchView {
    /// Apply this narrow patch in place to `peer`.
    pub fn apply(&self, peer: &mut PeerReport) {
        if let Some(online) = self.online {
            peer.online = online;
        }
        if let Some(last_seen) = &self.last_seen {
            peer.last_seen.clone_from(last_seen);
        }
    }
}

/// This node as a `watch` subscriber sees it: the body of [`NotifyView::self_change`], the wire
/// shape of Go's `Notify.SelfChange`.
///
/// Go sends a whole `tailcfg.Node`; this is deliberately a small, fixed subset instead — the self
/// fields [`StatusReport`] already reports (`self_name`, `self_ipv4`, `self_ipv6`), plus the stable
/// id that says *which* node this is and the key expiry a consumer needs to re-authenticate in time.
/// It is its own type rather than a reused [`PeerReport`] because most of a peer's fields (`cur_addr`,
/// `relay`, `is_exit_node`, `last_seen`) mean nothing for the node itself, and a field that is always
/// empty on the wire reads as "unknown" rather than "not applicable". The field set is pinned by a
/// test; growing it is a wire change and should be reviewed as one.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SelfReport {
    /// The node's stable node ID (Go `Node.StableID`) — the identity a consumer can compare across
    /// frames to notice the node was replaced (a logout/login or profile switch).
    pub stable_id: String,
    /// Display name: the MagicDNS FQDN if the tailnet is known, else the bare hostname. The same
    /// value [`StatusReport::self_name`] reports.
    pub name: String,
    /// The node's tailnet IPv4 address, or "" when it has none. The same value
    /// [`StatusReport::self_ipv4`] reports.
    pub ipv4: String,
    /// The node's tailnet IPv6 address, or "" when it has none. The same value
    /// [`StatusReport::self_ipv6`] reports.
    pub ipv6: String,
    /// When the node key expires (Go `Node.KeyExpiry`), strict RFC3339 like every other timestamp on
    /// this wire. `None` means the key never expires (Go's zero `KeyExpiry`), not "unknown".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
}

/// A single peer entry in a [`StatusReport`].
///
/// Derives `PartialEq` so it can nest inside [`NotifyView`]'s `Option<Vec<PeerReport>>` (which is
/// `PartialEq` for frame-equality in tests); all fields are `PartialEq` scalars/strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PeerReport {
    /// Display name (FQDN if known, else bare hostname).
    pub name: String,
    /// Tailnet IPv4 address, or "" when the peer has none (an IPv6-only peer). Go
    /// `PeerStatus.TailscaleIPs` never holds a placeholder, so neither does this field.
    pub ipv4: String,
    /// Whether the peer advertises a default route (is an exit-node candidate).
    pub is_exit_node: bool,
    /// The peer's stable node ID (the engine's `StableNodeId`). Used as the Go `status --json`
    /// `Peer`-map key. NOTE: Go keys that map by the node *public key* (`nodekey:…`); this fork keys
    /// by the stable node ID instead, since that is the durable peer identifier the engine surfaces —
    /// a documented, honest deviation (see the `status --json` renderer). `#[serde(default)]` keeps
    /// the wire backward-compatible with clients/daemons that predate this field.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stable_id: String,
    /// Whether the peer is currently online (connected to the control plane), if known. `None` when
    /// the engine has not reported liveness for this peer. Feeds the Go `PeerStatus.Online` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// The peer's tailnet IPv6 address, if known (Go `PeerStatus.TailscaleIPs[1]`). `#[serde(default)]`
    /// keeps the wire backward-compatible with clients that predate this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    /// The routes this peer accepts traffic for — its own `/32`+`/128` plus any advertised subnet
    /// routes and the exit-node default route (Go `PeerStatus.AllowedIPs`). Empty when none/unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_routes: Vec<String>,
    /// When control last saw this peer online, per Go `PeerStatus.LastSeen` — meaningful mainly while
    /// the peer is offline. `None` when unknown / never seen. Strict RFC3339
    /// (`2026-06-11T05:19:14+00:00`, via `DateTime::to_rfc3339`), matching Go's `ipnstate` timestamps
    /// so a JSON consumer parses it directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    /// The peer's current direct UDP endpoint (`host:port`) when a direct path is confirmed (Go
    /// `PeerStatus.CurAddr`). `Some` ⇒ traffic flows directly; `None` ⇒ it goes over a peer relay
    /// (see [`peer_relay`](PeerReport::peer_relay)) or DERP (see [`relay`](PeerReport::relay)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cur_addr: Option<String>,
    /// The confirmed peer-relay path the peer's traffic goes over when there is no direct path, in
    /// Go's `"{ip}:{port}:vni:{vni}"` form (Go `PeerStatus.PeerRelay`). Set only when
    /// [`cur_addr`](PeerReport::cur_addr) is `None`. `#[serde(default)]` keeps the wire
    /// backward-compatible with clients and daemons that predate this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<String>,
    /// The peer's DERP region code when there is no direct path (Go `PeerStatus.Relay`, e.g.
    /// `"nyc"`). It can be set beside [`peer_relay`](PeerReport::peer_relay), so it names the
    /// active path only when `cur_addr` and `peer_relay` are both `None`, as in Go's `printPS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// The peer's advertised SSH host public keys, in `known_hosts` format (Go
    /// `ipnstate.PeerStatus.SSH_HostKeys`). Used by `tnet ssh` to pin the peer's host key
    /// (`StrictHostKeyChecking=yes` against a generated `ssh_known_hosts`), so the connection verifies
    /// the host key from the netmap instead of a TOFU prompt. Empty when control advertised none
    /// (never fabricated). `#[serde(default)]` keeps the wire backward-compatible with clients/daemons
    /// that predate this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_host_keys: Vec<String>,
    /// Where the peer says it is (Go `PeerStatus.Location`), if it says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<LocationView>,
    /// Traffic went to the peer in the last two minutes (Go `PeerStatus.Active`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub active: bool,
    /// Control lets this node suggest the peer as an exit node (Go
    /// `PeerStatus.HasCap(nodecap.SuggestExitNode)`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suggest_exit_node: bool,
    /// The protocol of the WireGuard session with the peer, in Go's words: `wg-v1`, or `wg-v1-ts-pqh-v1`
    /// with post-quantum keys (Go `PeerStatus.Protocol`). `None` without a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// The protocol of the last session with the peer, also after it has ended (Go
    /// `PeerStatus.LastProtocol`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_protocol: Option<String>,
}

/// Go `routecheck.Report` (`net/routecheck/report.go`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCheckView {
    /// When the report was finished.
    pub done: chrono::DateTime<chrono::Utc>,
    /// The routers that answered, in the order of their ids.
    pub reachable: Vec<ReachableRouterView>,
}

/// Go `routecheck.Node`, without `apps`: the engine has no connector apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachableRouterView {
    /// Control's id of the node.
    pub id: i64,
    /// The full DNS name, with the dot at its end.
    pub name: String,
    /// The address that was probed.
    pub addr: std::net::IpAddr,
    /// The routes that the node offers.
    pub routes: Vec<ipnet::IpNet>,
}

/// Go `tailcfg.Location` (`tailcfg/tailcfg.go:884-909`), under Go's own field names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct LocationView {
    /// Country name, such as `Canada`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    /// ISO 3166-1 alpha-2 country code, such as `CA`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country_code: String,
    /// City name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city: String,
    /// Short code of the city.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city_code: String,
    /// Degrees north.
    #[serde(skip_serializing_if = "is_default")]
    pub latitude: f64,
    /// Degrees east.
    #[serde(skip_serializing_if = "is_default")]
    pub longitude: f64,
    /// The exit node to prefer at one location is the one with the highest priority.
    #[serde(skip_serializing_if = "is_default")]
    pub priority: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    // The CLI and daemon are separate processes that agree only on this JSON wire format, so the
    // tagged representations are a contract: assert the exact `cmd`/`kind` discriminants.

    #[test]
    fn request_status_wire_format() {
        let json = serde_json::to_string(&Request::status()).unwrap();
        assert_eq!(json, r#"{"cmd":"status"}"#);
    }

    #[test]
    fn request_up_round_trips_with_fields() {
        let req = Request::Up {
            authkey: Some("tskey-auth-xxx".to_string()),
            control_url: None,
            hostname: Some("node-a".to_string()),
            tun: Some(true),
            tun_name: Some("tailscale0".to_string()),
            tun_mtu: Some(1280),
            exit_node: Some(Some("100.64.0.9".to_string())),
            advertise_exit_node: Some(true),
            advertise_routes: Some(vec!["192.168.1.0/24".to_string()]),
            advertise_tags: Some(vec!["tag:server".to_string()]),
            accept_routes: Some(true),
            accept_dns: Some(false),
            shields_up: Some(true),
            ssh: Some(true),
            operator: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: true,
            force_reauth: false,
            ephemeral: None,
            client_id: Some("oauth-client-1".to_string()),
            client_secret: Some("tskey-client-secret".to_string()),
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        match back {
            Request::Up {
                authkey,
                hostname,
                control_url,
                tun,
                tun_name,
                tun_mtu,
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags: _,
                accept_routes,
                accept_dns,
                shields_up,
                ssh,
                operator: _,
                exit_node_allow_lan_access: _,
                linux_netfilter: _,
                advertise_connector: _,
                report_posture: _,
                reset,
                force_reauth: _,
                ephemeral: _,
                client_id,
                client_secret,
                id_token,
                audience,
                auth_exchange_attempts,
                expected_profile: _,
            } => {
                assert!(reset, "reset must survive the wire round-trip when set");
                assert_eq!(authkey.as_deref(), Some("tskey-auth-xxx"));
                assert_eq!(hostname.as_deref(), Some("node-a"));
                assert!(control_url.is_none());
                assert_eq!(tun, Some(true));
                assert_eq!(ssh, Some(true));
                assert_eq!(tun_name.as_deref(), Some("tailscale0"));
                // Workload-identity creds survive the wire round-trip (client_id/secret set here).
                assert_eq!(client_id.as_deref(), Some("oauth-client-1"));
                assert_eq!(client_secret.as_deref(), Some("tskey-client-secret"));
                assert!(id_token.is_none() && audience.is_none());
                assert!(auth_exchange_attempts.is_none());
                assert_eq!(tun_mtu, Some(1280));
                assert_eq!(exit_node, Some(Some("100.64.0.9".to_string())));
                assert_eq!(advertise_exit_node, Some(true));
                assert_eq!(advertise_routes, Some(vec!["192.168.1.0/24".to_string()]));
                assert_eq!(accept_routes, Some(true));
                assert_eq!(
                    accept_dns,
                    Some(false),
                    "accept_dns survives the wire round-trip"
                );
                assert_eq!(shields_up, Some(true));
            }
            other => panic!("expected Up, got {other:?}"),
        }
    }

    #[test]
    fn request_down_wire_format() {
        assert_eq!(
            serde_json::to_string(&Request::Down { reason: None }).unwrap(),
            r#"{"cmd":"down"}"#,
            "no reason must serialize to the historical bare form"
        );
        // `tnet down --reason "<text>"` (Go `tailscale down --reason`): the justification travels to
        // the daemon verbatim, exactly as `logout --reason` does, and the bare `{"cmd":"down"}` an
        // older client sends must still parse.
        let json = serde_json::to_string(&Request::Down {
            reason: Some("scheduled maintenance".into()),
        })
        .unwrap();
        assert!(
            json.contains(r#""cmd":"down""#)
                && json.contains(r#""reason":"scheduled maintenance""#),
            "{json}"
        );
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Down { reason } => {
                assert_eq!(reason.as_deref(), Some("scheduled maintenance"))
            }
            other => panic!("expected Down, got {other:?}"),
        }
        match serde_json::from_str::<Request>(r#"{"cmd":"down"}"#).unwrap() {
            Request::Down { reason } => assert_eq!(reason, None),
            other => panic!("expected Down, got {other:?}"),
        }
    }

    #[test]
    fn request_reload_config_wire_format() {
        // `reload_config` (Go `tailscaled`'s `reload-config`): a unit variant. Pin its discriminant so
        // the CLI and daemon — separate processes agreeing only on this JSON — stay in lockstep.
        assert_eq!(
            serde_json::to_string(&Request::ReloadConfig).unwrap(),
            r#"{"cmd":"reload_config"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"reload_config"}"#).unwrap(),
            Request::ReloadConfig
        ));
    }

    #[test]
    fn response_reload_config_carries_only_gos_ok_bool() {
        // The reply to `reload_config` is Go's `(ok bool, ...)` and nothing more — the CLI derives
        // both of its lines from this bool. Pin the discriminant and the field (separate processes
        // agree only on this JSON), and pin the ABSENCE of a daemon-authored message: adding one back
        // is how the CLI's output drifts away from `tailscale debug reload-config`'s.
        assert_eq!(
            serde_json::to_string(&Response::ReloadConfig {
                reloaded: true,
                note: None
            })
            .unwrap(),
            r#"{"kind":"reload_config","reloaded":true}"#
        );
        assert_eq!(
            serde_json::to_string(&Response::ReloadConfig {
                reloaded: false,
                note: None
            })
            .unwrap(),
            r#"{"kind":"reload_config","reloaded":false}"#
        );
        assert!(matches!(
            serde_json::from_str::<Response>(r#"{"kind":"reload_config","reloaded":false}"#)
                .unwrap(),
            Response::ReloadConfig {
                reloaded: false,
                note: None
            }
        ));
    }

    #[test]
    fn lock_local_disable_wire_format_round_trips() {
        // `lock local-disable` (Go `tailscale lock local-disable`) carries no argument; pin the
        // discriminant the CLI and daemon agree on.
        assert_eq!(
            serde_json::to_string(&Request::LockLocalDisable).unwrap(),
            r#"{"cmd":"lock_local_disable"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"lock_local_disable"}"#).unwrap(),
            Request::LockLocalDisable
        ));
    }

    #[test]
    fn dns_osconfig_wire_format_round_trips() {
        // `dns-osconfig`: pin the request discriminant and the reply's field names.
        assert_eq!(
            serde_json::to_string(&Request::DnsOsConfig).unwrap(),
            r#"{"cmd":"dns_os_config"}"#
        );
        let report = DnsOsConfigReport {
            nameservers: vec!["192.168.1.1".into()],
            search_domains: vec!["lan".into()],
            match_domains: Vec::new(),
        };
        let json = serde_json::to_string(&Response::DnsOsConfig(report.clone())).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"dns_os_config","nameservers":["192.168.1.1"],"search_domains":["lan"],"match_domains":[]}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::DnsOsConfig(back) => assert_eq!(back, report),
            other => panic!("expected a dns_os_config reply, got {other:?}"),
        }
    }

    #[test]
    fn lock_log_wire_format_round_trips() {
        // `lock log` (Go `tailscale lock log`): the CLI and daemon are separate processes agreeing
        // only on this JSON, so pin both discriminants and the field names.
        assert_eq!(
            serde_json::to_string(&Request::LockLog { limit: 50 }).unwrap(),
            r#"{"cmd":"lock_log","limit":50}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"lock_log","limit":7}"#).unwrap(),
            Request::LockLog { limit: 7 }
        ));

        let report = LockLogReport {
            enabled: true,
            entries: vec![LockLogEntry {
                hash: "MZXW6YTBOI".to_string(),
                change: "add-key".to_string(),
                signer_key_ids: vec!["tlpub:aabb".to_string()],
                raw: "a1626b76".to_string(),
            }],
        };
        let json = serde_json::to_string(&Response::LockLog(report.clone())).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"lock_log","enabled":true,"entries":[{"hash":"MZXW6YTBOI","change":"add-key","signer_key_ids":["tlpub:aabb"],"raw":"a1626b76"}]}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::LockLog(back) => assert_eq!(back, report),
            other => panic!("expected a lock_log reply, got {other:?}"),
        }

        // Empty history: the entries list is dropped on the wire, and a document missing it (or
        // missing `enabled`) still deserializes to the default rather than hard-erroring.
        assert_eq!(
            serde_json::to_string(&Response::LockLog(LockLogReport::default())).unwrap(),
            r#"{"kind":"lock_log","enabled":false}"#
        );
        match serde_json::from_str::<Response>(r#"{"kind":"lock_log"}"#).unwrap() {
            Response::LockLog(back) => assert_eq!(back, LockLogReport::default()),
            other => panic!("expected a lock_log reply, got {other:?}"),
        }
    }

    #[test]
    fn request_watch_wire_format() {
        // `watch` is the streaming command; assert its discriminant so daemon + CLI agree. The mask
        // fields gained in Phase 1 (`initial_state`/`initial_netmap`) are `skip_serializing_if`-false,
        // so a BARE watch must still serialize to EXACTLY `{"cmd":"watch"}` (byte-for-byte the legacy
        // encoding `tnet status --watch` speaks) and a legacy `{"cmd":"watch"}` line must still parse —
        // the dual-path back-compat contract.
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: false,
                suggested_exit_node: false,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"watch"}"#).unwrap(),
            Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: false,
                suggested_exit_node: false,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            }
        ));
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: true,
                initial_netmap: true,
                prefs: true,
                policy: true,
                suggested_exit_node: true,
                initial_status: true,
                peer_changes: true,
                peer_patches: true,
                suspend_when_behind: true,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch","initial_state":true,"initial_netmap":true,"prefs":true,"policy":true,"suggested_exit_node":true,"initial_status":true,"peer_changes":true,"peer_patches":true,"suspend_when_behind":true}"#
        );
        match serde_json::from_str::<Request>(
            r#"{"cmd":"watch","initial_state":true,"initial_netmap":true,"prefs":true,"policy":true,"suggested_exit_node":true,"initial_status":true,"peer_changes":true,"peer_patches":true,"suspend_when_behind":true}"#,
        )
        .unwrap()
        {
            Request::Watch {
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
                ..
            } => {
                assert!(
                    initial_state
                        && initial_netmap
                        && prefs
                        && policy
                        && suggested_exit_node
                        && initial_status
                        && peer_changes
                        && peer_patches
                        && suspend_when_behind
                );
            }
            other => panic!("expected masked Watch, got {other:?}"),
        }
        // A client that predates the `initial_status` bit sends the five-field masked line. It must
        // still parse with the bit OFF: a watcher never gets a snapshot it did not ask for.
        match serde_json::from_str::<Request>(
            r#"{"cmd":"watch","initial_state":true,"initial_netmap":true,"prefs":true,"policy":true,"suggested_exit_node":true}"#,
        )
        .unwrap()
        {
            Request::Watch { initial_status, .. } => assert!(
                !initial_status,
                "a watch line written before the initial_status bit existed must not turn it on"
            ),
            other => panic!("expected masked Watch, got {other:?}"),
        }
        // An `initial_status`-only watch (Go's `NotifyInitialStatus` alone) is masked, and implies no
        // other bit.
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: false,
                suggested_exit_node: false,
                initial_status: true,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch","initial_status":true}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"watch","initial_status":true}"#).unwrap() {
            Request::Watch {
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
                ..
            } => {
                assert!(
                    initial_status,
                    "the initial_status bit must survive the round trip"
                );
                assert!(
                    !initial_state
                        && !initial_netmap
                        && !prefs
                        && !policy
                        && !suggested_exit_node
                        && !peer_changes
                        && !peer_patches
                        && !suspend_when_behind,
                    "a status-only watch must not imply any other mask bit"
                );
            }
            other => panic!("expected masked Watch, got {other:?}"),
        }
        // A client that predates the `policy` bit sends the three-field masked line. It must still
        // parse, with `policy` defaulting OFF — a watcher never gets a feed it did not ask for.
        match serde_json::from_str::<Request>(
            r#"{"cmd":"watch","initial_state":true,"initial_netmap":true,"prefs":true}"#,
        )
        .unwrap()
        {
            Request::Watch { policy, .. } => assert!(
                !policy,
                "a watch line written before the policy bit existed must not turn it on"
            ),
            other => panic!("expected masked Watch, got {other:?}"),
        }
        match serde_json::from_str::<Request>(
            r#"{"cmd":"watch","initial_state":true,"initial_netmap":true,"prefs":true,"policy":true}"#,
        )
        .unwrap()
        {
            Request::Watch {
                suggested_exit_node,
                ..
            } => assert!(
                !suggested_exit_node,
                "a watch line written before the suggested_exit_node bit existed must not turn it on"
            ),
            other => panic!("expected masked Watch, got {other:?}"),
        }
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: true,
                policy: false,
                suggested_exit_node: false,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch","prefs":true}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: true,
                suggested_exit_node: false,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch","policy":true}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"watch","policy":true}"#).unwrap() {
            Request::Watch {
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
                ..
            } => {
                assert!(policy, "the policy bit must survive the round trip");
                assert!(
                    !initial_state
                        && !initial_netmap
                        && !prefs
                        && !suggested_exit_node
                        && !initial_status
                        && !peer_changes
                        && !peer_patches
                        && !suspend_when_behind,
                    "a policy-only watch must not imply any other mask bit"
                );
            }
            other => panic!("expected masked Watch, got {other:?}"),
        }
        assert_eq!(
            serde_json::to_string(&Request::Watch {
                initial_state: false,
                initial_netmap: false,
                prefs: false,
                policy: false,
                suggested_exit_node: true,
                initial_status: false,
                peer_changes: false,
                peer_patches: false,
                suspend_when_behind: false,
                engine_updates: false,
                initial_drive_shares: false,
                initial_outgoing_files: false,
                initial_health: false,
                health_actions: false,
                initial_client_version: false,
                peer_wireguard_state: false,
            })
            .unwrap(),
            r#"{"cmd":"watch","suggested_exit_node":true}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"watch","suggested_exit_node":true}"#)
            .unwrap()
        {
            Request::Watch {
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
                ..
            } => {
                assert!(
                    suggested_exit_node,
                    "the suggested_exit_node bit must survive the round trip"
                );
                assert!(
                    !initial_state
                        && !initial_netmap
                        && !prefs
                        && !policy
                        && !initial_status
                        && !peer_changes
                        && !peer_patches
                        && !suspend_when_behind,
                    "a suggestion-only watch must not imply any other mask bit"
                );
            }
            other => panic!("expected masked Watch, got {other:?}"),
        }
    }

    #[test]
    fn notify_initial_status_frame_carries_the_status_report() {
        // Go's `Notify.InitialStatus` is the `ipnstate.Status` a `status` call returns. Ours is the
        // very `StatusReport` `Response::Status` carries, so a status frame decodes back to the
        // identical report — peers included — and carries nothing else.
        let report = StatusReport {
            state: "Running".to_string(),
            want_running: true,
            self_ipv4: Some("100.64.0.1".to_string()),
            self_name: Some("node-a.tail0123.ts.net".to_string()),
            magic_dns_suffix: Some("tail0123.ts.net".to_string()),
            peers: vec![PeerReport {
                name: "node-b.tail0123.ts.net".to_string(),
                ipv4: "100.64.0.2".to_string(),
                stable_id: "nB".to_string(),
                online: Some(true),
                cur_addr: Some("192.0.2.7:41641".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let frame = NotifyView {
            initial_status: Some(Box::new(report.clone())),
            ..Default::default()
        };
        let json = serde_json::to_string(&Response::Notify(frame.clone())).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let object = value.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["initial_status", "kind"],
            "a status frame is nil-means-unchanged for every other field"
        );
        assert_eq!(
            object["initial_status"],
            serde_json::to_value(&report).unwrap(),
            "the snapshot must serialize exactly as the status report itself does"
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Notify(back) => {
                assert_eq!(back, frame);
                assert_eq!(back.initial_status.unwrap().peers, report.peers);
            }
            other => panic!("expected a notify frame, got {other:?}"),
        }
        // A frame that predates the field (or any later frame) decodes with the snapshot absent.
        match serde_json::from_str::<Response>(r#"{"kind":"notify","state":"Running"}"#).unwrap() {
            Response::Notify(back) => assert!(back.initial_status.is_none()),
            other => panic!("expected a notify frame, got {other:?}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn watch(
        initial_state: bool,
        initial_netmap: bool,
        prefs: bool,
        policy: bool,
        suggested_exit_node: bool,
        initial_status: bool,
        peer_changes: bool,
        peer_patches: bool,
        suspend_when_behind: bool,
    ) -> Request {
        Request::Watch {
            initial_state,
            initial_netmap,
            prefs,
            policy,
            suggested_exit_node,
            initial_status,
            peer_changes,
            peer_patches,
            suspend_when_behind,
            engine_updates: false,
            initial_drive_shares: false,
            initial_outgoing_files: false,
            initial_health: false,
            health_actions: false,
            initial_client_version: false,
            peer_wireguard_state: false,
        }
    }

    #[test]
    fn watch_mask_fields_spell_the_go_bits_their_own_docs_name() {
        assert_eq!(
            watch_upstream_mask(&watch(
                true, false, false, false, false, false, false, false, false
            )),
            Some(1 << 1),
            "initial_state is Go's NotifyInitialState"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, true, false, false, false, false, false, false, false
            )),
            Some(1 << 3),
            "initial_netmap is Go's ObsoleteNotifyInitialNetMap"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, true, false, false, false, false, false, false
            )),
            Some(1 << 2),
            "prefs is Go's NotifyInitialPrefs"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, true, false, false, false, false, false
            )),
            Some(1 << 17),
            "policy is Go's NotifySysPolicyChanges"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, true, false, false, false, false
            )),
            Some(1 << 10),
            "suggested_exit_node is Go's NotifyInitialSuggestedExitNode"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, false, true, false, false, false
            )),
            Some(1 << 14),
            "initial_status is Go's NotifyInitialStatus"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, false, false, true, false, false
            )),
            Some(1 << 12),
            "peer_changes is Go's NotifyPeerChanges"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, false, false, false, true, false
            )),
            Some(1 << 15),
            "peer_patches is Go's NotifyPeerPatches"
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, false, false, false, false, true
            )),
            Some(1 << 19),
            "suspend_when_behind is Go's NotifySuspendWhenBehind"
        );
        assert_eq!(
            watch_upstream_mask(&watch(true, true, true, true, true, true, true, true, true)),
            Some(
                (1 << 1)
                    | (1 << 2)
                    | (1 << 3)
                    | (1 << 10)
                    | (1 << 12)
                    | (1 << 14)
                    | (1 << 15)
                    | (1 << 17)
                    | (1 << 19)
            ),
        );
        assert_eq!(
            watch_upstream_mask(&watch(
                false, false, false, false, false, false, false, false, false
            )),
            Some(0)
        );
        assert_eq!(watch_upstream_mask(&Request::status()), None);
    }

    #[test]
    fn watch_usage_refusal_matches_go_v106_rules() {
        // Go ipn/backend.go:309-325:
        // - ObsoleteNotifyInitialNetMap -> refused
        // - NotifySuspendWhenBehind without NotifyInitialState -> refused
        // - All other combinations of offered bits -> accepted
        for bits in 0u16..512 {
            let initial_state = bits & (1 << 0) != 0;
            let initial_netmap = bits & (1 << 1) != 0;
            let prefs = bits & (1 << 2) != 0;
            let policy = bits & (1 << 3) != 0;
            let suggested_exit_node = bits & (1 << 4) != 0;
            let initial_status = bits & (1 << 5) != 0;
            let peer_changes = bits & (1 << 6) != 0;
            let peer_patches = bits & (1 << 7) != 0;
            let suspend_when_behind = bits & (1 << 8) != 0;
            let req = watch(
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
            );
            let expected = if initial_netmap {
                Some(
                    "the NotifyInitialNetMap IPN bus subscription bit is no longer supported; \
                     seed from NotifyInitialStatus instead",
                )
            } else if suspend_when_behind && !initial_state {
                Some("NotifySuspendWhenBehind requires NotifyInitialState")
            } else {
                None
            };
            assert_eq!(
                watch_usage_refusal(&req).as_deref(),
                expected,
                "mismatch for {req:?}"
            );
        }
        assert_eq!(watch_usage_refusal(&Request::status()), None);
    }

    #[test]
    fn resume_ipn_bus_and_suspended_notify_round_trip() {
        let req = Request::ResumeIpnBus {
            session: "sess-123".into(),
        };
        let wire = serde_json::to_string(&req).unwrap();
        assert_eq!(wire, r#"{"cmd":"resume_ipn_bus","session":"sess-123"}"#);
        assert!(matches!(
            serde_json::from_str::<Request>(&wire).unwrap(),
            Request::ResumeIpnBus { session } if session == "sess-123"
        ));

        let susp = NotifyView {
            suspended: true,
            ..Default::default()
        };
        let wire = serde_json::to_string(&Response::Notify(susp.clone())).unwrap();
        assert_eq!(wire, r#"{"kind":"notify","suspended":true}"#);
        assert!(matches!(
            serde_json::from_str::<Response>(&wire).unwrap(),
            Response::Notify(v) if v == susp
        ));
    }

    #[test]
    fn notify_peer_deltas_and_tristate_patches_round_trip() {
        // Go ipn/backend.go:402-439: PeersChanged, PeersRemoved, PeerChangedPatch.
        let changed = PeerReport {
            name: "peer-a.tail0123.ts.net".into(),
            ipv4: "100.64.0.2".into(),
            stable_id: "nPEER_A".into(),
            online: Some(true),
            ..Default::default()
        };
        let patch_set = PeerPatchView {
            stable_id: "nPEER_A".into(),
            online: Some(Some(false)),
            last_seen: Some(Some("2026-12-21T20:00:00+00:00".into())),
        };
        let patch_clear = PeerPatchView {
            stable_id: "nPEER_B".into(),
            online: None,
            last_seen: Some(None),
        };
        let frame = NotifyView {
            peers_changed: Some(vec![changed.clone()]),
            peers_removed: Some(vec!["nPEER_OLD".into()]),
            peer_changed_patch: Some(vec![patch_set.clone(), patch_clear.clone()]),
            ..Default::default()
        };
        let wire = serde_json::to_string(&Response::Notify(frame.clone())).unwrap();
        let val: serde_json::Value = serde_json::from_str(&wire).unwrap();
        let obj = val.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "kind",
                "peer_changed_patch",
                "peers_changed",
                "peers_removed"
            ],
            "unset NotifyView fields must be omitted: {wire}"
        );
        // Tri-state encoding on patch_clear: `online` omitted, `last_seen` explicit null.
        let p1 = &val["peer_changed_patch"][1];
        assert!(
            p1.get("online").is_none(),
            "unchanged patch field must be omitted: {p1}"
        );
        assert_eq!(
            p1.get("last_seen"),
            Some(&serde_json::Value::Null),
            "cleared patch field must serialize as null: {p1}"
        );
        match serde_json::from_str::<Response>(&wire).unwrap() {
            Response::Notify(back) => assert_eq!(back, frame),
            other => panic!("expected Notify, got {other:?}"),
        }

        // PeerPatchView::apply updates and clears only the patched fields.
        let mut target = changed;
        patch_set.apply(&mut target);
        assert_eq!(target.online, Some(false));
        assert_eq!(
            target.last_seen.as_deref(),
            Some("2026-12-21T20:00:00+00:00")
        );
        patch_clear.apply(&mut target);
        assert_eq!(target.online, Some(false), "unchanged online must stay");
        assert_eq!(target.last_seen, None, "cleared last_seen must become None");
    }

    #[test]
    fn watch_is_classified_as_a_read_so_gos_permit_read_403_has_no_analogue() {
        // What this pins: `Request::Watch` — bare or fully masked — is classified as a READ, so
        // `auth::authorize` clears it for the least-privileged LocalAPI caller there is. That is
        // the classification half of why the enumeration on `Request::Watch` lists Go's first
        // refusal (`watch ipn bus access denied`, 403, `serveWatchIPNBus`'s very first statement)
        // as a deliberate non-port rather than omitting it from a list it calls complete. If the
        // fork-wide ungated-read posture is ever revisited, the classification moves here first.
        //
        // What this does NOT pin, and where that actually lives: on the live path the watch arm in
        // `src/server.rs` is terminal and dispatches `Request::Watch` without calling
        // `auth::authorize` at all, so a read-only caller reaches the handler because nothing on
        // that arm authorizes, not because of the answer below. Restoring an access refusal means
        // editing that arm; this test would keep passing.
        for bits in 0u16..512 {
            let req = watch(
                bits & (1 << 0) != 0,
                bits & (1 << 1) != 0,
                bits & (1 << 2) != 0,
                bits & (1 << 3) != 0,
                bits & (1 << 4) != 0,
                bits & (1 << 5) != 0,
                bits & (1 << 6) != 0,
                bits & (1 << 7) != 0,
                bits & (1 << 8) != 0,
            );
            assert_eq!(
                crate::auth::authorize(&req, crate::auth::Access::ReadOnly),
                Ok(()),
                "a watch is a read at every mask, but {req:?} was denied to a read-only caller"
            );
        }
    }

    #[test]
    fn watch_cannot_spell_in_process_or_rate_limit_bits() {
        let line = r#"{"cmd":"watch","in_process_no_disconnect":true,"rate_limit":true,"peer_changes":true,"no_net_map":true,"initial_status":true,"peer_patches":true}"#;
        let req = serde_json::from_str::<Request>(line).unwrap();
        match &req {
            Request::Watch {
                initial_state,
                initial_netmap,
                prefs,
                policy,
                suggested_exit_node,
                initial_status,
                peer_changes,
                peer_patches,
                suspend_when_behind,
                engine_updates,
                initial_drive_shares,
                initial_outgoing_files,
                initial_health,
                health_actions,
                initial_client_version,
                peer_wireguard_state,
            } => {
                assert!(
                    *initial_status && *peer_changes && *peer_patches,
                    "offered v1.106 fields must survive, got {req:?}"
                );
                assert!(
                    !initial_state
                        && !initial_netmap
                        && !prefs
                        && !policy
                        && !suggested_exit_node
                        && !suspend_when_behind
                        && !engine_updates
                        && !initial_drive_shares
                        && !initial_outgoing_files
                        && !initial_health
                        && !health_actions
                        && !initial_client_version
                        && !peer_wireguard_state,
                    "unoffered bits must not turn on any other field, got {req:?}"
                );
            }
            other => panic!("expected Watch, got {other:?}"),
        }
        assert_eq!(watch_usage_refusal(&req), None);
    }

    #[test]
    fn watch_debug_mask_bits_spell_go_v106_bits_and_round_trip() {
        // Go ipn/backend.go:86,103-106,117,121,212; cmd/tailscale/cli/debug.go:276-286.
        let cases: &[(&str, u64)] = &[
            ("engine_updates", 1 << 0),
            ("initial_drive_shares", 1 << 5),
            ("initial_outgoing_files", 1 << 6),
            ("initial_health", 1 << 7),
            ("health_actions", 1 << 9),
            ("initial_client_version", 1 << 11),
            ("peer_wireguard_state", 1 << 18),
        ];
        for (field, expected_bit) in cases {
            let wire = format!(r#"{{"cmd":"watch","{field}":true}}"#);
            let req: Request = serde_json::from_str(&wire).unwrap();
            assert_eq!(
                watch_upstream_mask(&req),
                Some(*expected_bit),
                "{field} must map to bit {expected_bit:#x}"
            );
            // Only the Taildrive bit has no producer. It is refused by name, so a caller never gets
            // a successful watch that cannot carry the feed it asked for.
            let expected = WATCH_FEEDS_WITHOUT_PRODUCER
                .iter()
                .find(|(bit, _)| bit == expected_bit)
                .map(|(_, name)| format!("this daemon does not produce {name} notifications yet"));
            assert_eq!(
                watch_usage_refusal(&req),
                expected,
                "{field} refusal mismatch"
            );
            assert_eq!(serde_json::to_string(&req).unwrap(), wire);
        }
        assert_eq!(
            watch_usage_refusal(
                &serde_json::from_str(r#"{"cmd":"watch","initial_drive_shares":true}"#).unwrap()
            )
            .as_deref(),
            Some("this daemon does not produce NotifyInitialDriveShares notifications yet")
        );
    }

    #[test]
    fn notify_health_state_frame_matches_go_shape() {
        // Go ipn/backend.go:512-515, health/state.go:22-55.
        let healthy = NotifyView {
            health: Some(tailscale::HealthState::default()),
            ..Default::default()
        };
        let healthy_wire = serde_json::to_string(&Response::Notify(healthy.clone())).unwrap();
        assert_eq!(
            healthy_wire,
            r#"{"kind":"notify","health":{"Warnings":null}}"#
        );
        match serde_json::from_str::<Response>(&healthy_wire).unwrap() {
            Response::Notify(back) => assert_eq!(back, healthy),
            other => panic!("expected Notify, got {other:?}"),
        }

        let mut warnings = std::collections::BTreeMap::new();
        warnings.insert(
            "invalid-packet-filter".to_string(),
            tailscale::UnhealthyState {
                warnable_code: "invalid-packet-filter".into(),
                severity: tailscale::Severity::High,
                title: "Invalid packet filter".into(),
                text: "Packet filter rejected".into(),
                broken_since: None,
                args: Default::default(),
                depends_on: vec!["warming-up".into()],
                impacts_connectivity: true,
                primary_action: Some(tailscale::UnhealthyStateAction {
                    url: "https://example.com/fix".into(),
                    label: "Open admin".into(),
                }),
                etag: "abc123".into(),
            },
        );
        let unhealthy = NotifyView {
            health: Some(tailscale::HealthState { warnings }),
            ..Default::default()
        };
        let wire = serde_json::to_string(&Response::Notify(unhealthy.clone())).unwrap();
        let val: serde_json::Value = serde_json::from_str(&wire).unwrap();
        let entry = &val["health"]["Warnings"]["invalid-packet-filter"];
        assert_eq!(entry["WarnableCode"], "invalid-packet-filter");
        assert_eq!(entry["Severity"], "high");
        assert_eq!(entry["Title"], "Invalid packet filter");
        assert_eq!(entry["Text"], "Packet filter rejected");
        assert_eq!(entry["ImpactsConnectivity"], true);
        assert_eq!(entry["PrimaryAction"]["URL"], "https://example.com/fix");
        assert_eq!(entry["PrimaryAction"]["Label"], "Open admin");
        match serde_json::from_str::<Response>(&wire).unwrap() {
            Response::Notify(back) => assert_eq!(back, unhealthy),
            other => panic!("expected Notify, got {other:?}"),
        }
    }

    #[test]
    fn notify_policy_frame_carries_the_reports_own_rows() {
        // Go's `Notify.Policy` is the very `setting.Snapshot` `GetEffectivePolicy` returns. Ours is the
        // very `PolicyReport` `Response::Policy` carries, so the notify frame and a one-shot
        // `syspolicy list` describe the policy with the identical rows — no second rendering to drift.
        let report = PolicyReport {
            scope: "Device".to_string(),
            settings: vec![
                PolicySetting {
                    key: "AlwaysOn.Enabled".to_string(),
                    origin: "JSONFile (Device)".to_string(),
                    value: Some("true".to_string()),
                    error: None,
                },
                PolicySetting {
                    key: "Hostname".to_string(),
                    origin: "JSONFile (Device)".to_string(),
                    value: None,
                    error: Some("unreadable".to_string()),
                },
            ],
        };
        let frame = NotifyView {
            policy: Some(report.clone()),
            ..Default::default()
        };
        let json = serde_json::to_string(&Response::Notify(frame.clone())).unwrap();
        // A policy-only frame carries ONLY the policy key: every other field is nil-means-unchanged.
        assert_eq!(
            json,
            r#"{"kind":"notify","policy":{"scope":"Device","settings":[{"key":"AlwaysOn.Enabled","origin":"JSONFile (Device)","value":"true"},{"key":"Hostname","origin":"JSONFile (Device)","error":"unreadable"}]}}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Notify(back) => assert_eq!(back, frame),
            other => panic!("expected a notify frame, got {other:?}"),
        }

        // Absent `policy` means "unchanged", NOT "no policy" — a state-only frame must not be read as
        // the administrator having cleared the policy.
        let state_only = NotifyView {
            state: Some("Running".to_string()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&Response::Notify(state_only)).unwrap(),
            r#"{"kind":"notify","state":"Running"}"#
        );
        // ...and an empty-but-present snapshot is distinguishable from it: that IS a policy, it just
        // has no rows (the daemon registered no source), which is what the CLI prints as "No policy
        // settings".
        let empty = NotifyView {
            policy: Some(PolicyReport {
                scope: "Device".to_string(),
                settings: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&Response::Notify(empty)).unwrap(),
            r#"{"kind":"notify","policy":{"scope":"Device"}}"#
        );
    }

    #[test]
    fn notify_suggested_exit_node_frame_carries_the_bare_stable_id() {
        // Go's `Notify.SuggestedExitNode` is a bare `*tailcfg.StableNodeID`, so ours is the bare id
        // string — not the `{id, name}` pair the one-shot `exit-node suggest` reply carries. Pin that,
        // and pin that a suggestion-only frame carries ONLY the suggestion key (nil-means-unchanged
        // for everything else).
        let frame = NotifyView {
            suggested_exit_node: Some("nodeid-abc".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_string(&Response::Notify(frame.clone())).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"notify","suggested_exit_node":"nodeid-abc"}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Notify(back) => assert_eq!(back, frame),
            other => panic!("expected a notify frame, got {other:?}"),
        }

        // A withdrawn suggestion is an empty id, as Go's `SuggestedExitNode: &""` — present, not
        // absent, so it cannot be confused with "unchanged".
        let cleared = NotifyView {
            suggested_exit_node: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&Response::Notify(cleared)).unwrap(),
            r#"{"kind":"notify","suggested_exit_node":""}"#
        );

        // An ABSENT `suggested_exit_node` means "unchanged". A state-only frame must therefore leave
        // a consumer's remembered suggestion alone.
        let state_only = NotifyView {
            state: Some("Running".to_string()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&Response::Notify(state_only)).unwrap(),
            r#"{"kind":"notify","state":"Running"}"#
        );

        // A frame written before this field existed must still decode, with the suggestion unset.
        match serde_json::from_str::<Response>(r#"{"kind":"notify","state":"Running"}"#).unwrap() {
            Response::Notify(back) => assert_eq!(back.suggested_exit_node, None),
            other => panic!("expected a notify frame, got {other:?}"),
        }
    }

    #[test]
    fn notify_view_identity_fields_wire_format() {
        // Go's `Notify` leads with `Version` then `SessionID`; the wire names here are snake_case like
        // every other field on this stream, and both drop out when unset.
        let first = NotifyView {
            version: Some("0.62.2".to_string()),
            session_id: Some("0123456789abcdef".to_string()),
            state: Some("NeedsLogin".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_string(&Response::Notify(first.clone())).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"notify","version":"0.62.2","session_id":"0123456789abcdef","state":"NeedsLogin"}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Notify(back) => assert_eq!(back, first),
            other => panic!("expected a notify frame, got {other:?}"),
        }
        // An identity-only frame (the device-less first frame) is a valid notify on its own.
        match serde_json::from_str::<Response>(
            r#"{"kind":"notify","version":"0.62.2","session_id":"0123456789abcdef"}"#,
        )
        .unwrap()
        {
            Response::Notify(back) => {
                assert_eq!(back.session_id.as_deref(), Some("0123456789abcdef"));
                assert!(back.state.is_none() && back.prefs.is_none() && back.policy.is_none());
            }
            other => panic!("expected a notify frame, got {other:?}"),
        }
        // A frame from an older daemon has neither field and must still parse.
        match serde_json::from_str::<Response>(r#"{"kind":"notify","state":"Running"}"#).unwrap() {
            Response::Notify(back) => {
                assert_eq!(back.version, None);
                assert_eq!(back.session_id, None);
            }
            other => panic!("expected a notify frame, got {other:?}"),
        }
    }

    #[test]
    fn notify_self_change_rides_the_netmap_frame_with_a_pinned_field_set() {
        let me = SelfReport {
            stable_id: "nSELF1CNTRL".to_string(),
            name: "laptop.tail0123.ts.net".to_string(),
            ipv4: "100.64.0.1".to_string(),
            ipv6: "fd7a:115c:a1e0::1".to_string(),
            key_expiry: Some("2026-09-01T12:00:00+00:00".to_string()),
        };
        // The self view's field set is pinned: this exhaustive destructure stops compiling when a
        // field is added, so growing the wire type is a deliberate edit here and not a drive-by.
        let SelfReport {
            stable_id: _,
            name: _,
            ipv4: _,
            ipv6: _,
            key_expiry: _,
        } = &me;

        let frame = NotifyView {
            net_map: Some(Vec::new()),
            self_change: Some(me.clone()),
            ..Default::default()
        };
        let json = serde_json::to_string(&Response::Notify(frame.clone())).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"notify","net_map":[],"self_change":{"stable_id":"nSELF1CNTRL","name":"laptop.tail0123.ts.net","ipv4":"100.64.0.1","ipv6":"fd7a:115c:a1e0::1","key_expiry":"2026-09-01T12:00:00+00:00"}}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Notify(back) => assert_eq!(back, frame),
            other => panic!("expected a notify frame, got {other:?}"),
        }

        // A key that never expires omits `key_expiry` rather than sending an empty string, so it
        // cannot be mistaken for an expiry the consumer failed to parse.
        let never = SelfReport {
            key_expiry: None,
            ..me
        };
        assert_eq!(
            serde_json::to_string(&never).unwrap(),
            r#"{"stable_id":"nSELF1CNTRL","name":"laptop.tail0123.ts.net","ipv4":"100.64.0.1","ipv6":"fd7a:115c:a1e0::1"}"#
        );

        // A frame from a daemon that predates the field still parses, with no self.
        match serde_json::from_str::<Response>(r#"{"kind":"notify","net_map":[]}"#).unwrap() {
            Response::Notify(back) => {
                assert_eq!(back.net_map, Some(Vec::new()));
                assert!(back.self_change.is_none());
            }
            other => panic!("expected a notify frame, got {other:?}"),
        }
    }

    #[test]
    fn request_debug_capture_wire_format() {
        // Pin the `debug_capture` discriminant + field names so daemon + CLI agree.
        assert_eq!(
            serde_json::to_string(&Request::DebugCaptureStream).unwrap(),
            r#"{"cmd":"debug_capture_stream"}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::DebugCapture {
                path: "/tmp/x.pcap".into(),
                seconds: Some(5),
            })
            .unwrap(),
            r#"{"cmd":"debug_capture","path":"/tmp/x.pcap","seconds":5}"#
        );
        // An omitted `seconds` (the raw-client case) parses to None (the daemon then defaults it).
        match serde_json::from_str::<Request>(r#"{"cmd":"debug_capture","path":"/tmp/x.pcap"}"#)
            .unwrap()
        {
            Request::DebugCapture { path, seconds } => {
                assert_eq!(path, "/tmp/x.pcap");
                assert_eq!(seconds, None);
            }
            other => panic!("expected DebugCapture, got {other:?}"),
        }
    }

    #[test]
    fn request_debug_portmap_wire_format_and_streamed_reply() {
        // Pin the `debug_portmap` discriminant + field names so daemon + CLI agree. An absent
        // gateway override stays off the wire (auto-detect), which is what a bare
        // `tnet debug portmap` sends.
        assert_eq!(
            serde_json::to_string(&Request::DebugPortmap {
                duration_ms: 5_000,
                ty: String::new(),
                gateway_and_self: None,
                log_http: false,
            })
            .unwrap(),
            r#"{"cmd":"debug_portmap","duration_ms":5000,"ty":"","log_http":false}"#
        );
        // With `--gateway-addr`/`--self-addr` the pair travels as one `<gateway>/<self>` string,
        // the same shape Go's client puts in its `gateway_and_self` query parameter.
        assert_eq!(
            serde_json::to_string(&Request::DebugPortmap {
                duration_ms: 1_500,
                ty: "pmp".into(),
                gateway_and_self: Some("192.0.2.1/192.0.2.2".into()),
                log_http: true,
            })
            .unwrap(),
            r#"{"cmd":"debug_portmap","duration_ms":1500,"ty":"pmp","gateway_and_self":"192.0.2.1/192.0.2.2","log_http":true}"#
        );
        // Every optional field defaults, so a minimal raw-client line still parses.
        match serde_json::from_str::<Request>(r#"{"cmd":"debug_portmap","duration_ms":250}"#)
            .unwrap()
        {
            Request::DebugPortmap {
                duration_ms,
                ty,
                gateway_and_self,
                log_http,
            } => {
                assert_eq!(duration_ms, 250);
                assert_eq!(ty, "");
                assert_eq!(gateway_and_self, None);
                assert!(!log_http);
            }
            other => panic!("expected DebugPortmap, got {other:?}"),
        }
        // The reply is a stream of log lines; each frame must survive the process boundary intact,
        // because the CLI prints `line` (control characters neutralized) as one line of output.
        let json = serde_json::to_string(&Response::PortmapLog {
            line: "Probe: {PCP:false PMP:true UPnP:true}".into(),
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"kind":"portmap_log","line":"Probe: {PCP:false PMP:true UPnP:true}"}"#
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::PortmapLog { line } => {
                assert_eq!(line, "Probe: {PCP:false PMP:true UPnP:true}")
            }
            other => panic!("expected PortmapLog, got {other:?}"),
        }
    }

    #[test]
    fn version_request_response_round_trip() {
        // The `version` discriminant + the daemon's reply shape must be stable across the CLI/daemon
        // process boundary (they agree only on this JSON wire format).
        assert_eq!(
            serde_json::to_string(&Request::Version).unwrap(),
            r#"{"cmd":"version"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"version"}"#).unwrap(),
            Request::Version
        ));
        let resp = Response::Version {
            version: "0.9.0".into(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Version { version } => assert_eq!(version, "0.9.0"),
            other => panic!("expected Version, got {other:?}"),
        }
    }

    #[test]
    fn profile_switch_and_create_are_distinct_commands_on_the_wire() {
        // The daemon side of the `--new` guard. Creation is its own `cmd`, so a daemon that predates
        // it fails to deserialize and answers `bad request` instead of quietly serving a switch —
        // which, for an id that already names a profile, would tear the live device down and repoint
        // the node. `switch_profile` keeps the shape it has always had, so an older CLI's bare switch
        // is still understood unchanged.
        assert_eq!(
            serde_json::to_string(&Request::SwitchProfile {
                target: "work".into()
            })
            .unwrap(),
            r#"{"cmd":"switch_profile","target":"work"}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::CreateProfile { id: "work".into() }).unwrap(),
            r#"{"cmd":"create_profile","id":"work"}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"create_profile","id":"work"}"#).unwrap() {
            Request::CreateProfile { id } => assert_eq!(id, "work"),
            other => panic!("expected CreateProfile, got {other:?}"),
        }
        // `login`'s switch to an empty profile carries nothing: the daemon chooses the id.
        assert_eq!(
            serde_json::to_string(&Request::SwitchToEmptyProfile { nickname: None }).unwrap(),
            r#"{"cmd":"switch_to_empty_profile"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"switch_to_empty_profile"}"#).unwrap(),
            Request::SwitchToEmptyProfile { nickname: None }
        ));
        // A `create` key on a switch is NOT a creation: `SwitchProfile` models no such field, so it
        // deserializes as the plain switch it reads as, and the daemon refuses an unknown target.
        match serde_json::from_str::<Request>(
            r#"{"cmd":"switch_profile","target":"work","create":true}"#,
        )
        .unwrap()
        {
            Request::SwitchProfile { target } => assert_eq!(target, "work"),
            other => panic!("expected SwitchProfile, got {other:?}"),
        }
    }

    #[test]
    fn id_token_request_response_round_trip() {
        // `id_token` discriminant + the IdToken(token) reply must survive the wire (CLI and daemon
        // are separate processes agreeing only on this JSON). The audience round-trips on the request.
        let req = Request::IdToken {
            audience: "https://example.com".into(),
        };
        let rj = serde_json::to_string(&req).unwrap();
        assert!(
            rj.contains(r#""cmd":"id_token""#),
            "snake_case discriminant: {rj}"
        );
        match serde_json::from_str::<Request>(&rj).unwrap() {
            Request::IdToken { audience } => assert_eq!(audience, "https://example.com"),
            other => panic!("expected IdToken, got {other:?}"),
        }
        let resp = Response::IdToken {
            token: "header.payload.sig".into(),
        };
        let pj = serde_json::to_string(&resp).unwrap();
        assert!(
            pj.contains(r#""kind":"id_token""#),
            "response discriminant locked: {pj}"
        );
        match serde_json::from_str::<Response>(&pj).unwrap() {
            Response::IdToken { token } => assert_eq!(token, "header.payload.sig"),
            other => panic!("expected IdToken, got {other:?}"),
        }
    }

    #[test]
    fn bug_report_request_wire_is_back_compatible() {
        // `BugReport` changed from a unit variant to `{ note: Option<String> }`, and then grew
        // `diagnose: bool`. This LOCKS the wire back-compat both ways (the riskiest part of those
        // changes): a plain request must serialize BYTE-IDENTICAL to the old bare unit variant
        // (`skip_serializing_if` on both fields is what makes this hold — no `"note":null`, no
        // `"diagnose":false`), and the old bare JSON must still deserialize (→ note: None,
        // diagnose: false). Mirrors the per-variant wire-lock convention every sibling request
        // already follows.
        assert_eq!(
            serde_json::to_string(&Request::BugReport {
                note: None,
                diagnose: false
            })
            .unwrap(),
            r#"{"cmd":"bug_report"}"#,
            "a plain bugreport must be byte-identical to the old unit variant's wire form"
        );
        // Old client's bare JSON → new struct variant with both fields defaulted (forward-compat).
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"bug_report"}"#).unwrap(),
            Request::BugReport {
                note: None,
                diagnose: false
            }
        ));
        // With a note, the field is present on the wire and round-trips.
        assert_eq!(
            serde_json::to_string(&Request::BugReport {
                note: Some("dns broke".into()),
                diagnose: false
            })
            .unwrap(),
            r#"{"cmd":"bug_report","note":"dns broke"}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"bug_report","note":"x"}"#).unwrap() {
            Request::BugReport { note, diagnose } => {
                assert_eq!(note.as_deref(), Some("x"));
                assert!(!diagnose, "an absent diagnose key means the pass is off");
            }
            other => panic!("expected BugReport, got {other:?}"),
        }
        // `--diagnose` rides as its own key and round-trips.
        assert_eq!(
            serde_json::to_string(&Request::BugReport {
                note: None,
                diagnose: true
            })
            .unwrap(),
            r#"{"cmd":"bug_report","diagnose":true}"#
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"bug_report","diagnose":true}"#).unwrap() {
            Request::BugReport { note, diagnose } => {
                assert_eq!(note, None);
                assert!(diagnose);
            }
            other => panic!("expected BugReport, got {other:?}"),
        }
    }

    #[test]
    fn bug_report_response_checks_are_wire_optional() {
        // The reply grew `checks` alongside `--diagnose`. A marker-only reply (the no-`--diagnose`
        // case, and every reply an older daemon sends) must stay byte-identical to the pre-change
        // wire form, and old JSON must still deserialize — otherwise a mixed-version pair breaks on
        // the one command an operator reaches for when things are already broken.
        assert_eq!(
            serde_json::to_string(&Response::BugReport {
                marker: "BUG-1-0".into(),
                checks: Vec::new()
            })
            .unwrap(),
            r#"{"kind":"bug_report","marker":"BUG-1-0"}"#,
            "no checks must not appear on the wire at all"
        );
        match serde_json::from_str::<Response>(r#"{"kind":"bug_report","marker":"BUG-1-0"}"#)
            .unwrap()
        {
            Response::BugReport { marker, checks } => {
                assert_eq!(marker, "BUG-1-0");
                assert!(checks.is_empty(), "an absent checks key means no pass ran");
            }
            other => panic!("expected BugReport, got {other:?}"),
        }
        // With a pass, the lines ride along and round-trip in order.
        let json = serde_json::to_string(&Response::BugReport {
            marker: "BUG-1-0".into(),
            checks: vec!["state: Running".into(), "profile: default".into()],
        })
        .unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::BugReport { checks, .. } => {
                assert_eq!(checks, ["state: Running", "profile: default"]);
            }
            other => panic!("expected BugReport, got {other:?}"),
        }
    }

    #[test]
    fn get_prefs_request_response_round_trip() {
        // `get_prefs` discriminant + the Prefs(PrefsView) reply must survive the wire.
        assert_eq!(
            serde_json::to_string(&Request::GetPrefs).unwrap(),
            r#"{"cmd":"get_prefs"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"get_prefs"}"#).unwrap(),
            Request::GetPrefs
        ));
        let resp = Response::Prefs(PrefsView {
            advertise_routes: vec!["10.0.0.0/8".into()],
            accept_routes: true,
            ..PrefsView::default()
        });
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            !json.contains("auto_exit_node"),
            "unset auto_exit_node must be omitted on the wire: {json}"
        );
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Prefs(v) => {
                assert_eq!(v.advertise_routes, vec!["10.0.0.0/8".to_string()]);
                assert!(v.accept_routes);
                assert_eq!(v.auto_exit_node, None);
            }
            other => panic!("expected Prefs, got {other:?}"),
        }

        // `auto_exit_node` round-trips on the wire and formats as `auto:<expr>` (Go `get.go:138-140`).
        let auto_resp = Response::Prefs(PrefsView {
            auto_exit_node: Some("any".into()),
            ..PrefsView::default()
        });
        let auto_json = serde_json::to_string(&auto_resp).unwrap();
        assert!(
            auto_json.contains(r#""auto_exit_node":"any""#),
            "set auto_exit_node must serialize on the wire: {auto_json}"
        );
        match serde_json::from_str::<Response>(&auto_json).unwrap() {
            Response::Prefs(v) => {
                assert_eq!(v.auto_exit_node.as_deref(), Some("any"));
                assert_eq!(v.effective_exit_node().as_deref(), Some("auto:any"));
            }
            other => panic!("expected Prefs, got {other:?}"),
        }
    }

    #[test]
    fn service_port_range_parses_and_renders_gos_text_form() {
        use crate::localapi::ServicePortRange;
        // Go's `ProtoPortRange` is a TextMarshaler, so a Service's `Ports` arrive as strings.
        // Every documented form round-trips through the ported codec.
        let cases = [
            (
                "*",
                ServicePortRange {
                    proto: 0,
                    first: 0,
                    last: 65535,
                },
            ),
            (
                "443",
                ServicePortRange {
                    proto: 0,
                    first: 443,
                    last: 443,
                },
            ),
            (
                "tcp:443",
                ServicePortRange {
                    proto: 6,
                    first: 443,
                    last: 443,
                },
            ),
            (
                "udp:1-100",
                ServicePortRange {
                    proto: 17,
                    first: 1,
                    last: 100,
                },
            ),
            (
                "tcp:*",
                ServicePortRange {
                    proto: 6,
                    first: 0,
                    last: 65535,
                },
            ),
            (
                "80-90",
                ServicePortRange {
                    proto: 0,
                    first: 80,
                    last: 90,
                },
            ),
            (
                "ipv6-icmp:0",
                ServicePortRange {
                    proto: 58,
                    first: 0,
                    last: 0,
                },
            ),
        ];
        for (text, want) in cases {
            let got: ServicePortRange = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(got, want, "parsing {text:?}");
            assert_eq!(got.to_string(), text, "rendering {want:?}");
        }
        // Go lower-cases the token and resolves a numeric protocol through the same name table, so
        // both spellings normalize to the canonical one on the way back out.
        assert_eq!(
            "TCP:443".parse::<ServicePortRange>().unwrap().to_string(),
            "tcp:443"
        );
        assert_eq!(
            "6:443".parse::<ServicePortRange>().unwrap().to_string(),
            "tcp:443"
        );
        // A protocol with no `preferredNames` entry renders as its decimal number, as Go's does.
        assert_eq!(
            "99:443".parse::<ServicePortRange>().unwrap().to_string(),
            "99:443"
        );
        // Fail-closed: malformed text is an error, never a guessed range.
        for bad in [
            "",
            "tcp:",
            "tcp:notaport",
            ":443",
            "tcp:900-100",
            "nosuchproto:443",
        ] {
            assert!(
                bad.parse::<ServicePortRange>().is_err(),
                "{bad:?} must not parse into a port range"
            );
        }
    }

    #[test]
    fn service_port_range_single_tcp_port_matches_gos_inference_filter() {
        use crate::localapi::ServicePortRange;
        // Go infers a well-known action only from a single TCP port: an unset proto counts as TCP,
        // a real non-TCP proto does not, and a range is skipped however it is spelled.
        let single_tcp: ServicePortRange = "tcp:443".parse().unwrap();
        assert_eq!(single_tcp.single_tcp_port(), Some(443));
        let unset_proto: ServicePortRange = "22".parse().unwrap();
        assert_eq!(unset_proto.single_tcp_port(), Some(22));
        let udp: ServicePortRange = "udp:53".parse().unwrap();
        assert_eq!(udp.single_tcp_port(), None);
        let range: ServicePortRange = "tcp:80-90".parse().unwrap();
        assert_eq!(range.single_tcp_port(), None);
        let any: ServicePortRange = "*".parse().unwrap();
        assert_eq!(any.single_tcp_port(), None);
    }

    #[test]
    fn services_request_response_round_trip() {
        // The `services` discriminant + the Services(Vec<ServiceReport>) reply must survive the wire
        // (the CLI and daemon are separate processes agreeing only on this JSON format).
        assert_eq!(
            serde_json::to_string(&Request::Services).unwrap(),
            r#"{"cmd":"services"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"services"}"#).unwrap(),
            Request::Services
        ));
        let report = ServiceReport {
            name: "svc:db".into(),
            display_name: "Production database".into(),
            addrs: vec!["100.64.0.10".into(), "fd7a:115c:a1e0::a".into()],
            ports: vec![ServicePortRange {
                proto: 6,
                first: 5432,
                last: 5432,
            }],
            actions: vec![ServiceActionReport {
                action_type: "postgresql".into(),
                port: 5432,
                display_name: "Postgres".into(),
                attributes: std::collections::BTreeMap::from([(
                    "tailscale.com/cap/resource-name".to_string(),
                    serde_json::json!("orders"),
                )]),
            }],
        };
        let resp = Response::Services {
            services: vec![report.clone()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Services { services } => assert_eq!(services, vec![report]),
            other => panic!("expected Services, got {other:?}"),
        }
        // An empty Service set is a valid answer (the tailnet grants this node none), and every
        // empty field of a bare report is dropped from the wire.
        let empty = serde_json::to_string(&Response::Services {
            services: vec![ServiceReport::default()],
        })
        .unwrap();
        assert!(
            !empty.contains("display_name")
                && !empty.contains("addrs")
                && !empty.contains("actions"),
            "empty ServiceReport fields must be omitted from the wire: {empty}"
        );
        match serde_json::from_str::<Response>(&empty).unwrap() {
            Response::Services { services } => assert_eq!(services, vec![ServiceReport::default()]),
            other => panic!("expected Services, got {other:?}"),
        }
    }

    #[test]
    fn dns_status_request_response_round_trip() {
        // `dns_status` discriminant + the DnsStatus(DnsStatusReport) reply must survive the wire
        // (the CLI and daemon are separate processes agreeing only on this JSON format).
        assert_eq!(
            serde_json::to_string(&Request::DnsStatus).unwrap(),
            r#"{"cmd":"dns_status"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"dns_status"}"#).unwrap(),
            Request::DnsStatus
        ));
        let report = DnsStatusReport {
            magic_dns: true,
            search_domains: vec!["user.ts.net".into()],
            resolvers: vec!["100.100.100.100:53".into()],
            routes: std::collections::BTreeMap::from([(
                "corp.example.com".to_string(),
                vec!["10.0.0.53:53".to_string()],
            )]),
            fallback_resolvers: vec!["1.1.1.1:53".into()],
            cert_domains: vec!["host.user.ts.net".into()],
            extra_records: vec![("printer.user.ts.net".into(), "100.64.0.7".into())],
            exit_node_filtered_set: vec![".internal".into()],
        };
        let resp = Response::DnsStatus(report.clone());
        let json = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::DnsStatus(r) => assert_eq!(r, report),
            other => panic!("expected DnsStatus, got {other:?}"),
        }
        // The empty/no-netmap report (every field default) round-trips too, and its empty
        // collections are omitted from the wire (skip_serializing_if), with `magic_dns` present.
        let empty = Response::DnsStatus(DnsStatusReport::default());
        let empty_json = serde_json::to_string(&empty).unwrap();
        assert!(
            !empty_json.contains("search_domains"),
            "empty collections must be omitted: {empty_json}"
        );
        assert!(
            !empty_json.contains("resolvers"),
            "empty collections must be omitted: {empty_json}"
        );
        match serde_json::from_str::<Response>(&empty_json).unwrap() {
            Response::DnsStatus(r) => assert_eq!(r, DnsStatusReport::default()),
            other => panic!("expected DnsStatus, got {other:?}"),
        }
    }

    #[test]
    fn shutdown_request_wire_format() {
        // `shutdown` is a bare verb: no method, no arguments, nothing for a client to get wrong
        // except the discriminant. Pin it — the CLI and the daemon agree on this JSON alone, and a
        // rename would turn `tnet shutdown` into `bad request` against an older daemon.
        assert_eq!(
            serde_json::to_string(&Request::Shutdown).unwrap(),
            r#"{"cmd":"shutdown"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"shutdown"}"#).unwrap(),
            Request::Shutdown
        ));
    }

    #[test]
    fn syspolicy_request_response_round_trip() {
        // The `syspolicy_list`/`syspolicy_reload` discriminants + the Policy(PolicyReport) reply must
        // survive the wire (CLI ⇄ daemon agree only on this JSON). Pin both request verbs.
        assert_eq!(
            serde_json::to_string(&Request::SyspolicyList).unwrap(),
            r#"{"cmd":"syspolicy_list"}"#
        );
        assert_eq!(
            serde_json::to_string(&Request::SyspolicyReload).unwrap(),
            r#"{"cmd":"syspolicy_reload"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"syspolicy_list"}"#).unwrap(),
            Request::SyspolicyList
        ));
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"syspolicy_reload"}"#).unwrap(),
            Request::SyspolicyReload
        ));

        // A populated snapshot round-trips with all four logical fields of each setting intact.
        let report = PolicyReport {
            scope: "Device".into(),
            settings: vec![
                PolicySetting {
                    key: "ExitNodeID".into(),
                    origin: "Platform (Device)".into(),
                    value: Some("n123".into()),
                    error: None,
                },
                PolicySetting {
                    key: "AuthKey".into(),
                    origin: "Platform (Device)".into(),
                    value: None,
                    error: Some("decrypt failed".into()),
                },
            ],
        };
        let resp = Response::Policy(report.clone());
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains(r#""kind":"policy""#), "discriminant: {json}");
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Policy(r) => assert_eq!(r, report),
            other => panic!("expected Policy, got {other:?}"),
        }

        // The empty snapshot (the normal Linux/Unix result) round-trips, and its empty `settings`
        // collection is omitted from the wire (skip_serializing_if) while `scope` is present.
        let empty = Response::Policy(PolicyReport {
            scope: "Device".into(),
            settings: vec![],
        });
        let empty_json = serde_json::to_string(&empty).unwrap();
        assert!(
            !empty_json.contains("settings"),
            "empty settings must be omitted from the wire: {empty_json}"
        );
        assert!(
            empty_json.contains(r#""scope":"Device""#),
            "scope kept: {empty_json}"
        );
        match serde_json::from_str::<Response>(&empty_json).unwrap() {
            Response::Policy(r) => {
                assert_eq!(r.scope, "Device");
                assert!(r.settings.is_empty());
            }
            other => panic!("expected Policy, got {other:?}"),
        }
    }

    #[test]
    fn cert_request_response_round_trip() {
        // The `cert` request (carrying the domain) and the `Cert { cert_pem, key_pem }` reply must
        // survive the wire intact — the CLI writes the PEMs the daemon issued, so neither may be
        // mangled or truncated. Pin the request discriminant + field and the reply's two PEM bodies.
        let req = Request::Cert {
            domain: "host.user.ts.net".into(),
            min_validity_secs: Some(2_592_000),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(
            json.contains(r#""cmd":"cert""#) && json.contains(r#""domain":"host.user.ts.net""#),
            "{json}"
        );
        assert!(
            json.contains(r#""min_validity_secs":2592000"#),
            "the requested minimum validity must reach the daemon: {json}"
        );
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Cert {
                domain,
                min_validity_secs,
            } => {
                assert_eq!(domain, "host.user.ts.net");
                assert_eq!(min_validity_secs, Some(2_592_000));
            }
            other => panic!("expected Cert, got {other:?}"),
        }
        // No `--min-validity`: the field is omitted from the wire entirely, and an older client's
        // bare `{"cmd":"cert","domain":...}` still deserializes (to "no minimum" — Go's zero
        // duration).
        let bare = serde_json::to_string(&Request::Cert {
            domain: "host.user.ts.net".into(),
            min_validity_secs: None,
        })
        .unwrap();
        assert!(
            !bare.contains("min_validity_secs"),
            "an unset minimum must not appear on the wire: {bare}"
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"cert","domain":"host.user.ts.net"}"#)
            .unwrap()
        {
            Request::Cert {
                domain,
                min_validity_secs,
            } => {
                assert_eq!(domain, "host.user.ts.net");
                assert_eq!(min_validity_secs, None, "an absent field means no minimum");
            }
            other => panic!("expected Cert, got {other:?}"),
        }
        let resp = Response::Cert {
            cert_pem: "-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nMII...\n-----END PRIVATE KEY-----\n".into(),
        };
        let rjson = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&rjson).unwrap() {
            Response::Cert { cert_pem, key_pem } => {
                assert!(cert_pem.contains("BEGIN CERTIFICATE"), "{cert_pem}");
                assert!(key_pem.contains("BEGIN PRIVATE KEY"), "{key_pem}");
            }
            other => panic!("expected Cert, got {other:?}"),
        }
    }

    #[test]
    fn logout_reason_round_trips_and_stays_backward_compatible() {
        // `tnet logout --reason "<text>"` (Go `tailscale logout --reason`, which sends the base64
        // `X-Tailscale-Reason` header): the justification must reach the daemon verbatim, and the
        // bare `{"cmd":"logout"}` an older client sends must still parse — the field is the only
        // thing that changed about the variant.
        let json = serde_json::to_string(&Request::Logout {
            reason: Some("laptop returned to IT".into()),
        })
        .unwrap();
        assert!(
            json.contains(r#""cmd":"logout""#)
                && json.contains(r#""reason":"laptop returned to IT""#),
            "{json}"
        );
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Logout { reason } => {
                assert_eq!(reason.as_deref(), Some("laptop returned to IT"))
            }
            other => panic!("expected Logout, got {other:?}"),
        }
        let bare = serde_json::to_string(&Request::Logout { reason: None }).unwrap();
        assert_eq!(
            bare, r#"{"cmd":"logout"}"#,
            "no reason must serialize to the historical bare form"
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"logout"}"#).unwrap() {
            Request::Logout { reason } => assert_eq!(reason, None),
            other => panic!("expected Logout, got {other:?}"),
        }
    }

    #[test]
    fn whois_request_carries_gos_flow_triple_and_stays_backward_compatible() {
        // Go's `whois [--proto tcp|udp] ip[:port]` is a flow triple, so the request carries the port
        // and the protocol alongside the address. Both are additive: the bare `{"cmd":"whois",
        // "ip":...}` an older CLI sends must still parse, and a bare-IP request must still serialize
        // to exactly that historical form (skip_serializing_if).
        let json = serde_json::to_string(&Request::Whois {
            ip: "100.64.0.9".into(),
            port: Some(22),
            proto: Some(WhoisProto::Tcp),
        })
        .unwrap();
        assert_eq!(
            json, r#"{"cmd":"whois","ip":"100.64.0.9","port":22,"proto":"tcp"}"#,
            "the proto must ride the wire as Go's lowercase spelling"
        );
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Whois { ip, port, proto } => {
                assert_eq!(ip, "100.64.0.9");
                assert_eq!(port, Some(22));
                assert_eq!(proto, Some(WhoisProto::Tcp));
            }
            other => panic!("expected Whois, got {other:?}"),
        }
        let bare = serde_json::to_string(&Request::Whois {
            ip: "100.64.0.9".into(),
            port: None,
            proto: None,
        })
        .unwrap();
        assert_eq!(
            bare, r#"{"cmd":"whois","ip":"100.64.0.9"}"#,
            "a bare-IP whois must serialize to the historical form"
        );
        match serde_json::from_str::<Request>(r#"{"cmd":"whois","ip":"100.64.0.9"}"#).unwrap() {
            Request::Whois { ip, port, proto } => {
                assert_eq!(ip, "100.64.0.9");
                assert_eq!(port, None, "an older CLI's request means Go's port 0");
                assert_eq!(proto, None, "and Go's empty proto: both");
            }
            other => panic!("expected Whois, got {other:?}"),
        }
        // A proto the daemon does not know must not deserialize into some default — the closed enum
        // is what keeps a bogus value off the lookup path.
        assert!(
            serde_json::from_str::<Request>(r#"{"cmd":"whois","ip":"100.64.0.9","proto":"sctp"}"#)
                .is_err(),
            "an unknown proto must be a parse failure, not a silent fallback"
        );
    }

    #[test]
    fn whois_proto_parses_and_renders_gos_two_values() {
        // Go documents the flag as `one of "tcp" or "udp"; empty means both`. The empty case is
        // modelled as `None` at the call site, so `FromStr` accepts exactly the two named values,
        // exactly as spelled.
        assert_eq!("tcp".parse::<WhoisProto>(), Ok(WhoisProto::Tcp));
        assert_eq!("udp".parse::<WhoisProto>(), Ok(WhoisProto::Udp));
        assert_eq!(WhoisProto::Tcp.to_string(), "tcp");
        assert_eq!(WhoisProto::Udp.to_string(), "udp");
        for bad in ["TCP", "Udp", "sctp", "icmp", ""] {
            let err = bad
                .parse::<WhoisProto>()
                .expect_err("only Go's two documented values parse");
            assert!(
                err.contains("expected \"tcp\" or \"udp\" (empty means both)"),
                "the refusal should quote Go's own flag documentation: {err}"
            );
        }
    }

    #[test]
    fn whois_report_round_trips_with_tags_and_expiry() {
        // The enriched whois reply (ACL tags + node-key expiry) must survive the wire (CLI and daemon
        // are separate processes agreeing only on this JSON), and the new fields must be
        // backward-compatible: an old wire omitting them deserializes to empty/None, and empty fields
        // are omitted from the serialized JSON (skip_serializing_if).
        let report = WhoisReport {
            found: true,
            node_name: Some("peer-b.example.ts.net".into()),
            node_ipv4: Some("100.64.0.2".into()),
            user: None,
            capabilities: vec!["funnel".into()],
            cap_map: std::collections::BTreeMap::from([(
                "https://tailscale.com/cap/file-sharing".to_string(),
                vec![r#"{"foo":1}"#.to_string()],
            )]),
            tags: vec!["tag:server".into(), "tag:ci".into()],
            // RFC3339 (what the daemon now emits via DateTime::to_rfc3339) — Go-ipnstate-compatible.
            node_key_expiry: Some("2026-09-01T12:00:00+00:00".into()),
            online: Some(false),
            last_seen: Some("2026-06-11T05:19:14+00:00".into()),
        };
        let json = serde_json::to_string(&Response::Whois(report.clone())).unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Whois(r) => {
                assert_eq!(r.tags, report.tags, "tags must round-trip");
                assert_eq!(
                    r.node_key_expiry, report.node_key_expiry,
                    "node_key_expiry must round-trip"
                );
                assert_eq!(r.online, report.online, "online must round-trip");
                assert_eq!(r.last_seen, report.last_seen, "last_seen must round-trip");
                assert_eq!(r.capabilities, report.capabilities);
                assert_eq!(r.cap_map, report.cap_map, "cap_map must round-trip");
                assert_eq!(r.node_name, report.node_name);
            }
            other => panic!("expected Whois, got {other:?}"),
        }

        // Back-compat: an old wire with NO tags / node_key_expiry / online / last_seen keys still
        // parses, defaulting to empty Vec / None (a whois never invents data control did not send).
        let old_wire =
            r#"{"kind":"whois","found":true,"node_name":"peer-b","node_ipv4":"100.64.0.2"}"#;
        match serde_json::from_str::<Response>(old_wire).expect("old wire parses") {
            Response::Whois(r) => {
                assert!(r.tags.is_empty(), "omitted tags default to empty");
                assert!(
                    r.node_key_expiry.is_none(),
                    "omitted node_key_expiry defaults to None"
                );
                assert!(r.online.is_none(), "omitted online defaults to None");
                assert!(r.last_seen.is_none(), "omitted last_seen defaults to None");
                assert!(r.cap_map.is_empty(), "omitted cap_map defaults to empty");
            }
            other => panic!("expected Whois, got {other:?}"),
        }

        // Empty fields are omitted from the wire (skip_serializing_if) — no `"tags":[]` noise.
        let empty_json = serde_json::to_string(&Response::Whois(WhoisReport {
            found: false,
            ..Default::default()
        }))
        .unwrap();
        // Quoted-key checks (not bare substrings) so this stays correct even if a future field name
        // happens to contain one of these as a substring.
        assert!(
            !empty_json.contains("\"tags\"")
                && !empty_json.contains("\"node_key_expiry\"")
                && !empty_json.contains("\"online\"")
                && !empty_json.contains("\"last_seen\"")
                && !empty_json.contains("\"cap_map\""),
            "empty optional fields must be omitted from the wire: {empty_json}"
        );
    }

    #[test]
    fn prefs_view_tolerates_omitted_fields_on_the_wire() {
        // Wire-compat: the container-level `#[serde(default)]` makes every PrefsView field omittable,
        // so an older/partial JSON projection that omits the previously-non-defaulted fields
        // (`advertise_exit_node`, `accept_routes`, `ssh`, `tun`, and the bools that only had a
        // field-level default) deserializes to PrefsView::default() instead of hard-erroring. This
        // fails if the container default is removed (a missing non-defaulted field would error).

        // (1) The empty document parses entirely to defaults.
        let empty = serde_json::from_str::<PrefsView>(r#"{}"#)
            .expect("an empty PrefsView document must parse with the container default");
        assert_eq!(empty.exit_node, None, "omitted exit_node defaults to None");
        assert!(
            !empty.advertise_exit_node,
            "omitted advertise_exit_node defaults to false"
        );
        assert!(
            empty.advertise_routes.is_empty(),
            "omitted advertise_routes defaults to empty"
        );
        assert!(
            empty.advertise_tags.is_empty(),
            "omitted advertise_tags defaults to empty"
        );
        assert!(
            !empty.accept_routes,
            "omitted accept_routes defaults to false"
        );
        assert!(!empty.shields_up, "omitted shields_up defaults to false");
        assert!(!empty.ssh, "omitted ssh defaults to false");
        assert!(!empty.ssh_running, "omitted ssh_running defaults to false");
        assert!(!empty.tun, "omitted tun defaults to false");

        // (2) A partial document sets the present fields and defaults the omitted ones — in
        //     particular the previously-non-defaulted `tun`/`ssh`/`advertise_exit_node` are absent
        //     yet still parse.
        let partial =
            serde_json::from_str::<PrefsView>(r#"{"accept_routes":true,"shields_up":true}"#)
                .expect("a partial PrefsView document must parse");
        assert!(partial.accept_routes, "present accept_routes is honored");
        assert!(partial.shields_up, "present shields_up is honored");
        assert!(
            !partial.advertise_exit_node,
            "omitted advertise_exit_node still defaults to false"
        );
        assert!(!partial.ssh, "omitted ssh still defaults to false");
        assert!(!partial.tun, "omitted tun still defaults to false");
    }

    #[test]
    fn status_report_tolerates_omitted_fields_on_the_wire() {
        // Wire-compat: the container-level `#[serde(default)]` makes every StatusReport field
        // omittable, so a JSON status line that omits the previously-non-defaulted fields
        // (`want_running`, `peers`, and the nested `prefs`) deserializes to StatusReport::default()
        // instead of hard-erroring. This fails if the container default is removed.

        // (1) The empty document parses entirely to defaults (including the nested PrefsView).
        let empty = serde_json::from_str::<StatusReport>(r#"{}"#)
            .expect("an empty StatusReport document must parse with the container default");
        assert_eq!(empty.state, "", "omitted state defaults to empty");
        assert!(
            !empty.want_running,
            "omitted want_running defaults to false"
        );
        assert_eq!(empty.self_ipv4, None, "omitted self_ipv4 defaults to None");
        assert_eq!(empty.auth_url, None, "omitted auth_url defaults to None");
        assert_eq!(empty.error, None, "omitted error defaults to None");
        assert!(empty.peers.is_empty(), "omitted peers defaults to empty");
        assert_eq!(empty.version, None, "omitted version defaults to None");
        assert!(
            !empty.have_node_key,
            "omitted have_node_key defaults to false"
        );
        // The nested `prefs` also defaults (PrefsView does not derive PartialEq, so check a field).
        assert_eq!(
            empty.prefs.exit_node, None,
            "omitted prefs defaults to PrefsView::default()"
        );
        assert!(
            !empty.prefs.accept_routes,
            "omitted prefs defaults to PrefsView::default()"
        );

        // (2) A partial document with only the IPN state still parses, defaulting the rest — the
        //     previously-non-defaulted `want_running`/`peers` are absent yet do not error.
        let partial = serde_json::from_str::<StatusReport>(r#"{"state":"Running"}"#)
            .expect("a partial StatusReport document must parse");
        assert_eq!(partial.state, "Running", "present state is honored");
        assert!(
            !partial.want_running,
            "omitted want_running still defaults to false"
        );
        assert!(
            partial.peers.is_empty(),
            "omitted peers still defaults to empty"
        );
    }

    #[test]
    fn netcheck_carries_the_bind_address_and_port() {
        for (request, wire) in [
            (
                Request::Netcheck {
                    bind_address: None,
                    bind_port: None,
                },
                r#"{"cmd":"netcheck"}"#,
            ),
            (
                Request::Netcheck {
                    bind_address: Some("::1".parse().unwrap()),
                    bind_port: Some(0),
                },
                r#"{"cmd":"netcheck","bind_address":"::1","bind_port":0}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&request).unwrap(), wire);
            let back: Request = serde_json::from_str(wire).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), wire);
        }
    }

    /// Go's `json.Marshal` of a `netcheck.Report` that nothing answered, field for field.
    #[test]
    fn an_empty_netcheck_report_is_gos() {
        assert_eq!(
            serde_json::to_string(&NetcheckReport::default()).unwrap(),
            concat!(
                r#"{"Now":"","UDP":false,"IPv6":false,"IPv4":false,"IPv6CanSend":false,"#,
                r#""IPv4CanSend":false,"OSHasIPv6":false,"ICMPv4":false,"#,
                r#""MappingVariesByDestIP":null,"UPnP":null,"PMP":null,"PCP":null,"#,
                r#""PreferredDERP":0,"RegionLatency":{},"RegionV4Latency":{},"#,
                r#""RegionV6Latency":{},"GlobalV4Counters":null,"GlobalV6Counters":null,"#,
                r#""GlobalV4":"","GlobalV6":"","CaptivePortal":null}"#,
            )
        );
    }

    #[test]
    fn suggest_exit_node_request_response_round_trip() {
        // `suggest-exit-node` discriminant + the ExitNodeSuggestion(Option<..>) reply must survive the
        // wire. The Some(..) case carries the id+name; the None case (no eligible candidate) is an
        // honest empty result, NOT an error, and must round-trip as `null`.
        assert_eq!(
            serde_json::to_string(&Request::SuggestExitNode).unwrap(),
            r#"{"cmd":"suggest_exit_node"}"#
        );
        assert!(matches!(
            serde_json::from_str::<Request>(r#"{"cmd":"suggest_exit_node"}"#).unwrap(),
            Request::SuggestExitNode
        ));
        // Some(suggestion) round-trips with both fields.
        let sugg = ExitNodeSuggestionView {
            id: "nABC123".to_string(),
            name: "exit-fra-1".to_string(),
        };
        let resp = Response::ExitNodeSuggestion {
            suggestion: Some(sugg.clone()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::ExitNodeSuggestion {
                suggestion: Some(s),
            } => assert_eq!(s, sugg),
            other => panic!("expected ExitNodeSuggestion(Some), got {other:?}"),
        }
        // None (no candidate) round-trips as a distinct, non-error empty result.
        let none = Response::ExitNodeSuggestion { suggestion: None };
        let none_json = serde_json::to_string(&none).unwrap();
        match serde_json::from_str::<Response>(&none_json).unwrap() {
            Response::ExitNodeSuggestion { suggestion: None } => {}
            other => panic!("expected ExitNodeSuggestion(None), got {other:?}"),
        }
        // Back-compat: a reply from an older daemon carrying `withheld_by_policy` still parses
        // cleanly as an empty suggestion.
        match serde_json::from_str::<Response>(
            r#"{"kind":"exit_node_suggestion","withheld_by_policy":true}"#,
        )
        .unwrap()
        {
            Response::ExitNodeSuggestion { suggestion: None } => {}
            other => panic!("expected a legacy empty ExitNodeSuggestion, got {other:?}"),
        }
    }

    #[test]
    fn response_error_is_tagged() {
        let resp = Response::Error {
            message: "boom".to_string(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert_eq!(json, r#"{"kind":"error","message":"boom"}"#);
    }

    #[test]
    fn status_report_round_trips() {
        let report = Response::Status(StatusReport {
            state: "Running".to_string(),
            want_running: true,
            self_ipv4: Some("100.70.22.12".to_string()),
            self_name: Some("node-a".to_string()),
            auth_url: None,
            error: None,
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![PeerReport {
                name: "peer-b".to_string(),
                ipv4: "100.64.0.2".to_string(),
                is_exit_node: true,
                ..Default::default()
            }],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        });
        let json = serde_json::to_string(&report).unwrap();
        let back: Response = serde_json::from_str(&json).unwrap();
        match back {
            Response::Status(s) => {
                assert_eq!(s.state, "Running");
                assert_eq!(s.peers.len(), 1);
                assert!(s.peers[0].is_exit_node);
                assert!(s.auth_url.is_none());
            }
            other => panic!("expected Status, got {other:?}"),
        }
        // `auth_url` is `skip_serializing_if = None`, so a no-login status carries no `auth_url` key.
        assert!(
            !json.contains("auth_url"),
            "auth_url must be omitted when None"
        );
        // `error` is likewise `skip_serializing_if = None`: a non-failing status carries no `error` key.
        assert!(
            !json.contains("\"error\""),
            "error must be omitted when None"
        );
    }

    #[test]
    fn status_report_auth_url_round_trips() {
        // Interactive login: when the daemon surfaces a NeedsLogin auth URL it must serialize and
        // survive the round-trip so the CLI can print it.
        let report = StatusReport {
            state: "NeedsLogin".to_string(),
            want_running: true,
            self_ipv4: None,
            self_name: None,
            auth_url: Some("https://login.example.com/a/abc123".to_string()),
            error: None,
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("auth_url"));
        // Interactive login is transient, not a terminal failure: the URL is present, `error` absent.
        assert!(
            !json.contains("\"error\""),
            "error must be absent when only auth_url is set"
        );
        let back: StatusReport = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.auth_url.as_deref(),
            Some("https://login.example.com/a/abc123")
        );
        assert_eq!(back.state, "NeedsLogin");
        assert!(back.error.is_none());
    }

    #[test]
    fn status_report_error_round_trips() {
        // Terminal failure: a bad/expired/unknown auth key makes the engine report
        // `DeviceState::Failed`, which surfaces as `state == "NeedsLogin"` with a populated `error`
        // and no `auth_url`. The reason string must serialize and survive the round-trip so the CLI
        // can print it and bail instead of dwelling the auth-URL poll window.
        let report = StatusReport {
            state: "NeedsLogin".to_string(),
            want_running: true,
            self_ipv4: None,
            self_name: None,
            auth_url: None,
            error: Some("authentication rejected by control: invalid key".to_string()),
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"error\""));
        assert!(json.contains("authentication rejected by control: invalid key"));
        let back: StatusReport = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.error.as_deref(),
            Some("authentication rejected by control: invalid key")
        );
        assert_eq!(back.state, "NeedsLogin");
        assert!(back.auth_url.is_none());
    }

    #[test]
    fn status_report_error_omitted_when_none() {
        // `error` is `skip_serializing_if = None`: a status that is not a terminal failure must not
        // carry an `error` key on the wire.
        let report = StatusReport {
            state: "Running".to_string(),
            want_running: true,
            self_ipv4: Some("100.70.22.12".to_string()),
            self_name: Some("node-a".to_string()),
            auth_url: None,
            error: None,
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(
            !json.contains("\"error\""),
            "error must be omitted when None"
        );
    }

    #[test]
    fn status_report_error_and_auth_url_are_independent() {
        // The wire format keeps the transient (interactive login pending) and terminal (registration
        // hard-failed) cases distinct: each report carries exactly one of the two fields, never both.

        // Interactive login pending: `auth_url` present, `error` absent.
        let pending = StatusReport {
            state: "NeedsLogin".to_string(),
            want_running: true,
            self_ipv4: None,
            self_name: None,
            auth_url: Some("https://login.example.com/a/abc123".to_string()),
            error: None,
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        };
        let pending_json = serde_json::to_string(&pending).unwrap();
        assert!(pending_json.contains("auth_url"));
        assert!(!pending_json.contains("\"error\""));
        let pending_back: StatusReport = serde_json::from_str(&pending_json).unwrap();
        assert_eq!(
            pending_back.auth_url.as_deref(),
            Some("https://login.example.com/a/abc123")
        );
        assert!(pending_back.error.is_none());

        // Terminal failure: `error` present, `auth_url` absent.
        let failed = StatusReport {
            state: "NeedsLogin".to_string(),
            want_running: true,
            self_ipv4: None,
            self_name: None,
            auth_url: None,
            error: Some("authentication rejected by control: invalid key".to_string()),
            login: None,
            prefs: Default::default(),
            self_ipv6: None,
            self_exit_node_approved: None,
            active_exit_node: None,
            active_exit_node_id: None,
            active_exit_node_online: None,
            active_exit_node_ips: Vec::new(),
            magic_dns_suffix: None,
            peers: vec![],
            version: None,
            have_node_key: false,
            health: Vec::new(),
        };
        let failed_json = serde_json::to_string(&failed).unwrap();
        assert!(failed_json.contains("\"error\""));
        assert!(!failed_json.contains("auth_url"));
        let failed_back: StatusReport = serde_json::from_str(&failed_json).unwrap();
        assert_eq!(
            failed_back.error.as_deref(),
            Some("authentication rejected by control: invalid key")
        );
        assert!(failed_back.auth_url.is_none());
    }

    #[test]
    fn request_up_all_none_round_trips() {
        // The CLI sends `up` with every override absent (use the daemon's persisted prefs /
        // engine defaults). The all-`None` shape must survive the JSON wire intact.
        let req = Request::Up {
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: Request = serde_json::from_str(&json).unwrap();
        match back {
            Request::Up {
                authkey,
                control_url,
                hostname,
                tun,
                tun_name,
                tun_mtu,
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags: _,
                accept_routes,
                accept_dns,
                shields_up,
                ssh,
                operator: _,
                exit_node_allow_lan_access: _,
                linux_netfilter: _,
                advertise_connector: _,
                report_posture: _,
                reset,
                force_reauth: _,
                ephemeral: _,
                client_id,
                client_secret,
                id_token,
                audience,
                auth_exchange_attempts,
                expected_profile: _,
            } => {
                assert!(!reset);
                assert!(authkey.is_none());
                assert!(control_url.is_none());
                assert!(hostname.is_none());
                assert!(tun.is_none());
                assert!(tun_name.is_none());
                assert!(tun_mtu.is_none());
                assert!(exit_node.is_none());
                assert!(advertise_exit_node.is_none());
                assert!(advertise_routes.is_none());
                assert!(accept_routes.is_none());
                assert!(accept_dns.is_none());
                assert!(shields_up.is_none());
                assert!(ssh.is_none());
                assert!(client_id.is_none() && client_secret.is_none());
                assert!(id_token.is_none() && audience.is_none());
                assert!(auth_exchange_attempts.is_none());
            }
            other => panic!("expected Up, got {other:?}"),
        }
    }

    #[test]
    fn request_up_exit_and_advertise_round_trip_and_back_compat() {
        // A client that omits the new fields (old wire) must still deserialize — `#[serde(default)]`
        // fills them as `None` (= "leave pref unchanged"). Pin that back-compat plus the populated
        // round-trip for the three routing fields.
        let old_wire = r#"{"cmd":"up","authkey":null,"hostname":"h"}"#;
        match serde_json::from_str::<Request>(old_wire).expect("old wire still parses") {
            Request::Up {
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags: _,
                accept_routes,
                hostname,
                ..
            } => {
                assert_eq!(hostname.as_deref(), Some("h"));
                assert!(exit_node.is_none(), "omitted exit_node defaults to None");
                assert!(advertise_exit_node.is_none());
                assert!(advertise_routes.is_none());
                assert!(
                    accept_routes.is_none(),
                    "omitted accept_routes defaults to None (leave pref unchanged)"
                );
            }
            other => panic!("expected Up, got {other:?}"),
        }

        // Clearing an exit node (`Some(None)`) must be distinct on the wire from "unchanged" (`None`).
        let clear = Request::Up {
            authkey: None,
            control_url: None,
            hostname: None,
            tun: None,
            tun_name: None,
            tun_mtu: None,
            exit_node: Some(None),
            advertise_exit_node: Some(false),
            advertise_routes: Some(vec![]),
            advertise_tags: None,
            accept_routes: None,
            accept_dns: None,
            shields_up: None,
            ssh: None,
            operator: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let json = serde_json::to_string(&clear).unwrap();
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Up {
                exit_node,
                advertise_exit_node,
                advertise_routes,
                ..
            } => {
                assert_eq!(
                    exit_node,
                    Some(None),
                    "Some(None) = clear, distinct from unchanged"
                );
                assert_eq!(advertise_exit_node, Some(false));
                assert_eq!(advertise_routes, Some(vec![]));
            }
            other => panic!("expected Up, got {other:?}"),
        }
    }

    #[test]
    fn request_up_force_reauth_round_trips_and_back_compat() {
        // (1) BACK-COMPAT: an old client that omits `force_reauth` must still parse, defaulting it to
        // false (`#[serde(default)]`). A force-reauth must NEVER be silently inferred from an old wire.
        let old_wire = r#"{"cmd":"up","authkey":null,"hostname":"h"}"#;
        let parsed = serde_json::from_str::<Request>(old_wire).expect("old wire parses");
        match parsed {
            Request::Up { force_reauth, .. } => assert!(
                !force_reauth,
                "omitted force_reauth must default to false (never infer a reauth)"
            ),
            other => panic!("expected Up, got {other:?}"),
        }

        // (2) ROUND-TRIP: force_reauth:true survives serialize→deserialize.
        let req = Request::Up {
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: true,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        match serde_json::from_str::<Request>(&json).unwrap() {
            Request::Up { force_reauth, .. } => {
                assert!(force_reauth, "force_reauth:true must round-trip")
            }
            other => panic!("expected Up, got {other:?}"),
        }
    }

    #[test]
    fn go_parity_pref_flags_round_trip_on_the_wire() {
        // The Go `up`/`set` pref flags added alongside their engine `Config` fields. Two contracts:
        // (a) each decodes to its OWN field (a mis-keyed rename would land on the wrong pref), and
        // (b) an ABSENT key stays "unchanged" (`None`) — never a silent default-off.

        // `up` carries the four Go registers on BOTH commands.
        match serde_json::from_str::<Request>(
            r#"{"cmd":"up","operator":"alice","exit_node_allow_lan_access":true,
                "linux_netfilter":{"snat_subnet_routes":false,"netfilter_mode":"nodivert"},
                "advertise_connector":true,"report_posture":false}"#,
        )
        .expect("up with the shared pref flags must parse")
        {
            Request::Up {
                operator,
                exit_node_allow_lan_access,
                linux_netfilter,
                advertise_connector,
                report_posture,
                ..
            } => {
                assert_eq!(operator, Some(Some("alice".to_string())));
                assert_eq!(exit_node_allow_lan_access, Some(true));
                assert_eq!(
                    linux_netfilter,
                    crate::prefs::LinuxNetfilterEdit {
                        snat_subnet_routes: Some(false),
                        stateful_filtering: None,
                        netfilter_mode: Some(tailscale::NetfilterMode::NoDivert),
                    }
                );
                assert_eq!(advertise_connector, Some(true));
                assert_eq!(report_posture, Some(false));
            }
            other => panic!("expected Up, got {other:?}"),
        }
        match serde_json::from_str::<Request>(r#"{"cmd":"up"}"#).expect("bare up parses") {
            Request::Up {
                operator,
                exit_node_allow_lan_access,
                linux_netfilter,
                advertise_connector,
                report_posture,
                ..
            } => {
                assert_eq!(operator, None, "absent → unchanged");
                assert_eq!(exit_node_allow_lan_access, None, "absent → unchanged");
                assert!(linux_netfilter.is_empty(), "absent → unchanged");
                assert_eq!(advertise_connector, None, "absent → unchanged");
                assert_eq!(report_posture, None, "absent → unchanged");
            }
            other => panic!("expected Up, got {other:?}"),
        }

        // `set` carries all eight (Go registers `nickname`/`webclient`/`auto_update`/`update_check`
        // on `set` only).
        match serde_json::from_str::<Request>(
            r#"{"cmd":"set","advertise_connector":true,"auto_update":false,"update_check":false,
                "operator":"alice","nickname":"laptop","report_posture":true,"webclient":true,
                "exit_node_allow_lan_access":true}"#,
        )
        .expect("set with every pref flag must parse")
        {
            Request::Set {
                advertise_connector,
                auto_update,
                update_check,
                operator,
                nickname,
                report_posture,
                webclient,
                exit_node_allow_lan_access,
                ..
            } => {
                assert_eq!(advertise_connector, Some(true));
                assert_eq!(
                    auto_update,
                    Some(false),
                    "an explicit decline must stay distinct from never-stated"
                );
                assert_eq!(update_check, Some(false));
                assert_eq!(operator, Some(Some("alice".to_string())));
                assert_eq!(nickname, Some(Some("laptop".to_string())));
                assert_eq!(report_posture, Some(true));
                assert_eq!(webclient, Some(true));
                assert_eq!(exit_node_allow_lan_access, Some(true));
            }
            other => panic!("expected Set, got {other:?}"),
        }

        // `operator`/`nickname` are `double_option` for the same reason `exit_node` is (see the test
        // below): a present `null` is CLEAR, an absent key is UNCHANGED. Without it the clear form
        // (`--operator=`) would silently deserialize as a no-op.
        match serde_json::from_str::<Request>(r#"{"cmd":"set","operator":null,"nickname":null}"#)
            .expect("present nulls must parse")
        {
            Request::Set {
                operator, nickname, ..
            } => {
                assert_eq!(operator, Some(None), "present null → CLEAR");
                assert_eq!(nickname, Some(None), "present null → CLEAR");
            }
            other => panic!("expected Set, got {other:?}"),
        }
        match serde_json::from_str::<Request>(r#"{"cmd":"set"}"#).expect("bare set parses") {
            Request::Set {
                operator, nickname, ..
            } => {
                assert_eq!(operator, None, "absent → UNCHANGED, not clear");
                assert_eq!(nickname, None, "absent → UNCHANGED, not clear");
            }
            other => panic!("expected Set, got {other:?}"),
        }

        // BACK-COMPAT: an "unchanged" value stays OFF the wire, so a request from a newer CLI that
        // names none of these is byte-identical to what an older one sent.
        let bare = serde_json::to_value(Request::Set {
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: None,
        })
        .unwrap();
        for key in ["operator", "nickname"] {
            assert!(
                bare.get(key).is_none(),
                "an unchanged {key} must be omitted from the wire entirely"
            );
        }
    }

    #[test]
    fn exit_node_double_option_wire_distinguishes_clear_from_unchanged() {
        // The load-bearing `double_option` contract, pinned at the RAW WIRE layer (the existing
        // round-trip test only ever constructs `Some(None)` in Rust, which a plain
        // `#[serde(default)] Option<Option<String>>` would also round-trip — so it does NOT actually
        // exercise the absent-vs-`null` deserialize split that `double_option` exists for). The bug
        // that was found+fixed is precisely that a present JSON `null` (the "clear my exit node"
        // command) silently collapses to `None` ("leave unchanged") without `double_option`, making
        // the clear a no-op. This test fails if `double_option` is removed.

        // (1) DESERIALIZE: a present `null` must decode to `Some(None)` = CLEAR — distinct from an
        //     absent key, which decodes to `None` = UNCHANGED. This is the half a plain
        //     `#[serde(default)]` gets wrong (it would yield `None` for both).
        let cleared = match serde_json::from_str::<Request>(r#"{"cmd":"up","exit_node":null}"#)
            .expect("a present exit_node:null must parse")
        {
            Request::Up { exit_node, .. } => exit_node,
            other => panic!("expected Up, got {other:?}"),
        };
        assert_eq!(
            cleared,
            Some(None),
            "a present JSON null must decode to Some(None) = CLEAR (double_option), not None"
        );
        let unchanged = match serde_json::from_str::<Request>(r#"{"cmd":"up"}"#)
            .expect("an absent exit_node must parse")
        {
            Request::Up { exit_node, .. } => exit_node,
            other => panic!("expected Up, got {other:?}"),
        };
        assert_eq!(
            unchanged, None,
            "an absent exit_node key must decode to None = UNCHANGED"
        );
        assert_ne!(
            cleared, unchanged,
            "clear (Some(None)) and unchanged (None) must be distinct after decoding the wire"
        );

        // (2) SERIALIZE: the two intents must also be byte-distinct on the wire — CLEAR emits a
        //     present `exit_node:null`, while UNCHANGED omits the key entirely (skip_serializing_if).
        //     A consumer that re-parses either form must recover the original intent (round-trip).
        let clear_json = serde_json::to_string(&Request::Up {
            authkey: None,
            control_url: None,
            hostname: None,
            tun: None,
            tun_name: None,
            tun_mtu: None,
            exit_node: Some(None),
            advertise_exit_node: None,
            advertise_routes: None,
            advertise_tags: None,
            accept_routes: None,
            accept_dns: None,
            shields_up: None,
            ssh: None,
            operator: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        })
        .unwrap();
        let unchanged_json = serde_json::to_string(&Request::Up {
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            advertise_connector: None,
            report_posture: None,
            reset: false,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        })
        .unwrap();
        assert!(
            clear_json.contains("\"exit_node\":null"),
            "CLEAR must serialize a present exit_node:null, got {clear_json}"
        );
        // Match the `exit_node` KEY specifically — `advertise_exit_node` also contains the substring
        // `exit_node`, so a naive `contains("exit_node")` would false-positive on it. Re-parse to a
        // generic Value and check the map keys instead of substring-matching the raw JSON.
        let unchanged_val: serde_json::Value = serde_json::from_str(&unchanged_json).unwrap();
        assert!(
            unchanged_val.get("exit_node").is_none(),
            "UNCHANGED must omit the exit_node key entirely (skip_serializing_if), got {unchanged_json}"
        );
        // CLEAR, by contrast, carries an explicit `exit_node: null` key.
        let clear_val: serde_json::Value = serde_json::from_str(&clear_json).unwrap();
        assert_eq!(
            clear_val.get("exit_node"),
            Some(&serde_json::Value::Null),
            "CLEAR must carry an explicit exit_node:null key, got {clear_json}"
        );
        assert_ne!(
            clear_json, unchanged_json,
            "clear and unchanged must be byte-distinct on the wire"
        );
    }

    #[test]
    fn request_set_exit_node_double_option_distinguishes_clear_from_unchanged() {
        // `Request::Set` carries the SAME load-bearing `double_option` on `exit_node` as `Up`, but
        // (unlike `Up`) had no wire test — so a refactor dropping the serde attr would make
        // `tnet set --clear-exit-node` a silent no-op with nothing to catch it. This mirrors `Up`'s
        // `exit_node_double_option_wire_distinguishes_clear_from_unchanged` for the `set` path.

        // (1) DESERIALIZE: a present `null` must decode to `Some(None)` = CLEAR — distinct from an
        //     absent key, which decodes to `None` = UNCHANGED. A plain `#[serde(default)]` would
        //     collapse both to `None`, silently dropping the clear.
        let cleared = match serde_json::from_str::<Request>(r#"{"cmd":"set","exit_node":null}"#)
            .expect("a present exit_node:null must parse")
        {
            Request::Set { exit_node, .. } => exit_node,
            other => panic!("expected Set, got {other:?}"),
        };
        assert_eq!(
            cleared,
            Some(None),
            "a present JSON null must decode to Some(None) = CLEAR (double_option), not None"
        );
        let unchanged = match serde_json::from_str::<Request>(r#"{"cmd":"set"}"#)
            .expect("an absent exit_node must parse")
        {
            Request::Set { exit_node, .. } => exit_node,
            other => panic!("expected Set, got {other:?}"),
        };
        assert_eq!(
            unchanged, None,
            "an absent exit_node key must decode to None = UNCHANGED"
        );
        assert_ne!(
            cleared, unchanged,
            "clear (Some(None)) and unchanged (None) must be distinct after decoding the wire"
        );

        // A present value must decode to `Some(Some(sel))` = SET.
        let set = match serde_json::from_str::<Request>(r#"{"cmd":"set","exit_node":"100.64.0.9"}"#)
            .expect("a present exit_node value must parse")
        {
            Request::Set { exit_node, .. } => exit_node,
            other => panic!("expected Set, got {other:?}"),
        };
        assert_eq!(
            set,
            Some(Some("100.64.0.9".to_string())),
            "a present exit_node value must decode to Some(Some(sel)) = SET"
        );

        // (2) SERIALIZE: the two intents must be byte-distinct on the wire — CLEAR emits a present
        //     `exit_node:null`, while UNCHANGED omits the key entirely (skip_serializing_if). A
        //     consumer that re-parses either form must recover the original intent.
        let clear_json = serde_json::to_string(&Request::Set {
            hostname: None,
            accept_routes: None,
            accept_dns: None,
            shields_up: None,
            exit_node: Some(None),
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: None,
        })
        .unwrap();
        let unchanged_json = serde_json::to_string(&Request::Set {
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
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: None,
        })
        .unwrap();
        // Match the `exit_node` KEY specifically — `advertise_exit_node` also contains the substring
        // `exit_node`, so re-parse to a generic Value and check the map keys instead of substring-
        // matching the raw JSON.
        let clear_val: serde_json::Value = serde_json::from_str(&clear_json).unwrap();
        assert_eq!(
            clear_val.get("exit_node"),
            Some(&serde_json::Value::Null),
            "CLEAR must carry an explicit exit_node:null key, got {clear_json}"
        );
        let unchanged_val: serde_json::Value = serde_json::from_str(&unchanged_json).unwrap();
        assert!(
            unchanged_val.get("exit_node").is_none(),
            "UNCHANGED must omit the exit_node key entirely (skip_serializing_if), got {unchanged_json}"
        );
        assert_ne!(
            clear_json, unchanged_json,
            "clear and unchanged must be byte-distinct on the wire"
        );
    }

    #[test]
    fn secret_string_debug_is_redacted() {
        // Auth keys flow through the daemon as `secrecy::SecretString` precisely so they never
        // land in a `Debug` rendering or log line. Pin that redaction property here.
        // NB: the sentinel deliberately avoids a real provider prefix (e.g. `tskey-auth-`) so
        // secret scanners don't flag this redaction test as a leaked credential (it isn't one).
        let sentinel = "SENSITIVE-VALUE-SHOULD-NOT-APPEAR";
        let s = secrecy::SecretString::from(sentinel.to_string());
        assert!(!format!("{s:?}").contains(sentinel));
    }

    #[test]
    fn request_file_list_wire_compat_and_wait_sec() {
        // Bare `FileList { wait_sec: None }` must serialize byte-identically to the old unit
        // variant so older clients/daemons stay wire-compatible.
        let bare = serde_json::to_string(&Request::FileList { wait_sec: None }).unwrap();
        assert_eq!(bare, r#"{"cmd":"file_list"}"#);

        // And the bare JSON deserializes with `wait_sec: None`.
        let decoded: Request = serde_json::from_str(r#"{"cmd":"file_list"}"#).unwrap();
        assert!(matches!(decoded, Request::FileList { wait_sec: None }));

        // Positive `wait_sec` round-trips cleanly (Go `GET /localapi/v0/files/?waitsec=3600`).
        let waiting = serde_json::to_string(&Request::FileList {
            wait_sec: Some(3600),
        })
        .unwrap();
        assert_eq!(waiting, r#"{"cmd":"file_list","wait_sec":3600}"#);
        let decoded: Request = serde_json::from_str(&waiting).unwrap();
        assert!(matches!(
            decoded,
            Request::FileList {
                wait_sec: Some(3600)
            }
        ));

        // Explicit `wait_sec: 0` deserializes as `Some(0)` (non-blocking, matching Go `s != "0"`).
        let zero: Request = serde_json::from_str(r#"{"cmd":"file_list","wait_sec":0}"#).unwrap();
        assert!(matches!(zero, Request::FileList { wait_sec: Some(0) }));

        // Negative `wait_sec` is rejected at deserialization.
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"file_list","wait_sec":-1}"#).is_err());
    }

    #[test]
    fn status_peers_wire_format_is_backwards_compatible() {
        // Default (`peers: true`) serializes as `{"cmd":"status"}` (identical to the legacy unit
        // variant) and decodes back to `peers: true`.
        let full = serde_json::to_string(&Request::status()).unwrap();
        assert_eq!(full, r#"{"cmd":"status"}"#);
        let parsed: Request = serde_json::from_str(&full).unwrap();
        assert!(matches!(parsed, Request::Status { peers: true }));

        // Explicit `peers: false` round-trips cleanly.
        let no_peers = serde_json::to_string(&Request::Status { peers: false }).unwrap();
        assert_eq!(no_peers, r#"{"cmd":"status","peers":false}"#);
        let parsed: Request = serde_json::from_str(&no_peers).unwrap();
        assert!(matches!(parsed, Request::Status { peers: false }));
    }

    #[test]
    fn set_dns_cert_domains_optional_features_and_full_check_prefs_round_trip() {
        let req = Request::SetDns {
            name: "_acme-challenge.node.example.ts.net".into(),
            value: "digest-value".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""cmd":"set_dns""#));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            Request::SetDns { name, value }
                if name == "_acme-challenge.node.example.ts.net" && value == "digest-value"
        ));

        let cd_json = serde_json::to_string(&Request::CertDomains).unwrap();
        assert_eq!(cd_json, r#"{"cmd":"cert_domains"}"#);
        assert!(matches!(
            serde_json::from_str::<Request>(&cd_json).unwrap(),
            Request::CertDomains
        ));

        let cd_resp = Response::CertDomains {
            domains: vec!["a.ts.net".into(), "b.ts.net".into()],
        };
        let cd_resp_json = serde_json::to_string(&cd_resp).unwrap();
        assert!(matches!(
            serde_json::from_str::<Response>(&cd_resp_json).unwrap(),
            Response::CertDomains { domains } if domains == vec!["a.ts.net", "b.ts.net"]
        ));

        let opt_json = serde_json::to_string(&Request::DebugOptionalFeatures).unwrap();
        assert_eq!(opt_json, r#"{"cmd":"debug_optional_features"}"#);
        assert!(matches!(
            serde_json::from_str::<Request>(&opt_json).unwrap(),
            Request::DebugOptionalFeatures
        ));

        let empty_disabled = OptionalFeaturesReport {
            features: BTreeMap::from([("ssh".into(), true)]),
            disabled: Vec::new(),
        };
        let empty_disabled_json =
            serde_json::to_string(&Response::OptionalFeatures(empty_disabled.clone())).unwrap();
        assert!(!empty_disabled_json.contains("disabled"));
        assert!(matches!(
            serde_json::from_str::<Response>(&empty_disabled_json).unwrap(),
            Response::OptionalFeatures(r) if r == empty_disabled
        ));

        let prefs = crate::prefs::Prefs {
            hostname: Some("badhostname.tailscale.".into()),
            ..Default::default()
        };
        let cp = Request::CheckPrefs {
            exit_node: None,
            advertise_exit_node: None,
            advertise_routes: None,
            ssh: None,
            auto_update: None,
            prefs: Some(Box::new(prefs)),
        };
        let cp_json = serde_json::to_string(&cp).unwrap();
        let cp_back: Request = serde_json::from_str(&cp_json).unwrap();
        assert!(matches!(
            cp_back,
            Request::CheckPrefs { prefs: Some(p), .. }
                if p.hostname.as_deref() == Some("badhostname.tailscale.")
        ));
    }

    #[test]
    fn ping_request_type_and_size_wire_round_trip() {
        // Legacy shape without `type` or `size` decodes with defaults and omits them on write.
        let legacy: Request = serde_json::from_str(r#"{"cmd":"ping","ip":"100.64.0.1"}"#).unwrap();
        assert!(matches!(
            legacy,
            Request::Ping {
                ref ip,
                timeout_ms: None,
                ping_type: None,
                size: 0,
            } if ip == "100.64.0.1"
        ));
        let serialized = serde_json::to_string(&legacy).unwrap();
        assert!(!serialized.contains(r#""type""#));
        assert!(!serialized.contains(r#""size""#));

        // Explicit `type` and `size` round-trip under Go's `"type"`/`"size"` keys.
        let typed = Request::Ping {
            ip: "100.64.0.2".into(),
            timeout_ms: Some(1000),
            ping_type: Some("disco".into()),
            size: 128,
        };
        let json = serde_json::to_string(&typed).unwrap();
        assert!(json.contains(r#""type":"disco""#));
        assert!(json.contains(r#""size":128"#));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            Request::Ping {
                ref ip,
                timeout_ms: Some(1000),
                ping_type: Some(ref ty),
                size: 128,
            } if ip == "100.64.0.2" && ty == "disco"
        ));
    }

    /// A reply of an earlier daemon has only the first fields, and a timeout is no `ping` reply, so
    /// an earlier CLI cannot read it as an answer after zero milliseconds.
    #[test]
    fn ping_replies_keep_their_wire_shape() {
        let old = r#"{"kind":"ping","rtt_ms":12.5,"ip":"100.64.0.2","endpoint":"192.0.2.9:41641"}"#;
        let Response::Ping(report) = serde_json::from_str(old).unwrap() else {
            panic!("not a ping reply");
        };
        assert_eq!(report.endpoint.as_deref(), Some("192.0.2.9:41641"));
        assert_eq!(serde_json::to_string(&Response::Ping(report)).unwrap(), old);

        let missed = Response::PingUnanswered(PingUnanswered {
            ip: "100.64.0.2".into(),
            reason: PingUnansweredReason::TimedOut,
            message: "ping timed out".into(),
        });
        assert_eq!(
            serde_json::to_string(&missed).unwrap(),
            r#"{"kind":"ping_unanswered","ip":"100.64.0.2","reason":"timed_out","message":"ping timed out"}"#
        );
    }

    #[test]
    fn serve_config_response_wire_carries_etag_and_accepts_legacy_shape() {
        let mut config = ServeConfig::default();
        config.tcp.insert(
            "443".into(),
            TcpPortHandler {
                tcp_forward: "127.0.0.1:8080".into(),
                ..Default::default()
            },
        );
        let resp = Response::ServeConfig {
            config: config.clone(),
            etag: "deadbeef".into(),
        };
        let wire: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(wire["kind"], "serve_config");
        assert_eq!(wire["TCP"]["443"]["TCPForward"], "127.0.0.1:8080");
        assert_eq!(wire["etag"], "deadbeef");

        let back: Response = serde_json::from_value(wire).unwrap();
        assert!(matches!(
            back,
            Response::ServeConfig { config: c, etag } if c == config && etag == "deadbeef"
        ));

        // An older daemon reply without `etag` still deserializes cleanly with an empty tag.
        let legacy = r#"{"kind":"serve_config","TCP":{"443":{"TCPForward":"127.0.0.1:8080"}}}"#;
        let back: Response = serde_json::from_str(legacy).unwrap();
        assert!(matches!(
            back,
            Response::ServeConfig { config: c, etag } if c == config && etag.is_empty()
        ));
    }
}
