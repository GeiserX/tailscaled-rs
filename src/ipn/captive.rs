//! Captive-portal detection — is this node sitting behind an airport/hotel Wi-Fi login page?
//!
//! A port of Go `net/captivedetection/captivedetection.go` + `net/captivedetection/endpoints.go`
//! (the prober) and the health half of `feature/captiveportal/captiveportal.go` (the trigger + the
//! `captive-portal-detected` warnable), from upstream `tailscale` **v1.106.0**.
//!
//! ## Why the daemon wants this
//!
//! Behind a captive portal every outbound request is intercepted and answered by the portal, so the
//! control client's registration/map-poll attempts fail in a way that looks like a broken network.
//! Go detects the portal so it can (a) stop reading those failures as "control is down" and (b) tell
//! the operator the truth — *this network wants you to log in in a browser* — instead of an opaque
//! connect error. That is the whole point: the detection does not fix connectivity, it **explains**
//! it, so the node stops hammering control and the human knows what to do.
//!
//! ## How the probe works (Go's algorithm, unchanged)
//!
//! Each [`Endpoint`] is a plain-HTTP (port 80) URL that is *known* to answer `204 No Content` with
//! an empty body. A portal cannot pass that through untouched: it answers `200` with its login page,
//! or `302`s to it. So a response that is **not** exactly what the endpoint promised is read as
//! "a portal is tampering with this connection".
//!
//! DERP endpoints additionally carry a challenge/response handshake: the request sends
//! `X-Tailscale-Challenge: ts_<host>` and a genuine DERP server echoes
//! `X-Tailscale-Response: response ts_<host>`. A portal that happens to answer `204` still cannot
//! produce that header, so the challenge closes the "portal mimics a 204" hole.
//!
//! ## Honest reduced scope vs Go (all deliberate, none silent)
//!
//! - **No baked-in DERP map.** Go falls back to its `dnsfallback` static DERP map when the netmap has
//!   not arrived yet. This daemon ships no list of relay addresses, which would go stale, so it then
//!   probes only the two Tailscale endpoints Go *always* appends.
//! - **No per-interface socket binding.** Go retries the whole probe once per candidate interface,
//!   binding the socket to that interface's index (`IP_BOUND_IF`/`SO_BINDTODEVICE`), because on macOS
//!   no default route exists until the user dismisses the system captive-portal sheet. We keep Go's
//!   *interface gate* — [`detection_interfaces`] applies the same up/loopback/name-prefix filter, and
//!   no candidate interface means no probe at all — but run a single pass over the host's default
//!   path rather than fabricating a per-interface bind the HTTP client cannot do.
//! - **No `captiveportal_detected` client metric.** Go bumps a `clientmetric` counter; this daemon
//!   has no client-metric registry of its own (`tnet metrics` proxies the engine's).
//! - **Three connectivity signals instead of a health tracker.** Go probes while *any* registered
//!   warnable with `ImpactsConnectivity` — other than the captive-portal warnable itself — is
//!   unhealthy. This fork has no health tracker, so [`ConnectivityWarnable`] enumerates that set
//!   directly: the members it can observe are `network-status`, `no-derp-home` and
//!   `ip-forwarding-off`, and the two it cannot are named with their reasons on that type. The
//!   *state* the trigger runs in is Go's unchanged: `Running`, and only `Running`.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use super::linkmon::{self, InterfaceAddr};

/// Per-request timeout for a captive-portal probe (Go `captivedetection.Timeout`). Deliberately
/// short: the portal intercepting the request is on the LAN, so a slow answer is itself evidence
/// that nothing is answering rather than that a portal is thinking.
pub(super) const TIMEOUT: Duration = Duration::from_secs(3);

/// How many endpoints one detection pass probes concurrently (Go `detectOnInterface`'s
/// `use := min(len(endpoints), 5)`). The list is preference-ordered, so this takes the best five.
const MAX_ENDPOINTS_PER_PASS: usize = 5;

/// Cap on the response body read when an endpoint declares `expected_content`
/// (Go `io.ReadAll(io.LimitReader(r.Body, 4096))`). A portal's login page can be arbitrarily large;
/// the check only ever looks for a short marker string, so 4 KiB is both Go's number and plenty.
const MAX_BODY_BYTES: u64 = 4096;

/// The `Code` of Go's `captivePortalWarnable` (`feature/captiveportal/captiveportal.go`) — the stable,
/// machine-readable identifier for this health warning.
pub(super) const WARNABLE_CODE: &str = "captive-portal-detected";

/// The human `Text` of Go's `captivePortalWarnable`, verbatim. This is the string that lands in Go's
/// `ipnstate.Status.Health` (its `health.Tracker.Strings()` emits each unhealthy warnable's `Text`),
/// so `tnet status`'s health block reads exactly like `tailscale status`'s.
pub(super) const WARNABLE_TEXT: &str =
    "This network requires you to log in using your web browser.";

/// How long connectivity must stay impacted before the first detection pass runs (Go
/// `captivePortalDetectionInterval`). A short blip on the way up must not fire a probe.
pub(super) const DETECTION_INTERVAL: Duration = Duration::from_secs(2);

/// How long "this node cannot reach any relay server" must persist before it counts as a
/// connectivity problem at all — Go `health.noDERPHomeWarnable`'s `TimeToVisible`
/// (`health/warnings.go`: *"Tailscale could not connect to any relay server"*, `ImpactsConnectivity:
/// true`, `TimeToVisible: 10 * time.Second`).
///
/// That warnable is one of the three this fork observes (see `ConnectivityWarnable`): with no health
/// tracker, "the engine measured no
/// reachable DERP region" is the observable that Go turns into `no-derp-home`, and Go only feeds it
/// to captive-portal detection once it has been unhealthy for this long. Honouring the same delay
/// keeps a node whose *first* DERP measurement simply has not landed yet — an empty report on a
/// freshly-`Running` node is indistinguishable from a dead one — from probing on every bring-up.
/// Go's [`DETECTION_INTERVAL`] is then spent on top, exactly as it is upstream, where the health
/// change arrives at the loop only after the warnable becomes visible.
pub(super) const NO_DERP_HOME_TIME_TO_VISIBLE: Duration = Duration::from_secs(10);

/// How long "the host has no interface that could reach the Internet" must persist before it counts
/// as a connectivity problem — Go `health.NetworkStatusWarnable`'s `TimeToVisible`
/// (`health/warnings.go`: *"Tailscale cannot connect because the network is down"*,
/// `ImpactsConnectivity: true`, `TimeToVisible: 5 * time.Second`).
pub(super) const NETWORK_STATUS_TIME_TO_VISIBLE: Duration = Duration::from_secs(5);

/// One of Go's `ImpactsConnectivity` warnables, as an observable this daemon actually has.
///
/// Upstream's captive-portal extension does not watch a single fact. It walks the whole health
/// tracker and probes while **any** registered warnable with `ImpactsConnectivity` — other than
/// `captivePortalWarnable` itself — is unhealthy (`feature/captiveportal/captiveportal.go`,
/// `Extension.onHealthChange`: `if w.ImpactsConnectivity && w.WarnableCode !=
/// captivePortalWarnable.Code`). This fork has no health tracker, so the set is enumerated here
/// instead: one variant per such warnable whose input the daemon can observe at this pin. Go's
/// "except the captive-portal warnable" exclusion is structural — `captive-portal-detected` is this
/// loop's *output*, so it is not a member and can never re-trigger the loop that raised it.
///
/// Go registers five `ImpactsConnectivity` warnables (`health/warnings.go`). Two are **not** here,
/// for a stated reason rather than by omission: `no-derp-connection` ("Relay server unavailable")
/// and `no-udp4-bind` ("NAT traversal setup failure") are magicsock/DERP-client facts. The engine at
/// this pin publishes no health signal for either — [`Device::netcheck`](tailscale::Device::netcheck)
/// reports measured region latencies, not whether the home relay's connection is actually
/// established, and nothing reports the UDP bind — so they are engine-side, and are not faked from
/// something else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ConnectivityWarnable {
    /// Go `health.NetworkStatusWarnable` ("network-status"): the host has no interface that could
    /// carry Internet traffic. Upstream's input is `health.Tracker.SetAnyInterfaceUp`, fed from the
    /// link monitor; here it is [`linkmon::any_interface_up`](super::linkmon::any_interface_up).
    NetworkStatus,
    /// Go `health.noDERPHomeWarnable` ("no-derp-home"): this node could not connect to any relay
    /// server. The engine's net report naming no reachable DERP region is the same fact, and it is
    /// the warnable a portal trips most directly, since the portal answers the relay connections
    /// itself.
    NoDerpHome,
    /// Go `health.ipForwardingWarnable` ("ip-forwarding-off"): a kernel-TUN node advertises routes
    /// but the host will not forward them. Upstream's input is the check
    /// `applyPrefsToHostinfoLocked` installs; here it is
    /// [`ipforward::ip_forwarding_broken`](crate::ipforward::ip_forwarding_broken).
    ///
    /// Unlike the other two this is a **steady** condition — a misconfigured subnet router stays
    /// unhealthy until someone changes a sysctl — so it is [`steady`](Self::is_steady): it probes
    /// once when it becomes the reported warnable, and is not rechecked while it merely persists.
    IpForwardingOff,
}

impl ConnectivityWarnable {
    /// The warnable's Go `Code` — the stable identifier `health/warnings.go` registers it under.
    /// Logged when the loop starts an episode, so the daemon log names *which* connectivity fact
    /// triggered a probe rather than only that something did.
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::NetworkStatus => "network-status",
            Self::NoDerpHome => "no-derp-home",
            Self::IpForwardingOff => "ip-forwarding-off",
        }
    }

    /// The warnable's Go `TimeToVisible`: how long its condition must persist before the health
    /// tracker shows it at all — and therefore before upstream's captive loop ever hears about it.
    pub(super) const fn time_to_visible(self) -> Duration {
        match self {
            Self::NetworkStatus => NETWORK_STATUS_TIME_TO_VISIBLE,
            Self::NoDerpHome => NO_DERP_HOME_TIME_TO_VISIBLE,
            // `ipForwardingWarnable` sets no `TimeToVisible`: visible as soon as it is unhealthy.
            Self::IpForwardingOff => Duration::ZERO,
        }
    }

    /// Whether this warnable is a steady condition that earns one probe per onset rather than a
    /// probe every [`RECHECK_INTERVAL`].
    ///
    /// Upstream probes on a health *change* (`Extension.onHealthChange`), and the tracker publishes a
    /// change only when a warnable's state actually moves. A warnable that stays unhealthy therefore
    /// costs Go one probe when it turns unhealthy, not one per minute. This fork polls, so without
    /// this distinction a subnet router with forwarding off would probe tailscale.com every 30s
    /// forever on a network that is fine.
    pub(super) const fn is_steady(self) -> bool {
        matches!(self, Self::IpForwardingOff)
    }

    /// How long connectivity must have been impacted by *this* warnable before the first probe of an
    /// episode: its [`time_to_visible`](Self::time_to_visible), then Go's
    /// [`DETECTION_INTERVAL`] on top. Upstream spends both — the health change only reaches the loop
    /// once the warnable becomes visible, and the loop then sits on its own timer — so a warnable
    /// that becomes visible sooner also probes sooner, which is why this is per-warnable and not one
    /// constant.
    pub(super) const fn settle_time(self) -> Duration {
        // `Duration + Duration` is not a const fn; add the parts instead.
        Duration::from_nanos(
            self.time_to_visible().as_nanos() as u64 + DETECTION_INTERVAL.as_nanos() as u64,
        )
    }
}

/// How long to wait before re-probing while connectivity *stays* impacted.
///
/// FORK BEHAVIOUR, not a Go constant. Go re-triggers detection from its health tracker: every health
/// state change while connectivity is impacted pushes onto `needsCaptiveDetection`, which re-arms the
/// 2s timer. This fork has no health-event bus (see `crate::localapi`'s note on the reduced `Notify`),
/// so the loop polls instead — and a bare 2s poll would mean an unreachable-control node probes
/// tailscale.com every two seconds forever. The first pass of an episode keeps Go's settle time
/// ([`ConnectivityWarnable::settle_time`]); subsequent passes back off to this,
/// which still notices a portal that appears while the node is already stuck.
pub(super) const RECHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The captive-portal loop's tick — how often it re-reads whether connectivity is impacted. Fine
/// enough to honour [`DETECTION_INTERVAL`] without a timer per state edge.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// When the next detection pass of an unhealthy episode is due — the schedule half of
/// [`captive_portal_loop`](super::captive_portal_loop), split out so it is a pure decision a test
/// can drive at any instant instead of a shape only a live loop can reach.
///
/// The wait is bound to **the warnable being waited out**, not to the episode. Go's warnables become
/// visible on their own clocks (`network-status` after 5s, `no-derp-home` after 10s;
/// health/warnings.go), so time that passed while one of them was unhealthy is not a wait the other
/// has served. A node whose relay went quiet at t=0 and whose host network then died at t=6 must
/// still owe `network-status` its own [`settle_time`](ConnectivityWarnable::settle_time) from t=6 —
/// where an episode-scoped clock would have it probing at t=7, one second after the condition it is
/// probing about began. Upstream cannot make that mistake: each warnable is timed from its own
/// onset, and a warnable that recovers before it becomes visible never reaches the loop at all. So
/// the wait here restarts whenever the warnable changes.
///
/// The recheck backoff is episode-scoped on purpose, and is not restarted the same way: once a pass
/// has run, what governs the next one is [`RECHECK_INTERVAL`] since that pass. Go is in the same
/// position — after its first probe it is on a timer, not on a fresh visibility wait — and a
/// warnable that changes under an already-probing episode is not new evidence worth a new probe.
#[derive(Debug, Default)]
pub(super) struct EpisodeTimer {
    /// The warnable currently being waited out and when it became the reported one. `None` between
    /// episodes.
    impacted: Option<(ConnectivityWarnable, tokio::time::Instant)>,
    /// When this episode last probed. `None` until its first pass — which is exactly what makes that
    /// pass owe the settle time rather than the recheck backoff.
    last_run: Option<tokio::time::Instant>,
}

impl EpisodeTimer {
    /// Connectivity is healthy: the episode is over. A later one waits out its settle time from
    /// scratch rather than probing instantly on the strength of this one's clock.
    pub(super) fn recovered(&mut self) {
        self.impacted = None;
        self.last_run = None;
    }

    /// Whether a detection pass is due at `now`, given the warnable that is unhealthy. Records the
    /// pass when it answers `true`, so a caller must probe exactly when it does.
    pub(super) fn probe_due(
        &mut self,
        warnable: ConnectivityWarnable,
        now: tokio::time::Instant,
    ) -> bool {
        let since = match self.impacted {
            Some((waiting_on, since)) if waiting_on == warnable => since,
            // A new episode, or a different warnable took over inside one. Either way the wait
            // starts now, because it is THIS warnable's onset that the settle time is measured from.
            previous => {
                tracing::debug!(
                    code = warnable.code(),
                    settle_secs = warnable.settle_time().as_secs(),
                    "captive: connectivity impacted; waiting out the settle time before probing"
                );
                // A steady warnable on either side of the change makes this a new episode. Its one
                // probe says nothing about a transient warnable that appears hours later, and a
                // transient clearing back to the steady one is a health change Go would probe on.
                if warnable.is_steady() || previous.is_some_and(|(w, _)| w.is_steady()) {
                    self.last_run = None;
                }
                self.impacted = Some((warnable, now));
                now
            }
        };
        let due = match self.last_run {
            // First pass of this episode: the settle time Go spends before its first probe — the
            // triggering warnable's `TimeToVisible` (the health tracker's), then the captive loop's
            // own `captivePortalDetectionInterval` on top.
            None => now.duration_since(since) >= warnable.settle_time(),
            // A steady warnable that has had its probe: nothing has changed, so no health change
            // would reach Go's loop either.
            Some(_) if warnable.is_steady() => false,
            // Still impacted after a pass: re-probe on the backoff, measured from the probe.
            Some(ran) => now.duration_since(ran) >= RECHECK_INTERVAL,
        };
        if due {
            self.last_run = Some(now);
        }
        due
    }
}

/// Where an [`Endpoint`] came from (Go `captivedetection.EndpointProvider`). The declaration order
/// **is** the preference order: [`available_endpoints`] sorts on it, so a DERP node in the node's own
/// preferred region is probed before a DERP node elsewhere, which is probed before the generic
/// Tailscale endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum EndpointProvider {
    /// A DERP node inside the region this node measured as its preferred (lowest-latency) home.
    DerpMapPreferred,
    /// A DERP node in any other region.
    DerpMapOther,
    /// The Tailscale coordination server / admin console (Go's always-appended pair).
    Tailscale,
}

impl fmt::Display for EndpointProvider {
    /// Go `EndpointProvider.String()`, same spellings — these appear in the probe's trace logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            EndpointProvider::DerpMapPreferred => "DERPMapPreferred",
            EndpointProvider::DerpMapOther => "DERPMapOther",
            EndpointProvider::Tailscale => "Tailscale",
        };
        f.write_str(s)
    }
}

/// One captive-portal probe target and the response it promises (Go `captivedetection.Endpoint`).
/// Anything the endpoint answers that deviates from this contract is read as portal interference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Endpoint {
    /// The URL to `GET`. Always plain `http://` on port 80: a portal cannot transparently intercept
    /// TLS without a certificate error, so the *plaintext* probe is the one that sees the portal.
    pub(super) url: url::Url,
    /// The status code a non-intercepted response must carry (204 for every endpoint we build).
    pub(super) status_code: u16,
    /// A marker string the body must contain, or empty to skip the body check entirely (Go's
    /// `ExpectedContent`). Empty for every endpoint we build — the `204` endpoints have no body.
    pub(super) expected_content: String,
    /// Whether this endpoint echoes `X-Tailscale-Challenge` back in `X-Tailscale-Response`. True only
    /// for DERP nodes; the Tailscale coordination/console endpoints do not implement it.
    pub(super) supports_tailscale_challenge: bool,
    /// The endpoint's source, which is also its priority — see [`EndpointProvider`].
    pub(super) provider: EndpointProvider,
}

impl Endpoint {
    /// The URL's authority as Go's `url.URL.Host` renders it: host, plus `:port` only when the URL
    /// carries an explicit non-default port. This is the value the challenge is built from, so it has
    /// to match Go character-for-character or the DERP server's echo will not compare equal.
    pub(super) fn host(&self) -> String {
        let host = self.url.host_str().unwrap_or_default();
        match self.url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        }
    }

    /// The `X-Tailscale-Challenge` value to send (Go: `chal := "ts_" + e.URL.Host`). The DERP server
    /// restricts which characters it will echo, which is why this is a host and not a nonce.
    pub(super) fn challenge(&self) -> String {
        format!("ts_{}", self.host())
    }

    /// The `X-Tailscale-Response` value a genuine DERP server answers with (Go:
    /// `expectedResponse := "response ts_" + e.URL.Host`).
    pub(super) fn expected_response(&self) -> String {
        format!("response ts_{}", self.host())
    }

    /// Go `Endpoint.responseLooksLikeCaptive`: does this response deviate from what the endpoint
    /// promised, i.e. is somebody in the middle? Pure — the caller does the I/O — so every arm below,
    /// including the failure arms, is unit-testable without a network.
    ///
    /// The checks, in Go's order:
    ///
    /// 1. **Status mismatch ⇒ captive.** The portal's login page (`200`) or redirect (`302`) instead
    ///    of the promised `204`.
    /// 2. **Missing/incorrect `X-Tailscale-Response` ⇒ captive**, for challenge-capable endpoints
    ///    only. This is what catches a portal that answers a bare `204` to look innocent.
    /// 3. **No `expected_content` ⇒ not captive.** The body is not even read in this case.
    /// 4. **Body missing the marker ⇒ captive.**
    ///
    /// `body` is `None` when the body could not be read. Go treats that as **not** captive
    /// (`io.ReadAll` error → `return false`): a truncated read is a local I/O failure, and detection
    /// fails *open* rather than raising a portal warning it cannot substantiate.
    pub(super) fn response_looks_like_captive(
        &self,
        status: u16,
        tailscale_response: Option<&str>,
        body: Option<&[u8]>,
    ) -> bool {
        if status != self.status_code {
            tracing::debug!(
                want = self.status_code,
                got = status,
                url = %self.url,
                "captive: unexpected status code in captive portal response"
            );
            return true;
        }

        if self.supports_tailscale_challenge {
            let expected = self.expected_response();
            if tailscale_response != Some(expected.as_str()) {
                // A correct status with a wrong (or absent) echo means somebody synthesized the
                // response: exactly the portal-mimics-204 case the challenge exists to catch.
                tracing::info!(
                    want = %expected,
                    got = tailscale_response.unwrap_or(""),
                    url = %self.url,
                    "captive: response did not carry the expected X-Tailscale-Response header"
                );
                return true;
            }
        }

        if self.expected_content.is_empty() {
            return false;
        }

        let Some(body) = body else {
            // Go's `io.ReadAll` error arm: log and report NOT captive.
            tracing::debug!(url = %self.url, "captive: reading check response body failed");
            return false;
        };
        if !contains_subslice(body, self.expected_content.as_bytes()) {
            tracing::debug!(
                want = %self.expected_content,
                url = %self.url,
                "captive: check response body did not contain the expected content"
            );
            return true;
        }

        false
    }
}

/// Go's `mem.Contains(mem.B(b), mem.S(e.ExpectedContent))` — a byte-level substring test (the body is
/// arbitrary bytes, not necessarily UTF-8, so this must not go through `str`). An empty needle is
/// never asked for here (the caller returns early), but would trivially match, as in Go.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// One DERP node as [`available_endpoints`] reads it — the two fields of Go's `tailcfg.DERPNode`
/// that endpoint construction touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DerpNode {
    /// The node's IPv4 literal. Go probes DERP nodes **by IP, not hostname**, deliberately: a captive
    /// portal usually hijacks DNS too, so a hostname probe would test the portal's resolver rather
    /// than the path. Empty ⇒ the node is skipped.
    pub(super) ipv4: String,
    /// Whether the node serves plain HTTP on port 80 (Go `DERPNode.CanPort80`). A node that does not
    /// cannot answer a `/generate_204` probe at all, so it is skipped.
    pub(super) can_port80: bool,
}

/// One DERP region as [`available_endpoints`] reads it — the fields of Go's `tailcfg.DERPRegion` that
/// gate whether its nodes may be probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DerpRegion {
    /// The region id, compared against the node's preferred region to assign
    /// [`EndpointProvider::DerpMapPreferred`].
    pub(super) region_id: u32,
    /// Control asked clients to stay away from this region entirely (Go `DERPRegion.Avoid`).
    pub(super) avoid: bool,
    /// The region is not to be measured or homed to (Go `DERPRegion.NoMeasureNoHome`) — e.g. a
    /// region that exists only as an explicit relay target.
    pub(super) no_measure_no_home: bool,
    /// The region's DERP nodes.
    pub(super) nodes: Vec<DerpNode>,
}

/// The regions of the DERP map that control sent, as [`available_endpoints`] reads them. A node whose
/// address is a name to look up, or that has none, gets an empty `ipv4`.
pub(super) fn regions_of(map: &tailscale::FoldedDerpMap) -> Vec<DerpRegion> {
    let nodes = |region: &tailscale::GoDerpRegion| {
        let node = |n: &tailscale::GoDerpNode| DerpNode {
            ipv4: match n.ipv4 {
                tailscale::DerpIpUsage::FixedAddr(ip) => ip.to_string(),
                _ => String::new(),
            },
            can_port80: n.can_port_80,
        };
        region.nodes.iter().map(node).collect()
    };
    map.go_regions
        .iter()
        .flat_map(|regions| regions.values())
        .map(|region| DerpRegion {
            region_id: region.region_id.0.get(),
            avoid: region.avoid,
            no_measure_no_home: region.no_measure_no_home,
            nodes: nodes(region),
        })
        .collect()
}

/// Go `captivedetection.availableEndpoints`: build the preference-ordered probe list.
///
/// DERP nodes come first (skipping `Avoid`/`NoMeasureNoHome` regions, and nodes with no IPv4 or no
/// port-80 support), with nodes in `preferred_region_id` ranked above the rest; then Go's two
/// always-appended Tailscale endpoints. A node IPv4 that does not parse into a URL is logged and
/// skipped rather than aborting the list — one malformed DERP entry from control must not disable
/// detection.
///
/// Go substitutes its baked-in `dnsfallback` DERP map when `regions` is empty; this fork has no such
/// static map (see the module docs), so an empty `regions` simply yields the two Tailscale endpoints.
pub(super) fn available_endpoints(
    regions: &[DerpRegion],
    preferred_region_id: Option<u32>,
) -> Vec<Endpoint> {
    let mut endpoints: Vec<Endpoint> = Vec::new();

    for region in regions {
        if region.avoid || region.no_measure_no_home {
            continue;
        }
        for node in &region.nodes {
            if node.ipv4.is_empty() || !node.can_port80 {
                continue;
            }
            let raw = format!("http://{}/generate_204", node.ipv4);
            let Ok(url) = url::Url::parse(&raw) else {
                tracing::warn!(url = %raw, "captive: failed to parse DERP node URL; skipping");
                continue;
            };
            let provider = if Some(region.region_id) == preferred_region_id {
                EndpointProvider::DerpMapPreferred
            } else {
                EndpointProvider::DerpMapOther
            };
            endpoints.push(Endpoint {
                url,
                status_code: 204,
                expected_content: String::new(),
                supports_tailscale_challenge: true,
                provider,
            });
        }
    }

    // Go: "Let's also try the default Tailscale coordination server and admin console. These are
    // likely to be blocked on some networks." Hostname-based (no DERP map needed) and NOT
    // challenge-capable — neither echoes `X-Tailscale-Response`, so only the 204 is checked.
    for host in ["controlplane.tailscale.com", "login.tailscale.com"] {
        let raw = format!("http://{host}/generate_204");
        let Ok(url) = url::Url::parse(&raw) else {
            tracing::warn!(url = %raw, "captive: failed to parse Tailscale URL; skipping");
            continue;
        };
        endpoints.push(Endpoint {
            url,
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: false,
            provider: EndpointProvider::Tailscale,
        });
    }

    // Preferred-region DERP, then other DERP, then the Tailscale pair. `sort_by_key` is stable, so
    // endpoints sharing a provider keep the DERP map's own order (Go's `slices.SortFunc` leaves that
    // order unspecified; keeping it is a strictly stronger guarantee, and it makes the list
    // deterministic to test).
    endpoints.sort_by_key(|e| e.provider);
    endpoints
}

/// Go `interfaceNameDoesNotNeedCaptiveDetection`: is this interface one we should not bother probing?
///
/// Two reasons an interface is excluded: it is a tunnel/virtual device whose path is not the host's
/// real uplink (so a portal cannot be on it, and probing `tailscale`/`wg`/`docker` would in the worst
/// case send the probe back through the very tunnel we are diagnosing), or it is a cellular modem
/// (`pdp` on iOS, `rmnet` on Android), where a periodic probe is a needless battery and data cost and
/// carriers do not run captive portals.
///
/// `goos` is Go's `runtime.GOOS` spelling (`"darwin"`, not Rust's `"macos"`) — pass [`goos`].
pub(super) fn interface_name_does_not_need_captive_detection(name: &str, goos: &str) -> bool {
    let name = name.to_lowercase();
    const BASE: &[&str] = &["tailscale", "tun", "tap", "docker", "kube", "wg", "ipsec"];
    let extra: &[&str] = match goos {
        "windows" => &["loopback", "tunnel", "ppp", "isatap", "teredo", "6to4"],
        "darwin" | "ios" => &[
            "pdp", "awdl", "bridge", "ap", "utun", "tap", "llw", "anpi", "lo", "stf", "gif", "xhc",
            "pktap",
        ],
        "android" => &["rmnet", "p2p", "dummy", "sit"],
        _ => &[],
    };
    BASE.iter()
        .chain(extra)
        .any(|prefix| name.starts_with(prefix))
}

/// This host's OS in Go's `runtime.GOOS` spelling, so the ported per-OS prefix lists in
/// [`interface_name_does_not_need_captive_detection`] key off the same strings Go's do. Rust spells
/// macOS `"macos"`; every other target we build for already agrees with Go.
pub(super) fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go v1.106.0 `net/captivedetection/captivedetection.go:80-108` checks
/// `AnyInterfaceUp` on the whole snapshot before selecting individual probe interfaces.
/// A link-local address alone cannot open that gate, but is allowed on a candidate
/// once some interface provides a usable path (`net/netmon/state.go:533-538,596-617`).
fn detection_interfaces(ifaces: &[InterfaceAddr], goos: &str) -> BTreeSet<String> {
    if !linkmon::any_interface_up_from(ifaces.iter().cloned()) {
        return BTreeSet::new();
    }

    ifaces
        .iter()
        .filter(|i| {
            i.oper_up
                && !i.ip.is_loopback()
                && !interface_name_does_not_need_captive_detection(&i.name, goos)
        })
        .map(|i| i.name.clone())
        .collect()
}

/// Snapshot the host's candidate probe interfaces (the live [`detection_interfaces`] source). An
/// enumeration failure is logged and read as "no candidates", which makes [`detect`] report no portal
/// — failing *open*, never raising a warning off a failed syscall.
fn host_detection_interfaces() -> BTreeSet<String> {
    match if_addrs::get_if_addrs() {
        Ok(ifaces) => {
            // Use the same operational state as linkmon for both gates. Enumerating an
            // address does not imply its interface is up.
            let addrs: Vec<_> = ifaces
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
                .collect();
            detection_interfaces(&addrs, goos())
        }
        Err(e) => {
            tracing::warn!(error = %e, "captive: failed to enumerate interfaces; skipping detection");
            BTreeSet::new()
        }
    }
}

/// The one HTTP request a captive-portal probe makes, as [`probe_endpoint_with`] hands it to a
/// transport. Split out so the request the check *builds* — the cache-busting stamp, the challenge —
/// is inspectable, rather than only observable as a side effect of a live socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProbeRequest {
    /// The URL to `GET`, including the `?t=<unix>` stamp.
    pub(super) url: url::Url,
    /// The `X-Tailscale-Challenge` value to send, or `None` for an endpoint that does not echo.
    pub(super) challenge: Option<String>,
    /// Whether the transport must read the response body at all (only when the endpoint declares
    /// `expected_content`; Go likewise never touches the body otherwise).
    pub(super) wants_body: bool,
}

/// The parts of an HTTP response the captive check looks at (Go reads exactly these off
/// `*http.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProbeResponse {
    /// The response status code.
    pub(super) status: u16,
    /// The `X-Tailscale-Response` header, if the response carried one.
    pub(super) tailscale_response: Option<String>,
    /// The response body, or `None` when it was not requested or could not be read (Go's `io.ReadAll`
    /// error arm — see [`Endpoint::response_looks_like_captive`]).
    pub(super) body: Option<Vec<u8>>,
}

/// `GET` one endpoint through `transport` and decide whether the answer looks like a portal (Go
/// `Detector.verifyCaptivePortalEndpoint`).
///
/// The transport is a parameter so the whole check — the `?t=` stamp Go appends, the challenge header
/// it attaches only for challenge-capable endpoints, and the mapping from response to verdict — is
/// exercisable against canned responses. [`probe_endpoint`] supplies the real HTTP one.
///
/// `now_unix` is the cache-busting stamp (Go `d.Now().Unix()`); a parameter rather than a clock read
/// so it can be pinned.
///
/// `Err` means the request itself failed (DNS, connect, timeout). Go's caller treats that as *not*
/// captive: an endpoint we could not reach at all proves nothing about interception.
fn probe_endpoint_with(
    endpoint: &Endpoint,
    now_unix: u64,
    transport: impl FnOnce(&ProbeRequest) -> anyhow::Result<ProbeResponse>,
) -> anyhow::Result<bool> {
    // Go appends a `t=<unix>` query param so no cache along the way can answer with a stale 204.
    let mut url = endpoint.url.clone();
    url.query_pairs_mut()
        .append_pair("t", &now_unix.to_string());

    let request = ProbeRequest {
        url,
        // Only DERP endpoints echo, and sending the header to one that does not would be noise.
        challenge: endpoint
            .supports_tailscale_challenge
            .then(|| endpoint.challenge()),
        wants_body: !endpoint.expected_content.is_empty(),
    };
    let response = transport(&request)?;

    Ok(endpoint.response_looks_like_captive(
        response.status,
        response.tailscale_response.as_deref(),
        response.body.as_deref(),
    ))
}

/// The live HTTP transport for [`probe_endpoint_with`]. **Blocking** — `ureq` is a blocking client —
/// so [`detect`] drives it on a `spawn_blocking` thread.
///
/// Client settings, each mirroring Go's `http.Client`:
/// - **no redirects** (`max_redirects(0)`) — a portal's `302` to its login page is *the signal*, so it
///   must be observed, never followed;
/// - **status is not an error** (`http_status_as_error(false)`) — a `200`/`302` is a normal outcome
///   here and has to reach [`Endpoint::response_looks_like_captive`], not be turned into an `Err`;
/// - **no proxy** (`proxy(None)`) — Go builds a bare `http.Transport` with no `Proxy` field, so its
///   probes never go through `HTTP_PROXY`. `ureq` picks the environment proxy up by default, and that
///   would be wrong twice over: the probe must measure the *local network path* a portal sits on, and
///   a probe tunnelled through a proxy would report on the proxy's connectivity instead;
/// - **a hard [`TIMEOUT`]**.
fn http_probe(request: &ProbeRequest) -> anyhow::Result<ProbeResponse> {
    let mut req = crate::httpclient::agent()
        .get(request.url.as_str())
        .config()
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .build()
        // Go sets the same value, for the same reason as the `t=` param: never let a cache answer.
        .header(
            "Cache-Control",
            "no-cache, no-store, must-revalidate, no-transform, max-age=0",
        );
    if let Some(challenge) = &request.challenge {
        req = req.header("X-Tailscale-Challenge", challenge);
    }

    let mut resp = req.call()?;
    let status = resp.status().as_u16();
    let tailscale_response = resp
        .headers()
        .get("X-Tailscale-Response")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body: Option<Vec<u8>> = if request.wants_body {
        // A read failure maps to `None`, which `response_looks_like_captive` treats as Go's
        // `io.ReadAll` error arm: fail open, do not raise a warning off a truncated read.
        resp.body_mut()
            .with_config()
            .limit(MAX_BODY_BYTES)
            .read_to_vec()
            .ok()
    } else {
        None
    };

    Ok(ProbeResponse {
        status,
        tailscale_response,
        body,
    })
}

/// [`probe_endpoint_with`] over the live HTTP transport — what [`detect`] calls.
fn probe_endpoint(endpoint: &Endpoint, now_unix: u64) -> anyhow::Result<bool> {
    probe_endpoint_with(endpoint, now_unix, http_probe)
}

/// Go `Detector.Detect`: is this node behind a captive portal?
///
/// Gate, then probe. The gate is Go's interface scan ([`host_detection_interfaces`]): with no
/// candidate interface there is no path a portal could sit on, and we return `false` without a single
/// request. Otherwise the best [`MAX_ENDPOINTS_PER_PASS`] endpoints are probed **concurrently** and
/// the first one that looks intercepted wins — Go's "one match is good enough". A probe that errors
/// contributes nothing (an unreachable endpoint is not evidence of a portal).
///
/// Reports `false` in every ambiguous case, which is the conservative direction: a false negative
/// leaves the operator with today's opaque connect error, while a false positive would tell them to
/// open a browser on a network that has no portal.
pub(super) async fn detect(regions: &[DerpRegion], preferred_region_id: Option<u32>) -> bool {
    let interfaces = host_detection_interfaces();
    if interfaces.is_empty() {
        tracing::debug!("captive: no candidate interfaces up; not probing");
        return false;
    }

    let mut endpoints = available_endpoints(regions, preferred_region_id);
    endpoints.truncate(MAX_ENDPOINTS_PER_PASS);
    if endpoints.is_empty() {
        return false;
    }
    tracing::debug!(
        interfaces = interfaces.len(),
        endpoints = endpoints.len(),
        "captive: running captive-portal detection"
    );

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // One blocking probe per endpoint, all in flight at once. `spawn_blocking` tasks cannot be
    // interrupted, but each is bounded by `TIMEOUT`, so dropping the `JoinSet` on an early win leaves
    // at most a few short-lived threads to finish and be discarded — Go's `cancel()` in spirit.
    let mut tasks: tokio::task::JoinSet<(Endpoint, anyhow::Result<bool>)> =
        tokio::task::JoinSet::new();
    for endpoint in endpoints {
        tasks.spawn_blocking(move || {
            let outcome = probe_endpoint(&endpoint, now_unix);
            (endpoint, outcome)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        let Ok((endpoint, outcome)) = joined else {
            // The blocking thread panicked; treat it like a failed probe (no evidence either way).
            continue;
        };
        match outcome {
            Ok(true) => {
                tracing::info!(
                    url = %endpoint.url,
                    provider = %endpoint.provider,
                    "captive: captive portal detected"
                );
                return true;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::debug!(
                    url = %endpoint.url,
                    error = %e,
                    "captive: endpoint check failed (not evidence of a portal)"
                );
            }
        }
    }

    tracing::debug!("captive: no captive portal detected");
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// A 204 endpoint with the DERP challenge, at the given (documentation-range) IPv4.
    fn derp_endpoint(ip: &str) -> Endpoint {
        Endpoint {
            url: url::Url::parse(&format!("http://{ip}/generate_204")).unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: true,
            provider: EndpointProvider::DerpMapOther,
        }
    }

    #[test]
    fn challenge_and_response_use_gos_host_spelling() {
        let e = derp_endpoint("192.0.2.10");
        assert_eq!(e.host(), "192.0.2.10");
        assert_eq!(e.challenge(), "ts_192.0.2.10");
        assert_eq!(e.expected_response(), "response ts_192.0.2.10");

        // An explicit non-default port is part of Go's `url.URL.Host`, so it is part of the challenge.
        let mut with_port = e.clone();
        with_port.url = url::Url::parse("http://192.0.2.10:8080/generate_204").unwrap();
        assert_eq!(with_port.host(), "192.0.2.10:8080");
        assert_eq!(with_port.challenge(), "ts_192.0.2.10:8080");

        // ...but the default port 80 is not (Go's `url.Parse` leaves it out of `Host`).
        let mut default_port = e.clone();
        default_port.url = url::Url::parse("http://192.0.2.10:80/generate_204").unwrap();
        assert_eq!(
            default_port.host(),
            "192.0.2.10",
            "an explicit :80 is the default for http and must not appear in the challenge"
        );
    }

    #[test]
    fn a_clean_204_with_the_echo_is_not_captive() {
        let e = derp_endpoint("192.0.2.10");
        assert!(
            !e.response_looks_like_captive(204, Some("response ts_192.0.2.10"), None),
            "the promised status plus the correct challenge echo is a clean network"
        );
    }

    #[test]
    fn a_wrong_status_is_captive() {
        let e = derp_endpoint("192.0.2.10");
        // The two shapes a portal actually takes: it serves its login page, or redirects to it.
        for status in [200u16, 302] {
            assert!(
                e.response_looks_like_captive(status, Some("response ts_192.0.2.10"), None),
                "status {status} instead of the promised 204 must read as captive"
            );
        }
    }

    #[test]
    fn a_204_without_the_correct_echo_is_captive() {
        let e = derp_endpoint("192.0.2.10");
        // The portal-mimics-204 case the challenge exists to catch: right status, no echo.
        assert!(
            e.response_looks_like_captive(204, None, None),
            "a 204 with no X-Tailscale-Response must read as captive"
        );
        // ...and an echo naming a different host (a replayed/forged header) is no better.
        assert!(
            e.response_looks_like_captive(204, Some("response ts_192.0.2.99"), None),
            "an echo for a different host must read as captive"
        );
        assert!(
            e.response_looks_like_captive(204, Some(""), None),
            "an empty X-Tailscale-Response must read as captive"
        );
    }

    #[test]
    fn a_missing_echo_is_ignored_when_the_endpoint_does_not_support_the_challenge() {
        // The Tailscale coordination/console endpoints do not echo, so only the status is checked.
        let mut e = derp_endpoint("192.0.2.10");
        e.supports_tailscale_challenge = false;
        assert!(
            !e.response_looks_like_captive(204, None, None),
            "a non-challenge endpoint answering 204 is clean even with no echo header"
        );
    }

    #[test]
    fn expected_content_is_matched_against_the_body() {
        let mut e = derp_endpoint("192.0.2.10");
        e.supports_tailscale_challenge = false;
        e.status_code = 200;
        e.expected_content = "Success".to_string();

        assert!(
            !e.response_looks_like_captive(200, None, Some(b"<html>Success</html>")),
            "the marker is present, so the response is clean"
        );
        assert!(
            e.response_looks_like_captive(200, None, Some(b"<html>Please log in</html>")),
            "the marker is absent, so somebody replaced the body"
        );
        // Go's `io.ReadAll` failure arm: a body we could not read is NOT evidence of a portal.
        assert!(
            !e.response_looks_like_captive(200, None, None),
            "an unreadable body must fail open (Go returns false), not raise a portal warning"
        );
    }

    #[test]
    fn available_endpoints_without_a_derp_map_yields_the_tailscale_pair() {
        // No DERP map yet, so Go's always-appended pair is the whole list.
        let endpoints = available_endpoints(&[], None);
        let urls: Vec<String> = endpoints.iter().map(|e| e.url.to_string()).collect();
        assert_eq!(
            urls,
            vec![
                "http://controlplane.tailscale.com/generate_204".to_string(),
                "http://login.tailscale.com/generate_204".to_string(),
            ]
        );
        for e in &endpoints {
            assert_eq!(e.provider, EndpointProvider::Tailscale);
            assert_eq!(e.status_code, 204);
            assert!(
                !e.supports_tailscale_challenge,
                "neither Tailscale endpoint echoes the challenge header"
            );
        }
    }

    #[test]
    fn regions_of_the_live_derp_map_are_probed_by_address() {
        use tailscale::{DerpIpUsage, DerpRegionId, GoDerpNode, GoDerpRegion};
        let id = |id: u32| DerpRegionId(id.try_into().unwrap());
        let node = |region, ipv4, can_port_80| GoDerpNode {
            name: "n".into(),
            region_id: id(region),
            host_name: "derp.example.com".into(),
            cert_name: String::new(),
            ipv4,
            ipv6: DerpIpUsage::Disable,
            stun_port: Default::default(),
            stun_only: false,
            derp_port: 0,
            insecure_for_tests: false,
            stun_test_ip: None,
            can_port_80,
        };
        let region = |region, avoid, no_measure_no_home, nodes| {
            let region = GoDerpRegion {
                region_id: id(region),
                region_code: "tst".into(),
                region_name: "Test".into(),
                latitude: 0.0,
                longitude: 0.0,
                avoid,
                no_measure_no_home,
                nodes,
            };
            (region.region_id, region)
        };
        let at = |ip: &str| DerpIpUsage::FixedAddr(ip.parse().unwrap());
        let map = tailscale::FoldedDerpMap {
            go_regions: Some(std::sync::Arc::new(
                [
                    region(1, false, false, vec![node(1, at("192.0.2.10"), true)]),
                    region(
                        2,
                        false,
                        false,
                        vec![
                            node(2, at("192.0.2.20"), true),
                            node(2, at("192.0.2.21"), false),
                            node(2, DerpIpUsage::UseDns, true),
                            node(2, DerpIpUsage::Disable, true),
                        ],
                    ),
                    region(3, true, false, vec![node(3, at("192.0.2.30"), true)]),
                    region(4, false, true, vec![node(4, at("192.0.2.40"), true)]),
                ]
                .into(),
            )),
            ..Default::default()
        };
        let hosts: Vec<String> = available_endpoints(&regions_of(&map), Some(2))
            .iter()
            .map(|e| e.url.host_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            hosts,
            [
                "192.0.2.20",
                "192.0.2.10",
                "controlplane.tailscale.com",
                "login.tailscale.com"
            ]
        );
        assert!(regions_of(&tailscale::FoldedDerpMap::default()).is_empty());
    }

    #[test]
    fn available_endpoints_ranks_the_preferred_region_first() {
        let regions = vec![
            DerpRegion {
                region_id: 2,
                avoid: false,
                no_measure_no_home: false,
                nodes: vec![DerpNode {
                    ipv4: "192.0.2.20".to_string(),
                    can_port80: true,
                }],
            },
            DerpRegion {
                region_id: 1,
                avoid: false,
                no_measure_no_home: false,
                nodes: vec![DerpNode {
                    ipv4: "192.0.2.10".to_string(),
                    can_port80: true,
                }],
            },
        ];
        // Region 1 is this node's home even though region 2 comes first in the map.
        let endpoints = available_endpoints(&regions, Some(1));
        let providers: Vec<EndpointProvider> = endpoints.iter().map(|e| e.provider).collect();
        assert_eq!(
            providers,
            vec![
                EndpointProvider::DerpMapPreferred,
                EndpointProvider::DerpMapOther,
                EndpointProvider::Tailscale,
                EndpointProvider::Tailscale,
            ]
        );
        assert_eq!(
            endpoints[0].url.as_str(),
            "http://192.0.2.10/generate_204",
            "the preferred region's node must be probed first"
        );
        assert!(
            endpoints[0].supports_tailscale_challenge,
            "DERP endpoints carry the challenge"
        );
    }

    #[test]
    fn available_endpoints_skips_unprobeable_derp_nodes() {
        let regions = vec![
            // Control told clients to avoid this region.
            DerpRegion {
                region_id: 1,
                avoid: true,
                no_measure_no_home: false,
                nodes: vec![DerpNode {
                    ipv4: "192.0.2.10".to_string(),
                    can_port80: true,
                }],
            },
            // Not to be measured or homed to.
            DerpRegion {
                region_id: 2,
                avoid: false,
                no_measure_no_home: true,
                nodes: vec![DerpNode {
                    ipv4: "192.0.2.20".to_string(),
                    can_port80: true,
                }],
            },
            // Probeable region, but neither node can answer: one has no IPv4, one has no port 80.
            DerpRegion {
                region_id: 3,
                avoid: false,
                no_measure_no_home: false,
                nodes: vec![
                    DerpNode {
                        ipv4: String::new(),
                        can_port80: true,
                    },
                    DerpNode {
                        ipv4: "192.0.2.30".to_string(),
                        can_port80: false,
                    },
                ],
            },
        ];
        let endpoints = available_endpoints(&regions, Some(1));
        assert!(
            endpoints
                .iter()
                .all(|e| e.provider == EndpointProvider::Tailscale),
            "every DERP node here is unprobeable, so only the Tailscale pair may survive: {:?}",
            endpoints.iter().map(|e| e.url.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn excluded_interface_prefixes_match_go_per_goos() {
        // Excluded everywhere: our own tunnel and the other virtual/tunnel devices.
        for name in [
            "tailscale0",
            "tun0",
            "tap0",
            "docker0",
            "kube-br",
            "wg0",
            "ipsec1",
        ] {
            assert!(
                interface_name_does_not_need_captive_detection(name, "linux"),
                "{name} is a virtual/tunnel device and must never be probed"
            );
        }
        // A real uplink is not excluded.
        for name in ["eth0", "wlan0", "enp3s0"] {
            assert!(
                !interface_name_does_not_need_captive_detection(name, "linux"),
                "{name} is a real uplink and must be probed"
            );
        }
        // Per-GOOS lists apply only on their own GOOS.
        assert!(interface_name_does_not_need_captive_detection(
            "utun3", "darwin"
        ));
        assert!(interface_name_does_not_need_captive_detection(
            "awdl0", "darwin"
        ));
        assert!(
            !interface_name_does_not_need_captive_detection("awdl0", "linux"),
            "the darwin-only prefixes must not leak onto other platforms"
        );
        assert!(interface_name_does_not_need_captive_detection(
            "rmnet0", "android"
        ));
        assert!(
            !interface_name_does_not_need_captive_detection("rmnet0", "darwin"),
            "the android-only prefixes must not leak onto other platforms"
        );
        assert!(interface_name_does_not_need_captive_detection(
            "teredo", "windows"
        ));
        // Go lowercases the name before matching, so Windows' friendly names match too.
        assert!(
            interface_name_does_not_need_captive_detection(
                "Loopback Pseudo-Interface 1",
                "windows"
            ),
            "matching must be case-insensitive, as in Go"
        );
    }

    #[test]
    fn goos_reports_gos_spelling_for_this_host() {
        // The per-OS prefix lists are keyed on Go's names, so macOS must map to "darwin".
        assert_eq!(
            goos(),
            if cfg!(target_os = "macos") {
                "darwin"
            } else {
                std::env::consts::OS
            }
        );
    }

    fn iface(name: &str, ip: &str, oper_up: bool) -> InterfaceAddr {
        let ip: IpAddr = ip.parse().unwrap();
        InterfaceAddr {
            name: name.into(),
            ip,
            prefix_len: if ip.is_ipv4() { 24 } else { 64 },
            index: None,
            oper_up,
            point_to_point: false,
        }
    }

    #[test]
    fn detection_interfaces_keeps_only_real_uplinks() {
        let ifaces = [
            iface("wlan0", "192.0.2.5", true),
            iface("eth0", "198.51.100.7", true),
            iface("eth1", "192.0.2.9", false),
            iface("lo", "127.0.0.1", true),
            iface("lo", "::1", true),
            iface("tailscale0", "100.64.0.3", true),
            iface("docker0", "203.0.113.1", true),
        ];
        assert_eq!(
            detection_interfaces(&ifaces, "linux"),
            BTreeSet::from(["eth0".to_string(), "wlan0".to_string()])
        );
    }

    #[test]
    fn detection_interfaces_skips_link_local_only_networks() {
        for ip in ["169.254.1.2", "fe80::1"] {
            let ifaces = [
                iface("wlan0", ip, true),
                iface("tailscale0", "100.64.0.3", true),
            ];
            assert!(detection_interfaces(&ifaces, "linux").is_empty(), "{ip}");
        }
    }

    #[test]
    fn detection_interfaces_checks_connectivity_before_filtering_candidates() {
        // A usable address on an excluded interface passes the host-wide check.
        // Only the up, non-excluded interface is then eligible for a probe.
        let mut ifaces = [
            iface("docker0", "192.0.2.1", true),
            iface("wlan0", "fe80::1", false),
        ];
        assert!(detection_interfaces(&ifaces, "linux").is_empty());
        ifaces[1].oper_up = true;
        assert_eq!(
            detection_interfaces(&ifaces, "linux"),
            BTreeSet::from(["wlan0".to_string()])
        );
    }

    #[test]
    fn detection_interfaces_is_empty_when_nothing_is_up() {
        assert!(detection_interfaces(&[], "linux").is_empty());
        assert!(detection_interfaces(&[iface("lo", "127.0.0.1", true)], "linux").is_empty());
        assert!(detection_interfaces(&[iface("eth0", "192.0.2.1", false)], "linux").is_empty());
    }

    /// A canned transport for [`probe_endpoint_with`]: records the request the check built (so the
    /// stamp + challenge can be asserted) and answers with `response`.
    fn canned(
        seen: &std::cell::RefCell<Option<ProbeRequest>>,
        response: ProbeResponse,
    ) -> impl FnOnce(&ProbeRequest) -> anyhow::Result<ProbeResponse> + '_ {
        move |req| {
            *seen.borrow_mut() = Some(req.clone());
            Ok(response)
        }
    }

    #[test]
    fn probe_builds_gos_request_and_reads_a_clean_derp_answer_as_no_portal() {
        let endpoint = Endpoint {
            url: url::Url::parse("http://192.0.2.10/generate_204").unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: true,
            provider: EndpointProvider::DerpMapPreferred,
        };
        let seen = std::cell::RefCell::new(None);
        let found = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 204,
                    tailscale_response: Some("response ts_192.0.2.10".to_string()),
                    body: None,
                },
            ),
        )
        .expect("the canned transport cannot fail");
        assert!(
            !found,
            "a 204 carrying the correct challenge echo is a clean network, not a portal"
        );

        let req = seen
            .into_inner()
            .expect("the transport must have been called");
        assert_eq!(
            req.url.as_str(),
            "http://192.0.2.10/generate_204?t=1700000000",
            "Go appends a unix-second `t` param so no cache can answer the probe"
        );
        assert_eq!(
            req.challenge.as_deref(),
            Some("ts_192.0.2.10"),
            "a DERP endpoint must be sent the challenge naming its own host"
        );
        assert!(
            !req.wants_body,
            "with no expected_content Go never reads the body"
        );
    }

    #[test]
    fn probe_does_not_challenge_an_endpoint_that_cannot_echo() {
        // The Tailscale coordination/console endpoints do not implement the echo; sending the header
        // to them would be noise, and Go only attaches it for `SupportsTailscaleChallenge`.
        let endpoint = Endpoint {
            url: url::Url::parse("http://controlplane.tailscale.com/generate_204").unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: false,
            provider: EndpointProvider::Tailscale,
        };
        let seen = std::cell::RefCell::new(None);
        let found = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 204,
                    tailscale_response: None,
                    body: None,
                },
            ),
        )
        .expect("the canned transport cannot fail");
        assert!(
            !found,
            "a clean 204 from a non-echoing endpoint is not a portal"
        );
        assert_eq!(
            seen.into_inner().unwrap().challenge,
            None,
            "no challenge header may be sent to an endpoint that cannot echo it"
        );
    }

    #[test]
    fn probe_sees_a_portal_redirect() {
        // What a real portal does to a `/generate_204`: a 302 at its login page.
        let endpoint = Endpoint {
            url: url::Url::parse("http://controlplane.tailscale.com/generate_204").unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: false,
            provider: EndpointProvider::Tailscale,
        };
        let seen = std::cell::RefCell::new(None);
        let found = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 302,
                    tailscale_response: None,
                    body: None,
                },
            ),
        )
        .expect("the canned transport cannot fail");
        assert!(
            found,
            "a 302 to a login page instead of the promised 204 is exactly the captive-portal signal"
        );
    }

    #[test]
    fn probe_sees_a_portal_that_answers_204_without_the_echo() {
        // The subtle case: the portal returns the promised status but cannot produce the echo.
        let endpoint = Endpoint {
            url: url::Url::parse("http://192.0.2.10/generate_204").unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: true,
            provider: EndpointProvider::DerpMapPreferred,
        };
        let seen = std::cell::RefCell::new(None);
        let found = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 204,
                    tailscale_response: None,
                    body: None,
                },
            ),
        )
        .expect("the canned transport cannot fail");
        assert!(
            found,
            "a 204 with no X-Tailscale-Response must be caught by the challenge check"
        );
    }

    #[test]
    fn probe_propagates_a_transport_failure_instead_of_calling_it_a_portal() {
        // Go's caller treats a failed request as no evidence either way, so the check must surface
        // the error rather than convert an unreachable endpoint into a captive-portal verdict.
        let endpoint = Endpoint {
            url: url::Url::parse("http://192.0.2.10/generate_204").unwrap(),
            status_code: 204,
            expected_content: String::new(),
            supports_tailscale_challenge: true,
            provider: EndpointProvider::DerpMapOther,
        };
        let outcome = probe_endpoint_with(&endpoint, 1_700_000_000, |_| {
            Err(anyhow::anyhow!("connection refused"))
        });
        assert!(
            outcome.is_err(),
            "an unreachable endpoint must be an error, never a captive-portal verdict"
        );
    }

    #[test]
    fn probe_asks_for_the_body_only_when_content_is_expected() {
        // Go reads the body only for an endpoint that declares ExpectedContent; the request carries
        // that decision so the transport does not pull a portal's whole login page for nothing.
        let mut endpoint = Endpoint {
            url: url::Url::parse("http://192.0.2.10/generate_204").unwrap(),
            status_code: 200,
            expected_content: "Success".to_string(),
            supports_tailscale_challenge: false,
            provider: EndpointProvider::DerpMapOther,
        };
        let seen = std::cell::RefCell::new(None);
        let found = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 200,
                    tailscale_response: None,
                    body: Some(b"<html>Success</html>".to_vec()),
                },
            ),
        )
        .expect("the canned transport cannot fail");
        assert!(
            !found,
            "the expected marker is present, so the body is clean"
        );
        assert!(
            seen.into_inner().unwrap().wants_body,
            "an endpoint with expected_content must ask the transport for the body"
        );

        endpoint.expected_content = String::new();
        let seen = std::cell::RefCell::new(None);
        let _ = probe_endpoint_with(
            &endpoint,
            1_700_000_000,
            canned(
                &seen,
                ProbeResponse {
                    status: 200,
                    tailscale_response: None,
                    body: None,
                },
            ),
        );
        assert!(!seen.into_inner().unwrap().wants_body);
    }

    // --- the episode timer: which warnable's clock the first probe of an episode owes -----------

    /// Drive [`EpisodeTimer`] at a fabricated instant: `probe_due` takes the clock as an argument,
    /// so the whole schedule is exercised without sleeping or a paused runtime.
    fn at(base: tokio::time::Instant, secs: u64) -> tokio::time::Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn the_settle_wait_belongs_to_the_warnable_that_started_it() {
        use ConnectivityWarnable::{NetworkStatus, NoDerpHome};
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        // The relay goes quiet at t+0. `no-derp-home` owes 12s (10s TimeToVisible + 2s).
        assert!(!timer.probe_due(NoDerpHome, at(t, 0)));
        assert!(!timer.probe_due(NoDerpHome, at(t, 6)));

        // At t+6 the host network dies too, and `network-status` — visible in 5s, so owed 7s — is
        // the warnable now reported. Its condition is six seconds younger than the episode.
        assert!(!timer.probe_due(NetworkStatus, at(t, 6)));
        assert!(
            !timer.probe_due(NetworkStatus, at(t, 7)),
            "seven seconds into the EPISODE is one second into network-status: the elapsed time \
             belongs to the warnable that spent it, and probing here would probe a condition that \
             has not yet lasted long enough for Go's tracker to show it at all"
        );
        assert!(!timer.probe_due(NetworkStatus, at(t, 12)));
        assert!(
            timer.probe_due(NetworkStatus, at(t, 13)),
            "seven seconds after ITS onset, network-status has served its own wait"
        );
    }

    #[test]
    fn an_unchanging_warnable_probes_once_its_settle_time_is_served() {
        use ConnectivityWarnable::NoDerpHome;
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        assert!(!timer.probe_due(NoDerpHome, at(t, 0)));
        assert!(
            !timer.probe_due(NoDerpHome, at(t, 11)),
            "11s: `no-derp-home` is visible at 10s and the loop then spends its own 2s"
        );
        assert!(timer.probe_due(NoDerpHome, at(t, 12)));

        // Past the first pass the episode is on the recheck backoff, measured from that pass.
        assert!(!timer.probe_due(NoDerpHome, at(t, 41)));
        assert!(timer.probe_due(NoDerpHome, at(t, 42)));
    }

    #[test]
    fn a_warnable_change_after_a_pass_does_not_re_probe_early() {
        use ConnectivityWarnable::{NetworkStatus, NoDerpHome};
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        assert!(!timer.probe_due(NetworkStatus, at(t, 0)));
        assert!(timer.probe_due(NetworkStatus, at(t, 7)), "its settle time");

        // The network comes back but the relay is still unreachable: a different warnable, inside an
        // episode that has already probed. What governs the next pass is the backoff since that
        // probe — a fresh settle wait here would let a flapping pair probe far more often than Go's
        // loop, which is on a timer once it has started.
        assert!(!timer.probe_due(NoDerpHome, at(t, 8)));
        assert!(!timer.probe_due(NoDerpHome, at(t, 36)));
        assert!(timer.probe_due(NoDerpHome, at(t, 37)), "30s after the pass");
    }

    #[test]
    fn recovery_ends_the_episode_and_the_next_one_waits_again() {
        use ConnectivityWarnable::NetworkStatus;
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        assert!(!timer.probe_due(NetworkStatus, at(t, 0)));
        timer.recovered();
        assert!(
            !timer.probe_due(NetworkStatus, at(t, 6)),
            "a healthy poll ended the episode, so the next one starts its own wait: six seconds of \
             the old episode do not carry over"
        );
        assert!(timer.probe_due(NetworkStatus, at(t, 13)));
    }

    #[test]
    fn ip_forwarding_off_probes_once_per_onset_not_every_recheck() {
        use ConnectivityWarnable::IpForwardingOff;
        assert_eq!(IpForwardingOff.code(), "ip-forwarding-off");
        assert_eq!(
            IpForwardingOff.settle_time(),
            Duration::from_secs(2),
            "no TimeToVisible in health/warnings.go, then Go's 2s detection interval"
        );
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        assert!(!timer.probe_due(IpForwardingOff, at(t, 0)));
        assert!(
            timer.probe_due(IpForwardingOff, at(t, 2)),
            "the warnable turning unhealthy is the health change Go probes on"
        );
        assert!(
            !timer.probe_due(IpForwardingOff, at(t, 32)),
            "a subnet router whose forwarding stays off publishes no further change, so it must \
             not probe on the recheck backoff"
        );
        assert!(!timer.probe_due(IpForwardingOff, at(t, 3600)));
    }

    #[test]
    fn a_steady_warnable_neither_lends_nor_borrows_a_probe() {
        use ConnectivityWarnable::{IpForwardingOff, NetworkStatus};
        let t = tokio::time::Instant::now();
        let mut timer = EpisodeTimer::default();

        assert!(!timer.probe_due(IpForwardingOff, at(t, 0)));
        assert!(timer.probe_due(IpForwardingOff, at(t, 2)));

        // An hour later the host network dies. The forwarding probe is an hour old, but it is not a
        // pass over THIS condition: network-status owes its own 7s, then the 30s backoff.
        assert!(
            !timer.probe_due(NetworkStatus, at(t, 3600)),
            "an old steady-warnable probe must not make a fresh outage probe instantly"
        );
        assert!(!timer.probe_due(NetworkStatus, at(t, 3606)));
        assert!(timer.probe_due(NetworkStatus, at(t, 3607)));
        assert!(!timer.probe_due(NetworkStatus, at(t, 3636)));
        assert!(timer.probe_due(NetworkStatus, at(t, 3637)));

        // The network returns while forwarding is still off: that recovery is a health change Go
        // probes on, once.
        assert!(!timer.probe_due(IpForwardingOff, at(t, 3700)));
        assert!(timer.probe_due(IpForwardingOff, at(t, 3702)));
        assert!(!timer.probe_due(IpForwardingOff, at(t, 3732)));
    }

    #[test]
    fn warnable_text_matches_go() {
        // The exact string Go's health tracker puts in `ipnstate.Status.Health`, which `tnet status`
        // prints. Pinned so a reword can't silently diverge from `tailscale status`.
        assert_eq!(
            WARNABLE_TEXT,
            "This network requires you to log in using your web browser."
        );
        assert_eq!(WARNABLE_CODE, "captive-portal-detected");
    }
}
