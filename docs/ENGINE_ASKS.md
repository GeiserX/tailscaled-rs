# What the daemon needs from the `tailscale-rs` engine

This lists the changes the downstream daemon (`tailscaled-rs`) needs from the `tailscale-rs`
library to unblock end-to-end features. Each ask is self-contained, additive, and
backward-compatible. The daemon pins engine rev `14bff156` (tag v0.77.0, since 2027-01-02) ([current-pin table](ENGINE.md#what-current-is-right-now)); individual asks
note the rev they were verified against (older "verified vs `e126bba`/v0.6.9" / `81446f88`/v0.28.2
/ `6035651b`/v0.29.1 / `f3793636`/v0.31.0 / `575104b1`/v0.32.0 / `f8192568`/v0.33.0 / `1694d208`/v0.34.2
/ `faf46b34`/v0.35.8 notes below predate the current pin and are kept as historical context — the SHIPPED
markers reflect what the pin provides). Bumps since v0.33.0: → v0.34.2 (tka chokepoint, cap parity, taildrop
length-verify) → v0.35.3 (control-runner unbounded mailbox, tka rotation-drop, tunnel/derp fixes) →
v0.35.8 (netcheck hysteresis, dataplane ACL, magicsock STUN, derp wire keys, taildrop symlink-refuse) →
v0.39.0 → v0.40.0 → v0.41.0 — all transparent except the `DeviceState` growth noted in the
v0.40.0 header below, each clippy+test-verified.

> **Status at the wind-down, 2026-10-14.** Read against the pin `eabd2cf2` (engine 0.57.4) and engine
> main at `f311bba`, which is 10 commits ahead of the pin.
>
> - These are closed in the engine and marked below: #1, #7 (the recording half), #8 (the engine half), #14,
>   #15, #16, #19, #22, #23, #24, #26 and #30. The pin carries every one of them.
> - These are still open at engine main: #5, #13, #18, #20, #21 (the three Linux router flags and
>   `--unattended`), #25 (`tka_add` and `tka_remove`), #27, #28, #29 and #31 to #46. #7 stays open
>   for check-mode, and #17 is open in part (no add, remove, local-disable or revoke).
> - Closed since then, in the pin named above and used by the daemon: #17, #25, #27, #36, and the three
>   Linux router flags of #21.
> - #47 was new at the wind-down and is now closed: the pin bump to `cabfbb6b` (engine 0.57.5) carries
>   the daemon's port to Go's `ipn.ServeConfig` shape. See the first pin-bump note below.
> - The bumps to `9d847a6e` (engine 0.43.0) and `eabd2cf2` (engine 0.57.4) were not logged when they
>   landed. Each now has a one-line note below.

> **Pin bump a57a6d43 → 14bff156 (v0.77.0), 2027-01-02.** A node can be an exit node for its peers: the daemon now sets
> `forward_exit_egress`, and the engine carries internet traffic and answers the DNS questions of peers only while
> `advertise_exit_node` is set. It no longer takes an exit node from `0.0.0.0/0` and `::/0` in `advertise_routes`; the
> daemon already turned these two into the flag. The DNS questions go to the DNS server of the host, as in Go. Open
> connections end when the route that carries them is removed. Capability version stays at 152.

> **Pin bump 92bcb4d8 → a57a6d43 (v0.76.2), 2027-01-02.** The daemon sends the reason of a disconnect with the new
> `Device::send_audit_log_as`, which sends a record only while the node has the node key that the daemon names. So a
> login to another tailnet never gets a record of the one before. `delete_audit_records` deletes the records of a
> profile. Since v0.76.1 the first connection to a peer comes up over a direct path when the relay does not work.
> Capability version stays at 152. No package joins or leaves the lockfile.

> **Pin bump f73dc65c → 92bcb4d8 (v0.76.0), 2027-01-01.** The proxies look up a name with the new
> `Device::resolve_dial`, which follows the rules of a dial and sends nothing to the target. Before, a connected UDP
> socket did that in a blocking task. MagicDNS keeps the EDNS record in a short answer, and an answer over UDP is not
> longer than the client allows. A WireGuard session that got too old while the host slept is renewed before data goes
> out. A stale challenge of a peer relay no longer takes the place of the valid one. Capability version stays at 152.
> No package joins or leaves the lockfile.

> **Pin bump e130c07c → f73dc65c (v0.75.1), 2027-01-01.** No code of the daemon changes. On Linux, a start that
> fails on a persistent TUN interface leaves the routes and policy rules of a crashed node there, so the traffic of
> the host does not go around the exit node. With an exit node and LAN access, the engine asks the system which
> interface its route to a local DNS server uses. The runtime calls the new `ts_host_net::HostNet::address_was_there`
> itself. Capability version stays at 152. No package joins or leaves the lockfile.

> **Pin bump f248f8f0 → e130c07c (v0.75.0), 2026-12-31.** No code of the daemon changes. The engine asks the
> CA when to renew a certificate. With an exit node and LAN access, it asks a DNS server on the local network only
> through the interface that the host uses for it. On Linux without policy routing, it marks its routes in the
> table `main` with the protocol number 82 and takes them over after a crash. The runtime calls the new
> `ts_host_net::check_old_exit_routes` itself. Capability version stays at 152. No package joins or leaves the
> lockfile.

> **Pin bump ff5fc719 → f248f8f0 (v0.74.0), 2026-12-31.** The engine can now keep certificates and the ACME
> account key on disk. The daemon gives it `<state dir>/certs`. It also says what kind of program it is
> (`Config::program`): without `can_update`, `--auto-update` would no longer reach control. The node tells control
> more about the host, and its UDP port can be reached from `100.64.0.0/10` outside the tunnel. A `/update` request
> of control (#43) still gets `400 unknown c2n path`, and a test checks that. Capability version stays at 152. No
> package joins or leaves the lockfile.

> **Pin bump 6d5ea43f → ff5fc719 (v0.73.0, with v0.72.1), 2026-12-30.** In TUN mode on Linux, the engine
> now sets DNS on hosts without systemd-resolved, in Go's four other ways. The daemon opens `/etc` for it in
> the TUN unit, and `tnet status` says what to do if the unit is older. `tailscale::clean_up_dns` now also
> works on Linux; the daemon calls it at a start as root and in `tailnetd --cleanup`. When UDP is blocked, a
> netcheck also pings the DERP servers, so `ICMPv4` in its JSON can now be true. Capability version stays at
> 152. No package joins or leaves the lockfile.

> **Pin bump d71e119e → 6d5ea43f (v0.72.0), 2026-12-30.** The daemon uses the new
> `Device::new_with_login` for `tnet up --force-reauth` with an auth key, and shows the new errors
> `RegistrationError::TailnetLocked` and `LoginError::TailnetLocked`. A device that starts with an expired
> node key now logs in with a new one. The engine's `reauth_on_expiry` is now off by default, and the
> daemon turns it off itself. On Linux, a node on a TUN interface that outlives it starts again after a
> crash. Capability version stays at 152. No package joins or leaves the lockfile.

> **Pin bump 6a86a09e → d71e119e (v0.71.0), 2026-12-29.** One API change reached the daemon:
> `StatusNode` has `protocol` and `last_protocol`, which `tnet status --json` shows now. The rest of the
> changes are in the behaviour of the engine, and [UPGRADING.md](../UPGRADING.md) lists those that a
> user can notice: the Linux firewall, time limits for host programs, the SSH server, certificates, DNS
> over HTTPS, search domains, the forwarder, Taildrop, login links and packet filters. `Device::logout`
> can now say that control confirmed the logout but the saved network map is still there; the daemon
> removes that map itself. Capability version stays at 152. The lockfile gains `rustls-native-certs` and `same-file`,
> with the packages that they need, because control and DERP now also trust the root certificates of the system.

> **Pin bump b9f843c4 → 6a86a09e (8 commits after v0.70.0), 2026-12-25.** An exit-node suggestion
> carries its `location`, and no other API change reached the daemon. `Device::set_exit_node` now
> waits in TUN mode until the host has the routes, and fails when the host refuses them, so the daemon
> bounds that wait and reports the error. The engine advertises IPv6 and 4via6 subnet routes, which it
> dropped before. It suggests an exit node only if it offers both default routes. It drops packets that
> a peer sends from a loopback address, and `Device::whois` names a peer only if no other peer could
> send from the address. A caller that accepted a connection on a tailnet address passes port 0 to
> `whois`; `tnet whois` does that for an address without a port. A call that waits for a port of Serve
> now ends when the device stops. On Linux the engine takes over the firewall rules of an earlier run
> without a gap in the spoofing guard. With the firewall off it removes only chains that it knows to be
> its own. The PeerAPI and app connectors now work in TUN mode, and exit nodes and subnet routes work
> on Windows; the daemon does not use these yet. No package joins or leaves the lockfile.

> **Pin bump d1428959 (v0.68.0) → b9f843c4 (unreleased, 208 commits later), 2026-12-22.** One API
> change reached the daemon: `DnsResolver::udp_addr` returns an `Option`, because the engine now keeps
> and uses DNS over HTTPS, HTTP and TLS resolvers, and `tnet dns status` prints their URL. The engine
> now declares capability version 152 and offers hybrid WireGuard handshakes. It keeps registering
> with backoff after an error, where it stopped before. It sends no persistent keepalives unless asked,
> as Go. It maps its port over UPnP too, reaches IPv6 peers by name, answers all four ping types in
> both data-path modes, and falls back to DERP for a disco ping. It resumes a broken Taildrop transfer
> and sends to peers whose peerAPI is on IPv6 only. It ships what #17, #25, #29, #32, #33,
> #35 to #38, #40, #41, #42, the relay half of #34 and parts of #21, #31, #43 and #49 ask for; each
> ask is closed when the daemon uses it. In TUN mode the node now has its IPv6 address on the
> interface. The lockfile gains the engine's `ts_netmon`, and `windows-registry`, which only a Windows
> build compiles.

> **Pin bump 4fe08baa (v0.67.0) → d1428959 (v0.68.0), 2026-12-16.** The daemon now accepts an
> exit node in TUN mode, and `src/ipn/tun_exit.rs` is gone (see the next note). The engine keeps
> the node's own WireGuard, DERP, control, netcheck and portmapper sockets out of the tunnel (new
> `ts_netns` crate, #879, #904), puts Linux TUN routes in table 52 behind Go's policy rules (#884),
> installs the TUN default route whenever an exit node is configured, so an unresolved or offline
> exit node drops traffic instead of leaking it (#903, ask #48), and routes IPv6 and, unless LAN
> access is allowed, the host's LAN through the exit node (#908). All host DNS goes through
> MagicDNS when an exit node handles it (#872). The engine also rejects app-connector advertising
> it cannot serve before it connects (#946); the daemon does not advertise one. Capability version
> stays at 125.

> **Pin bump 1eb09309 (v0.66.0) → 4fe08baa (v0.67.0), 2026-12-13.** No ask and no daemon code
> change. While the node key is expired or control has removed the node, the engine now withdraws
> the tunnel, routes and TUN host DNS, and restores them when a valid map returns (#864). Host DNS
> is reconciled on map updates, key expiry and link changes (#869). An unknown control ping type no
> longer ends the map poll, and c2n pings are answered only when c2n is the sole type (#870;
> `PingType` gained `Unknown` and is `#[non_exhaustive]`, which the daemon does not match on).
> Dials honor the address family and reject placeholder IPs (#868), and never use a service or VIP
> address as the source (#874). Capability version stays at 125.

> **No exit node in TUN mode at this pin (2026-12-13). Lifted by the v0.68.0 pin bump above.** At this pin a TUN-mode exit node can route
> the node's own WireGuard, DERP and control traffic into the tunnel (the node goes offline), lets
> traffic the split default route does not match go around the exit node, and does not route IPv6.
> The daemon therefore refuses every exit-node selection in TUN mode (`src/ipn/tun_exit.rs`, one
> switch). The engine work that fixes this (underlay and control socket bypass, Linux table 52
> rules, the TUN default route, IPv6 and LAN access) is in review as one chain. The pin bump to the
> engine release that carries all of it sets `TUN_EXIT_NODE_BLOCKED` to `false` or deletes the module.

> **Pin bump d62eb94a (v0.65.0) → 1eb09309 (v0.66.0), 2026-12-12.** No ask and no daemon code
> change. The link monitor now recovers from link changes when it is on (#833), and direct paths
> come back sooner after a network change (#853). Closing a Funnel listener withdraws the Funnel
> advertisement (#850). Control can approve SSH connections held by check rules (#849), and the
> engine refuses session limits it cannot enforce. WhoIs resolves self and reports inbound grants
> (#840). Taildrop receivers can wait for files without polling (#838). Linux no longer sends every
> DNS query to the tailnet (#836). Tailnet Lock keeps syncing past AUM kinds from newer Tailscale
> versions (#852). Capability version stays at 125.

> **Pin bump d4449ed5 (v0.64.0) → d62eb94a (v0.65.0), 2026-12-12.** Engine #796 installs peers
> through `NodeBackend` from the control runner's ordered maps. Engine #798 reports a map-poll
> 404 as `DeviceState::NodeRemoved`. The daemon reports `NeedsLogin` and a health warning even
> before the first map. A later map with a valid self node can restore service.
> The engine also stops publishing expired port mappings (#800), rejects truncated
> relay probes (#801) and ranks measured exit regions first (#802). Slow IPN watches
> now end on overflow (#817). A caller can distinguish lag with `recv()` and resubscribe.
> Engine #821 lets `tsnet` persist the accepted node key. Plain `Device` callers can use
> `watch_key_state()` and `config::save_key_file` (#823). Per-profile writes in this daemon
> remain separate work in tailscaled-rs #711. Capability version stays at 125.

> **Pin bump eeeac732 (v0.63.0) → d4449ed5 (v0.64.0), 2026-12-11.** No ask. Engine #793 hands a
> rotated node key to the tunnel, DERP, and disco and relay pings after an automatic re-auth, as Go
> does, so peers that handshake to the new key get an answer without a restart. It also makes
> `ts_control::Persist` carry the private node key: `Debug` redacts it, equality compares the public
> keys, and the type is no longer `Copy`. The daemon names neither `Persist` nor a `StatusReceiver`,
> and the `tailscale` facade exposes neither, so the private half cannot reach the daemon's logs,
> state files or IPC. The daemon shows no self node key in status or IPC, so nothing there has to
> follow the rotation. A restart still loads the stored start-up key; persisting the rotated key is
> a later engine change. No daemon code changes. Capver stays 125.

> **Pin bump 0d258b7c (v0.62.0) → eeeac732 (v0.63.0), 2026-12-11.** No ask. Engine #784 sends a
> peer with only a confirmed peer-relay path over the relay instead of DERP, and adds
> `StatusNode::peer_relay`, the path in Go's `{ip}:{port}:vni:{vni}` form. The engine can still fill
> the DERP region beside it, so the daemon now names the path as Go's CLI does: `tnet status` prints
> `peer-relay <path>`, `status --json` carries `PeerRelay`, the web page's path column shows it, and
> `tnet ping` prints `via peer-relay(<path>)`. Engine #779 refuses a Taildrop send to a peer a received
> netmap withdrew with `NotFound`; `tnet file cp` now says `node not found` and names the peer, as Go
> does. Engine #780 and #785 hold a Tailnet Lock map until the first lock sync ends, so on a locked
> tailnet with no stored chain the first peers appear only after that sync. Engine #788 reads Go's
> zero `KeyExpiry` as no expiry, so a node that never expires no longer shows as expired. Engine #773
> changes `ts_control::register` and `RegisterRequest::node_key_signature`, and #771 adds
> `ts_tunnel::NodePrivateKey`; the daemon calls neither. Engine #783 installs a patch-only map in
> place. Capver stays 125.

> **Pin bump 4fbc0776 (v0.60.0) → 0d258b7c (v0.62.0), 2026-12-10.** No ask. Engine #760 decodes a
> node's key signature from its wire form and names a node key in Go's binary form, so a node under
> Tailnet Lock keeps the peers control signed, and a `tnet lock sign` signature now verifies on Go
> nodes. A signature an older daemon made with `tnet lock sign` does not; sign that node again.
> Engine #765 gives a peer a fresh `PeerId` when its node key or node ID changes, #748 withdraws a node
> key from its old tunnel peer first, and #754, #739 and #718 make the tunnel keep its keypair slots,
> cancel its timers and drop repeated handshakes the way wireguard-go does. Engine #740 renames `MapChange::Frame` to
> `Rebuild` and adds `Error::ProfileBusy`; the daemon uses neither, and it sets no netmap cache
> directory, so it never takes the profile lock that returns `ProfileBusy`. The daemon needed no code
> change. Capver stays 125.

> **Pin bump d92b8598 (v0.58.4) → 12d63f89 (v0.58.5), 2026-11-01.** No ask. Engine #666 moves russh
> to 0.65 and pageant to 0.2.5, and engine #668 moves crypto-bigint to 0.7.10, which clears five russh/pageant
> advisories and RUSTSEC-2026-0387 from the ssh feature the release binaries ship. Capver stays 125.

> **Pin bump 0631a5fc (v0.58.2) → d92b8598 (v0.58.4), 2026-10-30.** No ask. Engine #662 sends the
> advertised endpoints on every map request, so control no longer drops them after a map-poll
> reconnect and peers starting from a fresh netmap can open a direct path again. Engine #659 and #660
> are dependency and CI updates. Capver stays 125.

> **Pin bump 6ff0ee70 (v0.58.0) → 0631a5fc (v0.58.2), 2026-10-21.** No ask. Engine #658 moves
> russh to 0.64.1, closing GHSA-4wc5-f2rc-q74m and GHSA-j7h2-66j4-ghjf. Engine #655 stops trusting
> certificates minted with the leaked eMudhra keys. Engine #654 evicts a peer's stalest learned
> candidate instead of refusing its new address. Capver stays 125.

> **Pin bump 4fd3276b (v0.57.8) → 6ff0ee70 (v0.58.0), 2026-10-19.** No ask. Engine #643 to #645
> add a NAT-PMP and PCP port mapper, on by default as in Go, so a node behind a home router can be
> reached directly by a peer behind a hard NAT. `TS_DISABLE_PORTMAPPER` turns it off. Engine #638 to
> #642 and #647 bring direct-path discovery closer to Go: interface addresses instead of `0.0.0.0`,
> LAN and hairpin ping sources learned, reflexive addresses kept while idle, and pings only for peers
> with traffic.

> **Pin bump f36c757e (v0.57.7) → 4fd3276b (v0.57.8), 2026-10-17.** No ask. Engine #634 and #636 put
> one 120 s watchdog around the whole map poll, so a hung setup, header wait or side request reconnects
> instead of leaving the node offline to control, and the timeout warning names the stalled step.
> Engine #637 keeps direct UDP receive running after a receive error, so one `EHOSTUNREACH` no longer
> leaves every peer on DERP until restart. The daemon needed no code change: it builds its own health
> list and does not read the engine's new disconnected warning.

> **Pin bump d64186e2 (v0.57.6) → f36c757e (v0.57.7), 2026-10-15.** Closes ask #46: engine #630
> ticks the IPN bus on a self-only netmap change, so a rename, an address change or a key-expiry
> extension reaches a watcher as `self_change`, as Go's `SelfChange` does. The daemon needed no code
> change for it. The "Narrower than Go" paragraph on `NotifyView::self_change` is gone, and the
> Headscale e2e gains `headscale_self_only_change_reaches_a_bus_watcher`, which fails on the old pin.
> Also pulled: exit users kept off the LAN on the proxy path too (#624), the Windows state directory
> locked to the owner and Administrators (#625), Reno congestion control as Go's gVisor runs it
> (#627), a magicsock rebind that keeps its port with the v6 gate following the socket (#626), and
> russh moved onto ring (#628), which drops aws-lc-rs, aws-lc-sys and their cmake build from the
> daemon's lockfile. russh stays 0.63.2 and the capability version stays V125.

> **Pin bump cabfbb6b (v0.57.5) → d64186e2 (v0.57.6), 2026-10-14.** Probe-compiled first: clean,
> no daemon code change. It brings six engine fixes: the exit forwarder keeps exit users off the exit
> host's own LAN, as Go does (#617); TUN mode keeps MagicDNS and cert domains across netmap deltas
> (#618); an abandoned netstack Accept, Connect or Receive no longer loses the connection or its data
> (#619); the all-features clippy, deny and vet gates are green again (#621); a parked magicsock
> receive loop follows the socket across a rebind (#622); and key files are written atomically, with
> missing state directories created 0700 (#623). The engine's rustls 0.23.46 bump is lockfile-only, so
> the daemon takes it in its own lockfile (RUSTSEC-2026-0346 to 0349). #623 reaches the daemon through
> `load_key_file`. The key file was already 0600 since #605. The daemon already makes its state
> directory 0700 itself (`ensure_state_dir_secure`), and the engine tightens an existing directory only
> when it is named `tailscale`, which `tailnetd` never is, so no directory mode changes. A crash can now
> leave a `node.key.json.tmp<n>` file beside the key; nothing in the daemon lists that directory except
> the debug `stat` view. The capability version stays V125.

> **Pin bump eabd2cf2 (v0.57.4) → cabfbb6b (v0.57.5), 2026-10-14.** Probe-compiled first. One
> breaking change, the Serve config shape (ask #47). Engine #588 (`50611ab`) made `ServeState` Go's
> `ipn.ServeConfig` (the `TCP`, `Web`, `Services`, `AllowFunnel` and `Foreground` maps) in place of
> one certificate name plus a port map of `ServeTarget` values, and dropped `ServeState::validate()`.
> The daemon's serve layer no longer compiled against it. It now maps the persisted config onto Go's
> shape the way Go's `tailscale serve` writes it: a web port is `TCP[port] = {HTTPS}` plus
> `Web["host:port"]`, and a TLS-terminated forward is `TCP[port] = {TCPForward, TerminateTLS,
> ProxyProtocol}`. Plain TCP forwards stay on the daemon's own accept loop. Funnel stays on the
> `listen_funnel` lane, so the engine's stored config always has `AllowFunnel` off. Each port is
> checked with the engine's `ServeState::serve_plan`, the check `set_serve_config` runs. A port the
> engine refuses is reported with the engine's `ServeConfigError`: `SetServeConfig` refuses it while
> the node is up, and arming logs it and leaves it out otherwise, so the other ports still serve.
> The old pin served these, each differently from Go, and the engine now refuses them: plain-HTTP
> ports (served TLS-terminated), `TerminateTLS` forwards, `Text` handlers, a proxy at a mount other
> than `/`, and a redirect holding `${HOST}` or `${REQUEST_URI}` (sent literally). Nothing else broke:
> the capability version stays V125, russh stays 0.63.2, and smoltcp 0.13.1 → 0.14.0 (with heapless
> 0.8 → 0.9) arrives through the engine. Also pulled: exit-node support for official clients (#597)
> and a faster exit-node data path (#598), host exit flows confined to internet destinations (#603),
> netstack fixes (#599, #614, #616), session revocation on a key change and expired-peer removal
> (#601), self-only netmaps and complete Hostinfo (#602), an owner-only key file (#605), magicsock
> path fixes (#606, #613) and ruzstd 0.9.1 (#594). All 40 engine crates are on crates.io at 0.57.5,
> and the facade's 0.57.5 was cut from the pinned commit. The live smoke test (`docs/ENGINE.md` §1
> step 5) was not run for this bump.

> **Pin bump 9d847a6e (v0.43.0) → eabd2cf2 (v0.57.4), 2026-10-07 (#611).** Taken for russh 0.63.2,
> which closes GHSA-47hw-gvq5-r2gm, GHSA-35g8-35p8-c8fw, GHSA-w3jg-pjxf-73p4 and GHSA-p8qx-h547-fjw9.
> The daemon adapted to `WhoIs.user()` and two new `StatusNode` fields.

> **Pin bump 35e5db22 (v0.41.0) → 9d847a6e (v0.43.0), 2026-08-12 (#256).** Taken for russh 0.62.6,
> which closes GHSA-5xvq-cp9x-6p6r, GHSA-cqjc-rmpq-xprq, GHSA-g9hv-x236-4qp3 and GHSA-m65r-rprj-r5rg.
> No daemon code changed.

> **Pin bump fe86ca00 (v0.40.0) → 35e5db22 (v0.41.0), 2026-06-16.** Probe-compiled first (against the
> pre-tag HEAD `73f56b1e`): CLEAN — no breaking change, purely additive. **SHIPS + CONSUMES ask #24**:
> the engine now exposes `Device::suggest_exit_node() -> Result<Option<ExitNodeSuggestion>, Error>`
> (#267, mirroring Go `LocalClient.SuggestExitNode`), where `ExitNodeSuggestion { id: StableNodeId,
> name: String }`, `Ok(None)` = no eligible candidate (an honest empty result, NOT an error), and `Err`
> = no usable netcheck report yet (no measured preferred DERP region for the latency ranking). Consumed
> as `tnet exit-node suggest` (the consuming change rides this bump): a new read-only `SuggestExitNode`
> LocalAPI verb → off-lock `Device::suggest_exit_node` → prints the suggested node + a `tnet set
> --exit-node=<id>` hint (or a clear "no suggestion available" notice). Also pulls the `ts_netmon` crate
> publish fix (#264) for free (workspace-release plumbing, no daemon surface).

> **Pin bump 3e81d862 (v0.39.0) → fe86ca00 (v0.40.0), 2026-06-15.** Probe-compiled first; the ONE
> breaking change was caught + handled there: the engine's `#[non_exhaustive]` `DeviceState` grew two
> reachable variants — `NeedsMachineAuth` (registered, awaiting admin approval, no auth URL) and
> `Reauthenticating` (auto non-interactive re-auth on node-key expiry in progress). The daemon's
> `state_from_device` (src/ipn/state.rs) now maps `NeedsMachineAuth → State::NeedsMachineAuth` (finally
> *producing* the previously-parity-only ipn.State — this is the engine half of bead **tsd-ccv**, now
> unblocked) and `Reauthenticating → State::Starting` (transient, no action), plus a forward-compat
> `_ => Starting` wildcard. **SHIPS + CONSUMES three asks** (all via #263 "add engine surface for
> daemon"): **#22** `Config.wireguard_listen_port: Option<u16>` (→ `tailnetd --port`/`PORT`), **#23**
> `StatusNode.ssh_host_keys: Vec<String>` in known_hosts format (→ a faithful `tnet ssh` with pinned
> host-key verification), **#26** `Device::re_stun()` (→ `tnet debug restun`, lighter than rebind). Also
> pulls for free: auto re-auth on key expiry (#260), opt-in network-monitor auto-rebind (#261), zstd
> map-response decode (#257), hostinfo Container/Env detection (#255), admin-approval polling instead of
> dying (#262). NEXT to consume: wire `tailnetd --port`, `tnet ssh`, `tnet debug restun` (separate PRs
> after this bump lands), and surface NeedsMachineAuth's "approve this device" hint.

> **Pin bump 575104b1 (v0.32.0) → f8192568 (v0.33.0), 2026-06-13.** Clean bump — full gate green;
> probe-compile clean (no breaking surface). **Completes the Tailnet Lock surface**: the engine now
> exposes `Device::tka_init(disablement_secret)` (#175, "epic complete") — initialize the lock with
> this node as the sole initial trusted key (Go `tailscale lock init`, single-node case). Consumed as
> `tnet lock init <disablement-secret>` (the consuming change rides this bump). So `tnet lock` now has
> the full verb set: `status` (read), `init`, `sign`, `disable`. NOTE the engine's `tka_init` is
> **single-node only** — a multi-node tailnet (other nodes needing re-signing under the new lock) gets
> `Unsupported`; multi-node init is a deferred engine follow-up (file an ask if/when wanted).

> **Pin bump f3793636 (v0.31.0) → 575104b1 (v0.32.0), 2026-06-13.** Clean bump — full gate green;
> probe-compile clean (no breaking surface). **Unblocks `#17` Tailnet Lock enforcement / write-ops**:
> the engine now exposes the `Device`-level TKA drivers — `Device::tka_sign(&NodePublicKey)` (#169,
> co-sign a node key into the lock = Go `NetworkLockSign`) and `Device::tka_disable(Vec<u8>)` (#170,
> present the disablement secret = Go `NetworkLockDisable`), over the new control TKA mutation RPC
> (#168). Previously only `Aum::sign` (a primitive) + read-only `tka_status` existed (v0.31.0), so
> `tnet lock` was read-only; now `tnet lock sign`/`tnet lock disable` are daemon-fixable (the
> consuming PR follows this bump). Also newly available: `Device::http_connector` (#165, HTTP over
> the tailnet — a possible future slice). NOTE `Device::tka_init` (#175, `tnet lock init`) landed on
> engine main AFTER the v0.32.0 tag → it rides the next bump (v0.33.0).

> **Pin bump 6035651b (v0.29.1) → f3793636 (v0.31.0), 2026-06-13.** Clean bump — full gate green
> (194 lib + 97 tnet + 9 integ; clippy ±`identity-federation`; fmt). The one breaking change
> (`feat(ts_tunnel)!`: `Psk` drops `Copy` for zeroize-on-drop) does **not** touch the daemon's surface
> (the daemon consumes `tailscale::Device`, not `ts_tunnel::Psk`), confirmed by a clean probe-compile.
> **Unblocks `#15 query_dns`**: the engine now exposes `Device::query_dns` through the live MagicDNS
> forwarder (#152) → `tnet dns query` is now daemon-fixable (was engine-gated). Also **confirms the
> TUN peer-AllowedIPs host-route fix** landed (#127, the ask filed with the live `ip route` repro).
> Pulls a large batch of crypto/robustness fixes for free: WG symmetric-key zeroize-on-drop (#164),
> TKA `Aum::sign` + KAT (#163 — a step toward #17 enforcement, NOT enough yet), magicsock pong-source
> + best-addr hysteresis (#160/#135), mid-session re-auth URL surfacing (#134), and ~15 panic→graceful
> hardening fixes across netstack/derp/disco/control/netcheck/ffi. NEXT to consume: wire `tnet dns
> query` over `Device::query_dns`.

> **Pin bump 81446f88 (v0.28.2) → 6035651b (v0.29.1), 2026-06-12 (PR #125).** This bump SHIPPED +
> CONSUMED three asks: **#14 `accept_dns`** (Config field + `set_accept_dns`; wired daemon-side in
> PR #126 — supersedes the "did NOT land" note below), **#16 `cert_pair`** (PEM cert+key export;
> consumed by `tnet cert` PR #127), and **#19** (the TUN peer-AllowedIPs host-route bug; consumed for
> free — engine owns routing). Still OPEN: **#15 `query_dns`** (→ `tnet dns query`), **#17 TKA
> mutation** (→ `tnet lock` write-ops), **#18** Windows host-net, **#20** Taildrop file-arrival bus
> signal (→ `tnet file get --wait`/`--loop`), plus #8/#9/#13 (minor). v0.29.2
> (engine-internal MagicDNS qtype fix) is intentionally NOT pinned — taken on the next meaningful bump.

> **Pin bump f42eb70e (v0.21.2) → 81446f88 (v0.28.2), 2026-06-12.** API-surface diff (both revs'
> `src/lib.rs` + `ts_runtime` types compared) confirmed the engine surface is **purely additive across
> all 28 commits — zero breaking/changed/removed public items**, so the bump is build-safe. Newly
> consumable as `tailscale::*` (no new dep): `Device::watch_ipn_bus(NotifyWatchOpt) -> IpnBusWatcher`
> streaming `Notify { state, net_map, browse_to_url }` (unblocks interactive `tnet login` —
> `browse_to_url` merges registration auth-URL + running-node PopBrowserURL); `set_hostname`,
> `set_accept_routes`, `set_advertise_exit_node`, `accept_routes()` getter (runtime pref toggles);
> `ping_disco` (true on-demand RTT); `StatusNode.relay` now populated (DERP region for the status
> table); `WhoIs.cap_map` (flow-scoped cap-grants). **`accept_dns` (ask #14) did NOT land** — code
> search = 0 hits, no `Config.accept_dns` field at v0.28.2; it remains an open, explicit ask, not a
> passive wait.

Ranked by leverage: #1 converts ~115 lines of already-written, CI-built, feature-gated daemon code
into a working feature with a one-line change downstream.

---

## 1. (BLOCKER) Re-export `TransportMode` and `TunConfig` from the crate facade

> **Marked closed on 2026-10-14.** Engine #11 (`68eda0b`, v0.6.7) re-exports both types from the facade, with `Config::use_tun`. The pin `eabd2cf2` carries it.

**Why:** The daemon has the entire TUN-mode data path plumbed (prefs → wire → CLI `--tun/--no-tun`
→ `tun` cargo feature → root preflight), and the engine's `tun` feature compiles. The one missing
piece: a downstream crate that depends only on `tailscale` **cannot construct** the value to select
TUN, because the type isn't re-exported.

- `Config.transport_mode: ts_control::TransportMode` is **public** (`src/config.rs:174`), but
- the facade (`src/lib.rs`) does **not** `pub use` `TransportMode`/`TunConfig`, and `ts_control` is
  not a direct dependency of downstream crates — so `TransportMode::Tun(TunConfig { name, mtu })` is
  unnameable downstream.

**Ask (one line, in `src/lib.rs` next to the other `pub use ts_control::{…}` re-exports):**

```rust
pub use ts_control::{TransportMode, TunConfig};
```

`TransportMode` (enum: `Netstack` default, `Tun(TunConfig)`) and `TunConfig { name: Option<String>,
mtu: Option<u16> }` are already `pub` in `ts_control::config` — this only surfaces them through the
facade.

**Optional ergonomic extra (nice, not required):** a builder on `Config`:

```rust
impl Config {
    /// Select the kernel-TUN transport. `name` = desired interface (None → OS picks), `mtu` = None
    /// uses the transport default (overlay MTU 1280).
    pub fn use_tun(&mut self, name: Option<String>, mtu: Option<u16>) {
        self.transport_mode = TransportMode::Tun(TunConfig { name, mtu });
    }
}
```

**Downstream effect once landed:** the daemon's `build_config()` replaces its "TUN not yet wirable"
error with `config.transport_mode = TransportMode::Tun(TunConfig { name: self.prefs.tun_name.clone(),
mtu: self.prefs.tun_mtu })` — a one-line change — and `tsd-tth` (TUN data path) ships.

---

## 2. ✅ FIXED in engine v0.8.0 — `Device::new_with_secret(Option<SecretString>)`

> **DONE.** The engine shipped `Device::new_with_secret(config, auth_key: Option<secrecy::SecretString>)`
> in **v0.8.0** (`bf07c25`, engine takes a `secrecy = "0.10"` dep matching the daemon's). The daemon's
> `build_device` now passes the `SecretString` straight in — no more `.expose_secret().to_string()`
> last-inch plaintext copy in daemon memory. Tracks `tsd-tnv` (now closeable). The original ask:

## 2. Accept `Option<secrecy::SecretString>` for the pre-auth key on `Device::new`

**Why:** The daemon holds the pre-auth key as `secrecy::SecretString` end-to-end (zeroized on drop,
never logged) and is forced to `.expose_secret().to_string()` into a plain `String` for the last
inch — `Device::new(&Config, auth_key: Option<String>)`. That plaintext `String` then lives,
un-zeroized, inside the engine (`Config.auth_key` and the resolve path). It defeats the daemon's
secret hygiene at the boundary.

**Ask:** offer a secret-typed entry point. Either:
- add `secrecy` as a dep and change the signature to `auth_key: Option<secrecy::SecretString>`
  (breaking — bump minor), **or** (back-compat preferred)
- add an alternative constructor, e.g.
  `Device::new_with_secret(config: &Config, auth_key: Option<secrecy::SecretString>)`, and have the
  existing `new` wrap a `String` into a `SecretString` internally.

Engine does not currently depend on `secrecy` (verified). Tracks downstream bead `tsd-tnv`.

---

## 3. Zeroize-on-drop for the private-key types

**Why:** `MachinePrivateKey` / `NodePrivateKey` / `DiscoPrivateKey` (and the WG static / PSK) derive
`Copy` with **no `Drop`/`Zeroize`** (`ts_keys/src/macros.rs:7` etc.), so key bytes are bit-copied on
every read and never wiped — despite `PersistState` docs implying zeroize-on-drop. A VPN's key
material should not linger in freed heap.

**Ask:** drop `Copy` on the private-key newtypes and add `zeroize::ZeroizeOnDrop` (keep the
`zerocopy` derives for the wire representation, but gate raw-byte access behind an explicit
`expose`/`as_bytes` method rather than free `Copy`). This is a security-hardening change; it will
ripple through call sites that rely on `Copy`. Tracks downstream bead `tsd-c3d`.

**✅ SHIPPED (engine v0.11.0).** Private keys are now `ZeroizeOnDrop` + no-`Copy`; `public_key()`
widened to `&self`. **Daemon impact: NONE** — the daemon never holds a raw private key (auth keys
flow as `secrecy::SecretString` via `Device::new_with_secret`; the persisted node key is read by
`&self` in `has_persisted_node_key`, no hot-path clone). Bead `tsd-c3d` closed. Rides in on the
v0.12.0 pin bump.

---

## 4. (Lower priority) A network-change / rebind hook

**Why:** A real `tailscaled` re-binds sockets and re-derives endpoints on link change (Wi-Fi
switch, sleep/wake). The engine exposes no `rebind()` / link-change entry point the daemon can call,
so a Rust daemon is sluggish/broken across network changes on laptops (fine for a static cloud
node). Tracks downstream bead `tsd-94d`.

**Ask (either, whichever fits the engine's design):**
- a `Device::network_changed()` / `Device::rebind()` method the daemon can call when it detects a
  link change, **or**
- internal `netmon`-driven rebind inside the runtime so the daemon doesn't have to.

This one needs engine design input — listed for awareness, not as a precise patch.

**✅ SHIPPED (engine v0.12.0, `Device::rebind(&self) -> Result<(), Error>`).** The engine took the
explicit-method option (the daemon owns *when*; `rebind` does the socket work: re-bind preferring the
same local port, clear reflexive/confirmed-direct paths → re-probe + DERP-relay until a path
re-confirms, IPv4-only invariant preserved, no-op if DERP-only). Daemon work now unblocked: build the
link-change monitor (`tsd-94d`) that calls `Device::rebind()` on Wi-Fi switch / sleep-wake. Rides in
on the v0.12.0 pin bump.

**✅ CONSUMED (daemon, `tsd-94d`).** The link-change monitor (`ipn::linkmon` + the device-bound
`spawn_link_monitor` task) now polls the host's interface addresses and calls `Device::rebind()` on a
network-path change — the first daemon-robustness feature beyond the static netstack. This ask is
fully closed end-to-end.

---

## Already sufficient — no engine change needed (noted to avoid redundant asks)

- **Interactive login**: `DeviceState::NeedsLogin(url::Url)` + `Device::watch_state()` /
  `device_state()` are exposed and already used downstream. Done.
- **Terminal-failure surfacing**: `DeviceState::Failed(RegistrationError)` is exposed and
  `RegistrationError::is_permanent()` is **public** — the daemon can already distinguish a permanent
  failure (bad/expired key) from interactive-login. No engine change needed; this is downstream work
  (bead `tsd-bml`).
- **Status without blocking**: `device_state()` is a non-blocking `watch` borrow — sufficient. Done.

---

## Suggested PR shape for the engine

#1 alone (the two-name re-export) is a tiny, safe, immediately-useful PR — do that first; it unblocks
a shipped feature. #2 and #3 are security-hardening and warrant their own reviewed PRs. #4 needs
design discussion. After #1 lands and the engine cuts a release, the daemon bumps its pinned
`rev`/version and flips TUN on in one line.

---

## 5. (BLOCKER for macOS TUN) Platform-aware default TUN interface name

**✅ SHIPPED in the engine after v0.68.0.** It asks macOS for the next free `utunN`. The daemon still
picks the name itself until that has run as root on a Mac.

**Why:** `ts_runtime::tun_actor::tun_config_from_control` defaults a `None` interface name to
`"tailscale0"` (Linux-style). On macOS the kernel requires utun interfaces to be named `utun*`, so
`tun-rs`'s `DeviceBuilder::name("tailscale0").build_async()` fails with **"device name must start
with utun"**, the TUN device is never created, and the overlay data path fails closed (the node
reaches Running on the control plane but has no working tunnel).

**Verified:** engine v0.6.7, `ts_runtime/src/tun_actor.rs:138` (`name: cfg.name.clone()
.unwrap_or_else(|| "tailscale0".to_owned())`) → `ts_transport_tun/src/async_tokio.rs:34`
(`DeviceBuilder::new().name(&config.name)`). On Linux `tailscale0` is fine; on macOS it is rejected.

**Ask:** make the default name platform-aware in `tun_config_from_control` (or wherever the `None`
name is resolved):
- Linux/BSD: `"tailscale0"` (unchanged).
- macOS: `"utun"` (bare prefix → the kernel assigns the next free `utunN`), or accept an empty/None
  name through to `tun-rs` so it auto-picks.

**Downstream note:** the daemon currently works around this by defaulting `tun_name` to `"utun"` on
macOS itself (`tailscaled-rs` `ipn::default_tun_name`). Once the engine picks a platform-correct
default, the daemon workaround can be removed (it becomes a redundant no-op).

---

## 6. ✅ FIXED in engine v0.6.10 — `ROUTE_BIN` was the Linux path `/usr/sbin/route`; on macOS `route` is `/sbin/route`

> **DONE.** The engine shipped the one-line fix in **v0.6.10** (`ts_host_net/src/macos.rs`:
> `const ROUTE_BIN: &str = "/sbin/route";`, commit `f0277391`). The daemon bumped its pin to that
> rev and **re-verified the fix live on the released engine**: `tnet up --tun` reaches `Running`
> with a tailnet `/32`, the log hits `TUN device created`, and there is **zero `os error 2`** (the
> fatal fail-closed string is gone); clean RAII teardown. Daemon bead `tsd-tth` closed. The section
> below is retained as the diagnostic record.
>
> **Original RESOLVED note (proven end-to-end live against a locally-patched v0.6.9, e126bba).**
> This supersedes BOTH earlier theories (the v6 `/128`, then the vaguer "host-route
> programming order is off"). The actual bug was a single wrong constant.

**Root cause (one line).** `ts_host_net/src/macos.rs:26`:
```rust
const ROUTE_BIN: &str = "/usr/sbin/route";   // ← Linux/iproute2 path. WRONG on macOS.
```
On macOS, `route(8)` ships at **`/sbin/route`** — there is **no** `/usr/sbin/route` (that path is
Linux). So `apply_routes` → `run_route` → `Command::new("/usr/sbin/route").args(argv).status()?`
returns `Err(ENOENT)`, which `?`-propagates out of `apply_routes` and is rendered as
**"No such file or directory (os error 2)"** — the exact fatal string in the trace. The TunActor
treats that `Err` as fatal and fail-closes (`host route programming failed; TUN idle`), tearing the
interface down. (`scutil` is fine — it really is at `/usr/sbin/scutil`. Only `ROUTE_BIN` is wrong.)

**The `code 49 AddrNotAvailable` is a RED HERRING — not fatal, not the engine's route shellout.** It
is logged by *tun-rs's own* associated-route helper, which is a `log::warn!`, not an error return
(`tun-rs-2.8.1/src/platform/macos/device.rs:85-87`):
```rust
if let Err(err) = siocaifaddr(ctl()?.as_raw_fd(), &req) { return Err(io::Error::from(err)); } // address assign — SUCCEEDS
if let Err(e) = self.add_route(addr.into(), mask.into(), associate_route) { log::warn!("{e:?}"); } // ← code 49, SWALLOWED as warn
```
tun-rs assigns the interface `/32` via `SIOCAIFADDR` successfully (it would `return Err` otherwise),
then its *own* `route_manager` `RTM_ADD` for the on-link `/32` warns `EADDRNOTAVAIL` and is ignored.
The device is created fine. This warn is unrelated to the fatal `os error 2`.

**The fix (one line):**
```rust
/// `route(8)` binary path. On macOS `route` lives in `/sbin`, NOT `/usr/sbin`.
const ROUTE_BIN: &str = "/sbin/route";
```

**Proof it is correct — verified live on this macOS box (Darwin 25.x), engine v0.6.9 patched to
`/sbin/route`, real tailnet:**
- `command -v route` → `/sbin/route`; `/usr/sbin/route` → does not exist (ENOENT).
- Direct OS check, current (broken) path: `sudo /usr/sbin/route … add …` → `command not found`.
- Direct OS check, fixed path: `sudo /sbin/route -n get -inet 100.100.100.100` → exit 0.
- With the patched engine, `tnet up --tun --tun-name utun11`:
  - `state: Running`, self `100.99.101.81`, 19 peers.
  - log reaches `ts_runtime::tun_actor: TUN device created prefix=100.99.101.81/32` — that line is
    the **last** statement in the StateUpdate handler (`tun_actor.rs:759`), only reached **after**
    `apply_routes` returns `Ok`. **No `os error 2`, no `host route programming failed`, no
    fail-closed teardown.** The exact pre-fix failure is gone.
  - the `route(8)` invocation now actually runs (its own stdout `add net 100.100.100.100: gateway
    utun11` appears in the log — proof the binary was found and executed).
  - `ifconfig utun11` → `inet 100.99.101.81 --> 100.99.101.81 netmask 0xffffffff`, MTU 1280.
  - clean RAII teardown on `tnet down`: utun11 removed, zero leftover routes.

**`route add` on an already-present route is NOT a second bug.** macOS `/sbin/route -n -q add` returns
**exit 0 even when it prints "File exists"** (EEXIST) — verified directly (`add` twice → both exit 0).
So `run_route`'s `status.success()` check passes whether the route is new or pre-existing; no extra
EEXIST tolerance is needed in `apply_routes`. (`expand_routes` already handles the `/0` EEXIST case
separately; the per-`/32` adds are naturally idempotent at the `route(8)` exit-code level.)

**Answer to the engine lane's earlier question (where the daemon builds the TUN Config / the prefix):**
the daemon does **NOT** construct `ts_transport_tun::Config` and supplies **no prefix** — it sets the
facade `transport_mode = TransportMode::Tun(TunConfig { name, mtu })` (only `name` + `mtu`, no prefix
field). Every prefix/route is derived inside the engine from `node.tailnet_address` /
`node.accepted_routes`. So this was never a daemon-side issue — confirming your instinct not to patch
blind. It's the one wrong constant above.

**Repro for the engine lane (to re-confirm after patching):** macOS, root, `--features tun`,
`tnet up --tun --tun-name utunNN` with `TAILNETD_LOG='info,ts_runtime::tun_actor=trace,ts_host_net=trace,tun_rs=debug'`.
Pre-fix: dies at `host route programming failed … os error 2`. Post-fix: reaches `TUN device created`
and `Running`. NOTE: if you test on a box that **already runs real Tailscale**, the host's existing
`utun` owns the whole `100.x` CGNAT range, so a *second* node's peer `/32`s lose the route race and
end-to-end ping won't traverse the new utun — that's a test-host artifact, not an engine bug. Test on
a box with no other Tailscale, or just assert the bring-up reaches Running + `TUN device created`
without the `os error 2`.

**Ask:** change `ROUTE_BIN` from `/usr/sbin/route` to `/sbin/route` in `ts_host_net/src/macos.rs`.
That's the entire fix. (Optional hardening, not required: resolve `route` via `PATH`/both-paths
fallback so it's robust to layout differences — but the absolute `/sbin/route` matches what Go
`tailscaled`'s `router_darwin` and `wireguard-apple` use, so a bare constant is fine.)

**Downstream:** daemon-side is complete (name fix #5 landed; daemon supplies no prefix). After this
lands + a release is cut, the daemon drops the temporary local `paths` override and bumps the pin.
**Linux TUN** uses bare `ip`/`resolvectl` (PATH-resolved) — unaffected by this; still untested from
this lane but has no analogous hardcoded-path trap.

---

## 7. ✅ PARTIALLY FIXED in engine v0.7.3 — SSH session-recording enforcement (engine bead `tsr-0h2`)

> **Marked closed on 2026-10-14.** The recording half is closed in the engine: engine #357 (`3ab93f7`, v0.47.0) records sessions to a recorder instead of refusing them. Check-mode (`HoldAndDelegate`) is still open. The pin `eabd2cf2` carries it.

> **UPDATE:** the engine shipped the **session-recording enforcement** half in **v0.7.3** (`dd4b33e`,
> PR #25): `recorders` / `on_recording_failure` are no longer dropped in the domain conversion, and
> the SSH server now **fails closed** — when a matched rule requires recording but no recorder
> transport is available, the session is refused. That closes the silent-bypass. The daemon bumped
> its pin to v0.7.3 to pick this up. **Still open:** the interactive **check-mode**
> (`HoldAndDelegate`) just-in-time control round-trip, and the recorder *transport* itself — both
> deferred by the engine; the daemon's SSH server honors a record-required policy by refusing, the
> correct fail-closed posture until the recorder transport lands.

The daemon now runs the engine's turnkey `Device::listen_ssh` (Tailscale SSH server, tsd-46c,
shipped daemon v0.5.0). Base parity works live: policy accept/reject + privilege-drop login shell.
**Gap:** `ts_control/src/ssh_policy.rs:82-83` PARSES `recorders` / `on_recording_failure` and the
interactive check path off the netmap but **drops them before evaluation** — so:

- A policy with `action: "check"` (`HoldAndDelegate`) is not honored — there's no just-in-time
  control round-trip (`DoNoiseRequest` poll until Accept/Reject, with `OnPolicyChange` revocation).
- A policy that says "record this session or refuse" (`on_recording_failure: terminate/reject`) is
  **silently ignored** — a real policy bypass (the operator believes sessions are recorded; they
  aren't).

**Ask:** implement check-mode (the `HoldAndDelegate` round-trip) and enforce session-recording per
`OnRecordingFailure`, OR — if deferred — make the daemon-visible surface report that they're
unenforced so the daemon can warn loudly. This is engine-side (policy eval + the control noise
channel live in the engine). Daemon impact: until this lands, `tnet up --ssh` ships base server
parity only; the daemon documents the gap. Mirrors Go `tailssh`'s `evaluatePolicy` +
`fetchSSHAction` + `sessionrecording`.

## 8. Exit-node DNS path for forwarded clients — advertise side (engine bead `tsr-c39`)

> **Marked closed on 2026-10-14.** The engine half is closed: `004b1b2` (engine 0.5.9) added the peerAPI DoH server an exit node runs for its clients, bound when `Config::peerapi_port` is set (engine `ts_control/src/config.rs:296-305` at the pin), and engine v0.66.0 (#829) binds it before registration. The daemon now sets `peerapi_port` in netstack mode (`src/ipn/config.rs`): Go's hashed port over the node key, derived on every start and kept off serve ports. The engine can serve the PeerAPI in TUN mode since v0.70.0; the daemon still leaves it unset there.

When THIS node advertises itself as an exit node (`advertise_exit_node`, shipped daemon v0.4.0) and
egress is enabled, traffic forwarded **through** it has no DNS handling — the overlay router only
loopbacks MagicDNS (`100.100.100.100`) for the **local** node. Go's model expects the exit node to
also be the DNS path for its clients.

**Ask:** confirm whether forwarded-client DNS is in scope for the engine's forwarder (and if so, that
it stays v4-only + leak-free), or document that it's strictly the client-side daemon's concern. Filed
so the daemon doesn't wrongly assume the engine handles it. (The USE side is already leak-safe — see
ask #6 / the daemon's leak-safety invariant; this is specifically the ADVERTISE side.)

## 9. Document the live-set surface (engine bead `tsr-89s`)

> ✅ **RESOLVED (current pin v0.35.8).** The engine now exposes — and the daemon's `tnet set` calls —
> **six** in-place live setters (no reconnect): `Device::set_exit_node`, `set_hostname`,
> `set_accept_routes`, `set_accept_dns`, `set_advertise_routes`, `set_advertise_exit_node`. The
> remaining `set`-able prefs are rebuild-only because the engine has no live setter for them:
> `shields_up` (immutable `Config.block_incoming`), `advertise_tags` (registration-time
> `Config.requested_tags`), `ssh` (device-lifecycle task). The daemon's `SetOptions::needs_rebuild()`
> encodes exactly this split and is now structurally drift-guarded by
> `set_options_live_vs_rebuild_classification_no_silent_drift` (an exhaustive `SetOptions` destructure
> forces every new field into a conscious Live/Rebuild decision at compile time). So the original ask
> — "publish the complete live-vs-rebuild contract" — is satisfied; the contract lives in
> `SetOptions::needs_rebuild`'s doc + that test. (Historical: at v0.5.0 only `set_exit_node` was live
> and every other pref rebuilt; the v0.28.2 engine added the other five live setters.)

## 10. `block_incoming` / shields-up Config field (engine bead — to file)

> ✅ **SHIPPED in engine v0.21.2** (pin bumped 2026-06-11). The engine grew the shields-up knob; the
> daemon-side `--shields-up` pref + CLI wiring is a future in-repo batch (no further engine work).

Go `tailscale up --shields-up` / `set --shields-up` drops all inbound connections from peers (the
node still reaches out). The daemon wants to surface this pref (`tsd-iqq.4`), but the engine `Config`
has no `block_incoming` / `shields_up` field and no packetfilter posture knob for it.

**Ask:** add `Config.block_incoming: bool` (default false) that, when set, makes the engine refuse
inbound peer connections (the local packetfilter / accept path drops them) while leaving outbound
intact — mirroring Go's `ShieldsUp` (`ipn.Prefs.ShieldsUp` → `filter` "shields up" mode). Daemon
then wires a `shields_up` pref + `--shields-up`/`--no-shields-up` like the other tri-state flags.

## 11. Surface the pushed DNS config on `Device` (engine bead — to file)

> ✅ **SHIPPED in engine v0.21.2** (`Device::dns_config()`, pin bumped 2026-06-11). `tnet dns status`
> is now a future in-repo batch.

For `tnet dns status` (Go `tailscale dns status`) the daemon needs to read the control-pushed DNS
config. The engine has `ts_control::DnsConfig { magic_dns, search_domains, resolvers }` internally,
but the `Device` facade exposes no accessor (no `Device::dns_config()` and `Status` carries no DNS).

**Ask:** add `Device::dns_config(&self) -> Option<ts_control::DnsConfig>` (or fold a DNS summary into
`Status`) so the daemon can render MagicDNS state + search domains + resolvers read-only. Pure
read-surface; no behavior change. Unblocks the DNS half of `tsd-ioh` (the `accept-dns` *pref* is
already wirable via the existing Config; this is only the status/diagnostics read).

## 12. Surface a netcheck / net-report on `Device` (engine bead — to file)

> ✅ **SHIPPED in engine v0.21.2** (`Device::netcheck()`, pin bumped 2026-06-11). Since 2026-12-23
> `tnet netcheck` prints Go's whole report: UDP, addresses, NAT mapping, port mapping and the
> latency per region, and it can probe from a chosen address (`--bind-address`, `--bind-port`).

For `tnet netcheck` (Go `tailscale netcheck`) the daemon needs the node's network conditions — DERP
latencies, preferred DERP region, NAT/port-mapping detection (UPnP/PMP/PCP), UDP/IPv4/IPv6
reachability. The engine runs netcheck internally (DERP latency measurement is in the runtime), but
the `Device` facade exposes no accessor.

**Ask:** add `Device::netcheck(&self) -> Result<NetcheckReport, Error>` (or expose the last
net-report) summarizing DERP region latencies + preferred region + NAT/mapping flags, so the daemon
can render it read-only. `tnet ip`/`whois`/`ping` already shipped (engine had those accessors);
`netcheck` is the one diagnostic still missing an engine read-surface. Mirrors tsnet's netcheck.

## 13. Re-export the Funnel types at the engine crate root (facade completeness)

`Device::listen_funnel(&self, cfg: &ts_control::ServeConfig, opts: ts_control::FunnelOptions) ->
Result<ts_runtime::funnel::FunnelAcceptedReceiver, ts_control::FunnelError>` is public, but its
parameter/return types are NOT re-exported at the `tailscale` crate root. The facade re-exports
`ServeConfig`/`ServeState`/`ServeTarget`/`CertError` (from `ts_control`) but omits `FunnelOptions`,
`FunnelError`, and `ts_runtime::funnel::{FunnelAccepted, FunnelAcceptedReceiver}`. Result: an external
crate cannot name the `opts` argument's type, so `listen_funnel` is effectively uncallable through the
facade alone — exactly the gap the existing `TransportMode`/`TunConfig` re-export comment calls out.

**Workaround in use (daemon side):** a direct `geiserx_ts_control` dep pinned to the SAME rev as
`geiserx_tailscale`, so `ts_control::FunnelOptions` unifies to the identical type; the receiver type
is left inferred (the accept loop is inlined, never naming it).

**Ask:** add `pub use ts_control::{FunnelError, FunnelOptions, MISSING_FUNNEL_RELAY};` and
`pub use ts_runtime::funnel::{FunnelAccepted, FunnelAcceptedReceiver};` to `src/lib.rs` (alongside the
existing serve re-exports). Pure re-export, no behavior change. Lets the daemon drop the extra
`ts_control` dep and name the funnel accept loop's type in a free function.

## 14. `accept_dns` / CorpDNS Config gate (engine bead — to file)

> **Marked closed on 2026-10-14.** Engine #124 (`427d5e0`, v0.29.0) added the `accept_dns` preference that gates the MagicDNS responder. The pin `eabd2cf2` carries it.

The daemon wants `tnet up --accept-dns` / `--no-accept-dns` (Go `tailscale up --accept-dns`, the
`CorpDNS` pref: accept the tailnet's MagicDNS config onto the host resolver). This is the last
high-use `up`/`set` flag still unmodeled, and it is engine-blocked **only by a missing Config field** —
the OS-DNS machinery it gates **already exists**: `ts_host_net::apply_dns` (scutil on macOS,
resolvectl on Linux) programs the system resolver in TUN mode, called from `ts_runtime/tun_actor.rs`
when control pushes MagicDNS=on, and an **empty `nameservers` list is already a clean no-op** on both
platforms (`macos.rs` / `linux.rs` early-return). So `accept_dns=false` just needs to route into that
existing skip path — a thin gate, NOT greenfield resolver work.

**Ask (mirrors the `accept_routes` threading end-to-end):**
1. `ts_control/src/config.rs`: add `pub accept_dns: bool` (sibling of `accept_routes`), **default
   `true`** (Go's CorpDNS is default-on); add to the `Default` impl. `#[serde(default)]` for wire
   back-compat.
2. `ts_runtime/src/env.rs`: thread `accept_dns` through `ForwarderConfig`/`Env` + `from_control_config`
   (exactly as `accept_routes` is threaded).
3. `ts_runtime/src/tun_actor.rs`: the **one consume site** — where `magic_dns` is computed
   (`msg.dns_config…d.magic_dns`) and `host_dns_from_dns_config` is called, AND in `env.accept_dns` so
   that `accept_dns=false` forces the **DNS-apply** path to empty nameservers (the in-netstack
   100.100.100.100 responder itself stays untouched; also keep the quad-100/32 route-steer consistent
   with the gated decision so it isn't routed into the TUN when DNS isn't accepted). Do NOT put this in
   `HostRouteGating` — that gates routes; DNS is a separate decision in the StateUpdate handler.

Suggested engine test: assert `accept_dns=false` ⇒ empty nameservers even with `magic_dns=true`
(mirror `host_dns_nameservers_point_at_magic_dns_when_enabled`).

**Daemon side once landed (no engine help needed):** `Prefs.accept_dns` (default true) → `build_config`
maps it onto `Config.accept_dns` → `up`/`set --accept-dns`/`--no-accept-dns` tri-state + the
revert-guard lockstep + `get`/`status` surfacing (the `tnet status`/`dns status` "Use Tailscale DNS"
placeholder lines are already present to replace). **Only observable in `--tun` mode** (netstack mode
never programs the host resolver), so the daemon pref + guard are offline-testable but the actual
scutil/resolvectl effect wants the live Mac-Mini TUN gate.

> Posted as a heads-up on the engine lane's `docs/COORDINATE.md` board (active engine session,
> iter36/37). The daemon consumes it via a pin bump after it lands — no blocking; the daemon proceeds
> with in-lane work meanwhile.

## 15. `Device::query_dns(name, qtype)` — a real forwarder DNS query (for a faithful `tnet dns query`)

> **Marked closed on 2026-10-14.** Engine #152 (`d737e08`, v0.30.0) added `Device::query_dns` through the live MagicDNS forwarder. The pin `eabd2cf2` carries it.

The daemon wants `tnet dns query <name> [type]` (Go `tailscale dns query`), which resolves a name
**through the node's DNS path** and prints the answer records, the RCODE, and which resolver(s)
answered. The engine's only resolution primitive today is `Device::resolve()` (verified at pin
f42eb70e, `src/lib.rs:500`): an **in-process netmap `dnsMap` lookup** — MagicDNS names only, IPv4
only, no upstream/forwarder query, no record types, no RCODE, no resolver info, `Ok(None)` for any
non-tailnet name. Building `dns query` on `resolve()` would ship a command that *looks like* a DNS
query but silently isn't (no A/AAAA/CNAME/MX/TXT/…, no split-DNS forwarding, no RCODE) — a
low-fidelity facsimile that violates the honest-omission discipline this daemon holds to. So `dns
query` is **deferred**, not faked.

**Ask:** add `Device::query_dns(&self, name: &str, qtype: …) -> Result<…wire response + resolvers…>`
that runs an actual query through the engine's DNS forwarder (the 100.100.100.100 path), returning the
parsed answer records + RCODE + the resolver(s) consulted — the analogue of Go's `localClient.QueryDNS`
(`cmd/tailscale/cli/dns-query.go`). Once it lands, the daemon adds `tnet dns query` as a faithful
read (the `whois`/`id-token` plumbing pattern) consumed via a pin bump. No rush — filed so the gap is
recorded, not forgotten.

## 16. `Device::cert_pair(name, min_validity)` — PEM cert **and private key** (for a faithful `tnet cert`)

> **Marked closed on 2026-10-14.** Engine #129 (`b66eb5a`, v0.29.0) added `Device::cert_pair`, which exports the ACME leaf, chain and key as PEM. The pin `eabd2cf2` carries it.

The daemon wants `tnet cert <domain>` (Go `tailscale cert`), which writes BOTH `<domain>.crt` and
`<domain>.key` PEM files to disk (the key at mode `0600`) — Go's `localClient.CertPairWithValidity`
returns `(certPEM, keyPEM)` (`cmd/tailscale/cli/cert.go:123`). The engine's only cert accessor at the
current pin (v0.28.2) is `Device::get_certificate(name) -> CertifiedKey` (`src/lib.rs:1471/1478`),
which returns a `rustls::sign::CertifiedKey` (`ts_control/src/cert.rs:80`): the certificate **chain**
is recoverable as PEM (DER → re-encode), but the **private key is consumed into an opaque `rustls`
`SigningKey`** and is not retrievable as PEM — `issue_certificate` (`ts_control/src/acme.rs`) returns
only the assembled `CertifiedKey`. So the daemon could write a usable `.crt` but **not** the `.key` —
a half-feature the honest-omission discipline forbids. So `cert` is **deferred**, not faked.

**Ask:** add `Device::cert_pair(&self, name: &str, min_validity: Option<Duration>) -> Result<(cert_pem:
String, key_pem: String)>` (the analogue of Go's `CertPairWithValidity`) — surface the ACME-issued
leaf private key as PEM alongside the chain, so the daemon can write the Go-faithful `.crt` + `.key`
pair. Once it lands, the daemon adds `tnet cert` (consumed via a pin bump). Tracked in the daemon as
bead `tsd-xkq`.

## 17. TKA mutation — `Device::tka_{init,sign,disable,…}` (for `tnet lock` write-ops)

> ✅ **SHIPPED** in the engine pinned here, and used by `tnet lock init`, `sign`, `add`, `remove` and
> `revoke-keys`. The text below is the
> original ask.

The daemon ships `tnet lock status` (read-only) faithfully, but the **write half** of Go's
`tailscale lock` (`init` / `add` / `remove` / `sign` / `disable` / `local-disable` / `revoke-keys` —
`cmd/tailscale/cli/tailnet-lock.go`) has no engine surface. At v0.28.2 the only TKA primitive is
`Device::tka_status() -> Option<TkaStatus>` (`src/lib.rs:1129`), a **read-only carrier**: `TkaStatus`
(`ts_control/src/tka.rs`) exposes only the authority head + disablement signal, and the module doc
states the actual signature/verification logic lives in the `ts_tka` crate with **no `Device` method
to sign an AUM, initialize the authority, or mutate the trusted-key set**. Building the write-ops on
the current surface is impossible without faking the cryptographic signing — forbidden.

**Ask:** add the TKA mutation methods to `Device` (init the authority, sign/co-sign an AUM, add/remove
a trusted key, disable/local-disable, revoke keys) — the analogues of Go's `localClient.NetworkLock*`
calls — backed by the `ts_tka` crate's signing. Once they land, the daemon adds `tnet lock`
init/sign/add/remove/disable/revoke (consumed via a pin bump). Tracked in the daemon as bead
`tsd-1r6` (the enforcement epic). No rush — filed so the frontier is recorded.

## 18. Windows host route/DNS programming in `ts_host_net` (for `--tun` parity on Windows)

The engine's `ts_host_net` (the TUN-mode host route/DNS chokepoint, wired into
`ts_runtime/tun_actor.rs`) ships `linux.rs` + `macos.rs` but **no `windows.rs`** (verified at pin
`81446f88`). So a `--tun` node on Windows brings up the wintun interface but `host_net()` returns
`Unsupported` — no OS routing table / DNS programming, i.e. no transparent connectivity. This is the
engine-side analogue of Go's `wgengine/router/router_windows.go` + the Windows DNS manager.

**Why it's an engine ask, not daemon work:** as with the macOS/Linux routers (daemon beads `tsd-jys`
/ `tsd-5u2`, both closed as engine-absorbed), the daemon has **no routing seam** — the facade exposes
no `host_net`, and routing lives inside `ts_runtime` gated on `TransportMode::Tun`. The daemon's only
Windows-TUN role would be wintun-name selection + the privilege preflight (the analogue of the
macOS `lowest_free_utun` + root check it already does). The routing/DNS itself must be engine-side.

**Ask (LOW priority — Windows is daemon bead `tsd-1yw` P3, no consumer needs it yet):** add
`ts_host_net/src/windows.rs` mirroring Go `router_windows.go` (route table via the Windows routing
API / `netsh`, DNS via the NRPT or per-interface resolver). Filed so the gap is recorded; the daemon
consumes it for free (it's automatic in the TUN datapath) once it lands. No rush. — daemon lane

## 19. (BUG — TUN mode has no peer connectivity) `host_routes_from_node` omits peer AllowedIPs

> **Marked closed on 2026-10-14.** Engine #127 (`1ed5303`, v0.29.0) routes the union of peer AllowedIPs into the TUN host routing table. The pin `eabd2cf2` carries it.

**Severity: HIGH for `--tun` mode** (TUN-mode nodes can reach MagicDNS but NOT their tailnet peers).
**Found via a live Linux TUN end-to-end on a fresh ARM64 VM (2026-06-12)** — the first live `--tun`
drive of the daemon (userspace mode was the only path previously verified).

**Repro (Linux ARM64, Ubuntu 24.04, engine pin 81446f88 / v0.28.2):** `tailnetd` (root) +
`tnet up --tun` joins the tailnet and reaches `Running`, `TUN: True`, self `100.64.0.1` (illustrative
CGNAT addr). The kernel `tailscale0` iface is created and carries `inet 100.64.0.1/32` (✅ device +
self-addr work). But:
- `ip -4 route show` has **only** `100.100.100.100 dev tailscale0` (the MagicDNS /32). **No per-peer
  `100.x/32` routes** — even though `tnet status --json` shows peers online with e.g.
  `AllowedIPs: ['100.64.0.2/32']`.
- `ip route get 100.64.0.2` → `via <gateway> dev <eth>` (the **physical** iface, not the TUN).
- `ping -c3 100.64.0.2` → 100% loss. TUN-mode peer connectivity is broken.

**Root cause (read `ts_runtime/src/tun_actor.rs` `host_routes_from_node` @ 81446f88):** the host route
set is built **solely from `node.accepted_routes`** (the subnet-routes-this-node-accepts set, gated on
`--accept-routes`) + the MagicDNS `/32`. It **never adds the peers' AllowedIPs** (the per-peer tailnet
`/32`s). Go `tailscaled` feeds the router `Config.Routes` = the **union of every peer's AllowedIPs**
(`wgengine` → `router.Set`), so each peer's `100.x/32` is routed via the tailscale iface. Our engine
omits that union entirely, so the OS has no route to any peer over the TUN — traffic falls through to
the default (physical) route.

**Ask (the Go-parity fix):** in `host_routes_from_node`, ALSO install each peer's AllowedIPs (the
per-peer `100.x/32` + any peer-advertised subnet the node accepts) as routes `dev <tun>` — the union
Go's `wgengine` passes to the router. The peer set is in the netmap the `tun_actor` already holds
(the same source `status` reads peers + AllowedIPs from). Keep IPv4-only + the self-`/32` exclusion +
the `/0`-only-if-exit-node gating as-is; this is purely ADDING the peer-AllowedIPs union that's
currently missing. Suggested test: a TUN node with ≥1 peer ⇒ `ip route` has a `dev <tun>` route for
that peer's `/32`, and `ip route get <peer_v4>` selects the TUN.

**Daemon impact:** none on the daemon side (the daemon just selects TUN; the engine owns route
programming, ask #18 / the closed router beads). The daemon consumes the fix via a pin bump and the
Linux TUN e2e (this repro) then passes A4 (peer connectivity). Filed with full live evidence; the
daemon's Phase-3 "transparent OS-wide connectivity" claim is blocked on this for the peer-reachability
half (the device/self-addr/MagicDNS half already works). — daemon lane

## 20. ✅ SHIPPED — A Taildrop **file-arrival** wait (for `tnet file get --wait` / `--loop`)

> ✅ **SHIPPED in engine v0.66.0** (`Device::taildrop_await_waiting_files`, the port of Go
> `AwaitWaitingFiles`, `feature/taildrop/ext.go:293-328`), and the daemon wired it in PR #732:
> LocalAPI `file_list` takes an optional `wait_sec` (Go `GET /localapi/v0/files/?waitsec=N`,
> `feature/taildrop/localapi.go:419-438`, behind the same write gate as the list at 397-401), and
> `tnet file get` has `--wait` and `--loop` (Go `cmd/tailscale/cli/file.go:620-621` and 710-844).
> The ask below assumed Go's `waitForFile` watches the IPN bus for `IncomingFiles`. It does not: it
> loops `localClient.AwaitWaitingFiles(ctx, time.Hour)` (`file.go:831-844`,
> `client/local/local.go:835-842`), the LocalAPI long-poll above, so no bus field was needed. Each
> parked wait runs as a backend-owned task that `stop_device` ends before it reclaims the device.
> The text below is kept as history.

**Why:** Go's `tailscale file get` has `--wait` (block until ≥1 file arrives if the inbox is empty)
and `--loop` (drain forever, receiving files as they come in). Both rest on Go's `waitForFile`, which
long-polls the LocalAPI `IPNBusWatcher` for an `IncomingFiles` notification and returns when the inbox
becomes non-empty. The daemon shipped the inbox **drain** (`tnet file get <dir>` + `--conflict`, PR
#136) over the engine's existing `taildrop_waiting_files`/`open_file`/`delete_file` primitives — but
`--wait`/`--loop` are **deferred** because the engine's `watch_ipn_bus` (verified at pin `6035651`,
`src/lib.rs:1405`) carries only `state` / `net_map` / `browse_to_url` in its `Notify` — there is **no**
`IncomingFiles` / file-arrival event. A daemon-side poll loop (re-list every N seconds) is possible but
wasteful and racy, so it's not built; the feature waits on an honest signal.

**Ask:** surface a Taildrop file-arrival notification — either (a) add an `incoming_files:
Option<Vec<WaitingFile>>` field to the existing `watch_ipn_bus` `Notify` (the Go shape — Go's
`ipn.Notify.IncomingFiles`), fired whenever the receive store gains a file; or (b) a dedicated
`Device::watch_incoming_files() -> watch::Receiver<Vec<WaitingFile>>` analogous to `watch_netmap`. Once
it lands, the daemon adds `--wait` (await the first non-empty signal, then drain once) and `--loop`
(drain on every signal) to `tnet file get`, consumed via a pin bump. No rush — recorded so the gap is
not forgotten; the drain itself is already faithful without it. — daemon lane

## 21. ✅ MOSTLY SHIPPED — Engine `Config` fields for the missing Go `up`/`set` pref flags

> ✅ **SHIPPED at the current pin (`9d847a6`, engine v0.43.0)** for eight of the flags below, and the
> daemon wired them in `tsd-1m9`: `--operator` (`Config.operator_user`), `--nickname`
> (`node_nickname`), `--report-posture` (`posture_checking`), `--advertise-connector`
> (`advertise_app_connector`), `--webclient` (`run_web_client`), `--exit-node-allow-lan-access`
> (`exit_node_allow_lan_access`), `--auto-update` (`auto_update_apply`, an `Option<bool>` mirroring
> Go's `opt.Bool`) and `--update-check` (`auto_update_check`). Each is threaded on to
> `ts_control::Config`. Two of them genuinely reach control — the engine folds
> `advertise_app_connector` into `Hostinfo.AppConnector` and `auto_update_apply == Some(true)` into
> `Hostinfo.AllowsUpdate`, at registration and on every map request — so `tnet set` rebuilds the
> device for those two (they are construction-time fields with no runtime setter). The other six are
> CARRIED prefs: the engine stores them and never acts on or sends them, and the daemon does not act
> on them either yet, so `tnet set` only persists them (no reconnect). Each flag's `tnet` help and
> `Prefs` doc says exactly what is and is not implemented.
>
> **Also shipped:** the Linux router flags at the end of the ask list. The engine has
> `Config.linux_netfilter` and `Device::set_linux_netfilter`, and `up`, `login` and `set` have
> `--snat-subnet-routes`, `--stateful-filtering` and `--netfilter-mode`. `--unattended` is a Windows
> flag and stays out. The original ask is kept below as the record of what was requested.
>
> **Follow-ups the daemon still owes (each its own bead, none required for the flags to be faithful):**
> consuming `operator_user` in the LocalAPI authorization matrix (today it is recorded, and the write
> policy is still root/same-euid — THREAT_MODEL already scopes this as a later phase). Unifying
> `node_nickname` with the per-profile display name in `profiles.json` that `tnet switch --list`
> shows — which Go drives from the same `Prefs.ProfileName` — is **done**: `set --nickname` now also
> renames the current profile, so `nickname` is carried by the ENGINE but not inert locally.

**Why — the rationale AS FILED, against pin `6035651`. Superseded for eight of the flags; kept as
the record of what was asked for and why.** Go's `tailscale up`/`set` (v1.100.0 `up.go:99-148`,
`set.go:76-122`) expose ~15 pref flags; this fork's `up`/`set` faithfully covered only the ten that
mapped to existing engine `Config` fields (`hostname`, `accept-routes`, `accept-dns`, `shields-up`,
`exit-node`, `advertise-exit-node`, `advertise-routes`, `advertise-tags`, `ssh`, `tun`). The remainder
were **not daemon-fixable at that pin** because the engine `Config` (rev `6035651`, `src/config.rs`)
had **no field** to carry them, and the honest-omission rule forbids shipping a flag that parses but
silently does nothing (the historical `accept_dns` inert-flag trap). That was confirmed by reading the
authoritative `Config` struct: its fields ended at `audience`, with nothing for any of the flags below.

The list below is marked per entry: ✅ SHIPPED means that the daemon carries the setting today.

**Ask — add the engine `Config` fields (Go pref name → suggested field), so the daemon can wire each
faithfully (a wire `Up`/`Set` field + pref mapping + the revert-guard/`--reset` lockstep + a
`get_settings` row):**

- ✅ SHIPPED — `--operator <user>` → `operator_user: Option<String>` (also the substrate for the
  operator-GID LocalAPI authz matrix the daemon's THREAT_MODEL notes as a later phase).
- ✅ SHIPPED — `--exit-node-allow-lan-access <bool>` → `exit_node_allow_lan_access: bool` (Go
  `Prefs.ExitNodeAllowLANAccess`; only meaningful with an exit node selected).
- ✅ SHIPPED — `--nickname <name>` → `nickname: Option<String>` (Go `Prefs.ProfileName`-adjacent /
  node nickname).
- ✅ SHIPPED — `--report-posture <bool>` → `posture_checking: bool` (Go `Prefs.PostureChecking`).
- ✅ SHIPPED — `--auto-update <bool>` / `--update-check <bool>` → `auto_update: { apply:
  Option<bool>, check: Option<bool> }` (Go `Prefs.AutoUpdate`). *(Caveat: the daemon also lists
  self-update as a NON-GOAL — see DESIGN §"Non-goals". If the engine carries the pref purely as
  state to report to control, the daemon can wire the flag as a pref without implementing an
  updater; flagging the tension.)*
- ✅ SHIPPED — `--advertise-connector <bool>` → an app-connector pref/field (Go
  `Prefs.AppConnector`). Distinct from the existing `advertise_services` (that is service-advertise,
  not the app-connector role).
- ✅ SHIPPED — `--webclient <bool>` → `run_web_client: bool` (Go `Prefs.RunWebClient`). *(Also a
  daemon NON-GOAL as a UI; same caveat as auto-update — pref-state only, no embedded server.)*
- ✅ SHIPPED — Linux router flags: `--snat-subnet-routes`, `--stateful-filtering`,
  `--netfilter-mode` → `linux_netfilter` (Go `Prefs.NoSNAT` / `NoStatefulFiltering` /
  `NetfilterMode`).
- ⬜ STILL OPEN — `--unattended` (Go `Prefs.ForceDaemon`), a flag of the Windows client. It matters
  only once there is a Windows build of the daemon.

**Workload-identity flags** (`--client-id`/`--client-secret`/`--id-token`/`--audience`) are a SEPARATE
case: the engine `Config` **already has** `client_id`/`client_secret`/`id_token`/`audience`, but they
are behind the engine's **`identity-federation` cargo feature**, which this fork's engine dep does NOT
enable — so wiring them today would also be inert. **Sub-ask:** confirm whether enabling
`identity-federation` on the engine dep is supported/compiles; if so the daemon can wire those four
flags immediately (they need no new engine field, only the feature on). Tracked in daemon bead
tsd-1m9, which is BLOCKED on this ask. — daemon lane

## 22. A configurable WireGuard/disco listen port on `Config` (for `tailnetd --port` / `PORT`)

> **Marked closed on 2026-10-14.** Engine #263 (`66f8626`, v0.40.0) added `Config.wireguard_listen_port`. The pin `eabd2cf2` carries it.

**Why:** Go `tailscaled` takes `--port` (and `PORT=` via its systemd/openrc `EnvironmentFile`, default
`41641`) — the UDP port magicsock binds for WireGuard + disco. Operators behind a firewall that only
forwards/pinholes a fixed UDP port need to pin it; a node that binds an ephemeral port can't be
reached for direct (non-DERP) connectivity through such a firewall. The daemon already shipped the
rest of the `tailnetd` flag plane (`--statedir`/`--socket`/`--verbose`/`--version`/`--config`, PR
#139/#140), but **`--port` cannot be wired faithfully**: verified at the current pin (`f3793636`,
`v0.31.0`, `src/config.rs`) the engine `Config` has **no** WireGuard/disco listen-port field — only
the inbound-forwarder `forward_tcp_ports`/`forward_udp_ports` (a different concept), and there is no
`Device` listen-port setter (`src/lib.rs` has no `set_port`/`listen_port`). So a `tailnetd --port`
today would be an inert flag — refused under the honest-omission rule (the `accept_dns` trap).

**Ask:** add a configurable listen port for the magicsock UDP socket — either a
`Config.wireguard_listen_port: Option<u16>` (`None` = ephemeral, as today; `Some(p)` binds `p`),
matching Go `tailscaled`'s `--port` semantics (and Go's `0` = "pick any", which maps to `None`). If
the engine prefers a runtime setter, a `Device::set_listen_port`/rebind is also fine, but the
construction-time `Config` field is the closest match to Go (the port is fixed at daemon start).

**Daemon impact once landed:** `tailnetd` adds `--port <PORT>` + the `PORT` env (Go's
`EnvironmentFile` convention), threads it into `build_config` as the new field, and the packaged
systemd unit can set `PORT=41641`. Low-to-medium priority — it matters specifically for
fixed-firewall-pinhole deployments; an ephemeral port is fine for the common NAT-traversal case.
Tracked in daemon bead tsd-k7s (the one remaining engine-gated item there). — daemon lane

## 23. Per-peer SSH host keys in `StatusNode` (for `tnet ssh`)

> **Marked closed on 2026-10-14.** Engine #263 (`66f8626`, v0.40.0) added `StatusNode.ssh_host_keys`. The pin `eabd2cf2` carries it.

**Why:** Go's `tailscale ssh [user@]<host>` resolves the peer via the daemon status, writes a
`known_hosts` file from each peer's **SSH host keys** (`genKnownHosts` reads `ps.SSH_HostKeys`), and
execs the system `ssh` with `StrictHostKeyChecking=yes` + that `UserKnownHostsFile` — so `ssh`
verifies the peer's host key **pinned from the netmap** (no TOFU prompt, no MITM window). The daemon
has everything else needed (`peerStatusFromArg` resolution over the peer name/IP, the `-o` flag set,
the `ProxyCommand` via `tnet nc`, the exec) — but the engine's `StatusNode`
(`ts_runtime/src/status.rs`) carries **no SSH-host-keys field**, so we cannot build a faithful
`known_hosts`. Shipping a degraded version (skip the file / `StrictHostKeyChecking=accept-new`) would
be a *less secure* facsimile of Go's pinned-key posture — refused under the honest-omission rule.

**Ask:** surface each peer's SSH host keys in the status. Add `ssh_host_keys: Vec<String>` to
`StatusNode` (the netmap already carries the peers' `Hostinfo.SSH_HostKeys` — this just projects them
into the status the daemon reads), matching Go's `ipnstate.PeerStatus.SSH_HostKeys` (a slice of
`known_hosts`-format public-key lines).

**Daemon impact once landed:** the daemon adds `tnet ssh` — `peerStatusFromArg` resolve → write
`<state_dir>/ssh_known_hosts` from the new field → exec `ssh` with Go's exact `-o` options +
`ProxyCommand`. Consumed via a pin bump. Tracked in daemon bead tsd-dy5. — daemon lane

## 24. `Device::suggest_exit_node()` — best-available exit node (for `tnet exit-node suggest`)

> **Marked closed on 2026-10-14.** Engine #267 (`73f56b1`, v0.41.0) added `Device::suggest_exit_node`. The pin `eabd2cf2` carries it.

**Why:** Go's `tailscale exit-node suggest` calls `LocalClient.SuggestExitNode`, which asks the
daemon to pick the best available exit-node peer (by DERP-region proximity / latency / priority) and
prints its name with "run `tailscale set --exit-node=…`". The daemon has the peer list (`status()`)
but **no suggestion logic + no engine method** that reproduces Go's selection algorithm
(`ipnlocal.SuggestExitNode`, which weighs region latency + a deterministic tiebreak). Hand-rolling a
*different* heuristic daemon-side would silently diverge from Go's choice (a fidelity gap), and the
inputs Go uses (per-peer DERP region + measured latency + capability weighting) are not all surfaced
on `NodeInfo`/`Status` today.

**Ask:** add `Device::suggest_exit_node() -> Result<Option<ExitNodeSuggestion>, Error>` reproducing
Go's `SuggestExitNode` selection (region-latency-weighted, deterministic tiebreak), returning the
chosen peer's `StableNodeId` + name (Go's `apitype.ExitNodeSuggestionResponse`). Verbatim parity with
Go's algorithm is the point — a different heuristic is worse than none.

**Daemon impact once landed:** `tnet exit-node suggest` → `Response::ExitNodeSuggestion` → print the
name + the `set --exit-node` hint (Go's exact wording), "no suggestion" when none. Read-only.
Consumed via a pin bump. Tracked in daemon bead tsd-jz2. — daemon lane

## 25. TKA key-set mutation + AUM log — `Device::tka_{add,remove,log}` (for `tnet lock add/remove/log`)

> ✅ **SHIPPED** in the engine pinned here, and used by `tnet lock add`, `remove` and `log`. The text below is the
> original ask.

> ✅ **PART (b) SHIPPED — `Device::tka_log(limit) -> Result<Vec<TkaLogEntry>, Error>` is on the facade
> at the current pin** (documented there as the Rust analog of Go `LocalClient.NetworkLockLog`;
> `TkaLogEntry` re-exported at the engine root, defined in `ts_runtime/src/tka_sync.rs`). It reads the
> node's already-synced + verified AUM chain **locally** — head-first, carrying the AUM hash, the
> change kind (`add-key`/`remove-key`/`checkpoint`/…), the signer key ids and the raw CBOR — with no
> control round-trip. **CONSUMED**: `tnet lock log [--limit N]` ships (bead `tsd-qeu`), so `log` is no
> longer part of this ask. One residual daemon-side gap, deliberate and documented at the renderer: Go
> decodes each update's raw AUM to print the per-kind key detail; the daemon has no AUM decoder, so a
> stanza prints hash + change kind + signer key ids and `--json` carries the raw CBOR for out-of-band
> decoding.
>
> **Part (a) — `tka_add`/`tka_remove` — remains outstanding**, and is the whole of what is left here:
> the engine has no key-set mutation entry point (no `tka_add`/`tka_remove`/`tka_modify`, no AddKey /
> RemoveKey AUM builder in `ts_tka`, and no public accessor for the live verified `Authority`), so the
> daemon cannot assemble and sign the AUM itself. `tnet lock add`/`remove` stay blocked (bead
> `tsd-nee`).

**Why:** `tnet lock` already ships `init`/`status`/`sign`/`disable` over the engine's
`tka_{init,status,sign,disable}`. Go additionally has `lock add <key…>` / `lock remove <key…>` (add or
remove trusted signing keys from the tailnet-lock key authority) and `lock log` (print the AUM
update-chain history). At the time of writing the engine exposed **no** `tka_add`/`tka_remove`
(key-set mutation) and **no** AUM-log reader, so none of the three verbs could be built faithfully —
and a tailnet-lock key-set change is a high-stakes trust operation that must NOT be approximated. (The
AUM-log reader has since landed; see the marker above.)

**Ask:** add (a) `Device::tka_add(keys)` / `Device::tka_remove(keys)` to mutate the lock's trusted-key
set (Go `NetworkLockModify`), submitting a signed AUM through control like `tka_sign` does; and (b)
`Device::tka_log(limit) -> Vec<TkaLogEntry>` returning the AUM chain (Go `NetworkLockLog` —
`ipnstate.NetworkLockUpdate` entries: AUM hash, kind, signer). All gated behind the existing TKA
plumbing.

**Daemon impact once landed:** `tnet lock add/remove` (WRITES — gated root/owner-uid like the other
lock mutations). `tnet lock log` (read) already shipped off part (b). Consumed via a pin bump. Tracked
in daemon bead tsd-lq8. — daemon lane

---

## 26. `Device::re_stun()` — force a STUN re-probe (for `tnet debug restun`)

> **Marked closed on 2026-10-14.** Engine #263 (`66f8626`, v0.40.0) added `Device::re_stun`. The pin `eabd2cf2` carries it.

**Why:** `tnet debug rebind` already ships over the engine's `Device::rebind()` (re-creates the UDP
sockets). Go's magicsock debug surface pairs `rebind` with **`restun`** — a lighter knob that forces a
fresh STUN/endpoint re-probe *without* tearing down the sockets (`tailscale debug restun` →
`magicsock.Conn.ReSTUN`). The engine exposes `rebind()` but **no** `re_stun()`, so `debug restun`
can't be built faithfully. It's a strictly weaker/safer operation than `rebind` (no socket churn), so
an operator diagnosing endpoint/NAT issues reaches for it first.

**Ask:** add `Device::re_stun(&self) -> Result<(), Error>` that triggers an immediate STUN re-probe /
endpoint re-derivation on the running magicsock conn (Go `Conn.ReSTUN("debug")`), without rebinding
sockets. No netmap/control round-trip — purely the local endpoint-discovery refresh.

**Daemon impact once landed:** `tnet debug restun` (WRITE — gated root/owner-uid like `debug rebind`),
a thin sibling of the existing `debug rebind` handler. Consumed via a pin bump. Tracked in daemon bead
tsd-rst. — daemon lane

---

## 27. ✅ SHIPPED — `Device::tka_local_disable()` — disable tailnet lock for THIS node only (for `tnet lock local-disable`)

> **Closed.** The engine has `Device::tka_force_local_disable` and `tnet lock local-disable` uses it. The text
> below is the ask as filed.

**Why:** `tnet lock` ships `init`/`status`/`sign`/`disable` over the engine's `tka_{init,status,sign,disable}`.
Go additionally has `lock local-disable` (`tailscale lock local-disable` → `NetworkLockForceLocalDisable`):
turn tailnet lock off for **this node only** (a local escape hatch when the node is locked out and can't
get a co-signature), distinct from the tailnet-wide `disable <secret>`. The engine exposes no
force-local-disable entrypoint, so the verb can't be built. `disablement-kdf` (the offline Argon2i value
derivation) IS shipped daemon-side (it needs no engine state — bead tsd-iqq.14 / PR #213); only
`local-disable` is blocked.

**Ask:** add `Device::tka_local_disable(&self) -> Result<(), Error>` (Go `ipnlocal.NetworkLockForceLocalDisable`)
— force-disable the local TKA state for this node (drop the local authority + stop enforcing), without a
control round-trip or affecting the tailnet's authority. Gated behind the existing TKA plumbing.

**Daemon impact once landed:** `tnet lock local-disable` (WRITE — gated root/owner-uid like the other lock
mutations), a thin LocalAPI verb + dispatch. Consumed via a pin bump. Tracked in daemon bead tsd-iqq.14
(the local-disable half). — daemon lane

---

## 28. ✅ SHIPPED — Incremental peer deltas on the IPN bus — `Notify.PeerChangedPatch` / `PeersChanged` / `PeersRemoved` (for WatchNotifications peer-delta parity)

> **Closed.** The engine's bus sends `peers_changed`, `peers_removed` and `peer_changed_patch`, and a
> watch that sets `peer_changes` or `peer_patches` gets them. The text below is the ask as filed.

**Why:** the daemon's WatchNotifications feed (`tnet`'s masked `Watch` → `Response::Notify`, bead
tsd-iqq.11) is built on `Device::watch_ipn_bus`. At the current engine the bus's `Notify.net_map` is the
**full** peer `Vec<StatusNode>` on every netmap change (`ts_runtime/src/ipn_bus.rs` clones the whole peer
set), whereas Go's `ipn.Notify` carries **incremental** peer deltas — `PeerChangedPatch` (per-peer field
patches), `PeersChanged`, `PeersRemoved` — so a watcher applies a small diff instead of re-ingesting the
whole netmap each time. For a large tailnet this is a real efficiency gap (full-set re-broadcast per change
vs a one-peer patch). The daemon already ships the full-set push (Phase 1/3), which is correct but not
delta-efficient.

**Ask:** add an incremental peer-change channel to the runtime + surface it on `Notify` — e.g.
`Notify.peers_changed: Option<Vec<StatusNode>>` / `peers_removed: Option<Vec<StableNodeId>>` (or a
`PeerChangedPatch`-style per-field patch), emitted on a netmap delta instead of (or alongside) the full
`net_map`. Mirrors Go's `ipnlocal` netmap-diff path.

**Daemon impact once landed:** `NotifyView` grows `peers_changed`/`peers_removed` fields; `stream_notify`
forwards them. Until then the daemon's full-`net_map` push is the faithful (if less efficient) behavior — an
honest reduction, not a fake. Tracked in daemon bead tsd-iqq.11 (Phase 3). — daemon lane

---

## 29. ✅ PARTLY SHIPPED — Web-client session auth + owner identity — for the over-Tailscale management web UI (Go `ManageServerMode`)

> **Status 2026-12-23:** the engine half shipped after v0.68.0 (`Device::web_client_init` and
> `Device::web_client_wait`). The daemon does not use it yet: it still needs the management web server
> itself. The text below is the ask as filed.

**Why:** Go's `tailscale web` has two faces. The loopback CLI server (`LoginServerMode`) is read-only + a
login link — the daemon ships that faithfully (`tnet web` / `status --web`, incl. the login affordance, bead
tsd-bvc). The FULL mutating UI is Go's **`ManageServerMode`**, hosted by the daemon on the node's tailnet
IP:5252 (Go `RunWebClient` pref / `tailscale set --webclient`), reachable **over Tailscale only**, behind a
**browser session cookie** completed through the control server's webclient auth-URL flow
(`client/web/web.go serveTailscaleAuth` → Noise round-trips to control `…/machine/webclient/init|wait`).
Adding mutation to the daemon's UNAUTHENTICATED loopback server would *exceed* Go (it bypasses the LocalAPI
`SO_PEERCRED` write-gate — any local user / a CSRF'd browser could reconfigure the node), so web mutation
faithfully belongs in ManageServerMode. But its auth model is engine-gated here:

1. **A web-client session-auth flow** — Go `serveTailscaleAuth`: mint + confirm a browser session via a
   Noise round-trip to control's webclient auth URL. The engine exposes no such primitive.
2. **Owner identity on whois/self** — `WhoisReport.user` is **always `None` in this fork** (the engine
   doesn't retain the owning login/email), so authz can't be bound to the node owner like Go does.

**Ask:** surface (1) a control-backed webclient session mint/confirm on `Device`, and (2) the owning user
identity on the whois/self netmap projection.

**Daemon impact once landed:** promote `RunWebClient` from warn-only (currently a documented non-goal) to
honored; host a second server inside `tailnetd` bound to the tailnet IP(s):5252, refusing non-Tailscale
requests + requiring an authorized session, exposing the full mutating surface via the existing LocalAPI
verbs + a `csrfProtect` same-origin guard. Until then the loopback read+login UI is the faithful subset (NOT
a weaker any-tailnet-peer gate, which would *exceed* Go's permissiveness). Tracked in daemon bead tsd-bvc
(the ManageServerMode half). — daemon lane

## 30. (BUG — serve path mux uses substring match, not segment-boundary) `serve_path` `path.starts_with(prefix)` over-matches

> **Marked closed on 2026-10-14.** Engine #307 (`e41d208`, v0.44.0) stopped a `/api` mount from matching `/apifoo`. The pin `eabd2cf2` carries it.

**Severity: MEDIUM** (a request can be routed to the WRONG serve handler — e.g. an unauthenticated path
bleeds into a mount intended for a different, possibly sensitive, prefix). **Found by reading the engine
source while triaging daemon bead tsd-k4q** (verified against the pinned engine rev `3e81d862` / v0.39.0).

**The bug (`ts_runtime/src/serve.rs`, `serve_path`, pinned rev `3e81d862`):** the Path-mux handler
selection is a raw string prefix test —

```rust
// Longest-matching prefix wins.
let matched = handlers
    .iter()
    .filter(|(prefix, _)| path.starts_with(prefix.as_str()))   // <-- substring, not segment-aware
    .max_by_key(|(prefix, _)| prefix.len())
    .map(|(_, target)| target);
```

`str::starts_with` is a byte-substring test, so a mount registered at `/api` **also matches a request to
`/apifoo`** (and `/api-internal`, `/apixyz`, …). It should match only `/api` exactly and `/api/<subpath>`.
A handler mounted at a sensitive prefix can therefore be reached by an unintended sibling path, and the
longest-prefix tiebreak doesn't save it (there may be no more-specific mount).

**Go's behavior (primary source, `ipn/ipnlocal/serve.go` `getServeHandler` @ v1.100.0):** matching is
**segment-based**, not substring. Go first tries an exact `Handlers().GetOk(r.URL.Path)`, then walks up
**path segments** via `path.Clean` + `path.Dir`, probing `pth + "/"` then `pth` at each level until `/`.
Because `path.Dir("/apifoo")` is `/` (it never yields `/api`), a `/api` mount matches **only** `/api` and
`/api/...` — `/apifoo` matches neither. (The matched mount is then `http.StripPrefix(TrimSuffix(mountPoint,
"/"))`-ed off before proxying.)

**Ask:** make the `serve_path` prefix test segment-aware so it matches Go. Minimal fix: a mount `prefix`
matches `path` iff `path == prefix` **or** `path` starts with `prefix` followed by a `/` boundary (taking
the trailing slash on the mount into account, as Go does), rather than a bare `path.starts_with(prefix)`.
Equivalently, port Go's exact-then-walk-up-segments loop. Keep the longest-match tiebreak (Go effectively
prefers the most-specific / trailing-slash mount). A regression test: mounts `{"/api": A, "/": B}`, request
`/apifoo` ⇒ must route to `B` (root), NOT `A`; request `/api/x` ⇒ `A`; request `/api` ⇒ `A`.

**Daemon impact once landed:** none in the daemon — the daemon only *builds* the `ServeTarget::Path`
handler map (`src/ipn/serve.rs` `build_web_serve_state`, which hands the engine Go's `Web` map); the request-time mux is
entirely engine-owned, so this fix is transparent to the daemon (no wiring change). Tracked in daemon bead
tsd-k4q. — daemon lane

## 31. ✅ SHIPPED — Taildrop **send-path** parity — unknown-length bodies, a byte-progress signal, and a target-eligibility reason (for a Go-faithful `tnet file cp`)

> **Shipped after v0.68.0, used since 2026-12-22:** the engine sends a body of unknown length,
> reports progress and says why a peer is not a Taildrop target. `tnet file cp` uses all three
> ([`FILE_CP_PARITY.md`](FILE_CP_PARITY.md)). The text below is the ask as filed.

**Why:** Go's `tailscale file cp` (v1.100.0 `cmd/tailscale/cli/file.go`) does three things on the send
path that this fork cannot express against the pinned engine (`9d847a6e` / v0.43.0). The daemon-side
wiring for each is small and ready; the primitive is missing. Read while triaging daemon bead
**tsd-52k** — the full drift map is in [`FILE_CP_PARITY.md`](FILE_CP_PARITY.md). — daemon lane

**(a) An unknown-length (chunked) send, for `file cp -` (stdin).** Go pushes stdin with
`contentLength = -1`, so `PushFile` omits `Content-Length` and the peerAPI `PUT` body is
chunked-encoded; the size of a pipe is not knowable up front. The engine's
`Device::send_file(peer, name, content_length: u64, reader)` (`src/lib.rs:1116`) takes a **required**
`u64`, and `ts_runtime::taildrop_send::send_file` unconditionally writes
`Content-Length: {content_length}` into the request head (`ts_runtime/src/taildrop_send.rs:188`). The
only daemon-side workaround is to spool all of stdin to disk or memory to learn its length first —
not streaming, and an unbounded local-resource surface on a root-run daemon, so `tnet file cp` rejects
`-` outright today rather than fake it.

*Ask:* let the declared length be optional — e.g. `content_length: Option<u64>` (or a sibling
`send_file_streaming`), where `None` emits `Transfer-Encoding: chunked` and chunk-frames the body
instead of `Content-Length`. The receiving half already tolerates it in Go's peerAPI; keep the
existing `u64` behavior byte-identical when `Some`.

**(b) A send-progress signal (bytes pulled toward the peerAPI).** Go arms a 3-second timer on the
first file and disarms it on the first `OutgoingFile.Sent > 0` seen on the IPN bus
(`file.go:230`/`file.go:289`); if it fires it warns `# warning: %s is reportedly offline; trying
anyway` or `# warning: %s is not replying; trying anyway`. Go is explicit that the trigger is bytes
actually moving, **not** the netmap `Online` bit (which lags) and **not** the client's own write count
(which completes as soon as the body is buffered locally). The engine streams the body inside
`taildrop_send::send_file` with no callback and publishes no outgoing-file event, so "not replying" is
unobservable here; a CLI-local timer with nothing to disarm it would fire on every healthy transfer
longer than three seconds, so the warning is honestly omitted instead. The same signal is what Go's
`--verbose` and `--update-interval` progress line are built on.

*Ask:* surface bytes-written progress for an in-flight send — either (a) an optional
`on_progress: impl Fn(u64)` / `mpsc::Sender<u64>` argument on `Device::send_file`, or (b) an
`outgoing_files: Option<Vec<OutgoingFile>>` field on the `watch_ipn_bus` `Notify` (the Go shape, and
the natural sibling of ask **#20**'s incoming-file signal). Option (a) is the smaller change: because
`send_file` already takes the body as an `AsyncRead` and pulls from it only as it writes to the
overlay, a counter at that read point already has Go's semantics.

**(c) A Taildrop target-eligibility classification, with a reason.** Go's `getTargetStableID`
(`file.go:440`) refuses **before** opening any file and says why, switching on the daemon-computed
`ipnstate.PeerStatus.TaildropTarget` enum (ten values). Five of those reasons are visible to this
daemon today (available / no peerAPI / offline / IPN state not running / no netmap), but three are
not: `OwnedByOtherUser` — the engine applies `peer.user_id == self_user_id` *inside*
`build_file_targets` (`ts_runtime/src/status.rs`) and exposes neither the self user id nor the
per-peer verdict; `MissingCap` — the node-level file-sharing gate makes `file_targets` return an
**empty list**, indistinguishable from "no eligible peers"; and `UnsupportedOS` — `ts_control::Node`
carries no `Hostinfo.OS` field at all. So the daemon can only report "not a Taildrop target", never
Go's specific sentence.

*Ask:* either (a) a `Device::taildrop_target(&NodeInfo) -> TaildropTarget` returning a reason enum
mirroring Go's, or (b) the ingredients, which are individually useful elsewhere: the self node's
`user_id`, a `Node::os` from `Hostinfo`, and a way to distinguish "this node lacks the file-sharing
capability" from "no peer qualifies" (e.g. `file_targets` returning that as a typed error rather than
an empty vec — note the current empty-vec-not-error behavior is deliberate and documented, so this
would want a separate accessor rather than a semantic change).

**Daemon impact once landed:** (a) unblocks `tnet file cp -` (plus the `stdin<ext>` naming, which is
pure daemon-side work); (b) unblocks the not-replying warning and a `--verbose`/progress line;
(c) upgrades the pre-send refusal from a post-hoc `taildrop send failed: BadRequest` to Go's specific
message. None of the three is a blocker for the daemon-buildable half of tsd-52k, which lands without
a pin bump.

---

## 32. ✅ SHIPPED — Expose the detected `Hostinfo` — `Device::host_info()` (for `tnet debug hostinfo`)

> **Shipped after v0.68.0, used since 2026-12-23:** `tnet debug hostinfo` prints what
> `tailscale::HostInfoData::detect()` finds. The text below is the ask as filed.

**Why:** Go's `tailscale debug hostinfo` prints the `Hostinfo` the client advertises to control
(`hostinfo.New()`, marshalled to JSON). It is one of the first things asked for in a support thread,
because it is exactly the block control sees: OS + OS version, arch/machine, the advertised client
version, distro, container/managed-environment detection.

This one is worth stating precisely, because the daemon-side bead (`tsd-b15`) previously recorded it
as blocked on "netmap fields the engine doesn't surface" — that diagnosis was wrong. The engine
**already computes the entire struct**: `ts_control::hostinfo::HostInfoData::detect()` is a
field-by-field mirror of Go's `hostinfo.New()` (`ipn_version`, `os`, `os_version`, `go_arch`,
`go_version`, `machine`, `distro`/`distro_version`/`distro_code_name`, `container`, `env`), and it is
what the register + map-poll paths send. The only thing missing is reachability: `ts_control/src/lib.rs`
declares `mod hostinfo;` (private) and neither `ts_control` nor the `tailscale` facade re-exports
`HostInfoData`, so a downstream crate cannot name the type — verified against pin `9d847a6e`/v0.43.0.

The daemon deliberately does **not** work around this by re-detecting the host itself. A second,
independent detector would drift from the engine's, and `debug hostinfo` would then print something
subtly different from what the node actually sends to control — which is precisely the failure the
command exists to rule out. A wrong answer here is worse than no answer.

**Ask:** either (a) `pub use hostinfo::HostInfoData;` from `ts_control` (plus `pub mod hostinfo` or a
facade re-export) so the daemon can call `HostInfoData::detect()`, or — better, because it reports the
*live* node rather than a fresh detection — (b) `Device::host_info(&self) -> HostInfoData` returning the
instance the running node is actually advertising. (b) also covers the fields Go fills that are not
part of `detect()` today (`Hostname`, `Package`/`PACKAGE_TSNET`, `RoutableIPs`, `Services`,
`SSHHostKeys`), which only the live node knows.

**Daemon impact once landed:** `tnet debug hostinfo` (READ) — with (a) a pure-local print like the
existing `debug env`/`debug build-info`; with (b) a thin read-only LocalAPI verb. Consumed via a pin
bump. Tracked in daemon bead tsd-b15. — daemon lane

---

## 33. ✅ SHIPPED — Expose the DERP map — `Device::derp_map()` (for full-strength captive-portal detection)

**Shipped 2026-12-22:** `Device::derp_map()` returns the folded map with every field Go has, and the
captive-portal probe asks its relays. The text below is the ask as filed.

**Why:** Go's captive-portal detector (`net/captivedetection/endpoints.go`, `availableEndpoints`)
builds its probe list from the DERP map: for every non-`Avoid`, non-`NoMeasureNoHome` region it takes
each node's **IPv4** with `CanPort80` set and probes `http://<ip>/generate_204`. Two properties make
those the good endpoints, and neither is reproducible without the map:

- **They are addressed by IP, not hostname.** A captive portal almost always hijacks DNS too, so a
  hostname probe measures the portal's resolver rather than the network path. Go probes DERP by
  literal IPv4 for exactly this reason.
- **They answer a challenge.** A DERP server echoes the request's `X-Tailscale-Challenge: ts_<host>`
  back as `X-Tailscale-Response: response ts_<host>`. That closes the hole where a portal answers a
  bare `204` to look innocent — a portal cannot synthesize the echo. Only DERP nodes implement it;
  the generic `generate_204` endpoints do not.

Verified against pin `9d847a6e`/v0.43.0: `Device::netcheck()` returns a `NetcheckReport` carrying only
region **ids** and measured latencies (`ts_runtime::status::NetcheckReport`), and neither
`ts_control` nor the `tailscale` facade re-exports the `ts_control_serde::derp_map` types, so the
daemon cannot reach a node hostname, IPv4 or `CanPort80` flag. The DERP map is otherwise fully modelled
inside the engine (`ts_control_serde/src/derp_map.rs` already carries the `Avoid`, `NoMeasureNoHome`
and port-80 fields this needs, the last one documented there as being for "captive portal checks").

Go's fallback when the map is empty is its baked-in `dnsfallback` static DERP map. The daemon
deliberately does **not** ship a hard-coded copy of that: a stale list of somebody else's server IPs
compiled into this fork would rot silently and probe addresses that may no longer be Tailscale's.

**Ask:** `Device::derp_map(&self) -> Option<DerpMap>` (or any read-only projection carrying, per
region, the region id, `avoid`/`no_measure_no_home`, and per node the IPv4 literal + `can_port80`),
plus a facade re-export of the type. A `preferred_derp` on the existing netcheck report already gives
the region ranking, so nothing else is needed.

**Daemon impact once landed:** captive-portal detection (`src/ipn/captive.rs`) gains the DERP-node
endpoints and the challenge/response check. The port is already written and unit-tested against
synthetic regions — `available_endpoints(regions, preferred_region_id)` — so consuming this is a
one-argument change at the single call site in `ipn::captive_portal_loop`. Until then detection runs on
the two Tailscale endpoints Go always appends (`controlplane`/`login`), which need no map but are
status-code-only. Tracked in daemon bead tsd-iqq.5. — daemon lane

---

## 34. ✅ PARTLY SHIPPED — A peer-relay server (listen port + static endpoints) and a config-sync kill switch — for the last four Go `set` pref flags

> **Status 2026-12-23:** the relay half, (1) to (4), shipped after v0.68.0
> (`Config::relay_server_port`, `Config::relay_server_static_endpoints` and their live setters). The
> daemon does not use it yet, so `tnet set --relay-server-port=<port>` is still refused. (5), the
> config-sync kill switch, is open. The text below is the ask as filed.

**Why:** Go's `tailscale set` (`cmd/tailscale/cli/set.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`)
registers four pref flags this fork models no pref for. Three of them are engine-gated; the fourth is
listed here only so nobody files it as an ask by mistake.

- **`--relay-server-port <PORT>`** (Go `Prefs.RelayServerPort *uint16`) — the UDP port a **peer relay
  server** binds on all interfaces; `0` means "pick a random unused port", and the flag's empty value
  means "disable relay-server functionality". A peer relay is a node that forwards disco + WireGuard
  frames between two peers that cannot reach each other directly, without the round trip to a DERP
  region.
- **`--relay-server-static-endpoints <IP:PORT,…>`** (Go `Prefs.RelayServerStaticEndpoints
  []netip.AddrPort`) — static endpoints to advertise as candidates for relay connections, for a relay
  behind a firewall pinhole whose reflexive address discovery will not find the right candidate. Go
  documents them as "only relevant when RelayServerPort is non-nil".
- **`--sync`** (Go `Prefs.Sync opt.Bool`, unset = true) — whether the node actively syncs its
  configuration from the control plane. `--sync=false` is Go's kill switch, and its stated purpose is
  testing: "to verify that netmap caching and offline operation work correctly".

Verified against pin `9d847a6e`/v0.43.0. The engine can **read** a peer's relay role —
`ts_control::node` carries `peer_relay` (Go `Hostinfo.PeerRelay`) and `NodeInfo::is_peer_relay()` —
but there is nothing on the **serving** side: `ts_control::Config` has no relay listen port and no
static-endpoint list (its fields run from `server_url` to `allow_http_key_fetch`), `ts_control::hostinfo`
never sets `peer_relay` for this node, so our own `Hostinfo` cannot advertise the role, and
`ts_magicsock` has no relay listener to bind. There is likewise no way to suspend the map poll while
the node stays up, so `--sync=false` has nothing to switch off.

**Ask:**

1. `Config.relay_server_port: Option<u16>` — `None` disables (today's behaviour), `Some(0)` binds a
   random unused port, `Some(p)` binds `p` on all interfaces. This is the same construction-time shape
   as the already-shipped `wireguard_listen_port` (ask #22), and it matches Go, where the port is a
   pref read at engine reconfigure.
2. `Config.relay_server_static_endpoints: Vec<SocketAddr>` — advertised as relay candidates; ignored
   when `relay_server_port` is `None`, mirroring Go.
3. Set `Hostinfo.PeerRelay` for THIS node when a relay port is configured, so control and peers learn
   the role — the read side (`NodeInfo::is_peer_relay`) already exists, and without the advertise side
   a bound listener is unreachable.
4. The magicsock UDP relay path itself: accept relayed disco/WireGuard frames on the bound port and
   forward between the two peers. This is the substantial half; (1)–(3) are plumbing around it.
5. Separately and much smaller: a way to stop syncing configuration from control without bringing the
   node down — `Config.sync: bool` or a `Device::set_sync(bool)` — so `--sync=false` can exercise
   netmap caching and offline operation the way Go's does.

(1)–(4) are one feature and can land together; (5) is independent and is the cheap one.

**NOT asked for: `--remote-config`** (Go `Prefs.RemoteConfig`, new since v1.100.0). It delegates full
remote control of the node's prefs **and its LocalAPI** to the tailnet admin via the control plane,
bypassing Tailscale's per-feature double opt-in — "a single client-side 'I trust the tailnet admin'
switch", in Go's own words. This daemon's authorization model is local (THREAT_MODEL §4.1: every
LocalAPI write is gated on the caller's peer UID — root or the daemon's owner — and the control plane
is a peer whose input is validated, never a principal that may rewrite prefs or invoke local
endpoints). Adopting `RemoteConfig` would add a second,
remote write path into both, so this fork **declines the behaviour** rather than deferring it. Please do
not build it on this daemon's account; if the engine ever wants it for another consumer, it should be a
feature the embedder opts into explicitly, never a default.

**Daemon impact once landed:** `tnet set --relay-server-port` / `--relay-server-static-endpoints`
already parse (with Go's own `ParseUint`/`ParseAddrPort` validation, dedup and `AddrPort.Compare`
ordering) and are refused by name in `check_unmodelled_set_flags`; wiring them is a wire `Set` field +
pref + `get_settings` row, and the refusal is deleted. `--sync`/`--no-sync` is the same shape.
`--remote-config` keeps its refusal permanently. Tracked in daemon bead tsd-re94825b. — daemon lane

## 35. Proxied-flow `whois` — a `(proto, ip:port) → node` lookup (for `tnet whois --proto`)

**✅ SHIPPED in the engine after v0.68.0** (`Device::whois_proto`), and `tnet whois` uses it.

**Why:** Go's `whois` is a *flow* lookup, not an address lookup. `cmd/tailscale/cli/whois.go` @
`53a0d659afa51835dd7a9283873cca44261454f8` takes `ip[:port]` and a `--proto` selector (`protocol; one
of "tcp" or "udp"; empty means both`) and calls `LocalClient.WhoIsProto`, which reaches
`LocalBackend.WhoIs(proto, ipp)`. That method resolves by IP first (`cn.NodeByAddr`) and consults the
protocol **only** in its fallback: when the address matches no node in the netmap and the port is
non-zero, it asks `b.sys.ProxyMapper().WhoIsIPPort(proto, ipp)` — for `""` it tries `"tcp"` then
`"udp"` — to map a locally-proxied flow (a `127.0.0.1:port` socket tailscaled itself proxied) back to
the tailnet IP behind it, then resolves that. So the same `ip:port` really can belong to different
sessions per protocol, but only for flows the daemon proxies.

Verified against pin `9d847a6e`/v0.43.0. The engine has no such table and no port dimension at all:
`Device::whois(SocketAddr)` (`src/lib.rs`) forwards to `ts_runtime`, whose `peer_tracker::whois_opt`
calls `status::whois_addr(addr)` — the whole body of which is `addr.ip()` — and then
`peer_by_tailnet_ip_opt`. There is no proxy-map type anywhere in the workspace, so nothing records
which local socket belongs to which peer, and a protocol has nothing to select within.

**Ask:**

1. A proxied-flow registry in the engine, the analogue of Go's `proxymap.Mapper`: the netstack /
   userspace-proxy paths record `(proto, local ip:port) → peer tailnet IP` when they proxy a
   connection, and drop the entry when it closes.
2. `Device::whois_proto(proto: Option<Proto>, addr: SocketAddr) -> Result<Option<WhoIs>, Error>` (or
   a `proto` parameter on the existing `whois`): resolve by IP as today, and on a miss with a
   non-zero port, consult (1) — trying `tcp` then `udp` when `proto` is `None`, which is Go's
   empty-means-both order — and resolve the mapped tailnet IP.

(1) is the substantial half; (2) is the surface over it. Both are additive: today's `whois(addr)` is
(2) with `proto: None` and a port of 0.

**Daemon impact once landed:** `tnet whois [--proto tcp|udp] ip[:port]` already parses Go's arguments
in full, and the LocalAPI `Request::Whois` already carries `port` and `proto` through to
`diag::whois`, which hands the port to the engine and can only record the protocol. Wiring it is one
call-site change in `diag::whois` plus deleting the "recorded, cannot select" notes on the flag help
and the wire docs. Until then a proxied flow that Go attributes to a peer is reported here as owned by
no node, with or without the flag. Tracked in daemon bead tsd-re4d7624. — daemon lane

## 36. Tailnet-lock init with a trusted-key set, several disablements, and this node's own lock key (for `tnet lock init`)

> ✅ **SHIPPED** in the engine pinned here, and used by `tnet lock init`. The text below is the
> original ask.

**Why:** Go's `lock init` initializes the authority the operator describes, not a fixed one.
`cmd/tailscale/cli/tailnet-lock.go` @ `53a0d659afa51835dd7a9283873cca44261454f8` takes
`[--gen-disablement-for-support] --gen-disablements N <trusted-key>...`, where the positionals are the
tailnet lock **public keys** (`tlpub:<hex>`, optionally `<key>?<votes>`) initially trusted to sign
nodes — plus any pre-computed `disablement:<hex>` values — mints `N` disablement secrets itself,
optionally mints one more that is transmitted to the coordination server for support, and calls
`LocalClient.TailnetLockInit(ctx, keys, disablementValues, supportDisablement)`. Before any of that it
refuses when `st.Enabled`, and refuses when the current node's own lock key is not among the trusted
keys (`st.PublicKey`, from `NetworkLockStatus`) — "the tailnet lock key of the current node must be
one of the trusted keys during initialization".

Verified against pin `9d847a6e`/v0.43.0. The engine's init is a fixed single-node genesis:
`Device::tka_init(disablement_secret: Vec<u8>)` (`src/lib.rs`) → `ts_runtime`'s `tka_init_run`
(`control_runner.rs`), whose body builds `AumKey { kind: Ed25519, votes: 1, public:
keys.network_lock_keys.public }` as the **sole** trusted key and `vec![disablement_value(&secret)]` as
the **single** disablement value, then submits init/begin → init/finish. Three consequences:

1. **No key set.** There is no parameter for one, so a tailnet cannot be locked with a second signing
   node trusted from the start — the case Go's help is written around ("run `tailscale lock` on that
   node, and copy the node's tailnet lock key").
2. **No way to read this node's lock key.** `TkaStatus` (`ts_control/src/tka.rs`) carries only `head`
   and `disabled` — no analogue of Go's `NetworkLockStatus.PublicKey` — and nothing else on `Device`
   exposes `network_lock_keys.public`. So Go's self-key refusal cannot be *evaluated* here, and the
   operator cannot obtain the key that Go's grammar requires them to pass.
3. **The support disablement is unconditional.** `tka_init_run` sets
   `TkaInitFinishRequest.support_disablement = disablement_secret` — the one secret it was given — so
   the operator's disablement secret always reaches the coordination server. Upstream sends a
   *separate*, purpose-minted secret there, and only when `--gen-disablement-for-support` is passed.

**Ask** (extends #17 `tka_init` and #25's key-set half):

1. `Device::tka_init(keys: Vec<AumKey>, disablement_values: Vec<Vec<u8>>, support_disablement:
   Option<Vec<u8>>)` — the genesis built from the caller's trusted-key set and disablement values,
   with the support secret sent only when it is `Some`. Today's call is that with the node's own key,
   one derived value, and the secret repeated as the support disablement.
2. This node's tailnet lock public key on the read path — a field on `TkaStatus` (Go's
   `NetworkLockStatus.PublicKey`) or a `Device::tka_public_key()` — so the CLI can print it for the
   operator to copy and can check Go's "current node must be among the trusted keys" refusal.

**Daemon impact once landed:** `tnet lock init` already parses Go's whole positional grammar
(`parse_lock_args`, a port of upstream's `parseTLArgs`, including `<key>?<votes>` and both
`disablement:` prefixes) and already runs Go's `--confirm` two-step, its already-enabled refusal and
its secret minting. Wiring is: pass the parsed keys and values to the new `tka_init`, delete the
"this daemon cannot …" refusals in `plan_lock_init`, replace the placeholder trusted-key line with
Go's `- tlpub:%x (%s key)` list, restore Go's self-key check against (2), and drop the
support-disablement note the command prints today. Until then the fork initializes only the subset the
engine has — this node as the sole trusted key, one disablement secret — and says so where the
operator hits it. Tracked in daemon bead tsd-reb2dfc1. — daemon lane

## 37. ✅ SHIPPED — Per-peer `Location` (and `Active`) on `StatusNode` — for `exit-node list`'s country/city columns and `--filter`

> **Shipped after v0.68.0, used since 2026-12-23:** `tnet exit-node list` groups by country and
> city, `--filter` matches the country, and `tnet status --json` carries `Location` and `Active`. The
> text below is the ask as filed.

**Why:** Go's `exit-node list` is a *location* browser. `cmd/tailscale/cli/exitnode.go` @
`53a0d659afa51835dd7a9283873cca44261454f8` runs the exit-node peers through
`filterFormatAndSortExitNodes`, which buckets them by `Location.CountryCode` then `Location.CityCode`,
keeps only the highest-`Location.Priority` node per city (plus whichever is the active exit node),
synthesises an `Any` city row holding the country's best node when a country has more than one city,
sorts countries and cities by name, and honours `--filter` ("filter exit nodes by country") with a
case-insensitive match against `Location.Country`. It then prints five columns — IP, HOSTNAME,
COUNTRY, CITY, STATUS.

Verified against pin `9d847a6e`/v0.43.0. The **wire** type is already there and already parsed:
`ts_control_serde::Location` (`ts_control_serde/src/location.rs`) carries `country`, `country_code`,
`city`, `city_code`, `latitude`, `longitude` and `priority`, and `HostInfo.location:
Option<Location<'a>>` (`ts_control_serde/src/host_info.rs`) decodes it off the netmap. It is dropped
one layer up: `impl From<..> for Node` (`ts_control/src/node.rs`) projects `host_info.services`,
`host_info.net_info.preferred_derp` and `host_info.peer_relay` into the domain `Node` but not
`host_info.location`, so `ts_control::Node` has no location field, `StatusNode`
(`ts_runtime/src/status.rs`) has none either, and neither does the daemon's `PeerReport`. Nothing
between the decoder and the CLI can group, sort or filter by country.

`StatusNode` is also missing Go's `PeerStatus.Active` (traffic seen in the last couple of minutes),
which `peerStatus` consults before `Online` when it picks the STATUS wording.

**Ask:**

1. Retain the decoded location on the domain node — `Node::location: Option<Location>` (an owned
   analogue of `ts_control_serde::Location`), projected in `From<..> for Node` next to the other
   `host_info` fields it already keeps, `None` when the peer declared none (never fabricated).
2. Surface it on the status view — `StatusNode::location: Option<Location>`, the analogue of Go's
   `ipnstate.PeerStatus.Location`. `priority` is the field the per-city reduction needs, so it has to
   ride along with the names and codes.
3. `StatusNode::active: bool` — Go's `PeerStatus.Active`, true when traffic has been seen for the peer
   recently. Independent of (1) and (2) and useful to `tnet status` as well.

All three are additive: today's behaviour is (1)/(2) always `None` and (3) always `false`.

**Daemon impact once landed:** `tnet exit-node list` already prints Go's five columns, sorts by DNS
name, ports Go's `peerStatus` and both of its error paths (`no exit nodes found`, `no exit nodes found
for %q`), and accepts `--filter`. What it cannot do is *group*: with no `Location`, every peer takes
Go's own no-location path — one unnamed country, one unnamed city, no priority reduction, no `Any`
row, `-` printed for country and city — and any non-empty `--filter` can only reach the "found for %q"
error. Wiring is: carry `location` through `peer_report_from_status_node` into `PeerReport`, then port
`filterFormatAndSortExitNodes` itself (the country/city buckets, the priority reduction, the `Any`
row, the two name sorts) and match `--filter` against the real country. (3) removes the last deviation
in the STATUS column, where an idle-but-online selected exit node currently reads `selected` and Go
says `selected but offline`. Tracked in daemon bead tsd-red57f03. — daemon lane

## 38. ✅ PARTLY SHIPPED — Selectable ping types and a ping size — `Device::ping_typed` (for Go `ping --tsmp` / `--peerapi` / `--size`)

> **Status 2026-12-23:** the ping types shipped after v0.68.0 (`Device::ping_typed`), and
> `tnet ping --tsmp`, `--icmp` and `--peerapi` use them. Two parts are open. `ping_typed` takes no
> size, so `--size` is still refused. `PingResult` has no peerAPI URL. The text below is the ask as
> filed.

**Why:** Go's `tailscale ping` (`cmd/tailscale/cli/ping.go` @
`53a0d659afa51835dd7a9283873cca44261454f8`) does not have one probe, it has four, and the operator
picks between them. `pingType()` maps `--tsmp`/`--icmp`/`--peerapi` onto a `tailcfg.PingType`
(defaulting to `PingDisco`) and hands it, together with `--size`, to `LocalClient.PingWithOpts`. The
four measure genuinely different things:

- **disco** (`PingDisco`, the default) — a magicsock-level probe between the two endpoints. Answers
  "is there a direct path, and how fast is it".
- **ICMP** (`PingICMP`) — an ICMP echo injected into the tunnel, answered by the peer's *host OS
  stack*. Answers "is the peer's OS reachable through WireGuard".
- **TSMP** (`PingTSMP`) — through WireGuard, answered by the peer's *tailscaled*, neither host OS
  stack involved. Answers "is the peer's daemon alive and does the packet filter admit me". Go
  returns after the first pong for TSMP and ICMP alike.
- **peerAPI** (`PingPeerAPI`) — not a ping: an HTTP hit on the peer's peerAPI server, printed as
  `hit peerapi of %s (%s) at %s in %s` (node IP, node name, peerAPI URL, latency).

`--size` ("size of the ping message (disco pings only). 0 for minimum size.") pads the disco probe,
which is how an operator finds a path MTU problem.

Verified against pin `9d847a6e`/v0.43.0. The engine has **two** of the four, but no way to choose
between them and no size knob:

- `Device::ping(dst, timeout) -> Result<Duration, PingError>` — "an ICMPv4 echo … from this device's
  own tailnet IPv4 over the overlay netstack — never a host socket", answered by the peer's own OS
  stack. That is Go's `PingICMP`, and it is what the daemon sends for every `tnet ping` today.
- `Device::ping_disco(dst, timeout) -> Result<Option<(SocketAddr, Duration)>, Error>` — a fresh
  disco probe returning the endpoint that answered and the RTT. That is Go's `PingDisco`.
- **TSMP: nothing.** `ts_dataplane` admits IP protocol 99 past the ACL on the way in (Go's `case
  ipproto.TSMP: return Accept`), and `ts_capabilityversion` records the version at which TSMP ping
  became a thing, but no crate constructs a TSMP message and none answers one. A TSMP probe sent
  today would never be replied to.
- **peerAPI: a client, but not a probe.** `Device::push_file` reaches a peer's peerAPI over
  `NodeInfo::peerapi_addr`, so the transport exists; there is no call that hits the peer's peerAPI
  and reports its URL plus a latency.
- **Size: no parameter.** Both ping calls take a destination and a timeout and choose the packet
  themselves.

**Ask:**

1. A single typed entry point, so the caller selects the probe instead of the engine choosing for
   it — e.g.

   ```rust
   pub enum PingKind { Disco, Icmp, Tsmp, PeerApi }

   pub struct PingOpts { pub kind: PingKind, pub size: Option<usize>, pub timeout: Duration }

   pub struct PingOutcome {
       pub latency: Duration,
       /// The direct endpoint that answered, when the probe went direct.
       pub endpoint: Option<SocketAddr>,
       /// `PingKind::PeerApi` only: the peer's peerAPI base URL that was hit.
       pub peerapi_url: Option<String>,
       /// The peer's node name, for Go's `pong from <name> (<ip>)` line.
       pub node_name: Option<String>,
   }

   pub async fn ping_typed(&self, dst: IpAddr, opts: PingOpts) -> Result<PingOutcome, PingError>;
   ```

   `Disco` and `Icmp` are re-exports of the two calls that already exist, so those two arms are
   plumbing.
2. **TSMP, both halves.** Construct and send a TSMP ping over the tunnel, and answer an inbound one
   from this node's own daemon rather than only admitting it past the ACL. This is the substantial
   piece; it is also the one that makes `tailscale ping --tsmp` against a Rust node work *from a Go
   node*, which is a two-way interop gap today, not just a missing CLI flag.
3. **A peerAPI probe** — a `GET` on the peer's peerAPI base returning `(url, latency)`, reusing the
   client `push_file` already has.
4. **`size` on the disco probe**, padding the disco payload; ignored for the other kinds, exactly as
   Go documents it ("disco pings only").
5. Nice to have with (1): the peer's node name in the outcome, so `pong from <name> (<ip>)` can carry
   the name Go prints instead of the IP standing in for it.

(2) and (3) are independent of each other; (1) and (4) are small once either lands, and (1) alone —
with `Tsmp`/`PeerApi` returning `Unsupported` — is already useful, because it lets the daemon report
"not implemented" from the engine instead of refusing at the CLI.

**Related, and worth fixing before any of this: the default probe is the wrong one.** Go's default is
`PingDisco`; the daemon's `Request::Ping` calls `Device::ping` (ICMP) and then reads the direct-path
endpoint from `Device::direct_path`, a cached snapshot of the last periodic disco probe. So `tnet
ping` today reports an ICMP RTT next to a disco endpoint that can be up to one probe interval stale,
and `--until-direct` can overshoot Go by a ping or two before it notices the upgrade. That needs no
engine change — `Device::ping_disco` already returns both halves from one fresh probe — and is
tracked as a daemon-side follow-up, noted here so the two are not confused.

**Daemon impact once landed:** `tnet ping --tsmp`/`--peerapi`/`--size` already parse and are refused
by name in `ping_probe_refusal` (`src/bin/tnet.rs`); wiring them is a ping-kind + size field on the
`Ping` wire request, the `ipn::diag::ping` call, and Go's `hit peerapi of …` line for the peerAPI
arm — then the refusal is deleted. `--icmp` is already honoured (it names the probe the daemon
sends) and needs nothing. — daemon lane

## 39. App-connector route learning + a `RouteInfo` readback (for `tnet appc-routes`)

**Why:** the daemon already ships the *advertise* half of the app connector. `tnet up/set
--advertise-connector` sets `Config.advertise_app_connector`, the engine folds it into
`Hostinfo.AppConnector` at registration and on every map request, and control sees the node
offering the role. Nothing behind that advertisement exists, in the daemon or the engine.

Go's connector (`appc.AppConnector`, driven from `ipnlocal`) is three pieces the engine would own,
because all three sit on the data plane:

- **The configured domain set.** Control pushes it in the netmap capability map — the
  `tailscale.com/app-connectors` cap (`appctype.AppConnectorAttr`: `domains`, wildcards, and
  predetermined `routes`). The engine parses the netmap; the daemon never sees the capmap.
- **DNS observation.** For each configured domain (`example.com`, or `*.example.com` matched
  against the wildcard list) the connector watches the answers flowing through its own resolver and
  records the addresses it sees. That is a tap on the MagicDNS forwarder — engine-side.
- **Route advertisement.** Each newly observed address becomes a /32 or /128 the node advertises,
  appended to the advertised-route set and re-sent to control.

Verified against pin `9d847a6e`/v0.43.0: `Config.advertise_app_connector` is a plain bool the
register/map-poll paths read, and nothing else in the engine references app connectors. There is no
domain observation, no learned-route accumulation, and no store — so there is nothing for a readback
verb to return.

**Ask:** the learning path above, plus one read-only accessor over what it accumulated —
`Device::app_connector_route_info(&self) -> Option<RouteInfo>` where `RouteInfo` mirrors Go's
`appctype.RouteInfo` (`types/appctype/appconnector.go`): `control: Vec<IpNet>` (routes from the
policy's `routes` field), `domains: BTreeMap<String, Vec<IpAddr>>` (addresses learned per domain),
`wildcards: Vec<String>` (the configured `*.` domains with the `*.` stripped — the watch list, not
what the watching found: Go's `updateDomains` fills it from the control-pushed `domains` list alone,
and `NewAppConnector` seeds a restarting connector's wildcard set straight back from it). `None`
when the node is not advertising the role, so the caller can tell "not a connector" from "a
connector that has learned nothing", which are different answers. The routes themselves should keep
flowing through the existing advertised-route path rather than a second one.

Split it if that is easier to land: the accessor is useless without the learning, but the *learning*
alone is already the feature — a node that actually connects. The readback is how an operator
confirms it.

**Daemon impact once landed:** an `AppcRouteInfo` LocalAPI verb (read-only, the shape of
`GetPrefs`) → `Device::app_connector_route_info`, consumed by `tnet appc-routes`. The CLI is already
ported and its flag surface is settled: `appc_routes_shape` in `src/bin/tnet.rs` resolves Go's
`-n` > `--map` > `--all` > summary precedence, and `appc_routes_output` answers the two prefs-only
shapes today (Go's `not a connector`, and `-n`'s advertised-route count) while the other three
return `appc_routes_refusal` — replace that arm with the three renderers ported from Go's
`getAllOutput` / `getSummarizeLearnedOutput` and the command is complete. Until then
`--advertise-connector` documents the limit at every place it appears (`tnet up`/`set --help`,
`Prefs::advertise_app_connector`, README). Tracked in daemon bead tsd-ree961df. — engine lane

---

## 40. ✅ SHIPPED — Peer route-reachability probing — `Device::route_check{,_probe}()` + a probe hint on `suggest_exit_node()` (for `tailscale routecheck` and `exit-node suggest --force-probe`)

> **Status 2027-01-01:** shipped. The report came after v0.68.0, and `tnet routecheck` with `--probe` uses it.
> `Device::suggest_exit_node` now reads the cached report, and `tnet exit-node suggest --force-probe` makes a new one
> first. The text below is the ask as filed.

**Why:** Upstream v1.102.3 added `tailscale routecheck`
(`cmd/tailscale/cli/routecheck.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`), which prints — for
each prefix advertised by **more than one** router — which of those routers this node can actually
reach right now. Human output is a `PREFIX`/`IP`/`HOSTNAME` tabwriter table under a `Reachable
routers at <time>` header, sorted by prefix then hostname, with prefixes served by one router or
fewer dropped; `--format=json|json-line` selects the machine shapes. It reads the **cached** report
over `LocalClient.RouteCheck` (`POST /localapi/v0/routecheck`) and forces a fresh one with `--probe`
(`RouteCheckProbe`, `POST /localapi/v0/routecheck?probe=true`); when no report exists yet the handler
answers `204` and the CLI says `routecheck: report unavailable`.

The same subsystem now backs `exit-node suggest --force-probe` ("perform a routecheck probe before
suggesting"), which calls `LocalClient.SuggestExitNodeWithProbe`
(`POST /localapi/v0/suggest-exit-node?probe=true`) so the ranking runs against a *fresh* reachability
report rather than the cached one. Go registers that flag only when the routecheck build feature is
compiled in, and `SuggestExitNodeWithProbe` returns `feature.ErrUnavailable` when it is not — so
even Go refuses rather than silently downgrading to the unprobed suggestion.

The report itself comes from `net/routecheck`: a `Client` that groups the netmap's **online** peers
by the route prefixes they advertise (`GroupRoutersByPrefix`), probes the candidate routers through a
`Pinger` interface (`Ping(ip, pingType, size, cb)`), and caches a
`Report { Done time.Time, Reachable NodeSet }`, where `NodeSet` is `map[tailcfg.NodeID]Node` and
`Node { ID, Name, Addr, Routes }`. `Report.IsReachable(id)` is the per-node verdict and
`Report.RoutablePrefixes()` the prefix→routers view the CLI renders. Probing is control-gated —
`routecheck.IsEnabled` checks the `NodeAttrClientSideReachability` and
`NodeAttrClientSideReachabilityRouteCheck` node attributes — and refreshed in the background off
netmap availability and network-monitor rebind (`NotifyNetMapAvailable`, `NeedsRefresh`,
`WatchForNetMonRebind`, `Start`/`Close`).

Verified against pin `9d847a6e`/v0.43.0: the engine has **no routecheck subsystem** — no reachability
report type, no per-peer reachability verdict, no cache, no background refresh — and
`Device::suggest_exit_node()` takes no argument, so there is no way to ask for a probe-fresh
suggestion.

**Why not a CLI-side facsimile.** The half the daemon *can* already compute is precisely the half
that carries none of the meaning: `StatusNode.allowed_routes` is exposed, so grouping peers by
advertised prefix and finding the multi-path ones is a few lines here. What it cannot say is which of
those routers is **reachable** — and "reachable" is the entire report. `Device::ping` (netstack ICMP
echo) and `Device::ping_disco` (on-demand disco RTT) exist per peer, but a CLI loop over them would
be a different measurement, taken at a different moment, with no `Done` timestamp, no shared cache
for `--probe` to refresh against, and no control gate — a table that looks like Go's and does not
mean what Go's means. Refused under the honest-omission rule; hence this ask.

**Ask (three pieces, the third small):**

1. A reachability report on `Device`, the analog of `routecheck.Report`:

```rust
pub struct RouteReachabilityReport {
    /// When the report was completed (Go `Report.Done`).
    pub done: std::time::SystemTime,
    /// The routers found reachable (Go `Report.Reachable`, a `NodeSet`).
    pub reachable: Vec<ReachableRouter>,
}

pub struct ReachableRouter {
    /// Go keys on `tailcfg.NodeID`; this fork's `StableNodeId` is the equivalent handle.
    pub stable_id: StableNodeId,
    pub name: String,
    pub addr: std::net::IpAddr,
    pub routes: Vec<ipnet::IpNet>,
}

/// The cached report, or `Ok(None)` if none has been computed yet.
pub async fn route_check(&self) -> Result<Option<RouteReachabilityReport>, Error>;
```

   `Ok(None)` mirrors Go's `204` / `ErrRouteCheckReportUnavailable` — an honest empty result, not an
   error, exactly as `suggest_exit_node`'s `Ok(None)` already is.

2. `pub async fn route_check_probe(&self) -> Result<Option<RouteReachabilityReport>, Error>` — force a
   refresh and return the new report (Go `RouteCheckProbe` / `Client.Refresh`).

3. A probe hint on the existing suggestion: `Device::suggest_exit_node_with_probe()`, or an argument
   on `suggest_exit_node`, that refreshes the reachability report before ranking — so
   `exit-node suggest --force-probe` means what it says.

The prefix grouping, the online/candidate filter, the disco pinger and the two node-attribute gates
all live with the netmap and the data plane, which is why this belongs in the engine: the daemon has
neither. Whether the background refresh loop (`Start`/`NeedsRefresh`/rebind watching) ships with it is
the engine's call — a probe-on-demand `route_check_probe` plus a `route_check` that returns `None`
until the first probe is enough to make both commands faithful.

**Daemon impact once landed:** a new `tnet routecheck` — a read-only LocalAPI verb over
`Device::route_check`, `--probe` over `route_check_probe`, the multi-path filter and the
`PREFIX`/`IP`/`HOSTNAME` render, plus Go's `routecheck: report unavailable` for the empty report — and
`tnet exit-node suggest --force-probe` stops being a refusal and becomes the probe-fresh call. That
flag already parses today and is refused at runtime with a message naming this gap
(`check_exit_node_suggest_flags` in `src/bin/tnet.rs`), so the same command line keeps working the day
this lands. Consumed via a pin bump. Tracked in daemon bead tsd-reb30066. — daemon lane

## 41. ✅ SHIPPED — A client audit-log submission to control — so `logout --reason` / `down --reason` reach the tailnet

> **Status 2027-01-01:** the engine has it since v0.69.0 (`Device::send_audit_log`, `AuditLogger`), and the
> daemon uses it (`src/ipn/audit.rs`). The text below is the ask as filed.

**Why:** Upstream's `--reason` exists to satisfy a tailnet policy that requires a justification, and
that policy is enforced on the **control plane**, not on the node. `runLogout`
(`cmd/tailscale/cli/logout.go` @ `53a0d659afa51835dd7a9283873cca44261454f8`) does
`ctx = apitype.RequestReasonKey.WithValue(ctx, logoutArgs.reason)` before `localClient.Logout(ctx)`;
`apitype.RequestReasonKey` is the context key for the `X-Tailscale-Reason` LocalAPI header
(`client/tailscale/apitype`), which tailscaled reads back onto the acting identity
(`ipnauth.WithRequestReason`). The reason is then consumed by
`actor.CheckProfileAccess(profile, ipnauth.Disconnect, auditLogFn)` — the check that can *refuse* the
disconnect outright when a policy demands a justification — and the accompanying
`AuditLogFunc(action tailcfg.ClientAuditAction, details string)` hands it to `ipn/auditlog`, which
persists a `{Action, Details, TimeStamp}` transaction and retries it to control through
`Transport.SendAuditLog(ctx, tailcfg.AuditLogRequest)`. `tailscale down --reason` takes the same
route via the prefs edit.

Verified against pin `9d847a6e`/v0.43.0: the engine has **no audit-log path to control** — no
`AuditLogRequest` analogue, no client-audit endpoint on the control client, and no reason parameter
anywhere near a state change: `Device::logout()` (`src/lib.rs`) takes no arguments and is implemented
as a backdated `/machine/register` (`ts_control/src/tokio/logout.rs`), which carries a node key and an
expiry and nothing else. The only `audit` strings in the tree are the netmap's
`DataPlaneAuditLogID` fields, which are about data-plane logging, not client actions.

**Why not a daemon-side facsimile.** Go's `--reason` answers to two policies, and only one of them
is local. The **device** policy — `AlwaysOn.Enabled` / `AlwaysOn.OverrideWithReason`, read from the
MDM/syspolicy source — is enforced by this daemon today (`src/ipn/alwayson.rs`): a reasonless
disconnect is refused with Go's own message, and a permitted one writes Go's `DISCONNECT_NODE` audit
record. What is still missing is the **tailnet** half: putting that record where control reads it.
Nothing on this side of the LocalAPI can reach control except through the engine, so a record that
stops at the daemon's log satisfies the administrator's device policy and nothing on the tailnet.
Written down here rather than papered over.

**Ask (option 2 covers both commands; option 1 covers `logout` only):**

1. A reason on the one state change that reaches the engine — `logout`:

```rust
/// Log out, attaching the operator's justification for control's audit trail
/// (Go `apitype.RequestReasonKey` → `tailcfg.AuditLogRequest`). `None` = today's behaviour.
pub async fn logout_with_reason(&self, reason: Option<&str>) -> Result<(), ts_control::LogoutError>;
```

   **This shape alone leaves `down --reason` local-only.** `down` never calls the engine:
   `Backend::down` (`src/ipn/mod.rs`) tears the datapath down and persists `want_running = false`,
   and that is the whole operation — there is no engine call for a reason to ride on. Go has the
   same asymmetry and settles it a layer up: both commands land on
   `actor.CheckProfileAccess(profile, ipnauth.Disconnect, auditLogFn)`, and the entry reaches control
   through `auditlog`'s transport rather than through the logout registration itself. So option 1 is
   the whole ask only if it ships with a way to submit a `Disconnect` entry that carries no state
   change of its own — which is option 2.

2. The general form, which covers `down` as well as `logout` and any later action Go audits:

```rust
pub enum ClientAuditAction { Disconnect, /* Go's `tailcfg.ClientAuditAction` set */ }

/// Submit one client audit entry to control (Go `auditlog.Transport::SendAuditLog`).
pub async fn send_audit_log(&self, action: ClientAuditAction, details: &str) -> Result<(), Error>;
```

Go's own logger persists and retries these because an audit entry must not be lost when control is
briefly unreachable; whether that durability ships with the first cut is the engine's call — a
best-effort submit is already the difference between a reason that leaves the node and one that does
not.

**Daemon impact once landed:** `tnet logout --reason` and `tnet down --reason` keep their existing
command lines and stop being local-only — the daemon passes the reason it already receives to the
engine instead of only logging it, and the "recorded locally, not forwarded to control" scope note on
both flags (`src/bin/tnet.rs`, `src/server.rs`) goes away. `down` gets there only through option 2's
`send_audit_log` (`logout` can ride either shape), so option 1 on its own retires half the note.
Consumed via a pin bump. — daemon lane

## 42. ✅ SHIPPED IN THE ENGINE, not used yet — The self node's owning user — a login name on `Status` (for Go's `--nickname=` restore and the profile `Account` column)

> **Status 2026-12-23:** shipped after v0.68.0: the self node has its user id, and
> `Device::user_profile` looks the user up. The daemon does not store the login name with the profile
> yet. The text below is the ask as filed.

**Why:** Go names a login profile in TWO arms. `profileManager.setProfilePrefs`
(`ipn/ipnlocal/profiles.go:450` @ `53a0d659afa51835dd7a9283873cca44261454f8`):

```go
if prefsIn.ProfileName() != "" {
	lp.Name = prefsIn.ProfileName()
} else {
	lp.Name = up.LoginName
}
```

`up` is the profile's persisted `tailcfg.UserProfile` — the account that logged the node in. So
clearing the nickname (`tailscale set --nickname=`) never leaves a profile nameless: the name falls
back to the account. The same value is what Go's `switch --list --json` reports as `Account`
(`cmd/tailscale/cli/switch.go`: `Account: prof.UserProfile.LoginName`).

The daemon ports the first arm — `Backend::rename_current_profile` (`src/ipn/mod.rs`) writes
`profiles.json` so `tnet switch --list`/`tnet switch <name>` see the nickname — and **cannot port the
second**, because it has no account identity to restore. `tnet set --nickname=` therefore blanks the
name and both readers fall back to the profile **id** where Go shows the account. `ProfileEntry`
(`src/localapi.rs`) has no `account` field for the same reason, so `tnet switch --list` cannot print
Go's Account column either. Same missing value, two symptoms.

Verified at pin `9d847a6`/v0.43.0: **no engine surface answers "who owns this node".**

- `Device::status()` (`ts_runtime/src/lib.rs`) returns `Status { self_node: Option<StatusNode>, .. }`,
  and `StatusNode` (`ts_runtime/src/status.rs`) carries no user/login field at all — the module doc
  states the gap outright ("Capability / user / online surfacing (do not fabricate)").
- `Device::whois()` *does* resolve an owning login, but only for **peers**: `whois_opt`
  (`ts_runtime/src/peer_tracker/mod.rs`) starts at `peer_by_tailnet_ip_opt`, an index over `peer_db`,
  and the tracker's own comment records that "the self node never enters `peer_db` — it is routed to
  the control runner's `self_node` cell". A whois of one's own tailnet address answers `None`.
- The daemon has no other route: it holds a `Device`, not the control runner or the peer tracker.

Both halves of the join already exist **inside** the engine, and are already wired to each other for
peers: the control runner holds the self `Node` (with its `user_id`) — `Device::status` asks it for
`SelfNode` on every call — and the peer tracker accumulates the netmap's `UserProfiles` table keyed by
`UserId` (`for profile in &msg.user_profiles { self.user_profiles.insert(..) }`), which
`resolve_user` + `UserProfile::best_label` turn into `WhoIs.user`. Only the *self*-side join is
missing.

**Ask (either shape; (a) is the smaller change):**

1. Put the resolved user on the self node in the snapshot that already exists:

```rust
pub struct StatusNode {
    // …
    /// The login (else display) name of the user that owns this node, when the netmap's
    /// `UserProfiles` table has a profile for its `user_id`. `None` when control sent none.
    pub user: Option<String>,
}
```

   filled for `Status::self_node` by the same `UserId` → `UserProfile::best_label` join `WhoIs`
   already performs. Filling it for peers too would be welcome but is not what this ask needs — the
   self node is.

2. Or a dedicated accessor, if `StatusNode` should stay a pure node view:

```rust
/// The account this node is logged in as, from the netmap's `UserProfiles` table
/// (Go `persist.Persist.UserProfile`). `None` before the first netmap, or when control
/// sent no profile for the self node's user (e.g. a tagged node with no human owner).
pub async fn self_user_profile(&self) -> Result<Option<ts_control::UserProfile>, Error>;
```

   The owned `ts_control::UserProfile` (`id` + `login_name` + `display_name`) is already public, so
   this can hand the profile back whole and let the caller pick a label.

**Daemon impact once landed:** the daemon records the login name alongside the profile in
`profiles.json` when the node registers; `rename_current_profile` gains Go's else arm, so a cleared
nickname restores the account name instead of falling back to the id; `ProfileEntry` gains the
`Account` column Go prints. No command line changes. The deviation notes on `rename_current_profile`
and the `clearing_the_nickname_blanks_the_name_and_cannot_restore_a_login_name` test
(`src/ipn/mod.rs`) are what retire when it does. Consumed via a pin bump. — daemon lane

## 43. A c2n request hook — so control can ask this node for something (Go `ipn/ipnlocal/c2n.go`)

**Why:** control-to-node ("c2n") is the mechanism by which an admin console *acts on* a node rather
than merely reading about it, and a node built on this stack can answer only the paths that the engine
has a handler for. Upstream registers around twenty handlers on it: `/echo`, `POST /logtail/flush`, `POST /sockstats`, the `/debug/*` family and
`POST /netfilter-kind` in `ipn/ipnlocal/c2n.go` itself, plus `GET`+`POST /update`
(`feature/clientupdate/clientupdate.go`), `GET /posture/identity` (`feature/posture/posture.go`),
`GET /appconnector/routes` (`feature/appconnectors/appconnectors.go`), `POST /wol`
(`feature/wakeonlan/wakeonlan.go`), `GET /vip-services` (`ipn/ipnlocal/serve.go`),
`GET /tls-cert-status` (`ipn/ipnlocal/cert.go`), `/ssh/usernames` (`ssh/tailssh/tailssh.go`),
`/debug/tka/log` (`feature/tailnetlock/tailnetlock.go`), `GET /debug/rejects`
(`feature/connreject/connreject.go`), `GET /conn25/state` (`feature/conn25/conn25.go`) and every path
below `/remoteapi/localapi/` (`feature/remoteconfig/remoteconfig.go`).

The absence is already documented here twice, one symptom at a time, without the cause being named: `Prefs::posture_checking` (`src/prefs.rs`) records that posture is a c2n *pull* nothing
answers, so the pref's on-the-wire behaviour is byte-for-byte the disabled case;
and `Prefs::auto_update_apply` records that the node advertises `Hostinfo.AllowsUpdate` while nothing
here acts on a trigger. Two reductions, one missing mechanism.

How the request arrives, at upstream `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8` (v1.102.4):

1. Control puts a `PingRequest` with `Types: ["c2n"]` into a `MapResponse`. Its `Payload` is a whole
   serialized HTTP/1 request; `URL` is where the answer goes, over noise (`URLIsNoise`).
2. The node parses that payload as an HTTP request, serves it locally, records the entire HTTP
   *response*, and POSTs it as the body of a request to `PingRequest.URL`
   (`feature/c2n/c2n.go` `answerC2NPing`, reached from `control/controlclient/direct.go`).
3. Dispatch (`LocalBackend.handleC2N`) tries method+path, then path alone, then registered prefixes.
   A path it knows under a method it does not gets `405 bad method`; anything else gets
   `400 unknown c2n path`.

**The engine already does all three steps, and its dispatch table is fixed, with no way in.**
`handle_ping` (`ts_control/src/tokio/ping.rs`) parses the c2n payload, answers the paths under "The
handlers the engine answers itself" below, returns `HTTP/1.1 400 Bad Request` + `unknown c2n path` for
everything else, and POSTs the response back;
`PingType::C2N` and `MapResponse::ping_request` are already modelled in `ts_control_serde`. So this
is not an ask to build c2n. It is one hole in a dispatcher that already runs.

The daemon cannot fill it from outside, which is why this is an engine ask and not a bead: the
request arrives inside the control noise session, `handle_ping` is awaited inline in the control
runner's map-poll frame loop (`ts_control/src/tokio/client.rs`), and the daemon holds a
`tailscale::Device` — not the runner, not the session. A handler the engine will not dispatch to
cannot be served, whichever side writes it. Equally, the engine cannot simply implement the handlers
itself: the answers for the paths this fork wants are *daemon* state (prefs, serve config, posture),
which is why the minimum useful primitive is a registration hook and not more engine-side handlers.

**Ask (either shape; (a) is the one this daemon would rather consume):**

1. A request stream and a responder, mirroring the `watch_ipn_bus` surface the daemon already runs a
   task against:

```rust
pub async fn watch_c2n(&self) -> Result<C2nRequests, Error>;

impl C2nRequests {
    /// The next c2n request control sent that the engine did not answer itself. `None` once the
    /// runtime is shutting down — the same end-of-stream signal `IpnBusWatcher::next` gives.
    pub async fn next(&mut self) -> Option<(C2nRequest, C2nResponder)>;
}

pub struct C2nRequest {
    pub method: String,                     // "GET", "POST": Go keys its table on method AND path
    pub path: String,                       // URL path, no query string
    pub query: String,                      // raw query; Go's handlers read it with r.FormValue
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// How long the engine will wait for `respond` before answering for itself. Go's
    /// `C2n-Handler-Timeout` request header, default one minute (`feature/c2n/c2n.go`).
    pub timeout: Duration,
}

pub struct C2nResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl C2nResponder {
    /// Answer this request; the engine serializes the HTTP response and POSTs it to control.
    pub fn respond(self, res: C2nResponse);
    /// Not ours — fall back to the engine's own refusal, so Go's two verdicts stay in one place.
    pub fn decline(self);
    /// Ours, but not under this method — the engine answers Go's `405 bad method`.
    pub fn decline_method(self);
}
```

2. Or a registered callback, if a stream is the wrong grain:
   `Device::set_c2n_handler(Arc<dyn Fn(C2nRequest) -> BoxFuture<'static, Option<C2nResponse>> + Send + Sync>)`,
   with `None` meaning the same as `decline`. It is the smaller surface, but it invokes daemon code
   from inside the control runner, so a handler that wants to read `Device` state can re-enter the
   engine; the stream shape has no such edge.

Four things the shape must get right either way:

- **Not on `Config`.** `ts_control::Config` derives `Clone + Serialize + Deserialize` and the daemon
  persists prefs through it; a handler field breaks all three. The registration belongs on `Device`,
  next to the live-set surface (ask #9).
- **Carry the method.** Go keys on method+path, as the engine does for its own routes, and the two handlers this fork wants first are `GET /update` and `POST /update` — one
  path, two different answers, one of them a mutation. A path-only hook cannot express them.
- **Never stall the map poll.** `handle_ping` is awaited in the frame loop that feeds the netmap, so
  a wedged handler is a wedged control session. Bound it the way Go does — `C2n-Handler-Timeout`,
  one minute by default, cancelled on expiry — and have the engine answer `500` itself on overrun.
- **Keep the refusals engine-side, and keep them Go's two.** Go and the engine distinguish a known path
  under an unknown method (`405 bad method`) from an unknown path (`400 unknown c2n path`). Once the
  table is dynamic the engine can no longer derive that split on its own, which is what `decline` and
  `decline_method` above are for.

### The handlers this fork would answer first

Two, and both turn a pref this daemon already carries into something with a wire effect:

- **`GET /posture/identity`** → `tailcfg.C2NPostureIdentityResponse` (`SerialNumbers`,
  `IfaceHardwareAddrs`, `PostureDisabled`). `Prefs::posture_checking` is persisted, threaded into
  `Config.posture_checking` and reported by `tnet get`, and means nothing on the wire because
  nothing answers the pull. The pref is not the handler's only input: Go's
  `handleC2NPostureIdentityGet` first reads the `PostureChecking` policy
  (`GetPreferenceOption(pkey.PostureChecking, …)`) and collects only when
  `choice.ShouldEnable(prefs.PostureChecking())`, so an administrator's `always` turns collection
  on over a `false` pref and `never` turns it off over a `true` one. Go does not fold that policy
  into prefs (it is not in `preferencePolicies`, `ipn/ipnlocal/local.go`) and neither does this
  daemon, so the handler must read it itself. `PostureChecking` is already a registered
  `PreferenceOption` in `src/ipn/syspolicy.rs`, and `PreferenceOption::should_enable` is Go's
  `ShouldEnable`; what the handler still needs is a public read of a preference-option policy, as
  `get_boolean` is for booleans. With the hook, the disabled case — policy `never`, or the pref
  `false` under `user-decides`, no policy, or a failed policy read — becomes a real
  `{"PostureDisabled": true}`, Go's own answer, sent because the operator or the administrator opted
  out rather than because the fork is silent. A failed read is not a refusal: Go logs it and falls
  back to the `ShowChoiceByPolicy` default the call passes, which leaves the pref to decide. The
  enabled case additionally needs serial-number and MAC collection (Go's `posture.GetSerialNumbers` / `GetHardwareAddrs`, behind Go's `hwaddrs=true` query
  gate); that is local OS work on the daemon side and a separate piece, so the honest first shape
  reports what it can collect and omits what it cannot.
- **`GET /update` and `POST /update`** → `tailcfg.C2NUpdateResponse` (`Err`, `Enabled`, `Supported`,
  `Started`). `Prefs::auto_update_apply` already crosses the wire as `Hostinfo.AllowsUpdate`: an
  advertisement that the console may act on this node, which nothing then honours. `Enabled` is that
  pref (Go: `envknob.AllowsRemoteUpdate() || upPref.Apply.EqualBool(true)`). `Supported` is
  `feature.CanAutoUpdate()` upstream and is honestly `false` here — `tnet update` is a manual,
  operator-invoked command and there is no updater to trigger. `POST /update` then refuses in
  `handleC2NUpdatePost`'s order, which checks `Enabled` before `Supported`: with the pref unset or
  `false` it answers `Err: "not enabled"`, and only with the pref `true` does it answer
  `Err: "not supported"`. Both strings are Go's own for exactly those states, not fork inventions,
  and the order matters because the default node is the unset one. A node that advertises
  `AllowsUpdate` and then declines the trigger in
  upstream's words is strictly better than one that advertises it and never answers at all. Running
  an actual update from the trigger is its own piece of work.

### The handlers the engine answers itself

These need nothing from this ask, and control can use them on every node that is up:

- `/echo`, with which control probes which of several high-availability subnet routers is alive, and
  `GET /vip-services`. `GET /appconnector/routes` gives the routes that an app connector learned, and
  `GET /tls-cert-status` the state of a certificate.
- `/debug/prefs`, `/debug/netmap`, `/debug/health` and `/debug/metrics`: the settings of the node, its
  network map, its health messages and its counters.
- `/debug/component-logging`. No component has a switch here, so the answer is always Go's `unknown
  component`, and the log level stays the operator's.
- `POST /logtail/flush`, `POST /sockstats`, `/debug/logheap`, `/debug/pprof/heap` and
  `/debug/pprof/allocs`. The engine has nothing behind them and answers with Go's error for that case.

The `/debug/*` reads are Go's (`ipn/ipnlocal/c2n.go`), and this fork keeps them on, because it follows Go
and control already knows most of what they return. What control learns from them is in
`docs/THREAT_MODEL.md` §5.9. A new engine pin that answers another path has to add it here and, for a
`/debug/*` path, there.

### The handlers nothing answers yet

- `/debug/goroutines`, a dump of the program's state, `/debug/tka/log`, the Tailnet Lock update log
  (`feature/tailnetlock/tailnetlock.go`), and `GET /debug/rejects`, the connections that the node refused
  lately (`feature/connreject/connreject.go`). Each needs its own paragraph in `docs/THREAT_MODEL.md` first.
- `POST /netfilter-kind`: the engine picks the firewall program itself and has no setting for it.
- `POST /wol`, `/ssh/usernames`, and `GET /conn25/state` (the work-in-progress connectors datapath, which
  this fork does not have and which upstream itself answers `501` outside `envknob.UseWIPCode()`).
- Every path below `/remoteapi/localapi/`, with which control uses the LocalAPI of the node after
  `--remote-config`. The engine can pass these on, but the daemon does not take them.

**Daemon impact once landed:** one `watch_c2n` task in the daemon's IPN layer with a method+path
dispatch of its own, and the two handlers above, reading prefs the daemon already holds. The
reduction notes on `Prefs::posture_checking` and `Prefs::auto_update_apply` (`src/prefs.rs`) are
what retire when it does; until then they point here. Consumed via a pin bump. — engine lane

## 44. An allow-list argument on `suggest_exit_node()` (or candidate enumeration) — so `AllowedSuggestedExitNodes` can pick the best *permitted* node

> **Marked closed on 2026-12-13.** Engine #844 shipped `Device::suggest_exit_node_allowed` in v0.66.0.
> `diag::suggest_exit_node` in `src/ipn/diag.rs` (used by both `tnet exit-node suggest` and the
> background `suggested_exit_node_loop`) now reads `syspolicy::allowed_suggested_exit_nodes()` once
> per call, converts it to `Option<HashSet<StableNodeId>>`, and passes it straight into
> `dev.suggest_exit_node_allowed`. The post-ranking `permitted_suggestion` filter, the
> `withheld_by_policy` reply flag, and the "cannot re-rank" warning have been removed.

**Why:** `AllowedSuggestedExitNodes` is the MDM policy key that tells a managed fleet which exit
nodes it may be steered onto. Upstream threads it all the way into the picker
(`ipn/ipnlocal/local.go` @ `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8`): `fillAllowedSuggestions`
reads the key as a string array and turns it into a `set.Set[tailcfg.StableNodeID]`,
`refreshAllowedSuggestions` rebuilds it at backend start and from `sysPolicyChanged`,
`getAllowedSuggestions` hands the set to `suggestExitNode`, and both ranking strategies apply it to
the **candidates, before ranking**:

```go
if allowList != nil && !allowList.Contains(peer.StableID()) {
    continue
}
```

Because the filter runs first, Go's answer is *the best node the administrator permits*. The
nil-versus-empty distinction is load bearing: an unset key is a nil set and means no restriction, a
configured empty array means nothing is allowed.

The daemon now enforces the half it can (`permitted_suggestion` in `src/ipn/diag.rs`, fed by
`syspolicy::allowed_suggested_exit_nodes`): it withholds a suggestion whose stable id the allow-list
excludes. That coincides with Go's empty response only when the permitted set leaves no candidate at
all; in every other case Go answers with the best permitted node and this build answers with nothing,
so the refusal is reported as *itself* — `Response::ExitNodeSuggestion { withheld_by_policy: true }`,
and its own `tnet` notice — rather than being passed off as Go's empty result. What the daemon cannot
do is **re-rank**. Verified against pin `9d847a6e`/v0.43.0: `Device::suggest_exit_node()` takes no
arguments and returns one already-chosen `ExitNodeSuggestion { id, name }`, and the engine's own
`ts_runtime/src/exit_node_suggest.rs` says so in as many words — "The allow-list gate is likewise
absent (allow-all) since the fork has no such policy yet", alongside `ExitNodeCandidate::is_eligible`
noting that Go's predicate also requires "an allow-list membership check". The candidate list
(`ExitNodeCandidate`, built inside `Runtime::suggest_exit_node` from the peer tracker) and the
DERP-region latencies it ranks on (the control runner's last `NetcheckReport`) are both engine-side
and neither crosses `Device`.

So the gap is precise and narrow: **an allow-list that excludes only the engine's top pick yields no
suggestion on this side, where Go yields the runner-up.** A fleet that allow-lists three exit nodes
gets a suggestion only while the lowest-latency candidate overall happens to be one of the three.

**Why not a daemon-side facsimile.** Re-implementing the ranking here would mean re-deriving the
candidate predicate (online, `suggest-exit-node` capability, advertises an exit route) from
`StatusNode`, re-deriving home DERP regions, and ranking on region latencies the daemon can only get
from `Device::netcheck` — a second, separately-timed measurement, with no access to the runtime's
sticky `prev_suggestion`, so repeated calls would flap where Go's are stable. That is a different
algorithm wearing `suggest_exit_node`'s name. Refused under the honest-omission rule; hence this ask.

**Ask (either piece is sufficient; the first is smaller and preferred):**

1. Let the caller pass the allow-list, so the existing (already correct, already sticky) algorithm
   filters candidates before ranking — Go's shape exactly:

```rust
/// The stable ids a caller's policy permits, or `None` for no restriction (Go's nil
/// `set.Set[tailcfg.StableNodeID]`; an EMPTY set means nothing is permitted — the two are not the
/// same, and the engine must keep them apart).
pub async fn suggest_exit_node_allowing(
    &self,
    allow_list: Option<&std::collections::BTreeSet<StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, Error>;
```

   Inside, this is one line in `ExitNodeCandidate::is_eligible`'s caller — the filter Go applies —
   plus threading the argument through `Runtime::suggest_exit_node`. `suggest_exit_node()` stays as
   `suggest_exit_node_allowing(None)`, so nothing downstream breaks.

2. Or expose the candidates the daemon would rank itself — `Device::exit_node_candidates() ->
   Result<Vec<ExitNodeCandidate>, Error>` (the struct is already `pub`) together with the region
   latencies already available from `Device::netcheck`. This is strictly more surface for strictly
   more duplicated logic, and it leaves stickiness inside the engine where the daemon cannot consult
   it, which is why (1) is preferred.

One behavioural note for whichever lands: the runtime remembers the returned id in
`prev_suggestion` **including** when the result is empty (it mirrors Go clearing
`lastSuggestedExitNode`). With the filter inside the engine, a node excluded by policy never becomes
sticky in the first place — today's daemon-side refusal leaves it remembered, which is harmless (the
refusal is stable rather than flapping) but is one more reason the gate belongs where Go has it.

**Daemon impact once landed:** `diag::suggest_exit_node` passes
`syspolicy::allowed_suggested_exit_nodes()` straight into the engine call and
`permitted_suggestion`'s filter arm becomes redundant (the nil-versus-empty reading and its tests
move with the argument). `tnet exit-node suggest` then answers with the best *allowed* exit node
instead of withholding when the best overall is not allowed, and the `withheld_by_policy` reply flag
plus its CLI notice become dead — the outcome they describe can no longer occur, so both are removed
with the same commit that consumes the argument (the wire field is `skip_serializing_if`-false, so
dropping it is invisible to a client that never saw it set). Consumed via a pin bump. — engine lane

## 45. A lag signal on `IpnBusWatcher` — so a watcher that falls behind is told and disconnected, not silently starved

> **Marked closed on 2026-12-13.** Engine #817 shipped `IpnBusWatcher::recv` and `WatchError::Lagged`
> (`"IPN bus consumer fell behind; closing watch"`) in v0.65.0 (pinned at v0.66.0). `stream_notify` in
> `src/server.rs` now reads the bus through `recv()` + `is_lagged()`, drops the watcher (and any
> strong device handle during initial status) on lag, writes one terminal `NotifyView { error: Some(..), .. }`
> frame, closes the stream, and probes the retiring watcher once on lifecycle turnover.

**Why:** Go used to drop notifications for a slow watcher and no longer does. In
`ipn/ipnlocal/local.go` @ `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8`, `sendToLocked` does a
non-blocking send into the session's 128-deep channel, and a full channel is a disconnect:

```go
select {
case sess.ch <- nForSess:
default:
    if sess.mask&ipn.NotifyInProcessNoDisconnect != 0 {
        select {
        case sess.ch <- nForSess:
        case <-sess.ctx.Done():
        }
        continue
    }
    b.closeLaggingWatchSessionLocked(sess)
}
```

`closeLaggingWatchSessionLocked` removes the session from `b.notifyWatchers`, **drains** everything
still queued ("the session already fell behind, so the queued delta stream is not trustworthy"),
sends one terminal `Notify` whose `ErrMessage` is `watchIPNBusFellBehindMessage` (`"IPN bus consumer
fell behind; closing watch"`), and closes the channel. The client is told once, is disconnected, and
knows to re-subscribe and re-snapshot. The blocking arm is only for `NotifyInProcessNoDisconnect`,
which is in-process only and which the LocalAPI handler refuses; the daemon has no in-process
watchers, so it needs only the disconnect.

Verified against pin `9d847a6e`: the engine keeps the old Go behaviour. `deliver` in
`ts_runtime/src/ipn_bus.rs` treats a full queue as success and keeps streaming:

```rust
match tx.try_send(n) {
    Ok(()) => false,
    Err(mpsc::error::TrySendError::Full(_)) => false,
    Err(mpsc::error::TrySendError::Closed(_)) => true,
}
```

and `IpnBusWatcher::next() -> Option<Notify>` has no way to say a frame was dropped. The engine test
`full_buffer_drops_and_never_blocks_producer` locks in the drop, so it changes with the fix. Its
"never blocks the producer" half still holds under Go's disconnect. The daemon's
`stream_notify` writes each frame to the socket inline, so a slow reader (`tnet` piped into a stalled
pager, an agent doing synchronous work per frame) is exactly what fills that queue. The watcher then
loses frames one at a time, the connection stays open, and neither side knows its view diverged.

The drop costs more than one frame. `run_bus` calls `borrow_and_update()` on the source `watch` cell
before `deliver`, so the dropped value counts as *seen*. The frames still in the queue are **older**
values of that cell. A consumer that catches up ends on a stale state or peer set, and stays there
until that cell next changes. On a quiet node that can be indefinitely. Once ask #28 lands and
`net_map` carries deltas instead of full sets, a dropped delta would corrupt the watcher's view for
good. So this ask should land before, or with, #28.

**Why not a daemon-side facsimile.** The daemon cannot see a drop, because the engine records none.
A write timeout or a queue-depth estimate would guess at lag. It would disconnect readers that never
lost a frame and miss ones that did. Refused under the honest-omission rule; hence this ask.

**Not affected:** the daemon-built prefs and policy feeds on the same stream ride
`tokio::sync::watch`, which coalesces to the latest full snapshot instead of dropping an entry. For a
full-snapshot feed that loses nothing. Only the engine's `mpsc` bus has the hazard.

**Ask (either piece is sufficient; the first is preferred):**

1. A `Lagged` outcome on the watcher, in the shape of
   `tokio::sync::broadcast::error::RecvError::Lagged`, that carries Go's ordering inside the engine:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchError {
    /// The bus ended (runtime shutdown, source senders dropped) — today's `next() == None`.
    Closed,
    /// This watcher's queue was full, so a notification was dropped. Queued frames were
    /// discarded, and the watcher is finished: every later `recv` returns `Closed`.
    Lagged,
}

impl IpnBusWatcher {
    pub async fn recv(&mut self) -> Result<Notify, WatchError>;
}
```

   Inside, `deliver`'s `Full` arm sets a flag shared with the watcher and returns `true` (stop the
   task, as `Closed` already does). `recv` checks the flag first: if it is set, it drains `rx` with
   `try_recv`, returns `Err(Lagged)` once, and returns `Closed` after that. Draining in `recv`, not
   at the consumer, keeps a stale queued frame from ever reaching a caller after the gap. That is the
   point of Go's drain-then-error-then-close order. `next()` can stay as `recv().await.ok()`.

2. Or a counter, `IpnBusWatcher::dropped() -> u64`, that `deliver`'s `Full` arm increments. The
   daemon would check it after each `next()` and, when it is non-zero, do the drain/terminal/close
   itself. This is less surface in the engine, but it leaves every embedder to re-implement the
   ordering. The engine would also keep streaming after a gap it knows about, so (1) is preferred.

**Daemon impact once landed:** in `stream_notify` (`src/server.rs`), `Err(Lagged)` drops the
watcher, writes one `Response::Notify(NotifyView { error: Some("IPN bus consumer fell behind;
closing watch"), .. })` frame, and returns. That is Go's terminal frame, and `NotifyView::error`
already exists. The ordering and the message get a test that drives the bus past 128 frames.
`NotifyView::error` today means "terminal registration failure, alongside a `NeedsLogin` state".
The lag frame carries `error` with no `state`, which is how Go overloads `Notify.ErrMessage` too, so
the field's doc comment has to say so. Consumed via a pin bump. — engine lane

## 46. A `net_map` tick on a self-node change — so `Notify.SelfChange` reaches a watcher when only this node moved

> **Marked closed on 2026-10-15.** Engine #630 (`be5eb65`) took option 1: the bus now watches the
> control runner's `self_node` cell and ticks `net_map` when the self node changes. The pin bump to
> `f36c757e` (engine 0.57.7) carries it. `stream_notify` needed no change. The "Narrower than Go"
> paragraph on `NotifyView::self_change` is gone. The test is the Headscale e2e
> `headscale_self_only_change_reaches_a_bus_watcher` rather than a `stream_notify` unit test,
> because only a real control server can send a self-only netmap: it renames the node through
> Headscale's API and waits for a frame naming the new name. Run alone, it fails on the old pin.

**Why:** Go's `SelfChange` (`ipn/ipnlocal/local.go` @ `bbcd7d1fc2054b9189ebc1531acf74bd880ca0c8`)
is built from `NetMap.SelfNode` on every netmap update, so a watcher learns about its own node even
when no peer changed: a key-expiry extension, a MagicDNS rename, reassigned addresses. The daemon
fills `NotifyView::self_change` on each `net_map` frame, but at pin `9d847a6e` a self-only update
produces no `net_map` frame:

- `run_bus` (`ts_runtime/src/ipn_bus.rs`) emits `net_map` only from `peer_rx.changed()`, a `watch`
  of `Vec<StatusNode>`.
- `PeerTracker`'s netmap `handle` (`ts_runtime/src/peer_tracker/mod.rs`) returns early when the
  response has no `peer_update`, no `peer_patches` and no liveness delta, before
  `peer_watch.send_replace`. The self node never enters `peer_db`.
- The self node goes to the control runner's `self_node` cell instead
  (`ts_runtime/src/control_runner.rs`, `self.self_node.send_replace(Some(node.clone()))`), which the
  bus does not watch.

**Why not a daemon-side facsimile.** The daemon could poll `Device::self_node()` on a timer and
emit a frame when it differs. That is a guess at when the netmap moved, not the event: it lags by the
poll period, costs an engine round-trip per watcher per tick, and diffs where Go re-sends. Refused
under the honest-omission rule; the gap is documented on `NotifyView::self_change` instead.

**Ask (either is sufficient; the first is preferred):**

1. Have `run_bus` also watch the control runner's `self_node` cell and emit a `net_map` tick (the
   current peer snapshot) when it changes. A consumer then sees one frame per self-only update, as
   Go's `SelfChange` does. An engine test drives a self-node `send_replace` with an unchanged peer
   set and asserts one `net_map` notify arrives.
2. Or add `self_node: Option<StatusNode>` to the engine's `Notify`, set on the same trigger. The
   daemon would then read it off the frame instead of fetching it, and the extra
   `STATUS_QUERY_TIMEOUT`-bounded round-trip in `stream_notify` goes away.

**Daemon impact once landed:** with (1), nothing changes in `stream_notify` (`src/server.rs`): the
existing netmap arm already fetches and attaches the self node. A test beside the existing
`stream_notify` tests pins that a self-only change delivers a frame with `self_change` set, and the
"Narrower than Go" paragraph on `NotifyView::self_change` is deleted. With (2), `project_notify`
takes the self node from the engine `Notify`. Consumed via a pin bump. — engine lane

## 47. The daemon's serve layer must move to the engine's Go-shaped Serve config at the next pin bump

> **Marked closed on 2026-10-14.** The pin bump to `cabfbb6b` (engine 0.57.5) carries the port: the
> daemon maps its persisted serve config onto Go's `TCP` and `Web` maps and reports each port the
> engine refuses with the engine's `ServeConfigError`. See the pin-bump note at the top.

**Why:** Engine main at `50611ab` (engine #588) stores the Serve config in Go's `ipn.ServeConfig` wire
shape. At the pin, `ServeState` is one certificate name plus a port map of `ServeTarget` values
(engine `ts_control/src/serve.rs:118` at `eabd2cf2`). At `50611ab` it holds Go's `TCP`, `Web`,
`Services` and `AllowFunnel` maps (engine `ts_control/src/serve/ipn.rs:298`), and the facade
re-exports `HostPort`, `HttpHandler`, `ServeConfigError`, `ServiceConfig`, `TcpPortHandler` and
`WebServerConfig` (engine `src/lib.rs:172-173`).

The daemon builds the old shape at `src/ipn/serve.rs:331`, and its tests read
`.ports` and `.name` from `src/ipn/serve.rs:838` on. The next pin bump does not compile until this
layer is ported.

At `50611ab`, `set_serve_config` refuses, as unsupported, anything its runtime
would serve differently from Go: plain-HTTP ports, `TCPForward` with `TerminateTLS`, `ProxyProtocol`
or a `unix:` socket, `Text` and `Path` handlers, `Services`, `Foreground`, and an `AllowFunnel` entry
that is on (engine `ts_control/src/serve/ipn.rs:386-394` at `50611ab`). The port maps the daemon's
persisted serve config onto the new shape and reports which of its handlers the engine now refuses.

**Ask:** nothing of the engine. This is the daemon's half of engine #588, recorded here so the pin
bump that pulls it carries the port.

## 48. A host default route for a configured but unresolved exit node — so TUN mode blackholes instead of leaking

**✅ SHIPPED (engine v0.68.0, #903).** The engine installs the TUN default route whenever an exit
node is configured, resolved or not, and #908 adds `::/0`. The pin bump to v0.68.0 dropped the
daemon refusal and turned its tests into tests that the combination is accepted.

**Why:** Go keeps traffic in the tunnel whenever an exit node is configured, whether or not it
resolves to a peer. Its router config adds `0.0.0.0/0` and `::/0` when `ExitNodeID` or `ExitNodeIP`
is set and control sent no default route (`ipn/ipnlocal/local.go:6953-6975` at v1.106.0). Automatic
selection depends on it: `--exit-node=auto:any` parks on the unmatched `UnresolvedExitNodeID` until a
pick lands (`ipn/prefs.go:1194-1201`), which is at every start until the first netcheck report, and
again whenever no candidate is left.

At the pin, the TUN host routes carry `0.0.0.0/0` only for a *resolved* exit peer that advertises it
(engine `ts_runtime/src/tun_actor.rs` `host_routes_from_node`, and the `exit_id` resolution before
it). An unresolved selector leaves the OS default route on the local network, so OS traffic leaves
directly. The same gap exists for a concrete exit node that goes offline or leaves the netmap.

The daemon refuses `--exit-node=auto:any` with `--tun` until this lands
(`tun_exit::check` / `tun_exit::check_up` in `src/ipn/tun_exit.rs`, with config construction
suppressing the selector in `src/ipn/config.rs:684-695`). The netstack is unaffected.

**Ask:** while `Env::exit_node` is `Some`, install the host `0.0.0.0/0` into the TUN even when the
selector resolves to no peer or to a peer without a default route, and keep dropping that traffic
in the overlay router. When it ships, drop the daemon refusal and its tests in the pin bump.

## 49. ✅ PARTLY SHIPPED — Sources for the four watch feeds the daemon still refuses

> **Status 2026-12-23:** three of the four shipped after v0.68.0, and the daemon sends them to a
> watcher: the client version, the engine updates and the WireGuard state of peers. Only the Taildrive
> shares are open. The text below is the ask as filed.

**Why:** Go's IPN bus lets a watcher subscribe to engine updates, the client version, the WireGuard
state of peers and the Taildrive shares (`ipn/backend.go:86,103,121,212` at v1.106.0). The daemon
refuses these four selections (`WATCH_FEEDS_WITHOUT_PRODUCER` in `src/localapi.rs`), because the
engine at the pin (then `d1428959`) gave it no data for them. Each part below can ship alone, and the
daemon then drops that refusal.

**Ask:**

- **Client version** (`NotifyInitialClientVersion`). The engine already parses
  `MapResponse.ClientVersion` (`ts_control_serde/src/netmap.rs`), then drops it. Keep the last one and
  expose it, for example as `Device::client_version()` with a watch, or as a field on the bus's
  `Notify`.
- **Engine updates** (`NotifyWatchEngineUpdates`, Go `ipn.EngineStatus`). `Device::metrics()` has
  counters for the whole node only. Go's value needs received and sent bytes and the last handshake
  per peer, the number of live peers and the number of live DERP connections, for example as
  `Device::engine_status()`.
- **Peer WireGuard state** (`NotifyPeerWireGuardState`). The tunnel knows when a session is
  established (`ts_tunnel/src/endpoint.rs`, `note_session_established`), but no `Device` call reports
  it. A watch of the state per peer would do, for example `Device::watch_peer_wireguard_state()`.
- **Taildrive shares** (`NotifyInitialDriveShares`). The engine has no Taildrive: no WebDAV server and
  no list of shares. This feed waits for that feature, not for an accessor.

## 50. The tailnet a node asks for when it registers — for the policy key `Tailnet`

**Why:** an administrator can bind a machine to one tailnet with the policy key `Tailnet`. Go sends the
name in `RegisterRequest.Tailnet` (`control/controlclient/direct.go:113-145,383`, from
`ipn/ipnlocal/local.go:2349,3467` at v1.106.8), and control then refuses a login to another tailnet.
The engine has the field on the wire (`ts_control_serde/src/register.rs`), but `Config` has no way to set
it. The daemon logs a warning when the key is configured.

**Ask:** `Config::tailnet: Option<String>`, sent in every register request. The daemon then sets it from
the policy and removes the key from `UNENFORCED_POLICIES`.
