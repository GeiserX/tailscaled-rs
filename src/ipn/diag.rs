//! Read-only diagnostics and Taildrop file transfer, as free functions over a borrowed engine.
//!
//! `ip_report` / `whois` / `ping` / `file_cp` / `file_list` / `file_get` all take a
//! `&tailscale::Device` (never `Backend` `self`) so the LocalAPI server can run them **off the
//! backend lock**: it clones the engine handle via [`Backend::device_handle`](super::Backend::device_handle)
//! under a brief lock, drops the lock, and only calls these when the handle is `Some`. What the
//! dispatch arm does with a `None` handle therefore lives there, not here: `whois`/`ping`/`file_cp`/
//! `file_list`/`file_get` are refused with "node is not up", while `ip_report`'s device-absent case
//! is answered as an EMPTY address pair — it asks what the node holds, not for work from the engine,
//! and a node with no engine holds nothing. The reasoning is written out at the `Request::Ip` arm in
//! `server.rs`.
//!
//! [`Backend`](super::Backend) keeps thin `pub` shims (`Backend::ip_report` etc.) that delegate to
//! these free functions, so the `server.rs` dispatch call sites (`Backend::file_cp(&dev, ..)`, …)
//! are unchanged by the move.

use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt;

use super::outgoing::{OutgoingFiles, OutgoingTransfer};
use crate::localapi::{ConflictPolicy, FileGotReport, Response, WaitingFileReport, WhoisReport};

/// Report this node's own tailnet addresses (the `tnet ip` / Go `tailscale ip` path).
///
/// Read-only: queries the engine's cheap address accessors and never mutates prefs or bumps the
/// generation. Takes the engine handle as `dev` rather than reading `self.device`, so the LocalAPI
/// server can run it **off the backend lock** (clone the `Arc` via
/// [`device_handle`](super::Backend::device_handle), drop the lock, call here) — the caller only
/// invokes this when it holds a handle. With no handle the caller does NOT refuse: it answers an
/// empty address pair, because "which addresses does this node hold?" has a true answer without an
/// engine (none), and that is the answer Go's `runIP` reads off `Status` in every backend state.
///
/// Each family is best-effort: [`ipv4_addr`](tailscale::Device::ipv4_addr) /
/// [`ipv6_addr`](tailscale::Device::ipv6_addr) `Err` before the netmap assigns the address (and
/// IPv6 errs permanently in this v4-only fork), so we map `Err → None` and `Ok → Some(addr)`
/// rather than fail the whole call — a node mid-convergence (or v4-only) reports the addresses it
/// does have and `None` for the rest.
pub(super) async fn ip_report(dev: &tailscale::Device) -> Response {
    // Each family independently: an unassigned (or, for v6, disabled) address errs — that is a
    // normal "not yet / not in this fork" signal, so it yields `None`, not a failed call.
    let ipv4 = dev.ipv4_addr().await.ok().map(|a| a.to_string());
    let ipv6 = dev.ipv6_addr().await.ok().map(|a| a.to_string());
    Response::Ip { ipv4, ipv6 }
}

/// Snapshot the node's client metrics in Prometheus text format (the `tnet metrics` / Go `tailscale
/// metrics` path). Read-only: `Device::metrics` renders the process-global clientmetric registry to
/// text. Takes the engine handle so the LocalAPI server runs it off-lock (the device-absent branch
/// lives at the caller). Infallible at the engine layer — always a `Response::Metrics`.
pub(super) fn metrics(dev: &tailscale::Device) -> Response {
    Response::Metrics {
        text: dev.metrics(),
    }
}

/// Report Tailnet Lock (TKA) status (the `tnet lock status` / Go `tailscale lock status` read-only
/// path). Maps the engine's `Device::tka_status()` → `Option<TkaStatus>` to the wire
/// [`LockReport`](crate::localapi::LockReport): `Some` → enabled with control's authority head +
/// disablement flag; `None` → not enabled (no TKA info for this node). An engine error surfaces as a
/// clear [`Response::Error`]. Read-only — enforcement stays engine-side; this only reports status.
pub(super) async fn lock_status(dev: &tailscale::Device) -> Response {
    match dev.tka_status().await {
        Ok(Some(s)) => Response::Lock(crate::localapi::LockReport {
            enabled: true,
            head: s.head,
            disabled: s.disabled,
        }),
        Ok(None) => Response::Lock(crate::localapi::LockReport {
            enabled: false,
            ..Default::default()
        }),
        Err(e) => Response::Error {
            message: format!("tailnet lock status query failed: {e}"),
        },
    }
}

/// Read the Tailnet Lock update-chain history (the `tnet lock log` / Go `tailscale lock log`
/// read-only path). Calls [`Device::tka_log`](tailscale::Device::tka_log) — the Rust analog of Go
/// `LocalClient.NetworkLockLog` — for up to `limit` entries of this node's already-synced + verified
/// AUM chain, **head-first** (newest → oldest). A pure local read: no control round-trip, no
/// mutation.
///
/// The engine's `TkaLogEntry` carries raw bytes; they are rendered to their text forms HERE so the
/// wire [`LockLogEntry`](crate::localapi::LockLogEntry) stays plain strings: the AUM hash as RFC 4648
/// base32 (no padding) — Go `AUMHash`'s text form, and the same encoding `lock status` reports the
/// head in — and the signer key ids as `tlpub:<hex>` (Go's tailnet-lock key-id rendering). The raw
/// CBOR is hex-encoded and carried verbatim for out-of-band decoding.
///
/// [`tka_status`](tailscale::Device::tka_status) is queried alongside purely to set
/// [`LockLogReport::enabled`](crate::localapi::LockLogReport::enabled): an empty entry list on its own
/// cannot tell "lock is not in use" apart from "lock is on but no chain has synced to this node yet",
/// and the CLI must say which. Either engine call failing surfaces as a clear [`Response::Error`].
pub(super) async fn lock_log(dev: &tailscale::Device, limit: usize) -> Response {
    let enabled = match dev.tka_status().await {
        Ok(status) => status.is_some(),
        Err(e) => {
            return Response::Error {
                message: format!("tailnet lock status query failed: {e}"),
            };
        }
    };
    let entries = match dev.tka_log(limit).await {
        Ok(entries) => entries,
        Err(e) => {
            return Response::Error {
                message: format!("tailnet lock log query failed: {e}"),
            };
        }
    };
    Response::LockLog(crate::localapi::LockLogReport {
        enabled,
        entries: entries
            .into_iter()
            .map(|e| crate::localapi::LockLogEntry {
                hash: base32_nopad(&e.aum_hash),
                change: e.change,
                signer_key_ids: e
                    .signer_key_ids
                    .iter()
                    .map(|id| format!("tlpub:{}", encode_hex(id)))
                    .collect(),
                raw: encode_hex(&e.raw),
            })
            .collect(),
    })
}

/// Encode bytes as RFC 4648 **standard** base32 with **no** padding — the text form Go's
/// `tka.AUMHash` marshals to (`base32.StdEncoding.WithPadding(base32.NoPadding)`), and therefore the
/// form control's authority head arrives in on `TkaStatus::head`. Rendering `tka_log`'s raw
/// `[u8; 32]` hashes the same way is what makes a `lock log` row comparable with the head that
/// `lock status` prints.
///
/// Written out here (rather than taking a base32 dependency, or depending on the engine's `ts_tka`
/// crate just to reach `AumHash::to_base32`) for the same reason [`decode_hex`] is: one small,
/// self-contained, test-pinned helper beats a dependency for a single use.
fn base32_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    // Standard big-endian bit packing: fill a buffer 8 bits at a time, emitting a symbol per whole
    // 5 bits; any trailing 1-4 bits are left-aligned into a final symbol (no padding is appended).
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Encode bytes as lowercase hex. The inverse of [`decode_hex`]; used to render the TKA log's signer
/// key ids and raw AUM CBOR onto the (string-only) wire DTO.
fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        // Writing into a String is infallible.
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Initialize Tailnet Lock with this node as the sole initial trusted key (the `tnet lock init` / Go
/// `tailscale lock init` single-node path). Hex-decodes the operator-supplied disablement secret and
/// calls [`Device::tka_init`](tailscale::Device::tka_init), which builds + signs the genesis
/// checkpoint (trusting only this node, gated by the secret's Argon2i disablement value) and drives
/// control's two-phase init RPC. Submit-only (the lock reflects locally on the next verified sync),
/// reported as [`Response::Ok`]. A malformed-hex secret fails fast (before any RPC). The engine
/// returns `Unsupported` if the tailnet has other nodes needing (re)signing (multi-node init is a
/// deferred engine follow-up) or a lock already exists — surfaced as a clear [`Response::Error`]. The
/// secret is never logged.
pub(super) async fn lock_init(dev: &tailscale::Device, secret_hex: &str) -> Response {
    let secret = match decode_hex(secret_hex) {
        Some(bytes) => bytes,
        None => {
            return Response::Error {
                message: "invalid disablement secret: expected a hex-encoded value".to_string(),
            };
        }
    };
    match dev.tka_init(secret).await {
        Ok(()) => Response::Ok {
            message: "Tailnet Lock initialized with this node as the sole trusted key (applies on \
                      the next netmap sync; keep the disablement secret safe)"
                .to_string(),
        },
        Err(e) => Response::Error {
            message: format!("tailnet lock init failed: {e}"),
        },
    }
}

/// Co-sign a node key into Tailnet Lock (the `tnet lock sign` / Go `tailscale lock sign` path).
/// Parses the `nodekey:<hex>` string into the engine's [`NodePublicKey`](tailscale::keys::NodePublicKey)
/// and calls [`Device::tka_sign`](tailscale::Device::tka_sign), which submits the signature to control
/// over the TKA mutation RPC (this node must itself be trusted under the current authority). It does
/// NOT mutate the local authority — that advances on the next verified netmap sync — so success means
/// "submitted", which we report as a clear [`Response::Ok`]. A bad node-key string fails fast (before
/// any RPC); an engine/control error (no lock, untrusted signer, transient) surfaces as
/// [`Response::Error`].
pub(super) async fn lock_sign(dev: &tailscale::Device, node_key: &str) -> Response {
    let nk: tailscale::keys::NodePublicKey = match node_key.parse() {
        Ok(k) => k,
        Err(_) => {
            return Response::Error {
                message: format!(
                    "invalid node key {node_key:?}: expected the `nodekey:<hex>` form (as shown by \
                     `tnet status`/`whois`)"
                ),
            };
        }
    };
    match dev.tka_sign(&nk).await {
        Ok(()) => Response::Ok {
            message: "node key signed into Tailnet Lock (applies on the next netmap sync)"
                .to_string(),
        },
        Err(e) => Response::Error {
            message: format!("tailnet lock sign failed: {e}"),
        },
    }
}

/// Disable Tailnet Lock for the tailnet (the `tnet lock disable` / Go `tailscale lock disable` path).
/// Hex-decodes the operator-supplied disablement secret and calls
/// [`Device::tka_disable`](tailscale::Device::tka_disable), which presents it to control against the
/// current authority head. Submit-only (the disablement reflects locally on the next verified sync),
/// reported as [`Response::Ok`]. A malformed-hex secret fails fast (before any RPC); a control
/// rejection (invalid secret, no lock) surfaces as [`Response::Error`]. The secret is never logged —
/// only a generic error is surfaced on failure.
pub(super) async fn lock_disable(dev: &tailscale::Device, secret_hex: &str) -> Response {
    let secret = match decode_hex(secret_hex) {
        Some(bytes) => bytes,
        None => {
            return Response::Error {
                message: "invalid disablement secret: expected a hex-encoded value".to_string(),
            };
        }
    };
    match dev.tka_disable(secret).await {
        Ok(()) => Response::Ok {
            message: "Tailnet Lock disabled for the tailnet (applies on the next netmap sync)"
                .to_string(),
        },
        // Deliberately do NOT echo the secret (or the engine error's inner detail beyond its Display)
        // — `tka_disable`'s error is already coarse and secret-free.
        Err(e) => Response::Error {
            message: format!("tailnet lock disable failed: {e}"),
        },
    }
}

/// Disable Tailnet Lock on this node only (the `tnet lock local-disable` / Go `tailscale lock
/// local-disable` path). Calls [`Device::tka_force_local_disable`](tailscale::Device::tka_force_local_disable),
/// the engine's port of Go `TailnetLockForceLocalDisable` (`ipn/ipnlocal/tailnet-lock.go:813-835`): it
/// records the current authority's `"{id1}:{id2}"` state id in the persisted
/// `DisallowedTKAStateIDs`, removes the stored chain and stops enforcing. Nothing goes to control.
///
/// The denylist reaches disk through the engine's key-state feed, which the daemon's node-key writer
/// already saves (`Backend::start_key_writer`); Go writes it with the prefs before it replies.
pub(super) async fn lock_local_disable(dev: &tailscale::Device) -> Response {
    match dev.tka_force_local_disable().await {
        Ok(()) => Response::Ok {
            message: "Tailnet Lock disabled on this node".to_string(),
        },
        Err(e) => Response::Error {
            message: lock_local_disable_error(&e),
        },
    }
}

/// Go's wording for a failed local disable: `serveTKALocalDisable` prefixes the backend error with
/// `tailnet-lock local disable failed: ` (`ipn/localapi/tailnetlock.go:254-256`), and the backend says
/// `tailnet-lock is not active` when there is no lock (`errTailnetLockNotActive`,
/// `ipn/ipnlocal/tailnet-lock.go:51,816-818`). The engine reports that case as
/// [`std::io::ErrorKind::NotFound`] with its own text, so it is mapped back to Go's.
fn lock_local_disable_error(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "tailnet-lock local disable failed: tailnet-lock is not active".to_string()
    } else {
        format!("tailnet-lock local disable failed: {e}")
    }
}

/// Go's error when the DNS manager cannot read the OS base configuration
/// (`ErrGetBaseConfigNotSupported`, `net/dns/osconfig.go:214`).
pub(crate) const BASE_DNS_CONFIG_NOT_SUPPORTED: &str = "getting OS base config is not supported";

/// The file Go's macOS configurator reads the base config from (`net/dns/manager_darwin.go:34`).
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Go `resolvconffile.ParseFile` refuses a file larger than this
/// (`net/dns/resolvconffile/resolvconffile.go:116-118`).
const RESOLV_CONF_MAX_BYTES: u64 = 10 << 10;

/// Report the OS base DNS configuration (the `dns-osconfig` LocalAPI verb, Go `serveDNSOSConfig`,
/// `ipn/localapi/localapi.go:1707-1745`, over `LocalBackend.GetDNSOSConfig`,
/// `ipn/ipnlocal/local.go:975-984`).
///
/// Go answers from whichever OS DNS manager the engine runs. This daemon's two data paths map onto
/// Go's managers like this:
/// - the userspace netstack touches no OS DNS, which is Go's userspace-networking setup with the noop
///   manager (`cmd/tailscaled/tailscaled.go:887-899`, `net/dns/noop.go:11-13`): not supported;
/// - TUN on Linux programs DNS through systemd-resolved, which is Go's `resolvedManager`
///   (`net/dns/resolved.go:391-393`): not supported;
/// - TUN on macOS programs the per-domain resolvers, which is Go's `darwinConfigurator`
///   (`net/dns/manager_darwin.go:229-253`): it reads `/etc/resolv.conf`.
///
/// Every "not supported" answer is Go's `getting OS base config is not supported`.
pub(super) fn dns_os_config(tun: bool) -> Response {
    let read = || {
        let len = std::fs::metadata(RESOLV_CONF)?.len();
        if len > RESOLV_CONF_MAX_BYTES {
            return Err(std::io::Error::other(format!(
                "unexpectedly large {RESOLV_CONF:?} file: {len} bytes"
            )));
        }
        std::fs::read(RESOLV_CONF)
    };
    match os_base_dns_config(tun, cfg!(target_os = "macos"), read) {
        Ok(report) => Response::DnsOsConfig(report),
        Err(message) => Response::Error { message },
    }
}

/// [`dns_os_config`] with the platform and the file read injected, so every arm is testable.
fn os_base_dns_config(
    tun: bool,
    macos: bool,
    read: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Result<crate::localapi::DnsOsConfigReport, String> {
    if !(tun && macos) {
        return Err(BASE_DNS_CONFIG_NOT_SUPPORTED.to_string());
    }
    // Go logs a read or parse failure and returns `ErrGetBaseConfigNotSupported`
    // (`net/dns/manager_darwin.go:232-236`).
    let bytes = read().map_err(|_| BASE_DNS_CONFIG_NOT_SUPPORTED.to_string())?;
    let (nameservers, search_domains) = parse_resolv_conf(&String::from_utf8_lossy(&bytes))
        .map_err(|_| BASE_DNS_CONFIG_NOT_SUPPORTED.to_string())?;
    let quad100_v4 = std::net::IpAddr::from([100, 100, 100, 100]);
    let quad100_v6 = std::net::IpAddr::from([0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53]);
    Ok(crate::localapi::DnsOsConfigReport {
        // Go drops Quad100 (both families) from the base config (`net/dns/manager_darwin.go:238-245`).
        nameservers: nameservers
            .into_iter()
            .filter(|(ip, zone)| zone.is_some() || (*ip != quad100_v4 && *ip != quad100_v6))
            .map(|(ip, zone)| match zone {
                Some(zone) => format!("{ip}%{zone}"),
                None => ip.to_string(),
            })
            .collect(),
        search_domains,
        // The macOS configurator never reports match domains (`net/dns/manager_darwin.go:229-253`).
        match_domains: Vec::new(),
    })
}

/// Go `resolvconffile.Parse` (`net/dns/resolvconffile/resolvconffile.go:63-108`): the `nameserver`
/// addresses (with an IPv6 zone kept apart, as `netip.ParseAddr` allows one) and the `search`
/// domains, already without their trailing dot as `serveDNSOSConfig` writes them
/// (`ipn/localapi/localapi.go:1731-1734`). Every other line is ignored; a malformed `nameserver` or
/// `search` line fails the whole parse, as in Go.
#[allow(clippy::type_complexity)]
fn parse_resolv_conf(
    text: &str,
) -> Result<(Vec<(std::net::IpAddr, Option<String>)>, Vec<String>), String> {
    let mut nameservers = Vec::new();
    let mut search = Vec::new();
    // `bufio.Scanner` splits on `\n` and drops one trailing `\r`.
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let ns = rest.trim();
            if ns.len() == rest.len() {
                return Err(format!("missing space after \"nameserver\" in {line:?}"));
            }
            nameservers.push(parse_netip_addr(ns)?);
            continue;
        }
        if let Some(rest) = line.strip_prefix("search") {
            let mut domains = rest.trim();
            if domains.len() == rest.len() {
                return Err(format!("missing space after \"search\" in {line:?}"));
            }
            while !domains.is_empty() {
                let (domain, tail) = match domains.find([' ', '\t']) {
                    Some(i) => (&domains[..i], domains[i + 1..].trim()),
                    None => (domains, ""),
                };
                domains = tail;
                search.push(fqdn_without_trailing_dot(domain)?);
            }
        }
    }
    Ok((nameservers, search))
}

/// Go `netip.ParseAddr`, which also accepts an IPv6 zone (`fe80::1%en0`) and nothing else that
/// `IpAddr` rejects.
fn parse_netip_addr(s: &str) -> Result<(std::net::IpAddr, Option<String>), String> {
    let bad = || format!("ParseAddr({s:?}): unable to parse IP");
    match s.split_once('%') {
        Some((addr, zone)) if !zone.is_empty() => addr
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| (std::net::IpAddr::V6(ip), Some(zone.to_string())))
            .map_err(|_| bad()),
        Some(_) => Err(bad()),
        None => s.parse().map(|ip| (ip, None)).map_err(|_| bad()),
    }
}

/// Go `dnsname.ToFQDN(s).WithoutTrailingDot()` (`util/dnsname/dnsname.go:29-95`), including its
/// checks: at most 254 bytes with the dot, no whitespace or control bytes, and every label before a
/// dot 1-63 bytes long.
fn fqdn_without_trailing_dot(s: &str) -> Result<String, String> {
    if s.is_empty() || s == "." {
        return Ok(String::new());
    }
    let s = s.strip_prefix('.').unwrap_or(s);
    let (name, total) = match s.strip_suffix('.') {
        Some(name) => (name, s.len()),
        None => (s, s.len() + 1),
    };
    if total > 254 {
        return Err(format!("{name:?} is too long to be a DNS name"));
    }
    if let Some(c) = name.bytes().find(|&c| c <= b' ' || c == 0x7f) {
        return Err(format!("{s:?} contains invalid character {c:?}"));
    }
    // Go checks only the labels that a dot ends, so the last label of `name` is not checked.
    let mut labels: Vec<&str> = name.split('.').collect();
    labels.pop();
    if let Some(label) = labels.iter().find(|l| l.is_empty() || l.len() > 63) {
        return Err(format!("{label:?} is not a valid DNS label"));
    }
    Ok(name.to_string())
}

/// Decode a lowercase/uppercase hex string into bytes; `None` on any non-hex char or an odd length.
/// A tiny local helper so the crate takes no `hex` dependency for this one use (mirrors the
/// `hex_encode` on the CLI side).
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Report the control-pushed MagicDNS configuration (the `tnet dns status` / Go `tailscale dns
/// status` read-only path). Maps the engine's `Device::dns_config()` → `Option<DnsConfig>` to the
/// wire [`DnsStatusReport`](crate::localapi::DnsStatusReport): resolver addresses are pre-rendered
/// by [`resolver_text`] (so the wire DTO stays plain strings and never has to name the engine's
/// `ResolverTransport` enum), the split-DNS routes
/// map its values the same way, and extra records become `(name, addr_string)` pairs; the plain
/// `Vec<String>` fields
/// (search/cert/exit-node-filtered) and the `magic_dns` bool are copied through.
///
/// `Ok(None)` means no netmap has arrived yet (a freshly-up node) — we return a *default*
/// [`DnsStatusReport`] (MagicDNS off, every collection empty) so `dns status` renders cleanly rather
/// than erroring. An engine error surfaces as a clear [`Response::Error`]. Read-only — this only
/// reports the control-pushed config; it changes nothing.
pub(super) async fn dns_status(dev: &tailscale::Device) -> Response {
    match dev.dns_config().await {
        Ok(Some(cfg)) => Response::DnsStatus(crate::localapi::DnsStatusReport {
            magic_dns: cfg.magic_dns,
            search_domains: cfg.search_domains,
            resolvers: cfg.resolvers.iter().map(resolver_text).collect(),
            routes: cfg
                .routes
                .iter()
                .map(|(suffix, resolvers)| {
                    (
                        suffix.clone(),
                        resolvers.iter().map(resolver_text).collect(),
                    )
                })
                .collect(),
            fallback_resolvers: cfg.fallback_resolvers.iter().map(resolver_text).collect(),
            cert_domains: cfg.cert_domains,
            extra_records: cfg
                .extra_records
                .iter()
                .map(|e| (e.name.clone(), e.addr.to_string()))
                .collect(),
            exit_node_filtered_set: cfg.exit_node_filtered_set,
        }),
        // No netmap yet → an empty report renders cleanly (not an error).
        Ok(None) => Response::DnsStatus(crate::localapi::DnsStatusReport::default()),
        Err(e) => Response::Error {
            message: format!("dns config query failed: {e:?}"),
        },
    }
}

/// One upstream resolver as `dns status` shows it: `addr:port` for plain DNS, and the URL as control
/// sent it for DNS over HTTPS, HTTP or TLS (Go `makeDNSResolverInfo`,
/// `cmd/tailscale/cli/dns-status.go`, copies `dnstype.Resolver.Addr`). Pure → unit-testable.
fn resolver_text(r: &tailscale::DnsResolver) -> String {
    use ts_control::ResolverTransport;
    match &r.transport {
        ResolverTransport::Udp(addr) => addr.to_string(),
        ResolverTransport::Doh { url, .. }
        | ResolverTransport::Http(url)
        | ResolverTransport::Dot { url, .. } => url.clone(),
    }
}

/// Resolve `name`/`qtype` through the node's MagicDNS path (the `tnet dns query` / Go `tailscale dns
/// query` path). Calls the engine's [`Device::query_dns`](tailscale::Device::query_dns), which answers
/// tailnet/MagicDNS names authoritatively and forwards the rest exactly as the node itself would,
/// returning the raw DNS response datagram + RCODE + the upstream resolvers consulted.
///
/// Projects the engine's `DnsQueryResult` into the wire [`DnsQueryReport`](crate::localapi::DnsQueryReport):
/// the resolver `SocketAddr`s are pre-rendered to `addr:port` strings (the wire DTO stays plain
/// strings), and the raw response bytes are hex-encoded (the wire stays JSON-clean; the CLI decodes
/// the fixed DNS header from the hex and renders the rest raw — this fork has no answer-record decoder,
/// the honest-omission boundary documented on `DnsQueryReport`). The queried `name`/`qtype` are echoed
/// back for the renderer. An engine error (e.g. the node is down / no live forwarder) surfaces as a
/// clear [`Response::Error`]. Read-only — resolving a name changes nothing.
pub(super) async fn dns_query(dev: &tailscale::Device, name: &str, qtype: u16) -> Response {
    match dev.query_dns(name, qtype).await {
        Ok(result) => Response::DnsQuery(crate::localapi::DnsQueryReport {
            name: name.to_string(),
            qtype,
            rcode: result.rcode,
            resolvers_consulted: result
                .resolvers_consulted
                .iter()
                .map(|a| a.to_string())
                .collect(),
            response_hex: hex_encode(&result.response),
        }),
        Err(e) => Response::Error {
            message: format!("dns query failed: {e:?}"),
        },
    }
}

/// Publish a `TXT` DNS record via control's `/machine/set-dns` RPC (Go `serveSetDNS`,
/// `ipn/localapi/localapi.go:1098-1115`).
pub(super) async fn set_dns(dev: &tailscale::Device, name: &str, value: &str) -> Response {
    // Go asks about the control connection before the arguments (`ipn/ipnlocal/local.go:8131-8148`).
    let state = dev.device_state();
    // A failed registration of a node that has no network map yet is its first one: control never
    // took its key. The engine answers this at once in that state.
    let has_map = matches!(state, tailscale::DeviceState::Failed(_))
        && matches!(
            tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.self_node()).await,
            Ok(Ok(_))
        );
    if let Some(message) = control_unavailable(&state, has_map) {
        return Response::Error {
            message: message.into(),
        };
    }
    if let Err(message) = set_dns_precheck(name, value) {
        return Response::Error { message };
    }
    set_dns_reply(SET_DNS_TIMEOUT, dev.set_dns(name, value)).await
}

/// How long `set-dns` waits for the control runner and control's answer. Go bounds the call only
/// by the LocalAPI request's context (`ipn/localapi/localapi.go:1107-1108`), which ends when the
/// caller goes away. The daemon does not cancel a request whose caller left, so a runner that stops
/// answering after the state check would hold the request forever; this bound ends it instead. It
/// is long enough for a slow control round trip.
const SET_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The `set-dns` reply for `call`, or an error once `timeout` passes without an answer.
async fn set_dns_reply<E: std::fmt::Display>(
    timeout: std::time::Duration,
    call: impl std::future::Future<Output = Result<(), E>>,
) -> Response {
    match tokio::time::timeout(timeout, call).await {
        Ok(Ok(())) => Response::Ok {
            message: "DNS record set".to_string(),
        },
        Ok(Err(e)) => Response::Error {
            message: e.to_string(),
        },
        Err(_) => Response::Error {
            message: format!("set-dns: control did not answer within {timeout:?}"),
        },
    }
}

/// Why control cannot take a record from this node right now, or `None` when it is worth a try. The
/// engine sends the request in every state, with the node key it holds, also one that control has not
/// accepted.
///
/// The text is Go `LocalBackend.SetDNS`'s (`ipn/ipnlocal/local.go:8136-8141`): a node that has not
/// registered yet has no node key, and any other registering node has no usable control session.
/// `Failed` is the last failed attempt of a registration that the engine keeps retrying. A node that
/// `has_map` was registered before, so Go sends the request and reports how it failed.
fn control_unavailable(state: &tailscale::DeviceState, has_map: bool) -> Option<&'static str> {
    use tailscale::DeviceState;
    match state {
        DeviceState::Running | DeviceState::Expired | DeviceState::NodeRemoved => None,
        DeviceState::Failed(_) if has_map => None,
        DeviceState::Connecting | DeviceState::NeedsLogin(_) | DeviceState::Failed(_) => {
            Some("no nodekey")
        }
        _ => Some("not connected"),
    }
}

/// Go `feature.ErrUnavailable` (`feature/feature.go:14`), which `LocalBackend.SetDNS` answers first,
/// before it looks at the connection, in a build without ACME support (`ipn/ipnlocal/local.go:8121-8123`).
pub(crate) const SET_DNS_UNAVAILABLE: Option<&str> = if cfg!(feature = "acme") {
    None
} else {
    Some("feature not included in this build")
};

/// Go `LocalBackend.SetDNS`'s argument refusals, asked after the connection checks
/// (`ipn/ipnlocal/local.go:8143-8148`).
fn set_dns_precheck(name: &str, value: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("missing 'name'".into());
    }
    if value.is_empty() {
        return Err("missing 'value'".into());
    }
    Ok(())
}

/// Return the sorted list of TLS certificate domains (`DNS.CertDomains`) from the current netmap,
/// or an empty list if no netmap has been received yet (Go `serveCertDomains`,
/// `ipn/localapi/localapi.go:1128-1143`).
///
/// The engine answers from the netmap it has, in every state. The ask is bounded like `status`'s
/// netmap read ([`super::STATUS_QUERY_TIMEOUT`]), and a slow answer is reported as "no netmap yet".
pub(super) async fn cert_domains(dev: &tailscale::Device) -> Response {
    let mut domains = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.cert_domains())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    domains.sort();
    Response::CertDomains { domains }
}

/// Lowercase-hex-encode a byte slice (for carrying the raw DNS response datagram on the JSON wire).
/// A tiny local helper so the crate takes no `hex` dependency for this one use.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Provision (or fetch) a TLS cert+key for `domain` via the tailnet ACME flow (the `tnet cert` / Go
/// `tailscale cert <domain>` path). Calls the engine's `Device::cert_pair`, which issues against the
/// tailnet CA through the live control connection and returns `(cert_pem, key_pem)`.
///
/// **Fail-closed, two layers:**
/// 1. Built WITHOUT the `acme` cargo feature: `Device::cert_pair` does not exist, so this returns a
///    clear "built without acme" [`Response::Error`] (the daemon never fabricates a self-signed cert).
/// 2. WITH `acme`: any ACME/HTTP/validation failure surfaces as a clear error (the engine's
///    `cert_pair` is itself fail-closed — never a partial or self-signed pair).
///
/// `min_validity` carries the caller's `tnet cert --min-validity` (Go's `--min-validity`, which
/// reaches Go's daemon as the `min_validity` query parameter): the least remaining lifetime the
/// operator will accept. `None` is Go's default (zero duration — no minimum). HONEST SCOPE: the
/// engine keeps no cert cache, so every call issues a fresh, full-lifetime cert that satisfies any
/// minimum; the engine accepts the value for signature compatibility and it changes nothing today.
/// It is passed through rather than dropped so a future engine-side cache honors what the operator
/// already asked for.
///
/// The key PEM is sensitive: it is carried in [`Response::Cert`] and written `0600` by the CLI; it is
/// never logged here.
pub(super) async fn cert_pair(
    dev: &tailscale::Device,
    domain: &str,
    min_validity: Option<std::time::Duration>,
) -> Response {
    #[cfg(feature = "acme")]
    {
        match dev.cert_pair(domain, min_validity).await {
            Ok((cert_pem, key_pem)) => Response::Cert { cert_pem, key_pem },
            Err(e) => Response::Error {
                message: format!("cert issuance for {domain:?} failed: {e}"),
            },
        }
    }
    #[cfg(not(feature = "acme"))]
    {
        // Reference `dev`/`domain`/`min_validity` so the non-acme build has no unused-variable
        // warnings.
        let _ = (dev, domain, min_validity);
        Response::Error {
            message: "this daemon was built without the `acme` feature; rebuild with \
                      `--features acme` to issue TLS certificates"
                .to_string(),
        }
    }
}

/// Report this node's network-conditions report (the `tnet netcheck` / Go `tailscale netcheck`
/// read-only path). Maps the engine's `Device::netcheck()` → `tailscale::NetcheckReport` to the wire
/// [`NetcheckReport`](crate::localapi::NetcheckReport): the preferred DERP region id is copied
/// through, and each per-region latency becomes a [`RegionLatencyView`](crate::localapi::RegionLatencyView)
/// with the `Duration` pre-rendered to milliseconds (so the wire DTO stays plain numbers and never
/// has to name the engine's `Duration`). The engine list is already latency-ascending, so it is
/// emitted in order.
///
/// Unlike [`dns_status`], `netcheck` returns the report **directly** (not an `Option`): the engine
/// defaults to an empty report (no preferred region, empty latency list) before the first
/// measurement, which renders cleanly. An engine error surfaces as a clear [`Response::Error`].
/// HONEST REDUCED SCOPE: this fork's net-report measures only DERP-region latency — Go's
/// UDP/IPv4/IPv6/`MappingVariesByDestIP`/PortMapping flags are not measured, and regions carry no
/// name — see [`NetcheckReport`](crate::localapi::NetcheckReport). Read-only — measures, mutates nothing.
pub(super) async fn netcheck(dev: &tailscale::Device) -> Response {
    match dev.netcheck().await {
        Ok(report) => Response::Netcheck(crate::localapi::NetcheckReport {
            preferred_derp: report.preferred_derp,
            region_latencies: report
                .region_latencies
                .iter()
                .map(|r| crate::localapi::RegionLatencyView {
                    region_id: r.region_id,
                    latency_ms: r.latency.as_secs_f64() * 1000.0,
                })
                .collect(),
        }),
        Err(e) => Response::Error {
            message: format!("netcheck failed: {e:?}"),
        },
    }
}

/// Suggest the best available exit node (the `tnet exit-node suggest` / Go `tailscale exit-node
/// suggest` → `LocalClient.SuggestExitNode` path). Reads `AllowedSuggestedExitNodes` once and
/// passes it to `Device::suggest_exit_node_allowed`, so the engine filters candidates before
/// ranking (Go `ipn/ipnlocal/local.go:9286-9299,9353-9364`). Maps the engine's answer:
/// `Ok(Some(s))` → [`Response::ExitNodeSuggestion`] carrying the node's stable id + display name
/// (the CLI prints it with a `--exit-node=<id>` hint); `Ok(None)` → `ExitNodeSuggestion {
/// suggestion: None }`, an **honest empty result** (no eligible permitted candidate — mirroring Go
/// returning an empty response, NOT an error); an engine error (e.g. no netcheck report yet → no
/// measured preferred DERP region for the latency ranking) → a clear [`Response::Error`]. Read-only
/// — it computes a suggestion, mutates nothing (engaging the node is a separate `set --exit-node`).
/// An exit-node suggestion paired with the policy generation it was computed under, so callers
/// can verify the policy did not change before publishing it to watchers.
pub(super) struct ComputedSuggestion {
    pub(super) response: Response,
    pub(super) policy_generation: u64,
}

pub(super) async fn suggest_exit_node(dev: &tailscale::Device) -> ComputedSuggestion {
    compute_suggestion(dev).await
}

/// The same computation as [`suggest_exit_node`], for the daemon's own recomputes: the ones Go runs
/// on every netmap and on an `AllowedSuggestedExitNodes` change, with nobody asking.
pub(super) async fn recompute_exit_node_suggestion(dev: &tailscale::Device) -> ComputedSuggestion {
    compute_suggestion(dev).await
}

/// Convert the daemon's `AllowedSuggestedExitNodes` policy set into the engine's
/// `Option<HashSet<StableNodeId>>` input (Go `fillAllowedSuggestions`,
/// `ipn/ipnlocal/local.go:9286-9299`).
///
/// `None` (policy unset) stays `None` (allow all eligible peers, Go's nil set). `Some(empty)`
/// (policy configured to `[]`) stays `Some(empty)` (allow nothing, Go's non-nil empty set).
pub(super) fn allowed_exit_node_ids(
    allow_list: Option<&std::collections::BTreeSet<String>>,
) -> Option<std::collections::HashSet<tailscale::StableNodeId>> {
    allow_list.map(|set| set.iter().cloned().map(tailscale::StableNodeId).collect())
}

/// Maximum recomputes when system policy reloads concurrently with an in-flight engine call.
const MAX_SUGGESTION_POLICY_RETRIES: usize = 8;

/// Pure core of [`compute_suggestion`]: snapshots the policy generation and allow-list before
/// querying the engine, then rechecks the generation after. If the policy reloaded during the
/// engine call, the stale result is discarded and recomputed under the new policy.
async fn compute_suggestion_with<F, Fut>(
    read_generation: impl Fn() -> u64,
    read_allowed: impl Fn() -> Option<std::collections::BTreeSet<String>>,
    mut query: F,
) -> ComputedSuggestion
where
    F: FnMut(Option<std::collections::HashSet<tailscale::StableNodeId>>) -> Fut,
    Fut: std::future::Future<
            Output = std::result::Result<Option<tailscale::ExitNodeSuggestion>, String>,
        >,
{
    for _ in 0..MAX_SUGGESTION_POLICY_RETRIES {
        let generation = read_generation();
        let allow_list = read_allowed();
        let allowed = allowed_exit_node_ids(allow_list.as_ref());
        let result = query(allowed).await;
        if read_generation() == generation {
            let response = match result {
                Ok(suggestion) => suggestion_response(suggestion),
                Err(message) => Response::Error { message },
            };
            return ComputedSuggestion {
                response,
                policy_generation: generation,
            };
        }
    }
    // Policy kept changing across every retry; return an honest empty suggestion rather than
    // accepting one computed under a superseded policy.
    ComputedSuggestion {
        response: Response::ExitNodeSuggestion { suggestion: None },
        policy_generation: read_generation(),
    }
}

/// The body of [`suggest_exit_node`] and [`recompute_exit_node_suggestion`]. Reads the
/// `AllowedSuggestedExitNodes` policy and generation before calling
/// `Device::suggest_exit_node_allowed`, and recomputes if the policy reloaded during the call.
async fn compute_suggestion(dev: &tailscale::Device) -> ComputedSuggestion {
    compute_suggestion_with(
        super::syspolicy::policy_generation,
        super::syspolicy::allowed_suggested_exit_nodes,
        |allowed| async move {
            dev.suggest_exit_node_allowed(allowed.as_ref())
                .await
                .map_err(|e| format!("exit-node suggest failed: {e:?}"))
        },
    )
    .await
}

/// Render the engine's policy-filtered answer into the `SuggestExitNode` reply.
///
/// `None` is not a [`Response::Error`]: it becomes `ExitNodeSuggestion { suggestion: None }`, the
/// shape Go returns when no eligible permitted candidate exists (an empty
/// `apitype.ExitNodeSuggestionResponse` with a nil error), which lets `tnet exit-node suggest`
/// print a notice rather than fail.
fn suggestion_response(suggestion: Option<tailscale::ExitNodeSuggestion>) -> Response {
    Response::ExitNodeSuggestion {
        suggestion: suggestion.map(|s| crate::localapi::ExitNodeSuggestionView {
            id: s.id.0,
            name: s.name,
        }),
    }
}

/// Force the engine to rebind its UDP sockets (the `tnet debug rebind` / Go `tailscale debug rebind`
/// path). A connectivity-recovery knob: it tears down and re-creates magicsock's underlying UDP
/// sockets, which can clear a wedged NAT binding or recover after a network-interface change without
/// a full node restart. A **write** (it mutates live datapath state) — the server gates it like
/// `down`/`logout`. Maps the engine's `Device::rebind()` to a [`Response::Ok`]; an engine error
/// surfaces as a clear [`Response::Error`]. Go pairs this with `restun` ([`re_stun`]) — the lighter
/// knob that re-probes STUN without swapping the socket.
pub(super) async fn rebind(dev: &tailscale::Device) -> Response {
    match dev.rebind().await {
        Ok(()) => Response::Ok {
            message: "rebind: re-created the engine's UDP sockets".to_string(),
        },
        Err(e) => Response::Error {
            message: format!("rebind failed: {e:?}"),
        },
    }
}

/// Force an immediate STUN re-probe / endpoint re-derivation **without** rebinding the socket (the
/// `tnet debug restun` / Go `tailscale debug restun` → magicsock `Conn.ReSTUN("debug")` path).
///
/// Strictly lighter than [`rebind`]: it keeps the existing UDP socket and its NAT mapping and only
/// re-runs the STUN sweep now (re-learning this node's reflexive/public address), instead of waiting
/// out the periodic (~23s, jittered) prober. Reach for it when this node's public endpoint may have
/// changed (e.g. a NAT rebinding) but the socket itself is still fine. A **write** (mutates live
/// datapath endpoint state) — the server gates it like `down`/`logout`. Maps the engine's
/// `Device::re_stun()` to a [`Response::Ok`]; an engine error surfaces as a clear [`Response::Error`].
/// Per the engine, a no-op when the underlay socket failed to bind at startup (DERP-only) or while no
/// peer is configured — that still reports success (the re-probe was issued; there was nothing to do).
pub(super) async fn re_stun(dev: &tailscale::Device) -> Response {
    match dev.re_stun().await {
        Ok(()) => Response::Ok {
            message: "restun: forced a STUN re-probe (socket unchanged)".to_string(),
        },
        Err(e) => Response::Error {
            message: format!("restun failed: {e:?}"),
        },
    }
}

/// Resolve a tailnet IP to the peer that owns it (the `tnet whois` / Go `tailscale whois` path).
///
/// Read-only: a netmap lookup that mutates nothing. Takes the engine handle as `dev` so the
/// LocalAPI server can run it off-lock (clone the `Arc` via [`device_handle`](super::Backend::device_handle),
/// drop the lock, call here); the device-absent "node is not up" branch now lives at the caller.
/// Still fail-closed on bad input (an unparseable `ip`, naming the offending value). The owning node's
/// display name + IPv4 are extracted via [`tailscale::StatusNode::from_node`] — the SAME mapping
/// [`status`](super::Backend::status) uses to render peers (`fqdn`-or-`hostname` name +
/// `tailnet_address.ipv4`), so the two diagnostic surfaces can never drift in how they name a node.
///
/// `port` and `proto` carry Go's flow triple (`whois [--proto tcp|udp] ip[:port]`) through to here.
/// Neither can change the answer on this engine, and that is checked, not assumed: `Device::whois`
/// takes a `SocketAddr` whose port its `peer_tracker` immediately discards (`whois_addr` returns
/// `addr.ip()`), and there is no proxied-flow table for a proto to select within — Go consults both
/// only in its `ProxyMapper` fallback, which it reaches solely when the address matches NO node in
/// the netmap. For every address this fork can resolve, Go answers by IP and ignores both too, so
/// passing them is faithful rather than lossy. `port` is still handed to the engine (it is the
/// `SocketAddr`'s port, ignored there); `proto` has nowhere to go and is bound below so it is
/// explicitly accounted for rather than silently dropped. Engine ask #35 is the surface that would
/// make either matter.
///
/// Maps the engine outcome to the wire [`WhoisReport`](crate::localapi::WhoisReport):
/// - `Ok(Some(w))` → `found: true` with the node name/IPv4 (omitting `node_ipv4` when the node has
///   no IPv4 address), the owner `user` when control supplied a `UserProfile` for the node's owner,
///   and just the capability *names* (the `(cap, args)` args are dropped — too verbose for a whois
///   summary). The flow-scoped peer-cap grants `cap_map` (Go `WhoIsResponse.CapMap`) are also
///   surfaced verbatim — name → raw (JSON-encoded) value strings, which the daemon never parses —
///   distinct from the node-level capability names.
/// - `Ok(None)` → `found: false` (the IP matched no known tailnet node), all fields defaulted.
/// - `Err(e)` → a clear [`Response::Error`] carrying the engine error.
fn whois_report_from_status_node(
    node: tailscale::StatusNode,
    user: Option<String>,
    capabilities: Vec<String>,
    cap_map: std::collections::BTreeMap<String, Vec<String>>,
    tags: Vec<String>,
    node_key_expiry: Option<String>,
) -> WhoisReport {
    WhoisReport {
        found: true,
        node_name: Some(node.display_name),
        // Go `cmd/tailscale/cli/whois.go:81` prints `who.Node.Addresses` and never fabricates
        // `0.0.0.0` for an IPv6-only node.
        node_ipv4: (!node.ipv4.is_unspecified()).then(|| node.ipv4.to_string()),
        user,
        capabilities,
        cap_map,
        tags,
        node_key_expiry,
        online: node.online,
        last_seen: node.last_seen.map(|t| t.to_rfc3339()),
    }
}

pub(super) async fn whois(
    dev: &tailscale::Device,
    ip: &str,
    port: Option<u16>,
    proto: Option<crate::localapi::WhoisProto>,
) -> Response {
    // Parse first so a bad IP fails closed before the engine round-trip — naming the value. (The
    // device-absent "node is not up" branch now lives at the LocalAPI caller, which only reaches
    // here holding a device handle cloned off-lock; see `Backend::device_handle`.)
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return Response::Error {
            message: format!("invalid IP {ip:?}"),
        };
    };
    // The engine resolves by IP only — it discards the `SocketAddr`'s port — so Go's `ip[:port]`
    // port rides along verbatim and a bare IP keeps Go's own 0 (`netip.AddrPortFrom(ip, 0)`).
    let sock = std::net::SocketAddr::new(addr, port.unwrap_or(0));
    // Bound, not used: there is no proxied-flow table on this engine for a protocol to select
    // within (see the doc comment). Recorded in the trace so an operator debugging a flow lookup can
    // see what the daemon was asked, and so the value is not silently swallowed.
    if let Some(proto) = proto {
        tracing::debug!(%proto, %sock, "whois: proto recorded; this engine resolves by IP only");
    }
    match dev.whois(sock).await {
        Ok(Some(w)) => {
            // Reuse `StatusNode::from_node` — the exact name+ipv4 derivation `status` renders
            // peers with — so whois and status agree on a node's identity by construction.
            let node = tailscale::StatusNode::from_node(&w.node);
            // Tags + key-expiry are read off the FULL `Node` (not the `StatusNode` projection): the
            // projection carries name/ipv4/liveness but NOT these two, so without this the daemon
            // would discard them — yet Go surfaces them (tags in `whois` text; key-expiry is a
            // superset this fork also exposes). Read before the `user`/`capabilities` moves below.
            // Expiry → strict RFC3339 (`YYYY-MM-DDTHH:MM:SS+00:00`) via the chrono `DateTime<Utc>`'s
            // inherent `to_rfc3339`, matching Go's `ipnstate`/`apitype` timestamps so a JSON consumer
            // can parse `KeyExpiry`/`LastSeen` (a `.to_string()` Display form — `… UTC`, space-
            // separated — is NOT RFC3339 and mis-parses).
            let tags = w.node.tags.clone();
            let node_key_expiry = w.node.node_key_expiry.map(|t| t.to_rfc3339());
            let user = w.user();
            // Keep just the capability names for the summary; drop the verbose args.
            let capabilities = w.capabilities.into_iter().map(|(cap, _args)| cap).collect();
            // Flow-scoped peer-cap grants (Go `WhoIsResponse.CapMap`): surfaced verbatim
            // (name → raw-JSON arg values), distinct from the node-level capability names above.
            Response::Whois(whois_report_from_status_node(
                node,
                user,
                capabilities,
                w.cap_map,
                tags,
                node_key_expiry,
            ))
        }
        // No tailnet node owns that IP — a clean negative, not an error.
        Ok(None) => Response::Whois(WhoisReport {
            found: false,
            ..Default::default()
        }),
        Err(e) => Response::Error {
            message: format!("whois failed: {e:?}"),
        },
    }
}

/// Ping a tailnet peer over the overlay and report the round-trip time (the `tnet ping` / Go
/// `tailscale ping` path).
///
/// Read-only in the prefs/lifecycle sense: it sends overlay echo traffic but mutates no state and
/// never bumps the generation. Takes the engine handle as `dev` so the LocalAPI server can run it
/// off-lock — important here because the caller-supplied per-attempt timeout (defaulting to 5s when
/// `timeout_ms` is `None`) would otherwise hold the backend lock for its whole duration. The
/// device-absent "node is not up" branch now lives at the caller. Still fail-closed on a bad `ip`
/// (naming the value).
///
/// `Ok(rtt)` → [`Response::Ping`] with the RTT in milliseconds (and the IP echoed for the CLI), plus
/// the direct underlay `endpoint` when one exists (so the CLI can render `via <endpoint>` for a
/// direct path vs `via DERP` for a relayed one, and `--until-direct` knows when to stop);
/// `Err(e)` → a clear [`Response::Error`] (e.g. an unreachable peer, an IPv6 destination in this
/// v4-only fork, or TUN mode where there is no application netstack to ping from).
/// Validated ping probe kind parsed from the LocalAPI `type` parameter
/// (`ipn/localapi/localapi.go:1292-1314`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PingKind {
    /// Disco underlay probe (`"disco"`, default when omitted). Uses `Device::ping_disco` for a
    /// fresh direct-path RTT and falls back to ICMP when the peer is relay-only so DERP/peer-relay
    /// peers still succeed.
    Disco,
    /// Overlay ICMP echo (`"ICMP"`, Go `tailcfg.PingICMP`).
    Icmp,
}

/// Validate LocalAPI `ping` parameters with Go's exact checks and error text
/// (`ipn/localapi/localapi.go:1282-1313`). Pure so it can be unit-tested and run before touching
/// the device.
pub(crate) fn validate_ping_params(
    ip: &str,
    ping_type: Option<&str>,
    size: u32,
) -> Result<(std::net::IpAddr, PingKind), String> {
    if ip.is_empty() {
        return Err("missing 'ip' parameter".to_string());
    }
    let dst = ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| "invalid IP".to_string())?;

    let ty = match ping_type {
        Some("") => return Err("missing 'type' parameter".to_string()),
        Some(s) => s,
        None => "disco",
    };

    if size != 0 && ty != "disco" {
        return Err("'size' parameter is only supported with disco pings".to_string());
    }
    if size > crate::localapi::MAX_DISCO_PING_SIZE {
        return Err(format!(
            "maximum value for 'size' is {}",
            crate::localapi::MAX_DISCO_PING_SIZE
        ));
    }

    match ty {
        "disco" => {
            if size > 0 {
                return Err("disco ping 'size' > 0 is not yet supported by the engine".to_string());
            }
            Ok((dst, PingKind::Disco))
        }
        // Go's `tailcfg.PingICMP` is the upper-case `"ICMP"` (`tailcfg/tailcfg.go:1909`).
        "ICMP" => Ok((dst, PingKind::Icmp)),
        "TSMP" | "peerapi" => Err(format!(
            "ping type {ty:?} is not yet supported by the engine"
        )),
        // Go's engine switch has no default arm (`wgengine/userspace.go:1300-1307`), so an unknown
        // type there never answers and the request hangs until its context ends. Refusing it at once
        // is the honest form of that.
        other => Err(format!("unknown ping type {other:?}")),
    }
}

/// Ping a tailnet peer and report the round-trip time and path (Go `servePing` → `LocalBackend.Ping`,
/// `ipn/localapi/localapi.go:1276-1321`, `ipn/ipnlocal/local.go:5046-5080`).
///
/// **`ICMP`** sends one overlay ICMP echo ([`icmp_ping`]).
///
/// **`disco`** (the default) races a fresh disco ping against an overlay ICMP echo and returns the
/// first answer. That is how Go behaves: its disco ping goes out on the direct candidates and over
/// DERP at once, and the first pong wins (`local.go:5068-5079` keeps only the first result). The
/// engine's `ping_disco` only covers the direct candidates, so the ICMP echo stands in for Go's DERP
/// leg: a relay-only peer still answers, and the whole attempt stays within one `timeout` instead of
/// waiting out the disco timeout before trying anything else. The reply's `probe` field says which
/// probe produced `rtt_ms`. A disco failure is not hidden behind a later ICMP failure: when both
/// legs fail, the error names both.
///
/// At most [`MAX_PING_LEGS`] probes run at once; a ping that would start more is refused. The last
/// [`RESERVED_PING_LEGS`] are for a `privileged` caller.
///
/// Every probe runs as a task in `legs` ([`spawn_leg`]), and the returned future only waits for the
/// answer. The caller therefore holds no device handle, and the losing leg of a race stays owned by
/// the backend, which ends it when it stops the device. The probes take at most [`DISCO_PING_TIMEOUT`]
/// and [`ICMP_PING_TIMEOUT`], whatever `timeout_ms` asks for.
pub(super) fn ping(
    legs: &mut tokio::task::JoinSet<()>,
    dev: &std::sync::Arc<tailscale::Device>,
    (dst, kind): (std::net::IpAddr, PingKind),
    ip: &str,
    timeout_ms: Option<u64>,
    privileged: bool,
) -> Result<impl std::future::Future<Output = Response> + Send + use<>, String> {
    reap_finished_legs(legs);
    let wanted = if kind == PingKind::Disco { 2 } else { 1 };
    let limit = if privileged {
        MAX_PING_LEGS
    } else {
        MAX_PING_LEGS - RESERVED_PING_LEGS
    };
    if legs.len() + wanted > limit {
        return Err("too many pings are running; try again in a few seconds".to_string());
    }
    let (disco_timeout, icmp_timeout) = probe_timeouts(timeout_ms);
    let icmp = {
        let dev = std::sync::Arc::clone(dev);
        let ip = ip.to_string();
        async move { icmp_ping(&dev, dst, &ip, icmp_timeout).await }
    };
    let disco = (kind == PingKind::Disco).then(|| {
        let dev = std::sync::Arc::clone(dev);
        let ip = ip.to_string();
        async move {
            let pong = dev.ping_disco(dst, disco_timeout).await;
            pong.map(|r| {
                r.map(|(addr, rtt)| Response::Ping {
                    rtt_ms: rtt.as_secs_f64() * 1000.0,
                    ip,
                    endpoint: Some(addr.to_string()),
                    peer_relay: None,
                    probe: Some(crate::localapi::PING_PROBE_DISCO.to_string()),
                })
            })
        }
    });
    // Started here, not in the returned future, because only the caller can reach `legs`.
    let icmp = spawn_leg(legs, icmp);
    let disco = disco.map(|leg| spawn_leg(legs, leg));
    Ok(async move {
        match disco {
            Some(disco) => first_pong(disco, icmp).await,
            None => icmp_answer(icmp.await),
        }
    })
}

/// Most ping probes that may run at once. A probe that lost its race outlives its request, so the
/// connection limit does not bound them, and each one holds a socket or a waiter in the engine. One
/// `tnet ping` with an answer every second leaves about ten running.
pub(super) const MAX_PING_LEGS: usize = 256;

/// The part of [`MAX_PING_LEGS`] that only callers with write access may use. Every local user may
/// ping, so without it one of them could keep every place taken.
pub(super) const RESERVED_PING_LEGS: usize = 32;

/// Drop the finished legs from the set, so it holds only the running ones.
fn reap_finished_legs(legs: &mut tokio::task::JoinSet<()>) {
    while legs.try_join_next().is_some() {}
}

/// Longest a disco probe waits for its pong. Go drops a sent disco ping after
/// `tsconst.DefaultPingTimeout` whatever the caller's own deadline is
/// (`wgengine/magicsock/endpoint.go:1414`), so a later pong never counts there either. The cap also
/// bounds how long a losing leg outlives the request, and its connection permit.
const DISCO_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Longest an ICMP probe waits for its reply, as in Go (`wgengine/userspace.go:1361`). See
/// [`DISCO_PING_TIMEOUT`].
const ICMP_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The disco and ICMP probe timeouts for a request's `timeout_ms` (default 5 s), capped as above.
fn probe_timeouts(timeout_ms: Option<u64>) -> (std::time::Duration, std::time::Duration) {
    let asked = std::time::Duration::from_millis(timeout_ms.unwrap_or(5000));
    (asked.min(DISCO_PING_TIMEOUT), asked.min(ICMP_PING_TIMEOUT))
}

/// What a ping reports for a leg that ended without a result: the device was stopped, or the leg's
/// task panicked.
const PING_LEG_ENDED: &str = "stopped before an answer arrived";

/// Run one ping leg as a task in `legs` and return the receiver of its result.
///
/// Dropping the receiver does not cancel the leg, because dropping a probe mid-flight is not
/// cancellation-safe in the engine:
/// - dropping `Device::ping` while its raw socket is being opened can leave that socket open;
/// - dropping `Device::ping_disco` skips its timeout cleanup and leaves its waiter registered until
///   a matching pong arrives.
///
/// Only stopping the device cancels a leg. The leftovers above belong to the engine that is being
/// shut down right after, so they go with it.
pub(super) fn spawn_leg<T: Send + 'static>(
    legs: &mut tokio::task::JoinSet<()>,
    leg: impl std::future::Future<Output = T> + Send + 'static,
) -> tokio::sync::oneshot::Receiver<T> {
    // So the set does not grow with every request.
    reap_finished_legs(legs);
    let (tx, rx) = tokio::sync::oneshot::channel();
    legs.spawn(async move {
        let _ = tx.send(leg.await);
    });
    rx
}

/// The reply of an ICMP leg, or an error when the leg ended without one.
fn icmp_answer(r: Result<Response, tokio::sync::oneshot::error::RecvError>) -> Response {
    r.unwrap_or_else(|_| Response::Error {
        message: PING_LEG_ENDED.to_string(),
    })
}

/// The disco/ICMP race behind a `disco` ping, generic over the two legs so it is unit-testable
/// without an engine. Each argument is the receiver of a leg started by [`spawn_leg`]. The disco leg
/// yields `Ok(Some(pong))`, `Ok(None)` (no direct answer in time) or `Err`; the ICMP leg yields a
/// [`Response::Ping`] or a [`Response::Error`]. The first pong wins, and the losing leg keeps
/// running. With no pong at all, the ICMP error is returned, prefixed with the disco error when
/// there was one.
pub(super) async fn first_pong<E: std::fmt::Debug>(
    mut disco: tokio::sync::oneshot::Receiver<Result<Option<Response>, E>>,
    mut icmp: tokio::sync::oneshot::Receiver<Response>,
) -> Response {
    let mut disco_done = false;
    let mut disco_err: Option<String> = None;
    let mut icmp_res: Option<Response> = None;
    loop {
        tokio::select! {
            r = &mut disco, if !disco_done => {
                disco_done = true;
                match r {
                    Ok(Ok(Some(pong))) => return pong,
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => disco_err = Some(format!("{e:?}")),
                    Err(_) => disco_err = Some(PING_LEG_ENDED.to_string()),
                }
            }
            r = &mut icmp, if icmp_res.is_none() => {
                let r = icmp_answer(r);
                if matches!(r, Response::Ping { .. }) {
                    return r;
                }
                icmp_res = Some(r);
            }
        }
        if disco_done && let Some(r) = icmp_res.take() {
            return match (r, disco_err) {
                (Response::Error { message }, Some(d)) => Response::Error {
                    message: format!("disco ping failed: {d}; ICMP ping failed: {message}"),
                },
                (r, _) => r,
            };
        }
    }
}

/// One overlay ICMP echo (Go `PingICMP`), with the path read after the pong.
///
/// The path is classified WITHOUT a second network round-trip: `direct_path` is the engine's cached
/// snapshot of the last disco probe (up to one probe interval stale). `Some` ⇒ direct (`via
/// endpoint`); otherwise the confirmed peer relay from the status snapshot, else DERP. A
/// classification failure degrades to "relayed" rather than turning a good pong into an error. The
/// RTT and the endpoint therefore come from two measurements; `probe: "ICMP"` says so.
async fn icmp_ping(
    dev: &tailscale::Device,
    dst: std::net::IpAddr,
    ip: &str,
    timeout: std::time::Duration,
) -> Response {
    match dev.ping(dst, timeout).await {
        Ok(rtt) => {
            let endpoint = match dev.direct_path(dst).await {
                Ok(Some((addr, _rtt))) => Some(addr.to_string()),
                Ok(None) | Err(_) => None,
            };
            let peer_relay = match endpoint {
                Some(_) => None,
                None => match dev.status().await {
                    Ok(status) => ping_peer_relay(&status.peers, dst),
                    Err(_) => None,
                },
            };
            Response::Ping {
                rtt_ms: rtt.as_secs_f64() * 1000.0,
                ip: ip.to_string(),
                endpoint,
                peer_relay,
                probe: Some(crate::localapi::PING_PROBE_ICMP.to_string()),
            }
        }
        // Bare cause only (no `ping <ip> failed:` prefix): the `tnet ping` CLI wraps this with its
        // own per-attempt label, so prefixing here too would double it.
        Err(e) => Response::Error {
            message: format!("{e:?}"),
        },
    }
}

/// The confirmed peer-relay path of the peer that owns tailnet address `dst`, from an engine
/// status snapshot (Go `PingResult.PeerRelay`). `None` when no peer owns `dst` or its traffic does
/// not go over a peer relay. Pure → unit-testable.
fn ping_peer_relay(peers: &[tailscale::StatusNode], dst: std::net::IpAddr) -> Option<String> {
    peers
        .iter()
        .find(|p| p.tailscale_ips.contains(&dst))
        .and_then(|p| p.peer_relay.clone())
}

/// Refuse daemon-side filesystem IO on a caller-supplied path when the peer's uid is neither root
/// (uid 0) nor the daemon's own effective uid.
///
/// Unlike Go's HTTP LocalAPI (which streams file/pcap bytes so the CLI opens paths as the caller's
/// uid: `feature/taildrop/localapi.go:65-470`, `feature/capture/capture.go:29`), `FileCp`,
/// `FileGet`, `FileGetDir` (for host paths), and `DebugCapture` open caller-named paths inside the
/// daemon process. Once `--operator` or macOS `admin` group membership grants write access to a
/// non-root user, allowing that caller to name arbitrary host paths for a root daemon to read or
/// write would be a root file read/write primitive.
///
/// The same holds for `tnet up --tun/--tun-name/--tun-mtu` (see [`check_host_setting_caller`]).
///
/// Fail closed: `peer_uid == None` (unavailable peer credentials) is also refused.
pub(crate) fn check_path_caller(
    peer_uid: Option<u32>,
    daemon_euid: u32,
    verb: &str,
) -> Result<(), String> {
    match peer_uid {
        Some(0) => Ok(()),
        Some(uid) if uid == daemon_euid => Ok(()),
        // Not worded as an "access denied": the CLI answers that with Go's `--operator` hint,
        // and being the operator is exactly what does not help here.
        Some(uid) => Err(format!(
            "{verb}: refused: the daemon opens this path itself, so only root or the daemon's own \
             user may name it (caller uid {uid})"
        )),
        None => Err(format!(
            "{verb}: refused: the caller's uid is unknown, and the daemon opens this path itself"
        )),
    }
}

/// Refuse `tnet up --tun/--tun-name/--tun-mtu` from a caller that is neither root nor the daemon's
/// own uid.
///
/// Go has no such request: the data path is a `tailscaled --tun` launch flag
/// (`cmd/tailscaled/tailscaled.go:216`, `args.tunname`), so only whoever starts the daemon picks it.
/// This fork also accepts it over the LocalAPI, which makes the daemon create (or attach to) a
/// kernel interface with a caller-chosen name. Write access alone, which `--operator` or the macOS
/// `admin` group now grants, must not reach that, so it gets the same rule as the path verbs.
pub(crate) fn check_host_setting_caller(
    peer_uid: Option<u32>,
    daemon_euid: u32,
    verb: &str,
) -> Result<(), String> {
    match peer_uid {
        Some(0) => Ok(()),
        Some(uid) if uid == daemon_euid => Ok(()),
        Some(uid) => Err(format!(
            "{verb}: refused: the data path is a daemon launch setting, so only root or the \
             daemon's own user may change it (caller uid {uid})"
        )),
        None => Err(format!(
            "{verb}: refused: the caller's uid is unknown, and the data path is a daemon launch \
             setting"
        )),
    }
}

/// Send a local file to a tailnet peer via Taildrop (the `tnet file cp` / Go `tailscale file cp`
/// path). Streams the file over the encrypted overlay to the peer's peerAPI.
///
/// Takes the engine handle as `dev` so the LocalAPI server can run the (potentially multi-minute,
/// **un-deadlined**) transfer **off the backend lock** — clone the `Arc` via
/// [`device_handle`](super::Backend::device_handle), drop the lock, call here. Holding the lock across the
/// transfer would freeze every concurrent `status`/`up`/`down` for the file's whole duration (a
/// daemon-wide DoS); the device-absent "node is not up" branch now lives at the caller, which only
/// reaches here holding a handle. Still fail-closed on bad input (an unresolvable peer, an
/// unreadable or non-regular-file `path`, or a pathless `path`), each a clear [`Response::Error`]
/// naming the offending value.
///
/// ## Why the daemon opens `path` (same-host assumption)
///
/// The path is opened by the **daemon**, not the CLI — `tnet` and `tailnetd` run on the same host
/// as the same user (the LocalAPI write policy already requires root or the daemon's own UID; see
/// [`crate::auth`]), exactly as Go's `tailscale file cp` has `tailscaled` read the file. So a path
/// the operator can `cp` is one the daemon can open; there is no cross-host or privilege boundary
/// to marshal the bytes across. The send `name` peers see is the path's basename (like Go), so a
/// path with no final component (e.g. `/`) is rejected rather than sent under an empty name.
///
/// ## Path hardening (regular-file-only)
///
/// Because the daemon opens `path` as root, we first `symlink_metadata` it and **refuse anything
/// that is not a regular file** — a symlink (rejected as the link itself, never followed, since
/// `symlink_metadata` does not traverse the final component), device, FIFO, socket, or directory.
/// This is fail-closed defense-in-depth: it stops an infinite-stream device like `/dev/zero` from
/// turning a "send a file" into an unbounded transfer, and stops a symlink from redirecting the
/// root-held open at a file the operator did not name. The subsequent open also uses `O_NOFOLLOW`,
/// closing the stat→open TOCTOU window (a symlink swapped in after the stat fails the open with
/// `ELOOP` rather than being followed) — the same hardening [`debug_capture`] applies. Minimal by
/// design — not a full sandbox.
///
/// Peer resolution mirrors [`whois`]/[`ping`]: a `peer` that parses
/// as an [`IpAddr`](std::net::IpAddr) is looked up by tailnet IP, otherwise by MagicDNS name. The
/// engine derives the destination solely from the resolved peer's own node record, so a raw
/// address can never be targeted directly.
pub(super) async fn file_cp(
    dev: &tailscale::Device,
    outgoing: &OutgoingFiles,
    path: &str,
    peer: &str,
    stable_id: Option<&str>,
    name_override: Option<&str>,
) -> Response {
    send_file(dev, outgoing, path, peer, stable_id, name_override, None).await
}

/// [`file_cp`] for a caller that asked for progress ([`Request::FileCp`]`.progress`): the same
/// checks and the same send, with the transfer reported on the way through `emit`.
///
/// `lines` first gets one [`Response::FileCpStarted`] (the resolved target, the size and the
/// offline bit), then a [`Response::FileCpProgress`] each second in which the byte count moved,
/// and the final reply is returned for the caller to write after them. This is the daemon half of Go's
/// `OutgoingFile` progress: Go wraps the request body in a reader that reports its count once a
/// second (`feature/taildrop/localapi.go:317-320`, `notifyInterval` 1 s at `:165`), so the count is
/// what has been pulled toward the peer, not what the CLI has written locally
/// (`cmd/tailscale/cli/file.go:134-141`). Here the engine pulls the file through a counting reader
/// as it writes the overlay stream, which is the same point in the pipe.
///
/// A refusal before the transfer starts is returned with nothing sent on `lines`, so the caller
/// sees the same one-line reply a caller without progress gets. The caller cancels the transfer,
/// as Go's request context does, by dropping this future (the client went away).
///
/// [`Request::FileCp`]: crate::localapi::Request::FileCp
pub(crate) async fn file_cp_with_progress(
    dev: &tailscale::Device,
    outgoing: &OutgoingFiles,
    path: &str,
    peer: &str,
    stable_id: Option<&str>,
    name_override: Option<&str>,
    lines: tokio::sync::mpsc::Sender<Response>,
) -> Response {
    send_file(
        dev,
        outgoing,
        path,
        peer,
        stable_id,
        name_override,
        Some(&lines),
    )
    .await
}

/// The send behind [`file_cp`] and [`file_cp_with_progress`]; `lines` is the latter's.
async fn send_file(
    dev: &tailscale::Device,
    outgoing: &OutgoingFiles,
    path: &str,
    peer: &str,
    stable_id: Option<&str>,
    name_override: Option<&str>,
    lines: Option<&tokio::sync::mpsc::Sender<Response>>,
) -> Response {
    let prepared = match prepare_file_cp(dev, path, peer, stable_id, name_override).await {
        Ok(prepared) => prepared,
        Err(message) => return Response::Error { message },
    };
    let PreparedCp {
        node,
        name,
        file,
        size,
        ip,
        offline,
    } = prepared;
    if let Some(lines) = lines {
        // A closed channel means the caller is gone and is dropping this future; nothing to report.
        let _ = lines
            .send(Response::FileCpStarted {
                name: name.clone(),
                ip,
                stable_id: node.stable_id.0.clone(),
                size,
                offline,
            })
            .await;
    }
    let transfer = match outgoing.start(&node.stable_id.0, &name, size) {
        Ok(transfer) => transfer,
        Err(e) => {
            return Response::Error {
                message: format!("cannot send {name}: {e}"),
            };
        }
    };
    let result = send_announced(file, size, lines, transfer, |reader| {
        // Boxed: every LocalAPI connection holds this future, and in a debug build it is so large
        // that a request overflows the 2 MiB stack of a worker thread.
        Box::pin(dev.send_file(&node, &name, size, reader))
    })
    .await;
    send_result(peer, &name, size, result)
}

/// Run `send` over a reader of the first `size` bytes of `file`: the size announced to the peer,
/// also when the file grows during the send. Reports the byte count on `lines` and in `transfer` each
/// second it moved, and ends `transfer` with the send's outcome.
async fn send_announced<R, F, T, E>(
    file: R,
    size: u64,
    lines: Option<&tokio::sync::mpsc::Sender<Response>>,
    transfer: OutgoingTransfer,
    send: impl FnOnce(CountingReader<R>) -> F,
) -> Result<T, E>
where
    R: tokio::io::AsyncRead,
    F: std::future::Future<Output = Result<T, E>>,
{
    let sent = transfer.pulled();
    let send = send(CountingReader::new(file, size, sent.clone()));
    tokio::pin!(send);
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + FILE_CP_PROGRESS_INTERVAL,
        FILE_CP_PROGRESS_INTERVAL,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reported = 0u64;
    loop {
        tokio::select! {
            biased;
            result = &mut send => {
                let sent = sent.load(std::sync::atomic::Ordering::Relaxed);
                transfer.end(sent, result.is_ok());
                return result;
            }
            _ = tick.tick() => {
                let now = sent.load(std::sync::atomic::Ordering::Relaxed);
                if now != reported {
                    reported = now;
                    transfer.progress(now);
                    if let Some(lines) = lines {
                        let _ = lines.send(Response::FileCpProgress { sent: now }).await;
                    }
                }
            }
        }
    }
}

/// How often a progress-reporting [`file_cp_with_progress`] reports the byte count: Go's
/// `progresstracking.NewReader(body, time.Second, ..)` and `notifyInterval: time.Second`
/// (`feature/taildrop/localapi.go:165,317`).
const FILE_CP_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// An `AsyncRead` that adds every byte it hands out to a shared count, so the progress reporter
/// can read how far the engine has pulled the file (Go `progresstracking.Reader`). It hands out the
/// announced size exactly: a longer file is cut there, and a shorter one is an error.
struct CountingReader<R> {
    inner: tokio::io::Take<R>,
    count: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<R: tokio::io::AsyncRead> CountingReader<R> {
    /// Read at most `size` bytes of `inner`, the size announced to the caller and the peer, so a
    /// file that grows during the send cannot report more than its total.
    fn new(inner: R, size: u64, count: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self {
            inner: tokio::io::AsyncReadExt::take(inner, size),
            count,
        }
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let room = buf.remaining() > 0;
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            let read = (buf.filled().len() - before) as u64;
            // The peer waits for the announced size, so a file that shrank must end the send here.
            if read == 0 && room && self.inner.limit() > 0 {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the file got shorter while it was sent",
                )));
            }
            self.count
                .fetch_add(read, std::sync::atomic::Ordering::Relaxed);
        }
        polled
    }
}

/// A Taildrop send that passed every check and is ready to start.
struct PreparedCp {
    /// The resolved peer.
    node: tailscale::NodeInfo,
    /// The name the file is sent as.
    name: String,
    /// The opened source file.
    file: tokio::fs::File,
    /// The source file's size.
    size: u64,
    /// The peer address the transfer goes to (the literal the caller gave, else the peer's tailnet
    /// IPv4), for `--verbose`.
    ip: String,
    /// Go's `isOffline` (`cmd/tailscale/cli/file.go:481`).
    offline: bool,
}

/// Check a `file cp` target without sending anything: the same resolution and refusals as
/// [`file_cp`], for a [`Request::FileCp`](crate::localapi::Request::FileCp) with `target_only`.
/// The CLI asks this before it reads stdin, as Go checks the target before it opens any file
/// (`cmd/tailscale/cli/file.go:116-124` come before `:176-190`).
pub(super) async fn file_cp_target(dev: &tailscale::Device, peer: &str) -> Response {
    let target = match resolve_cp_target(dev, peer, None).await {
        Ok(target) => target,
        Err(message) => return Response::Error { message },
    };
    // The send looks the node up by this id, so the id must name this node and no other, now,
    // before the CLI reads stdin.
    let status = match dev.status().await {
        Ok(status) => status,
        Err(e) => {
            return Response::Error {
                message: format!("resolve peer {peer:?} failed: {e:?}"),
            };
        }
    };
    let node = &target.node;
    match checked_stable_id(
        &status.peers,
        peer,
        &node.stable_id.0,
        node.tailnet_address.ipv4.addr().into(),
    ) {
        Ok(stable_id) => Response::FileCpTarget { stable_id },
        Err(message) => Response::Error { message },
    }
}

/// The stable id a target check may hand the CLI for the resolved node (`id`, at tailnet IPv4
/// `ip`): the same uniqueness rules as the send ([`stable_id_peer_ip`]), and the one peer with that
/// id must be this node. Otherwise a node that shares the id could take the send after this node
/// drops. Pure → unit-testable.
fn checked_stable_id(
    peers: &[tailscale::StatusNode],
    peer: &str,
    id: &str,
    ip: std::net::IpAddr,
) -> Result<String, String> {
    match stable_id_peer_ip(peers, peer, id)? {
        Some(row_ip) if row_ip == ip => Ok(id.to_string()),
        _ => Err(format!(
            "can't send to {peer}: stable node id {id} does not name the resolved peer"
        )),
    }
}

/// Everything [`file_cp`] does before the transfer: resolve the peer, apply Go's Taildrop target
/// rules, check the send name, and harden + open the source path. A refusal comes back as its
/// error message.
async fn prepare_file_cp(
    dev: &tailscale::Device,
    path: &str,
    peer: &str,
    stable_id: Option<&str>,
    name_override: Option<&str>,
) -> Result<PreparedCp, String> {
    // Every refusal is a message; the caller wraps it in its `Response::Error`.
    let error = |message: String| message;
    let CpTarget {
        node,
        literal,
        offline,
    } = resolve_cp_target(dev, peer, stable_id).await?;
    // The send name: Go's `--name` override when given, else the path's final component (basename),
    // like Go's `file cp`. A `--name` is itself validated to a single safe component below; a path
    // with no basename (e.g. `/`) and no override has nothing meaningful to name the transfer —
    // reject it.
    let name = match name_override {
        Some(n) => n.to_string(),
        None => std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| error(format!("cannot derive a file name from path {path:?}")))?,
    };
    // The send name must be a single safe component regardless of source (see [`cp_send_name_ok`]).
    if !cp_send_name_ok(&name) {
        return Err(error(format!(
            "invalid send name {name:?}: must be a bare file name"
        )));
    }
    // Path hardening (see method doc): the daemon opens `path` as root, so first stat it (via
    // `taildrop_source_ok`, which `symlink_metadata`s WITHOUT following a final-component symlink)
    // and refuse anything that is not a regular file — a symlink, device (e.g. `/dev/zero`, an
    // infinite stream), FIFO, socket, directory, or a missing/unreadable path. Done BEFORE the open
    // so a non-regular target is never opened. This predicate is the stat half; the `O_NOFOLLOW` open
    // below is the TOCTOU-closing second half. The same check is unit-tested directly on the predicate.
    taildrop_source_ok(path).await.map_err(error)?;
    // The daemon opens the path (same-host/same-user; see the method doc). A read error here
    // (missing/unreadable file) fails closed, naming the path. `O_NOFOLLOW` closes the stat→open
    // TOCTOU window: the `symlink_metadata` check above already refused an existing symlink, but a
    // symlink swapped in AFTER the stat (the daemon may run as root) would otherwise be followed and
    // its target's contents sent — with O_NOFOLLOW the open fails (ELOOP) instead, so we never read
    // through a planted link. Matches `debug_capture`'s open hardening.
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .await
        .map_err(|e| error(format!("cannot read {path}: {e}")))?;
    let size = file
        .metadata()
        .await
        .map_err(|e| error(format!("cannot stat {path}: {e}")))?
        .len();
    let ip = match literal {
        Some(addr) => addr.to_string(),
        None => node.tailnet_address.ipv4.addr().to_string(),
    };
    Ok(PreparedCp {
        offline,
        node,
        name,
        file,
        size,
        ip,
    })
}

/// A `file cp` target that passed Go's admission checks.
struct CpTarget {
    /// The resolved peer.
    node: tailscale::NodeInfo,
    /// The target as an IP literal, when the caller gave one.
    literal: Option<std::net::IpAddr>,
    /// Go's `isOffline` (`cmd/tailscale/cli/file.go:481`).
    offline: bool,
}

/// Resolve a `file cp` target and apply every check Go makes before a byte is sent: the CLI's
/// `getTargetStableID` (`cmd/tailscale/cli/file.go:119-124,440-517`, over
/// `feature/taildrop/ext.go:390-423`) and then the daemon's own `FileTargets` filter, which
/// `file-put` applies whatever the peer's online bit says (`feature/taildrop/localapi.go:84-117`,
/// `ext.go:345-388`). With `stable_id` (from an earlier `target_only` check) the node is looked up
/// by that id instead of resolving `peer` again, as Go's `file-put` does
/// (`feature/taildrop/localapi.go:106-117`). A refusal comes back as its error message.
async fn resolve_cp_target(
    dev: &tailscale::Device,
    peer: &str,
    stable_id: Option<&str>,
) -> Result<CpTarget, String> {
    // Resolve the peer: a bare IP goes by tailnet-IP lookup, anything else by MagicDNS name —
    // the same IP-vs-name split the other peer-addressed commands use.
    let literal = peer.parse::<std::net::IpAddr>().ok();
    if let Some(id) = stable_id {
        return match peer_by_stable_id(dev, peer, id).await {
            Ok(Some(node)) => admit_cp_target(dev, peer, node, literal).await,
            // Go's `file-put` answers an id outside its target list with "node not found"
            // (`feature/taildrop/localapi.go:115-117`).
            Ok(None) => Err(format!(
                "taildrop send failed: node not found: {peer:?} ({id}) is no longer in this node's netmap"
            )),
            Err(message) => Err(message),
        };
    }
    let resolved = match literal {
        Some(addr) => dev.peer_by_tailnet_ip(addr).await,
        None => dev.peer_by_name(peer).await,
    };
    let node = match resolved {
        Ok(Some(node)) => node,
        // An address no peer holds: Go's two `unknown target;` forms (`file.go:472-478`), wrapped
        // like every target refusal (`file.go:121-124`).
        Ok(None) => {
            return Err(match literal {
                Some(addr) => format!("can't send to {peer}: {}", unknown_target(addr)),
                None => format!("no tailnet peer matches {peer:?}"),
            });
        }
        Err(e) => return Err(format!("resolve peer {peer:?} failed: {e:?}")),
    };
    admit_cp_target(dev, peer, node, literal).await
}

/// The peer with this stable node id, or `None` when the netmap no longer has it. The engine has no
/// lookup by id, so this finds the id in the status snapshot, looks the node up by its tailnet IPv4
/// and keeps it only if it still carries the same id.
async fn peer_by_stable_id(
    dev: &tailscale::Device,
    peer: &str,
    id: &str,
) -> Result<Option<tailscale::NodeInfo>, String> {
    let status = dev
        .status()
        .await
        .map_err(|e| format!("resolve peer {peer:?} failed: {e:?}"))?;
    let Some(ip) = stable_id_peer_ip(&status.peers, peer, id)? else {
        return Ok(None);
    };
    let node = dev
        .peer_by_tailnet_ip(ip)
        .await
        .map_err(|e| format!("resolve peer {peer:?} failed: {e:?}"))?;
    Ok(node.filter(|n| n.stable_id.0 == id))
}

/// The tailnet IPv4 of the one peer with stable id `id`, `None` when no peer has it. An empty id
/// (what a missing one deserializes to) and an id that more than one peer carries (control may
/// give one stable id to two node ids) name no single node, so both are refused rather than
/// guessed. Pure → unit-testable.
fn stable_id_peer_ip(
    peers: &[tailscale::StatusNode],
    peer: &str,
    id: &str,
) -> Result<Option<std::net::IpAddr>, String> {
    if id.is_empty() {
        return Err(format!(
            "can't send to {peer}: the target check returned an empty stable node id"
        ));
    }
    let mut rows = peers.iter().filter(|p| p.stable_id.0 == id);
    let Some(row) = rows.next() else {
        return Ok(None);
    };
    if rows.next().is_some() {
        return Err(format!(
            "can't send to {peer}: more than one peer has stable node id {id}"
        ));
    }
    Ok(Some(row.ipv4))
}

/// Go's admission checks for a resolved `node`, see [`resolve_cp_target`].
async fn admit_cp_target(
    dev: &tailscale::Device,
    peer: &str,
    node: tailscale::NodeInfo,
    literal: Option<std::net::IpAddr>,
) -> Result<CpTarget, String> {
    // The self node carries the node-level Taildrop capability and the owner the peer is compared
    // with.
    let self_node = dev
        .self_node()
        .await
        .map_err(|e| format!("can't send to {peer}: failed to get local status: {e:?}"))?;
    // Go asks the packet filter for the peer's capabilities only when the owners differ
    // (`ext.go:413-418`, `ext.go:364-370`).
    let peer_caps = if self_node.user_id == node.user_id {
        std::collections::BTreeMap::new()
    } else {
        peer_caps_toward_self(dev, &node)
            .await
            .map_err(|e| format!("can't send to {peer}: failed to get local status: {e:?}"))?
    };
    let own_ips = dev
        .tailscale_ips()
        .await
        .map_err(|e| format!("can't send to {peer}: failed to get local status: {e:?}"))?;
    let facts = TaildropTargetFacts::of(&self_node, own_ips, &node, &peer_caps);
    if let Some(reason) = cp_target_refusal(peer, &facts) {
        return Err(reason);
    }
    Ok(CpTarget {
        node,
        literal,
        offline: facts.online != Some(true),
    })
}

/// The packet-filter capabilities `peer` holds toward this node: Go `nodeBackend.peerCapsLocked`
/// with the peer as the source and this node as the destination (`ipn/ipnlocal/node_backend.go:455-479`),
/// which the engine computes for a WhoIs answer ([`tailscale::WhoIs::cap_map`]). These are ACL
/// grants, not node attributes. Empty when the peer has left the netmap.
async fn peer_caps_toward_self(
    dev: &tailscale::Device,
    peer: &tailscale::NodeInfo,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, tailscale::Error> {
    let addr = std::net::SocketAddr::new(peer.tailnet_address.ipv4.addr().into(), 0);
    Ok(dev
        .whois(addr)
        .await?
        .map(|whois| caps_of_same_node(peer.id, whois.node.id, whois.cap_map))
        .unwrap_or_default())
}

/// The WhoIs grants, kept only when the answer is about the peer that was resolved: the address
/// may have moved to another node between the two lookups, and that node's grants are not this
/// peer's. Compared by the numeric node id: control may give one stable id to two nodes. Pure →
/// unit-testable.
fn caps_of_same_node(
    peer_id: i64,
    whois_id: i64,
    caps: std::collections::BTreeMap<String, Vec<String>>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    if peer_id == whois_id {
        caps
    } else {
        std::collections::BTreeMap::new()
    }
}

/// Go `peercap.FileSharingTarget` (`tailcfg/peercap/peercap.go:30`): the packet-filter peer
/// capability that makes another owner's node a Taildrop target.
const PEER_CAP_FILE_SHARING_TARGET: &str = "https://tailscale.com/cap/file-sharing-target";

/// Go `PeerCapMap.HasCapability(peercap.FileSharingTarget)`: an exact key match, with any value.
/// Pure → unit-testable.
fn grants_file_sharing_target(peer_caps: &std::collections::BTreeMap<String, Vec<String>>) -> bool {
    peer_caps.contains_key(PEER_CAP_FILE_SHARING_TARGET)
}

/// Go's daemon-side `FileTargets` filter for one peer (`feature/taildrop/ext.go:360-382`): not
/// tvOS, the same owner or a file-sharing-target grant, and a peerAPI. It ignores the online bit.
/// `file-put` refuses a peer outside this list with "node not found"
/// (`feature/taildrop/localapi.go:84-117`). Pure → unit-testable.
fn file_targets_admits(f: &TaildropTargetFacts) -> bool {
    f.os.as_deref() != Some("tvOS") && (f.same_user || f.file_sharing_target) && f.has_peerapi
}

/// Every refusal Go makes for a `file cp` target, in Go's order: the CLI's status check with its
/// texts (`cmd/tailscale/cli/file.go:119-124,483-516`), then the daemon's `FileTargets` filter.
/// The CLI lets an offline peer through, but the daemon still applies the owner, OS and peerAPI
/// rules, so an offline peer that fails them is refused with Go's "node not found". `None` sends.
/// Pure → unit-testable.
fn cp_target_refusal(peer: &str, f: &TaildropTargetFacts) -> Option<String> {
    if let Some(reason) = taildrop_target_status(f).refusal() {
        return Some(format!("can't send to {peer}: {reason}"));
    }
    if !file_targets_admits(f) {
        return Some(format!(
            "taildrop send failed: node not found: {peer:?} is not a Taildrop target of this node"
        ));
    }
    None
}

/// The final reply for a finished Taildrop send.
fn send_result(
    peer: &str,
    name: &str,
    size: u64,
    result: Result<(), tailscale::Error>,
) -> Response {
    match result {
        Ok(()) => Response::Ok {
            message: format!("sent {name} ({size} bytes) to {peer}"),
        },
        Err(e) => Response::Error {
            message: taildrop_send_error(peer, &e),
        },
    }
}

/// Go's refusal for a target address that no peer holds (`cmd/tailscale/cli/file.go:472-478`):
/// one form for an address outside Tailscale's ranges (`tsaddr.IsTailscaleIP`), one for an address
/// inside them. Pure → unit-testable.
fn unknown_target(addr: std::net::IpAddr) -> String {
    let tailscale_ip = match addr {
        std::net::IpAddr::V4(v4) => super::is_tailscale_ipv4(v4),
        // Tailscale's ULA, fd7a:115c:a1e0::/48 (`net/tsaddr/tsaddr.go` `TailscaleULARange`).
        std::net::IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    };
    if tailscale_ip {
        "unknown target; not in your Tailnet".to_string()
    } else {
        format!("unknown target; {addr} is not a Tailscale IP address")
    }
}

/// The inputs of Go's `taildropTargetStatus` (`feature/taildrop/ext.go:390-423`) that the engine
/// shows the daemon, read off the self node and the resolved peer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaildropTargetFacts {
    /// The self node holds the Taildrop capability (Go `capFileSharing`, `ext.go:401`).
    can_share_files: bool,
    /// The peer's netmap `Online` bit (Go `p.Online().Get()`, `ext.go:407`; unknown reads as
    /// offline there too).
    online: Option<bool>,
    /// The peer's `Hostinfo.OS` (`ext.go:410`).
    os: Option<String>,
    /// The peer has the self node's owner (Go `selfUID == p.User()`, `ext.go:413`).
    same_user: bool,
    /// The peer holds the file-sharing-target grant in the packet filter (Go
    /// `nb.PeerHasCap(p, peercap.FileSharingTarget)`, `ext.go:415`).
    file_sharing_target: bool,
    /// The peer advertises a peerAPI the engine can send to (Go `PeerHasPeerAPI`, `ext.go:419`).
    has_peerapi: bool,
}

impl TaildropTargetFacts {
    /// `peer_caps` is what the packet filter grants `peer` toward this node
    /// ([`peer_caps_toward_self`]). `own_ips` are the addresses this node can send from
    /// ([`tailscale_ips`](tailscale::Device::tailscale_ips)).
    fn of(
        self_node: &tailscale::NodeInfo,
        own_ips: (std::net::Ipv4Addr, Option<std::net::Ipv6Addr>),
        peer: &tailscale::NodeInfo,
        peer_caps: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Self {
        Self {
            can_share_files: self_node.can_share_files(),
            online: peer.online,
            os: peer.extra.hostinfo.as_deref().and_then(hostinfo_os),
            same_user: self_node.user_id == peer.user_id,
            file_sharing_target: grants_file_sharing_target(peer_caps),
            has_peerapi: peer
                .peerapi_addr_for(!own_ips.0.is_unspecified(), own_ips.1.is_some())
                .is_some(),
        }
    }
}

/// The `OS` member of a peer's `Hostinfo`, as control sent it (compact JSON). `None` when the
/// member is absent, or the text does not parse. Pure → unit-testable.
fn hostinfo_os(hostinfo: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Os {
        #[serde(rename = "OS")]
        os: Option<String>,
    }
    serde_json::from_str::<Os>(hostinfo).ok()?.os
}

/// Go's `ipnstate.TaildropTargetStatus` (`ipn/ipnstate/ipnstate.go:348-361`), for the cases the
/// daemon can decide. `NoNetmapAvailable` and `IpnStateNotRunning` are answered before this point:
/// the LocalAPI refuses a node without an engine with "node is not up", and a node with no netmap
/// has no peer to resolve. `NoPeerInfo` (an invalid node view) has no analogue here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaildropTarget {
    Available,
    MissingCap,
    Offline,
    UnsupportedOs,
    OwnedByOtherUser,
    NoPeerApi,
}

/// Go `taildropTargetStatus` (`feature/taildrop/ext.go:397-422`), check for check and in Go's
/// order. An offline peer is classified before the owner and peerAPI checks, as in Go; the
/// daemon's `FileTargets` filter ([`file_targets_admits`]) still applies those to it. Pure →
/// unit-testable.
fn taildrop_target_status(f: &TaildropTargetFacts) -> TaildropTarget {
    if !f.can_share_files {
        return TaildropTarget::MissingCap;
    }
    if f.online != Some(true) {
        return TaildropTarget::Offline;
    }
    if f.os.as_deref() == Some("tvOS") {
        return TaildropTarget::UnsupportedOs;
    }
    if !f.same_user && !f.file_sharing_target {
        return TaildropTarget::OwnedByOtherUser;
    }
    if !f.has_peerapi {
        return TaildropTarget::NoPeerApi;
    }
    TaildropTarget::Available
}

impl TaildropTarget {
    /// The CLI's refusal for this status, in Go's words (`cmd/tailscale/cli/file.go:483-516`), or
    /// `None` when the CLI goes on: `Available`, and `Offline`, which Go does not gate on because
    /// the server-reported bit lags (`file.go:495-499`). The daemon still checks an offline peer
    /// ([`cp_target_refusal`]).
    fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Available | Self::Offline => None,
            Self::MissingCap => Some("cannot send files: missing required Taildrop capability"),
            Self::UnsupportedOs => Some("cannot send files: target's OS does not support Taildrop"),
            Self::NoPeerApi => {
                Some("cannot send files: target is not advertising a file sharing API")
            }
            Self::OwnedByOtherUser => Some("cannot send files: peer is owned by a different user"),
        }
    }
}

/// The message for a failed Taildrop send. Since engine 0.63.0, `send_file` answers `NotFound`
/// only when a received netmap no longer has the peer: control withdrew it and may have given its
/// old address to another node, so the engine refuses rather than dial it. Go answers that case
/// with "node not found" (`feature/taildrop/localapi.go:115-117`); say so, and name the peer.
/// Every other failure keeps the engine's reason. Pure → unit-testable.
fn taildrop_send_error(peer: &str, e: &tailscale::Error) -> String {
    match e {
        tailscale::Error::Internal(tailscale::InternalErrorKind::NotFound) => format!(
            "taildrop send failed: node not found: {peer:?} is no longer in this node's netmap"
        ),
        _ => format!("taildrop send failed: {e:?}"),
    }
}

/// Whether a Taildrop SEND name (`--name` override or a derived basename) is a safe single file-name
/// component. A name carrying a path separator / `.` / `..` / NUL would let the sender dictate a
/// traversal-shaped name the receiver might mishandle — a name is a file name, not a path. The
/// receiver's own engine re-validates, but [`file_cp`] refuses it here too (defense-in-depth,
/// fail-closed). Pure → unit-testable.
fn cp_send_name_ok(name: &str) -> bool {
    !(name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0'))
}

/// List the Taildrop files waiting in this node's receive directory (the `tnet file list` verb).
///
/// Fork-specific: Go v1.100.0 has no inbox-listing verb — bare `tailscale file get` errors, and
/// `file get <dir>` drains the inbox into a directory. This build splits discovery (`list`) from a
/// per-file `get <name> <dest>`; the directory-draining Go model is tracked as a follow-up.
///
/// Read-only. Synchronous because the engine's
/// [`taildrop_waiting_files`](tailscale::Device::taildrop_waiting_files) is a non-blocking store
/// read, not an actor round-trip — so this is **not** part of the lock-across-await DoS the other
/// engine calls have; it would be safe under the lock. It still takes the engine handle as `dev`
/// (rather than reading `self.device`) purely for shape symmetry with the other Taildrop/diagnostic
/// methods, so the LocalAPI dispatch arms are uniform (clone the handle, drop the lock, call). The
/// device-absent "node is not up" branch lives at the caller. When the receive directory is unset
/// (`prefs.taildrop_dir` = `None`), the engine returns an **empty list, not an error** — so an empty
/// `Files` reply simply means "receiving is off, or nothing is waiting", never a failure.
pub(super) fn file_list(dev: &tailscale::Device) -> Response {
    match dev.taildrop_waiting_files() {
        Ok(waiting) => {
            let files = waiting
                .into_iter()
                .map(|w| WaitingFileReport {
                    name: w.name,
                    size: w.size,
                })
                .collect();
            Response::Files { files }
        }
        Err(e) => Response::Error {
            message: format!("list taildrop files failed: {e:?}"),
        },
    }
}

/// List the tailnet peers this node can Taildrop a file *to* (the `tnet file cp --targets` / Go
/// `tailscale file cp --targets` / `file-targets` LocalAPI path).
///
/// Read-only: a thin projection of the engine's [`Device::file_targets`](tailscale::Device::file_targets),
/// which already applies Go's full eligibility filter — a peer qualifies when it advertises a
/// reachable IPv4 peerAPI **and** is either owned by the same user OR carries the file-sharing-target
/// capability, and the whole list is gated on this node holding the file-sharing capability (empty,
/// not an error, when control has not granted it). The engine returns the peers sorted by MagicDNS
/// name, so this preserves that order. Each [`FileTarget`] is mapped to the wire
/// [`FileTargetReport`]: the peer's primary tailnet IPv4, its display name
/// ([`fqdn_opt`](tailscale::Node::fqdn_opt) falling back to the bare hostname — the analogue of Go's
/// `Node.ComputedName`), and its tri-state online status (preserved, never collapsed to `false`).
///
/// Takes the engine handle as `dev` so the LocalAPI server runs it off-lock like the other
/// diagnostics; the device-absent "node is not up" branch lives at the caller.
pub(super) async fn file_targets(dev: &tailscale::Device) -> Response {
    match dev.file_targets().await {
        Ok(targets) => {
            let targets = targets
                .into_iter()
                .map(|t| {
                    let node = t.node;
                    crate::localapi::FileTargetReport {
                        // Primary tailnet IPv4 (Go prints `Node.Addresses[0]`).
                        ip: node.tailnet_address.ipv4.addr().to_string(),
                        // Display name: MagicDNS FQDN when known, else the bare hostname (Go
                        // `Node.ComputedName`). `false` = no trailing dot, matching the status view.
                        name: node
                            .fqdn_opt(false)
                            .unwrap_or_else(|| node.hostname.clone()),
                        // Tri-state online (Go distinguishes online/offline/unknown; do not collapse).
                        online: node.online,
                    }
                })
                .collect();
            Response::FileTargets { targets }
        }
        Err(e) => Response::Error {
            message: format!("listing file targets failed: {e:?}"),
        },
    }
}

/// Fetch a waiting Taildrop file by name, writing it to `dest` (the `tnet file get <name>` verb).
///
/// Fork-specific shape: Go's `tailscale file get <target-directory>` drains the whole inbox into a
/// directory with a `--conflict` policy (default: skip/refuse-overwrite). This per-name fetch instead
/// overwrites `dest`; aligning with Go's directory model + conflict policy is tracked as a follow-up
/// (`bd` `tsd-file-model`).
///
/// Takes the engine handle as `dev` so the LocalAPI server can run it **off the backend lock**
/// (clone the `Arc` via [`device_handle`](super::Backend::device_handle), drop the lock, call here) —
/// the spawn_blocking copy below could be large, and holding the lock across it would freeze every
/// concurrent `status`/`up`/`down`. The device-absent "node is not up" branch now lives at the
/// caller, which only reaches here holding a handle. Still fail-closed on a name that matches no
/// waiting file (naming it) and on a `dest` we must not clobber (see below). The engine returns a
/// plain [`std::fs::File`] handle for the received file; we copy it to `dest` inside
/// [`spawn_blocking`](tokio::task::spawn_blocking) so the synchronous [`std::io::copy`] never
/// stalls the async runtime's worker threads (even though a local file copy is fast).
///
/// ## Dest hardening (resolve the parent; no clobber of / no follow into a non-regular file)
///
/// Because the daemon writes `dest` as root, [`taildrop_dest_resolved`] vets it in two steps before
/// a byte is written, and the copy opens the path IT returns rather than the raw argument:
///
/// - **The parent directory is resolved and validated.** `dest` splits into `<parent>/<name>`; the
///   parent is `canonicalize`d (resolving every symlink in the ancestor chain) and must exist and be
///   a directory. A missing or non-directory parent is refused here, naming it, instead of leaking
///   out later as a bare `ENOENT`/`ENOTDIR` from the create — and because the resolved path holds no
///   symlink, the stat below and the create afterwards are talking about the same concrete file.
///   An ancestor symlink is deliberately **followed**, not refused: the caller is `SO_PEERCRED`-gated
///   to root or the daemon's own uid, so it is its own namespace it is redirecting, and Go's
///   `os.Stat` gate follows symlinks too. See [`taildrop_dest_resolved`] and
///   `docs/THREAT_MODEL.md` §5.7.
/// - **The final component must be absent or a regular file.** The resolved path is
///   `symlink_metadata`'d (which does NOT follow a final-component symlink) and, **if it already
///   exists and is not a regular file** — a symlink, device, FIFO, socket, or directory — the fetch
///   is **refused** rather than written. This is fail-closed defense-in-depth: it stops a fetch from
///   following a symlink planted at `dest` to overwrite a file the operator did not name, and from
///   writing through a device/dir. A non-existent `dest` (the normal case) passes and is created by
///   the copy.
///
/// The create also uses `O_NOFOLLOW`, closing the stat→create TOCTOU window on the leaf (a symlink
/// swapped in after the stat fails the open with `ELOOP` rather than being followed) — the same
/// hardening [`debug_capture`] applies. Minimal by design — not a full sandbox.
///
/// With `delete_after` set (the Go default), the received file is removed from the receive
/// directory after a successful copy. A delete failure is logged as a warning but does **not**
/// fail the call — the file was already retrieved to `dest`, which is the operation's success
/// condition; a stale leftover in the receive dir is a lesser problem than reporting a spurious
/// failure for a fetch that did succeed.
pub(super) async fn file_get(
    dev: &tailscale::Device,
    name: &str,
    dest: &str,
    delete_after: bool,
) -> Response {
    // Open the waiting file in the receive store (path-traversal-validated by the engine). A
    // missing/invalid name fails closed, naming it.
    let (mut src, _size) = match dev.taildrop_open_file(name) {
        Ok(pair) => pair,
        Err(e) => {
            return Response::Error {
                message: format!("no waiting file {name:?}: {e:?}"),
            };
        }
    };
    // Dest hardening (see method doc): `taildrop_dest_resolved` canonicalizes the PARENT directory
    // (refusing a missing/non-directory parent by name, and resolving any symlinked ancestor — see
    // its doc for why that is followed rather than refused), then `symlink_metadata`s the final
    // component WITHOUT following it, so an existing symlink/device/FIFO/socket/dir is refused
    // rather than followed or clobbered; a `NotFound` is the normal case (we are about to create the
    // file). It hands back the fully resolved path, which is what we open below: the stat and the
    // create then name the SAME symlink-free path. This is the stat half; the `O_NOFOLLOW` create
    // below is the TOCTOU-closing second half. The same predicate is unit-tested directly.
    let resolved_dest = match taildrop_dest_resolved(dest).await {
        Ok(p) => p,
        Err(message) => return Response::Error { message },
    };
    // Copy off the async runtime: `std::io::copy` over `std::fs` handles is blocking, so do it on
    // a blocking thread rather than stall an async worker. The resolved path is moved in. The create
    // uses `O_NOFOLLOW` to close the stat→create TOCTOU window: the `symlink_metadata` check above
    // already refused an existing symlink, but one swapped in AFTER the stat (the daemon may run as
    // root) would otherwise be followed and the received file written through it to an arbitrary
    // target — with O_NOFOLLOW the open fails (ELOOP) instead. Matches `debug_capture`'s open.
    let dest_owned = resolved_dest.clone();
    let copy_result = tokio::task::spawn_blocking(move || {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dest_owned)?;
        std::io::copy(&mut src, &mut out)?;
        Ok::<(), std::io::Error>(())
    })
    .await;
    match copy_result {
        // The blocking task ran and the copy succeeded.
        Ok(Ok(())) => {}
        // The copy itself errored (create/write/read failure) — fail closed, naming dest.
        Ok(Err(e)) => {
            return Response::Error {
                message: format!("cannot write {dest}: {e}"),
            };
        }
        // The blocking task panicked or was cancelled — surface it rather than claim success.
        Err(e) => {
            return Response::Error {
                message: format!("taildrop fetch task failed: {e}"),
            };
        }
    }
    // The fetch succeeded. Optionally consume the inbound file; a delete failure is non-fatal
    // (the file is already saved to `dest`) — warn and still report success.
    if delete_after && let Err(e) = dev.taildrop_delete_file(name) {
        tracing::warn!(
            file = name,
            error = ?e,
            "diag: taildrop file fetched to dest but could not be deleted from the receive directory"
        );
    }
    Response::Ok {
        // Report where the bytes actually landed — the RESOLVED path, not the argument. When the
        // caller reached the directory through a symlink the two differ, and the resolved one is the
        // truthful answer to "where is my file?" (`file get <dir>` reports its written paths the
        // same way).
        message: format!("saved {name} to {}", resolved_dest.display()),
    }
}

/// Drain the **entire** Taildrop inbox into `dir`, applying `conflict` per file — the faithful
/// analogue of Go's `tailscale file get <target-directory>` (`runFileGetOneBatch` in
/// `cmd/tailscale/cli/file.go`). Returns [`Response::FilesGot`] with one [`FileGotReport`] per
/// attempted file (in inbox order) so the CLI can render Go-style lines and decide its exit code.
///
/// The special `dir == "/dev/null"` **wipes** the inbox (delete every waiting file, write nothing) —
/// Go's `wipeInbox`. Otherwise `dir` must already exist and be a directory, resolved and validated by
/// [`taildrop_dir_resolved`] (`canonicalize` + is-a-directory, matching Go's symlink-FOLLOWING
/// `os.Stat`+`IsDir`); a missing/!dir target is a single fail-closed [`Response::Error`] carrying
/// Go's `"%q is not a directory"` wording. The per-file writes then happen under the RESOLVED
/// directory, so those opens face no symlink above the leaf.
///
/// Per file (Go's loop): receive `<dir>/<name>` under the conflict policy → set the quarantine
/// attribute → on success remove it from the inbox (so a re-drain does not re-fetch it). A file that
/// fails to receive is **left in the inbox** and recorded with an `error`; the drain continues to the
/// next file (one bad file never blocks the rest). Like Go we stop early if errors pile up past a
/// sanity bound (a sign everything is broken — e.g. an unwritable target dir).
///
/// Takes the engine handle as `dev` so the LocalAPI server runs it **off the backend lock** (the
/// copies can be large); the device-absent branch lives at the caller. Each file's blocking copy
/// runs on [`spawn_blocking`](tokio::task::spawn_blocking), and the create uses `O_EXCL`/`O_NOFOLLOW`
/// so the daemon (often root) never writes *through* a planted symlink or clobbers under `skip`.
pub(super) async fn file_get_dir(
    dev: &tailscale::Device,
    dir: &str,
    conflict: ConflictPolicy,
) -> Response {
    // `/dev/null` → wipe the inbox (Go `wipeInbox`): delete every waiting file, write nothing.
    if dir == "/dev/null" {
        return wipe_inbox(dev);
    }

    // The target must already exist and be a directory (Go `os.Stat`+`IsDir`). Fail closed otherwise —
    // a typo'd or not-yet-created dir must not silently no-op. Resolved (symlinks in the chain
    // followed, as Go's `os.Stat` does) so every per-file create below runs under one concrete
    // symlink-free directory; see `taildrop_dir_resolved` for why a symlinked target is followed
    // rather than refused.
    let resolved_dir = match taildrop_dir_resolved(dir).await {
        Ok(p) => p,
        Err(message) => return Response::Error { message },
    };
    // Everything below joins onto this as a `Path`, never a `String`: a `to_string_lossy` round-trip
    // would silently rewrite a non-UTF-8 directory name into U+FFFD and create the files somewhere
    // else. Only the reported `written` string is lossy, and that is display-only.
    let dir: &std::path::Path = &resolved_dir;

    let waiting = match dev.taildrop_waiting_files() {
        Ok(w) => w,
        Err(e) => {
            return Response::Error {
                message: format!("list taildrop files failed: {e:?}"),
            };
        }
    };

    let mut results: Vec<FileGotReport> = Vec::with_capacity(waiting.len());
    let mut error_count = 0usize;
    for wf in waiting {
        // Sanity bound mirroring Go's `len(errs) > 100` batch abort: if this many files have already
        // failed, something systemic is wrong (unwritable dir, full disk) — stop rather than churn
        // through the whole inbox failing every one.
        if error_count > 100 {
            results.push(FileGotReport {
                name: wf.name.clone(),
                error: Some("too many errors draining the inbox; stopping".to_string()),
                ..Default::default()
            });
            break;
        }
        match receive_one(dev, dir, &wf.name, conflict).await {
            // Copied to disk AND removed from the inbox — a clean success.
            ReceiveOutcome::Received { written, size } => {
                results.push(FileGotReport {
                    name: wf.name,
                    size,
                    written: Some(written),
                    error: None,
                });
            }
            // Copied to disk but the inbox delete failed — Go-faithfully an error (a re-drain would
            // re-fetch it forever), but carry `written` so the operator still sees where it landed.
            ReceiveOutcome::NotConsumed {
                written,
                size,
                reason,
            } => {
                error_count += 1;
                results.push(FileGotReport {
                    name: wf.name,
                    size,
                    written: Some(written),
                    error: Some(reason),
                });
            }
            // Could not copy at all — left in the inbox.
            ReceiveOutcome::Failed(reason) => {
                error_count += 1;
                results.push(FileGotReport {
                    name: wf.name,
                    size: 0,
                    written: None,
                    error: Some(reason),
                });
            }
        }
    }

    Response::FilesGot { results }
}

/// Wipe the Taildrop inbox without writing anything (Go `wipeInbox`, the `/dev/null` target). Each
/// deleted file is reported as a zero-byte success with `written: Some("/dev/null")` so the CLI can
/// show what was discarded; a delete failure is recorded as that file's error.
///
/// DELIBERATE DEVIATION from Go: Go's `wipeInbox` returns on the FIRST delete error (fail-fast),
/// stopping the wipe. This instead attempts EVERY file and reports per-file outcomes (report-all),
/// because the `FilesGot` model already gives the operator a full picture and "delete one file
/// failed" should not leave the rest of the inbox un-wiped. The CLI still exits non-zero if any
/// delete failed, so a script sees the failure either way.
fn wipe_inbox(dev: &tailscale::Device) -> Response {
    let waiting = match dev.taildrop_waiting_files() {
        Ok(w) => w,
        Err(e) => {
            return Response::Error {
                message: format!("list taildrop files failed: {e:?}"),
            };
        }
    };
    let results = waiting
        .into_iter()
        .map(|wf| match dev.taildrop_delete_file(&wf.name) {
            Ok(()) => FileGotReport {
                name: wf.name,
                size: 0,
                written: Some("/dev/null".to_string()),
                error: None,
            },
            Err(e) => FileGotReport {
                name: wf.name,
                size: 0,
                written: None,
                error: Some(format!("delete failed: {e:?}")),
            },
        })
        .collect();
    Response::FilesGot { results }
}

/// The outcome of [`receive_one`] for a single inbox file, modelling Go's three end-states so the
/// drain loop can report each faithfully:
/// - `Received { written, size }` — copied to disk AND removed from the inbox. A clean success.
/// - `NotConsumed { written, size, reason }` — copied to disk but the inbox delete FAILED. Go treats
///   this as an error (`deleted` is not incremented and a re-drain would re-fetch the file forever —
///   "persistently stuck files are basically an error"), so the loop records it as an error WHILE
///   still surfacing where the bytes landed.
/// - `Failed(reason)` — could not even copy the file; it is left in the inbox. An error.
enum ReceiveOutcome {
    Received {
        written: String,
        size: u64,
    },
    NotConsumed {
        written: String,
        size: u64,
        reason: String,
    },
    Failed(String),
}

/// Receive ONE inbox file `name` into `dir` under `conflict`. Factored out of the drain loop so the
/// per-file logic (open inbox file → resolve the target path under the conflict policy → copy
/// off-runtime → quarantine → delete-from-inbox) reads linearly. Never returns `Err`: every failure
/// mode maps to a [`ReceiveOutcome`] variant the loop turns into a [`FileGotReport`].
async fn receive_one(
    dev: &tailscale::Device,
    dir: &std::path::Path,
    name: &str,
    conflict: ConflictPolicy,
) -> ReceiveOutcome {
    // Open the waiting file in the receive store (path-traversal-validated by the engine). The
    // engine reports a size here, but we report the bytes `io::copy` actually wrote below (the
    // ground truth), so the open's size is unused.
    let (mut src, _size) = match dev.taildrop_open_file(name) {
        Ok(pair) => pair,
        Err(e) => return ReceiveOutcome::Failed(format!("opening inbox file {name:?}: {e:?}")),
    };

    // Resolve the on-disk target under the conflict policy and open it. `skip` refuses an existing
    // target (leaving the inbox file); `overwrite` removes-then-exclusive-creates (symlink-safe);
    // `rename` finds the next free `name (N).ext`. Runs on a blocking thread with the copy.
    //
    // QUARANTINE BEFORE BYTES (matches Go's `receiveFile`, which calls `quarantine.SetOnFile` on the
    // open handle BEFORE `io.Copy`): we set the quarantine attribute on the freshly-created, still-
    // EMPTY target before copying any bytes, so the file never exists on disk with content but
    // without the "untrusted/downloaded" marker — closing the window where a crash mid-copy would
    // leave un-quarantined bytes. The quarantine is best-effort (a failure is non-fatal — the marker
    // is defense-in-depth, not a correctness gate), so we capture whether it succeeded and warn after
    // the copy rather than aborting the receive.
    let dir_owned = dir.to_path_buf();
    let name_owned = name.to_string();
    let copy_result =
        tokio::task::spawn_blocking(move || -> std::io::Result<(String, u64, Option<String>)> {
            let (mut out, written_path) =
                open_target_under_policy(&dir_owned, &name_owned, conflict)?;
            // Mark untrusted on the empty file, before any bytes land.
            let quarantine_err = set_quarantine(&written_path).err().map(|e| e.to_string());
            let n = std::io::copy(&mut src, &mut out)?;
            Ok((written_path, n, quarantine_err))
        })
        .await;

    let (written_path, copied, quarantine_err) = match copy_result {
        Ok(Ok(triple)) => triple,
        Ok(Err(e)) => return ReceiveOutcome::Failed(humanize_write_err(dir, name, conflict, &e)),
        Err(e) => return ReceiveOutcome::Failed(format!("receive task failed: {e}")),
    };

    // The quarantine attribute (defense-in-depth: mark the received file untrusted, matching Go's
    // `quarantine.SetOnFile`) is applied inside the blocking copy above, BEFORE the bytes. A failure
    // is non-fatal — the bytes are already written — so warn and still count the file as received.
    if let Some(e) = quarantine_err {
        tracing::warn!(
            file = name,
            path = %written_path,
            error = %e,
            "diag: taildrop file written but quarantine attribute could not be set"
        );
    }

    // Received → remove from the inbox so a re-drain does not re-fetch it (Go deletes after a
    // successful receive, counting `deleted++` only on a successful delete). A delete FAILURE is
    // Go-faithfully an ERROR: the bytes are on disk, but the file is still in the inbox, so the next
    // drain would re-fetch it indefinitely ("persistently stuck files are basically an error"). We
    // surface it as `NotConsumed` — carrying `written` so the operator still sees where it landed,
    // but flagged as an error so the CLI exits non-zero.
    if let Err(e) = dev.taildrop_delete_file(name) {
        tracing::warn!(
            file = name,
            error = ?e,
            "diag: taildrop file received but could not be deleted from the inbox (will re-fetch)"
        );
        return ReceiveOutcome::NotConsumed {
            written: written_path,
            size: copied,
            reason: format!("saved but could not be removed from the inbox: {e:?}"),
        };
    }
    ReceiveOutcome::Received {
        written: written_path,
        size: copied,
    }
}

/// Map a raw write error to a Go-faithful, policy-aware message. Under `skip` an `AlreadyExists`
/// (the `O_EXCL` create hitting an existing file) becomes Go's "refusing to overwrite" wording; other
/// errors are reported with the target for context.
fn humanize_write_err(
    dir: &std::path::Path,
    name: &str,
    conflict: ConflictPolicy,
    e: &std::io::Error,
) -> String {
    let target = dir.join(name);
    let target = target.display();
    if conflict == ConflictPolicy::Skip && e.kind() == std::io::ErrorKind::AlreadyExists {
        format!("refusing to overwrite {target}: file already exists (left in inbox)")
    } else {
        format!("failed to write {target}: {e}")
    }
}

/// Open the on-disk target for an incoming file `base` in `dir` under `conflict`, returning the open
/// file + the path it will be written to. The analogue of Go's `openFileOrSubstitute`:
///
/// - [`Skip`](ConflictPolicy::Skip): `O_CREATE|O_EXCL|O_NOFOLLOW` at `<dir>/<base>` — an existing
///   file makes the create fail `AlreadyExists` (surfaced as "refusing to overwrite"), so we never
///   clobber.
/// - [`Overwrite`](ConflictPolicy::Overwrite): `remove` the target FIRST (best-effort; ignore
///   `NotFound`), then the same exclusive create. Removing first means we never open-truncate a file
///   an attacker symlinked at `<base>` — the `remove` breaks the link and the exclusive create makes
///   a fresh regular file (Go does exactly this, with the same stated rationale).
/// - [`Rename`](ConflictPolicy::Rename): the plain `<base>` first, then `base (1).ext`, `base (2).ext`
///   … via exclusive create, up to a bounded number of attempts (Chrome-Downloads style).
///
/// All creates use `O_NOFOLLOW` so a symlink at the final component fails the open (`ELOOP`) rather
/// than being followed — the root daemon never writes through a planted link. Synchronous (called
/// from inside `spawn_blocking`).
fn open_target_under_policy(
    dir: &std::path::Path,
    base: &str,
    conflict: ConflictPolicy,
) -> std::io::Result<(std::fs::File, String)> {
    use std::os::unix::fs::OpenOptionsExt;

    // DEFENSE-IN-DEPTH: reject anything that is not a bare leaf BEFORE joining it onto `dir`. The
    // engine's `validate_base_name` already guarantees inbox names are single components (no `/`,
    // `\`, NUL, `.`, `..`), so this is unreachable today — but it makes this function self-defending
    // rather than relying on an invariant enforced in another crate: a `base` with an embedded
    // separator would otherwise let `Path::join` escape `dir`. Cheap, and the join below is only
    // sound given it. (The `O_NOFOLLOW` create still blocks a symlink write either way.)
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains('/')
        || base.contains('\\')
        || base.contains('\0')
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing unsafe taildrop file name {base:?}"),
        ));
    }

    let excl_create = |path: &std::path::Path| -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true) // O_CREAT|O_EXCL
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    };

    let target = dir.join(base);
    match conflict {
        ConflictPolicy::Skip => {
            let f = excl_create(&target)?;
            Ok((f, target.to_string_lossy().into_owned()))
        }
        ConflictPolicy::Overwrite => {
            // Remove first so we never write through a symlink planted at the target name; ignore a
            // NotFound (the normal no-conflict case), propagate any other remove error.
            match std::fs::remove_file(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let f = excl_create(&target)?;
            Ok((f, target.to_string_lossy().into_owned()))
        }
        ConflictPolicy::Rename => {
            // Try the plain name, then numbered variants. Bounded like Go (it gives up after 100).
            match excl_create(&target) {
                Ok(f) => return Ok((f, target.to_string_lossy().into_owned())),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            for i in 1..MAX_RENAME_ATTEMPTS {
                let candidate = dir.join(numbered_file_name(base, i));
                match excl_create(&candidate) {
                    Ok(f) => return Ok((f, candidate.to_string_lossy().into_owned())),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "could not find a free numbered name for {base:?} after {MAX_RENAME_ATTEMPTS} attempts"
                ),
            ))
        }
    }
}

/// Upper bound on `rename`-policy numbering attempts (Go's `maxAttempts = 100`).
const MAX_RENAME_ATTEMPTS: u32 = 100;

/// Build the Chrome-Downloads-style numbered variant of a base file name: `name (i).ext`, splitting
/// on the FINAL extension (Go's `numberedFileName`: `TrimSuffix(name, ext) + " (i)" + ext`). A name
/// with no `.` just gets ` (i)` appended. Pure → unit-testable.
fn numbered_file_name(base: &str, i: u32) -> String {
    // Match Go's `path.Ext` EXACTLY: it scans back to the LAST '.' in the final path element and
    // returns the suffix from there — with NO special case for a leading dot. So `path.Ext(".bashrc")`
    // is `".bashrc"` (the whole name is the extension; NOT `""` as `os.path.splitext` would give),
    // hence Go's `numberedFileName(".bashrc", 1)` is `" (1).bashrc"` (empty stem + a leading space).
    // We reproduce that verbatim — `rfind('.')` with no `idx > 0` filter. `base` is a validated single
    // path element (the inbox name); `.`/`..` cannot reach here (engine-rejected + the leaf guard in
    // `open_target_under_policy`), so the only leading-dot inputs are real dotfiles like `.bashrc`.
    match base.rfind('.') {
        Some(idx) => {
            let (stem, ext) = base.split_at(idx); // ext includes the leading '.'
            format!("{stem} ({i}){ext}")
        }
        None => format!("{base} ({i})"),
    }
}

/// Set the platform "downloaded from the network, treat as untrusted" quarantine marker on a freshly
/// received Taildrop file (Go's `quarantine.SetOnFile`). Best-effort defense-in-depth; the caller
/// treats a failure as non-fatal (the file is already written).
///
/// - macOS: the `com.apple.quarantine` extended attribute (Gatekeeper reads it). The value format is
///   `<flags>;<timestamp-hex>;<agent>;<uuid>`; we write a minimal well-formed marker (flags `0081` =
///   "quarantined, not yet approved"), with no timestamp/UUID — Gatekeeper only requires the attr to
///   be present to treat the file as quarantined.
/// - Linux/other: there is no OS quarantine concept; this is a no-op success (Go also only sets it on
///   platforms that support it).
#[cfg(target_os = "macos")]
fn set_quarantine(path: &str) -> std::io::Result<()> {
    // `0081` = QTN_FLAG_DOWNLOAD(0x01) | QTN_FLAG_QUARANTINE(0x80)? — Gatekeeper treats any present
    // value as quarantined; we use a minimal marker naming the agent. The semicolons are required
    // field separators even when the timestamp/UUID are empty.
    let value = b"0081;00000000;tailnetd;";
    let c_path = std::ffi::CString::new(path)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has NUL byte"))?;
    let name = c"com.apple.quarantine";
    // SAFETY: `setxattr` reads `c_path`/`name` as NUL-terminated C strings (both valid for the call)
    // and `value`/len as a byte buffer; all are live for the duration. No aliasing or lifetime issue.
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// No OS quarantine concept off macOS — a no-op success (matches Go setting it only where supported).
#[cfg(not(target_os = "macos"))]
fn set_quarantine(_path: &str) -> std::io::Result<()> {
    Ok(())
}

/// Validate a `debug capture` destination path before the daemon (running as root) creates it:
/// `Ok(())` if the path is missing (the normal fresh-capture case) or an existing **regular file**
/// (overwritten); `Err(reason)` if it EXISTS as anything else — a symlink (refused as the link
/// itself, never followed, since `symlink_metadata` does not traverse the final component), a device,
/// FIFO, socket, or directory. This stops a planted symlink from redirecting the root daemon's write
/// and refuses clobbering a non-file. Pure (just a stat) → unit-testable without a device.
async fn capture_dest_ok(path: &str) -> Result<(), String> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(format!("refusing to capture to {path}: not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat {path}: {e}")),
    }
}

/// Validate a `file cp` **source** path before the daemon (running as root) opens it for reading:
/// `Ok(())` only if the path EXISTS and is a **regular file**; `Err(reason)` otherwise — a symlink
/// (refused as the link itself, never followed, since `symlink_metadata` does not traverse the final
/// component), device (e.g. `/dev/zero`, an infinite stream), FIFO, socket, directory, or a
/// missing/unreadable path. Unlike [`capture_dest_ok`]/[`taildrop_dest_resolved`] a *missing* path
/// is an ERROR here (there is nothing to send), so the absent case is folded into the same fail-closed
/// message the open would produce. This is the stat half of `file_cp`'s hardening; the open it gates
/// also uses `O_NOFOLLOW` to close the stat→open TOCTOU window. Pure (just a stat) → unit-testable
/// without a device.
async fn taildrop_source_ok(path: &str) -> Result<(), String> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(format!("refusing to send {path}: not a regular file")),
        // A missing/unreadable source has nothing to send — named the same way as the open error.
        Err(e) => Err(format!("cannot read {path}: {e}")),
    }
}

/// Resolve and validate a `file get` **dest** path before the daemon (running as root)
/// creates/overwrites it, returning the exact path the copy will open.
///
/// Two halves, because a `dest` is a *parent directory* plus a *final component* and the daemon must
/// be deliberate about both:
///
/// 1. **The parent is resolved, then validated.** `dest` is split into `<parent>/<name>` (a bare
///    relative `out.bin` parents to `.`), the parent is [`canonicalize`](tokio::fs::canonicalize)d —
///    which walks and resolves EVERY symlink in the ancestor chain — and the result must exist and
///    be a directory. A missing or non-directory parent is refused **here**, naming the parent,
///    instead of surfacing later as a bare `ENOENT`/`ENOTDIR` from the create. Resolving also pins
///    the write to one concrete directory: the path handed to the `O_NOFOLLOW` create contains no
///    symlink at all, so the only component the open still has to defend is the leaf.
/// 2. **The final component keeps the regular-file-or-absent rule.** The resolved
///    `<real-parent>/<name>` is [`symlink_metadata`](tokio::fs::symlink_metadata)'d (which does NOT
///    traverse the final component): missing → `Ok` (the normal fresh-fetch case, created by the
///    copy), an existing **regular file** → `Ok` (overwritten), anything else — a symlink (refused
///    as the link itself, never followed), device, FIFO, socket, or directory → `Err`. Same shape as
///    [`capture_dest_ok`], only the message differs.
///
/// ## Why a symlinked ancestor is resolved and NOT refused
///
/// This deliberately **follows** an ancestor symlink rather than rejecting it. `file get` is
/// `SO_PEERCRED`-gated to root or the daemon's own uid ([`crate::auth`]), so the caller choosing the
/// path is already a party that may write wherever the daemon can; a symlink it planted in its own
/// namespace redirects only its own fetch. Refusing would break the ordinary case (a home directory
/// reached through a symlinked mount point) to defend a boundary the peer-credential gate already
/// holds. Go is in the same place: `runFileGet` validates its target with `os.Stat` + `IsDir`
/// (`cmd/tailscale/cli/file.go`, v1.100.0), and `os.Stat` follows symlinks — there is no
/// `EvalSymlinks` and no ancestor check upstream either. Documented as a residual, not a hole, in
/// `docs/THREAT_MODEL.md` §5.7.
///
/// This is the stat half of `file_get`'s hardening; the create it gates also uses `O_NOFOLLOW` to
/// close the stat→create TOCTOU window on the leaf. Pure (stat + canonicalize, no device) →
/// unit-testable.
async fn taildrop_dest_resolved(dest: &str) -> Result<std::path::PathBuf, String> {
    let raw = std::path::Path::new(dest);
    // A dest must name a file, not a directory position. `file_name()` is `None` exactly for the
    // paths that name no leaf — empty, `/`, `.`, `..`, or anything ending in `..` — and joining
    // `<parent>/<name>` below is only meaningful when there IS a name. Refuse them by name rather
    // than let `canonicalize` turn `..` into a directory the copy would then fail to open.
    let Some(name) = raw.file_name() else {
        return Err(format!(
            "refusing to write {dest}: does not name a file to write"
        ));
    };
    // The parent of a bare relative name (`out.bin`) is the empty path, which means the working
    // directory — spell it `.` so `canonicalize` has something to resolve.
    let parent = match raw.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    // Resolve the ancestor chain (see the doc above: followed on purpose, same-uid-gated).
    let real_parent = tokio::fs::canonicalize(&parent).await.map_err(|e| {
        format!(
            "cannot write {dest}: parent directory {} is unusable: {e}",
            parent.display()
        )
    })?;
    // `canonicalize` succeeds on a regular file too, so the "is it a directory" question is still
    // open. The resolved path has no symlinks left, so a plain `metadata` is exact here.
    match tokio::fs::metadata(&real_parent).await {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "cannot write {dest}: parent {} is not a directory",
                real_parent.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "cannot write {dest}: cannot stat parent {}: {e}",
                real_parent.display()
            ));
        }
    }
    let resolved = real_parent.join(name);
    match tokio::fs::symlink_metadata(&resolved).await {
        Ok(meta) if meta.file_type().is_file() => Ok(resolved), // existing regular file → overwrite
        Ok(_) => Err(format!(
            "refusing to write {dest}: exists and is not a regular file"
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(resolved), // absent → create below
        Err(e) => Err(format!("cannot write {dest}: {e}")),
    }
}

/// Resolve and validate the **target directory** of an inbox drain (`file get <dir>`), returning the
/// concrete directory each `<dir>/<name>` will be written under.
///
/// The analogue of Go's `runFileGet` gate — `if fi, err := os.Stat(dir); err != nil || !fi.IsDir()`
/// → `"%q is not a directory"` (`cmd/tailscale/cli/file.go`, v1.100.0) — and the same two-step as
/// [`taildrop_dest_resolved`]'s first half: [`canonicalize`](tokio::fs::canonicalize) the argument
/// (resolving every symlink in the chain, exactly as Go's symlink-following `os.Stat` does), then
/// require the resolved path to be a directory. Handing the resolved directory to the per-file
/// `O_NOFOLLOW`/`O_EXCL` creates means the only component those opens still have to defend is the
/// leaf file name.
///
/// Note this **fixes a Go deviation** as well as adding the resolution: the previous
/// `symlink_metadata` gate refused `file get <symlinked-dir>` outright, where Go accepts it. A
/// symlinked target is the same-uid caller's own-namespace choice — see
/// [`taildrop_dest_resolved`]'s rationale and `docs/THREAT_MODEL.md` §5.7. Go's message is kept
/// verbatim for both the missing and the not-a-directory case, since Go collapses them too.
async fn taildrop_dir_resolved(dir: &str) -> Result<std::path::PathBuf, String> {
    let resolved = tokio::fs::canonicalize(dir)
        .await
        .map_err(|e| format!("{dir:?} is not a directory: {e}"))?;
    match tokio::fs::metadata(&resolved).await {
        Ok(meta) if meta.is_dir() => Ok(resolved),
        Ok(_) => Err(format!("{dir:?} is not a directory")),
        Err(e) => Err(format!("{dir:?} is not a directory: {e}")),
    }
}

/// Capture the dataplane's plaintext packets to a pcap file at `path` for `seconds`, then stop (the
/// `tnet debug capture PATH` path; Go has only the streamed form).
///
/// Runs the same [`Tap`](crate::capture::Tap) as `debug capture -o`, with the file in the client's
/// place. The capture ends early when `hung_up` does (the caller left; there is no reply, and the
/// file keeps what was captured), when the device stops, and when another capture takes over. It
/// takes the device handle and gives it back once the tap is in place, so it never keeps a `down`
/// or a `logout` from shutting the engine down.
///
/// **Path hardening:** the daemon writes `path` as its own (root) uid, so — like
/// [`file_get`](file_get) — we `symlink_metadata` it first and refuse anything that EXISTS but is not
/// a regular file (a symlink — never followed — device, FIFO, socket, or directory), so a planted
/// symlink can't redirect the write. A missing path is fine (the common case: a fresh capture file).
///
/// Off the backend lock (the capture runs for `seconds`); the device-absent branch lives in the
/// server.
pub(super) async fn debug_capture(
    dev: std::sync::Arc<tailscale::Device>,
    path: &str,
    seconds: u64,
    hung_up: impl Future<Output = ()>,
) -> Option<Response> {
    let start = async || crate::capture::Tap::start(dev).await;
    let (tap, mut file) = match start_capture_file(path, start).await {
        Ok(started) => started,
        Err(message) => return Some(Response::Error { message }),
    };
    // How long one write to the file may take before the capture is given up.
    let stall = std::time::Duration::from_secs(15);
    // Only now that the capture runs does an earlier file lose its content.
    if let Err(e) = file.set_len(0).await {
        let at_once = std::future::ready(());
        tap.run(&mut tokio::io::sink(), stall, at_once).await;
        return Some(Response::Error {
            message: format!("cannot empty {path}: {e}"),
        });
    }
    let until = async {
        tokio::select! {
            biased;
            () = hung_up => true,
            () = tokio::time::sleep(std::time::Duration::from_secs(seconds)) => false,
        }
    };
    let ended = tap.run(&mut file, stall, until).await;
    let bytes = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    if let Err(e) = &ended.sent {
        tracing::warn!(error = %e, bytes, "debug capture: writing the file failed");
    }
    if ended.until == Some(true) {
        return None;
    }
    if let Err(e) = ended.sent {
        return Some(Response::Error {
            message: format!("writing {path} failed after {bytes} bytes: {e}"),
        });
    }
    let window = if !ended.let_go {
        format!("{seconds}s")
    } else {
        "ended early: another capture started, or the node stopped".to_string()
    };
    let dropped = match ended.dropped {
        0 => String::new(),
        n => format!("; {n} packets are missing, the disk was too slow"),
    };
    Some(Response::Ok {
        message: format!("captured {bytes} bytes to {path} ({window}){dropped}"),
    })
}

/// Open the capture file at `path`, then run `start`. If `start` fails, a file that this call created
/// is removed. One that was there before keeps its content: emptying it is the caller's next step.
async fn start_capture_file<T, E: std::fmt::Debug>(
    path: &str,
    start: impl AsyncFnOnce() -> Result<T, E>,
) -> Result<(T, tokio::fs::File), String> {
    // Path hardening: refuse an existing non-regular target (symlink/device/FIFO/socket/dir). A
    // missing path is the normal case and is allowed — we create it below.
    capture_dest_ok(path).await?;
    open_and_start(path, start).await
}

/// [`start_capture_file`] after its first check. The path may have changed since then, so the open
/// and the check on the open file must hold without it.
pub(super) async fn open_and_start<T, E: std::fmt::Debug>(
    path: &str,
    start: impl AsyncFnOnce() -> Result<T, E>,
) -> Result<(T, tokio::fs::File), String> {
    // `O_EXCL` tells a file that this call creates from one that was there. `O_NOFOLLOW` closes the
    // stat→open TOCTOU window for the latter: capture_dest_ok already refused an existing symlink, but
    // a symlink swapped in AFTER the stat (we run as root) would otherwise be followed — with
    // O_NOFOLLOW the open fails (ELOOP) instead, so we never write through a planted link to an
    // arbitrary file. (`O_EXCL` never follows one either.) `O_NONBLOCK` does the same for a FIFO: the
    // open does not wait for its reader. It has no effect on a regular file. The pcap is plaintext
    // traffic, so a new file is for its owner only.
    let mut open = tokio::fs::OpenOptions::new();
    open.write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let (file, created) = match open.clone().create_new(true).open(path).await {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (open.open(path).await, false),
        created => (created, true),
    };
    let file = file.map_err(|e| format!("cannot create {path}: {e}"))?;
    // Before the start, which ends the capture that runs.
    let meta = file.metadata().await;
    if !meta
        .map_err(|e| format!("cannot stat {path}: {e}"))?
        .is_file()
    {
        return Err(format!("refusing to capture to {path}: not a regular file"));
    }
    // A capture that is replaced still writes out what it has. A second one in the same file would
    // mix with it. The lock goes with the open file. A filesystem without locks has no such check.
    // SAFETY: an open file.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    {
        return Err(format!("another capture still writes to {path}"));
    }

    let started = match start().await {
        Ok(started) => started,
        Err(e) => {
            if created {
                // Best-effort cleanup of the empty file so a failed start leaves no stub.
                let _ = tokio::fs::remove_file(path).await;
            }
            return Err(format!("failed to start capture: {e:?}"));
        }
    };
    Ok((started, file))
}

/// The capability-key prefix under which control delivers the Services a node can reach (Go
/// `tailcfg.NodeAttrPrefixServices`). The suffix after the prefix is an opaque, server-chosen
/// identifier: consumers must take the canonical name from the value's own `Name` field and must
/// NOT parse it out of the key.
const SERVICES_CAP_PREFIX: &str = "services/";

/// Go `tailcfg.ServiceDetails` as it arrives on the wire — the JSON value of one
/// `services/<opaque>` capability entry. Deserialize-only, with Go's PascalCase field names, so the
/// daemon can decode exactly what control sent before projecting it onto this crate's
/// [`ServiceReport`] wire DTO.
///
/// `Addrs` deserializes straight into [`std::net::IpAddr`] and `Ports` into
/// [`ServicePortRange`](crate::localapi::ServicePortRange), so a malformed address or port range
/// fails the whole entry — which is what Go does too (`json.Unmarshal` into `[]netip.Addr` /
/// `[]ProtoPortRange` errors, `netmap.Services()` sees the error and skips the capability).
#[derive(serde::Deserialize)]
struct GoServiceDetails {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "DisplayName", default)]
    display_name: String,
    #[serde(rename = "Addrs", default)]
    addrs: Vec<std::net::IpAddr>,
    #[serde(rename = "Ports", default)]
    ports: Vec<GoProtoPortRange>,
    #[serde(rename = "Actions", default)]
    actions: Vec<GoServiceAction>,
}

/// Go `tailcfg.ProtoPortRange` on the wire: a STRING in `[<proto>:]<ports>` form (the type
/// implements `encoding.TextMarshaler`), not an object. Parsed through
/// [`ServicePortRange`](crate::localapi::ServicePortRange)'s `FromStr`, which is the port of Go's
/// own text codec.
#[derive(serde::Deserialize)]
#[serde(try_from = "String")]
struct GoProtoPortRange(crate::localapi::ServicePortRange);

impl TryFrom<String> for GoProtoPortRange {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse().map(GoProtoPortRange)
    }
}

/// Go `tailcfg.ServiceAction` as it arrives on the wire.
#[derive(serde::Deserialize)]
struct GoServiceAction {
    #[serde(rename = "Type", default)]
    action_type: String,
    #[serde(rename = "Port", default)]
    port: u16,
    #[serde(rename = "DisplayName", default)]
    display_name: String,
    #[serde(rename = "Attributes", default)]
    attributes: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Decode the Tailscale Services this node can reach out of the **self node's** capability map —
/// the port of Go's `netmap.NetworkMap.Services()`.
///
/// Go walks the self node's `CapMap`, keeps the keys prefixed [`SERVICES_CAP_PREFIX`], unmarshals
/// each key's values as `ServiceDetails`, and keys the result by the FIRST value's own `Name`
/// (`result[svcs[0].Name] = svcs[0]`). A key whose values do not all decode, or that carries no
/// value at all, is skipped — control published something this client cannot read, and a guess
/// would be worse than an omission. This reproduces all of that, including "first value wins".
///
/// Returned sorted by service name (Go returns a map and its CLI sorts the keys before printing;
/// sorting here makes the LocalAPI reply itself deterministic). Pure — takes the capability map, not
/// a `Device`, so it is unit-testable against real capability payloads.
pub(crate) fn services_from_cap_map(
    cap_map: &std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<crate::localapi::ServiceReport> {
    let mut out: std::collections::BTreeMap<String, crate::localapi::ServiceReport> =
        std::collections::BTreeMap::new();
    for (cap, values) in cap_map {
        if !cap.starts_with(SERVICES_CAP_PREFIX) {
            continue;
        }
        // Go's `UnmarshalNodeCapViewJSON` decodes EVERY value and returns the error from the first
        // one that fails, so a single malformed value discards the whole capability key.
        let decoded: Result<Vec<GoServiceDetails>, _> = values
            .iter()
            .map(|raw| serde_json::from_str::<GoServiceDetails>(raw))
            .collect();
        let Ok(decoded) = decoded else { continue };
        // Go: `if err != nil || len(svcs) < 1 { continue }`, then takes `svcs[0]`.
        let Some(svc) = decoded.into_iter().next() else {
            continue;
        };
        out.insert(
            svc.name.clone(),
            crate::localapi::ServiceReport {
                name: svc.name,
                display_name: svc.display_name,
                addrs: svc.addrs.iter().map(|a| a.to_string()).collect(),
                ports: svc.ports.into_iter().map(|p| p.0).collect(),
                actions: svc
                    .actions
                    .into_iter()
                    .map(|a| crate::localapi::ServiceActionReport {
                        action_type: a.action_type,
                        port: a.port,
                        display_name: a.display_name,
                        attributes: a.attributes,
                    })
                    .collect(),
            },
        );
    }
    out.into_values().collect()
}

/// Report the Tailscale Services (VIPs) this node can reach (the `tnet service list` / Go
/// `tailscale service list` read-only path, backed by Go's `services` LocalAPI verb).
///
/// Go's `serveServices` reads the netmap and returns `nm.Services()`; the equivalent here is the
/// engine's [`Device::self_node`](tailscale::Device::self_node), whose `cap_map` is the same
/// control-delivered capability map Go decodes — see [`services_from_cap_map`]. Read-only: it
/// decodes what control already sent and changes nothing.
///
/// An engine error means there is no self node yet, i.e. no netmap has arrived — the situation Go
/// answers with `503 no netmap` — so it surfaces as a clear [`Response::Error`] rather than an
/// empty list, which would claim the tailnet grants this node no Services.
pub(super) async fn services(dev: &tailscale::Device) -> Response {
    match dev.self_node().await {
        Ok(node) => Response::Services {
            services: services_from_cap_map(&node.cap_map),
        },
        Err(e) => Response::Error {
            message: format!(
                "services query failed: {e:?} (no netmap yet? the Service set is control-delivered)"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::Response;

    /// Go `LocalBackend.SetDNS` refuses an empty name, then an empty value, with its own text
    /// (`ipn/ipnlocal/local.go:8143-8148`).
    #[test]
    fn set_dns_refuses_an_empty_name_or_value_like_go() {
        assert_eq!(
            super::set_dns_precheck("", "v").unwrap_err(),
            "missing 'name'"
        );
        assert_eq!(
            super::set_dns_precheck("", "").unwrap_err(),
            "missing 'name'"
        );
        assert_eq!(
            super::set_dns_precheck("_acme-challenge.a.ts.net", "").unwrap_err(),
            "missing 'value'"
        );
        assert!(super::set_dns_precheck("_acme-challenge.a.ts.net", "v").is_ok());
    }

    /// A control runner that stops answering after the state check must not hold `set-dns`
    /// forever: the daemon does not cancel a request whose caller left, so the wait is bounded.
    #[tokio::test(start_paused = true)]
    async fn set_dns_gives_up_on_a_runner_that_never_answers() {
        let started = tokio::time::Instant::now();
        // The outer bound only turns an unbounded wait into a test failure instead of a hang.
        let reply = tokio::time::timeout(
            super::SET_DNS_TIMEOUT * 2,
            super::set_dns_reply(
                super::SET_DNS_TIMEOUT,
                std::future::pending::<Result<(), String>>(),
            ),
        )
        .await
        .expect("set-dns waited past its bound");
        assert_eq!(started.elapsed(), super::SET_DNS_TIMEOUT);
        match reply {
            crate::localapi::Response::Error { message } => {
                assert!(message.contains("did not answer"), "{message}");
            }
            other => panic!("expected an error, got {other:?}"),
        }
        // An answer in time is passed through.
        match super::set_dns_reply(super::SET_DNS_TIMEOUT, async { Ok::<(), String>(()) }).await {
            crate::localapi::Response::Ok { message } => assert_eq!(message, "DNS record set"),
            other => panic!("expected ok, got {other:?}"),
        }
        match super::set_dns_reply(super::SET_DNS_TIMEOUT, async {
            Err::<(), String>("set-dns response: 403".into())
        })
        .await
        {
            crate::localapi::Response::Error { message } => {
                assert_eq!(message, "set-dns response: 403");
            }
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// `set-dns` answers a node without a control session at once, with Go's texts.
    #[test]
    fn set_dns_needs_a_node_key_and_a_session() {
        use tailscale::DeviceState as D;
        let url = url::Url::parse("https://login.example/a/b").unwrap();
        let failed = D::Failed(tailscale::RegistrationError::NetworkUnreachable);
        for (state, has_map, want) in [
            (D::Running, false, None),
            (D::Expired, false, None),
            (D::NodeRemoved, false, None),
            (D::Connecting, false, Some("no nodekey")),
            (D::NeedsLogin(url), false, Some("no nodekey")),
            (failed.clone(), false, Some("no nodekey")),
            (failed, true, None),
            (D::NeedsMachineAuth, false, Some("not connected")),
            (D::Reauthenticating, false, Some("not connected")),
        ] {
            assert_eq!(
                super::control_unavailable(&state, has_map),
                want,
                "{state:?}, has_map: {has_map}"
            );
        }
    }

    /// A node whose registration keeps failing answers at once: no network map is no reason to wait.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_without_a_network_answers_at_once() {
        let config = tailscale::Config {
            control_server_url: "http://127.0.0.1:1".parse().unwrap(),
            ..Default::default()
        };
        let dev = tailscale::Device::new(&config, None).await.unwrap();
        let mut state = dev.watch_state();
        let failed = state.wait_for(|s| matches!(s, tailscale::DeviceState::Failed(_)));
        drop(failed.await.unwrap());
        let answers = async {
            (
                super::set_dns(&dev, "_acme-challenge.me.ts.net", "x").await,
                super::cert_domains(&dev).await,
                crate::ipn::fetch_self_report(&dev, false).await,
            )
        };
        let (set_dns, domains, me) = tokio::time::timeout(super::super::STATUS_QUERY_TIMEOUT, answers)
            .await
            .expect("no answer waits for the network");
        assert!(
            matches!(&set_dns, Response::Error { message } if message == "no nodekey"),
            "{set_dns:?}"
        );
        assert!(
            matches!(&domains, Response::CertDomains { domains } if domains.is_empty()),
            "{domains:?}"
        );
        assert!(me.is_none());
        dev.shutdown(Some(std::time::Duration::from_secs(5))).await;
    }

    /// The engine refuses a send to a peer a received netmap withdrew with `NotFound`, since
    /// control may have given its old address to another node (Go answers "node not found",
    /// `feature/taildrop/localapi.go:115-117`). The message must say that, not `Internal(NotFound)`.
    #[test]
    fn a_withdrawn_taildrop_peer_says_node_not_found() {
        let withdrawn = tailscale::Error::Internal(tailscale::InternalErrorKind::NotFound);
        assert_eq!(
            super::taildrop_send_error("laptop", &withdrawn),
            "taildrop send failed: node not found: \"laptop\" is no longer in this node's netmap"
        );
        // Every other failure keeps its engine reason.
        assert_eq!(
            super::taildrop_send_error("laptop", &tailscale::Error::Timeout),
            "taildrop send failed: Timeout"
        );
    }

    /// `tnet dns status` must name an encrypted resolver by its URL: leaving it out would show a
    /// tailnet that uses only DNS over HTTPS as one with no resolvers.
    #[test]
    fn dns_status_names_plain_and_encrypted_resolvers() {
        use ts_control::ResolverTransport;
        let text = |transport| {
            super::resolver_text(&tailscale::DnsResolver {
                transport,
                use_with_exit_node: false,
            })
        };
        assert_eq!(
            text(ResolverTransport::Udp("192.0.2.53:53".parse().unwrap())),
            "192.0.2.53:53"
        );
        assert_eq!(
            text(ResolverTransport::Doh {
                url: "https://dns.example/dns-query".to_string(),
                bootstrap_resolution: vec!["192.0.2.1".parse().unwrap()],
            }),
            "https://dns.example/dns-query"
        );
        assert_eq!(
            text(ResolverTransport::Http(
                "http://100.64.0.9:80/dns".to_string()
            )),
            "http://100.64.0.9:80/dns"
        );
        assert_eq!(
            text(ResolverTransport::Dot {
                url: "tls://dns.example".to_string(),
                bootstrap_resolution: Vec::new(),
            }),
            "tls://dns.example"
        );
    }

    /// `tnet ping` names the peer-relay path of the peer that owns the pinged address, read from
    /// the same status snapshot as `tnet status`.
    #[test]
    fn ping_peer_relay_reads_the_owning_peer() {
        let node = |ip: &str, peer_relay: Option<&str>| tailscale::StatusNode {
            stable_id: tailscale::StableNodeId("nPEER".to_string()),
            display_name: "peer".to_string(),
            ipv4: ip.parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::9".parse().unwrap(),
            tailscale_ips: vec![ip.parse().unwrap()],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: peer_relay.map(str::to_string),
            relay: Some("nyc".to_string()),
            ssh_host_keys: Vec::new(),
            expired: false,
            ..crate::ipn::test_status_node()
        };
        let peers = vec![
            node("100.64.0.2", None),
            node("100.64.0.3", Some("192.0.2.9:7777:vni:42")),
        ];
        assert_eq!(
            super::ping_peer_relay(&peers, "100.64.0.3".parse().unwrap()).as_deref(),
            Some("192.0.2.9:7777:vni:42")
        );
        assert_eq!(
            super::ping_peer_relay(&peers, "100.64.0.2".parse().unwrap()),
            None
        );
        assert_eq!(
            super::ping_peer_relay(&peers, "100.64.0.4".parse().unwrap()),
            None
        );
    }

    // After the lock-across-await fix (tsd), `ip_report`/`whois`/`ping`/`file_cp`/`file_list`/
    // `file_get` are free fns taking `&tailscale::Device` and the LocalAPI server runs them OFF
    // the backend lock: it clones the engine handle via `device_handle()` under a brief lock, drops
    // the lock, and only calls the method when that handle is `Some`. The "node is not up" branch
    // therefore lives in the dispatch arm (keyed on `device_handle()` being `None`, unit-tested in
    // the `super::super` test module as `device_handle_is_none_without_device`); the bad-IP parse
    // and path-hardening decisions, which require a live `&Device` to reach inside the method
    // (integration territory — no offline `Device` constructor exists), are pinned here via their
    // underlying predicates.

    #[test]
    fn services_are_decoded_from_the_self_node_capability_map() {
        use super::services_from_cap_map;
        // Control delivers each visible Service as one `services/<opaque>` capability whose value is
        // a JSON `tailcfg.ServiceDetails`. The key suffix is server-chosen and MUST NOT be parsed:
        // the canonical name comes from the value's own `Name` field, which is why the key below
        // ("a1b2") has nothing to do with the service name.
        let cap_map = std::collections::BTreeMap::from([
            (
                "services/a1b2".to_string(),
                vec![
                    r#"{
                    "Name": "svc:db",
                    "DisplayName": "Production database",
                    "Addrs": ["100.64.0.10", "fd7a:115c:a1e0::a"],
                    "Ports": ["tcp:5432"],
                    "Actions": [{"Type":"postgresql","Port":5432,"DisplayName":"Postgres"}]
                }"#
                    .to_string(),
                ],
            ),
            (
                "services/zzzz".to_string(),
                vec![r#"{"Name":"svc:api","Ports":["tcp:443"]}"#.to_string()],
            ),
            // Not a Service capability — must be ignored, not mistaken for one.
            (
                "service-host".to_string(),
                vec![r#"{"svc:db":["100.64.0.10"]}"#.to_string()],
            ),
            ("can-funnel".to_string(), vec![]),
        ]);
        let services = services_from_cap_map(&cap_map);
        // Sorted by service name, so the reply is deterministic regardless of capability key.
        assert_eq!(
            services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["svc:api", "svc:db"]
        );
        let db = &services[1];
        assert_eq!(db.display_name, "Production database");
        assert_eq!(db.addrs, vec!["100.64.0.10", "fd7a:115c:a1e0::a"]);
        assert_eq!(db.ports.len(), 1);
        assert_eq!(db.ports[0].to_string(), "tcp:5432");
        assert_eq!(db.actions.len(), 1);
        assert_eq!(db.actions[0].action_type, "postgresql");
        assert_eq!(db.actions[0].port, 5432);
        assert_eq!(db.actions[0].display_name, "Postgres");
        // The Service with no DisplayName/Actions decodes to the empty defaults, never a fabrication.
        assert_eq!(services[0].display_name, "");
        assert!(services[0].actions.is_empty());
    }

    #[test]
    fn services_skip_capabilities_this_client_cannot_read() {
        use super::services_from_cap_map;
        // Go's `netmap.Services()` skips a capability whose values do not all unmarshal, or that
        // carries no value at all — a Service published in a form this client cannot read is
        // omitted, never guessed at. A malformed address or port range fails the whole value, so
        // each of these keys contributes nothing while the good one still comes through.
        let cap_map = std::collections::BTreeMap::from([
            (
                "services/ok".to_string(),
                vec![r#"{"Name":"svc:ok","Addrs":["100.64.0.11"]}"#.to_string()],
            ),
            ("services/empty".to_string(), vec![]),
            (
                "services/bad-json".to_string(),
                vec!["not json at all".to_string()],
            ),
            (
                "services/bad-addr".to_string(),
                vec![r#"{"Name":"svc:bad","Addrs":["not-an-ip"]}"#.to_string()],
            ),
            (
                "services/bad-port".to_string(),
                vec![r#"{"Name":"svc:bad2","Ports":["tcp:notaport"]}"#.to_string()],
            ),
            // One good value and one broken one: Go returns the first error, discarding the key.
            (
                "services/half-bad".to_string(),
                vec![r#"{"Name":"svc:half"}"#.to_string(), "{".to_string()],
            ),
        ]);
        let services = services_from_cap_map(&cap_map);
        assert_eq!(
            services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["svc:ok"]
        );
    }

    #[test]
    fn services_take_the_first_value_of_a_capability() {
        use super::services_from_cap_map;
        // Go keys the result by `svcs[0].Name` and stores `svcs[0]`: a capability carrying more than
        // one well-formed value contributes only its first.
        let cap_map = std::collections::BTreeMap::from([(
            "services/multi".to_string(),
            vec![
                r#"{"Name":"svc:first","Addrs":["100.64.0.12"]}"#.to_string(),
                r#"{"Name":"svc:second","Addrs":["100.64.0.13"]}"#.to_string(),
            ],
        )]);
        let services = services_from_cap_map(&cap_map);
        assert_eq!(
            services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["svc:first"]
        );
        // An empty capability map (no Services granted) is an empty list, not an error.
        assert!(services_from_cap_map(&std::collections::BTreeMap::new()).is_empty());
    }

    /// Go `serveTKALocalDisable` answers `tailnet-lock local disable failed: <err>`
    /// (`ipn/localapi/tailnetlock.go:254-256`), and with no lock the backend error is
    /// `tailnet-lock is not active` (`ipn/ipnlocal/tailnet-lock.go:51,816-818`). The engine's
    /// `NotFound` maps to Go's text; any other error keeps its own.
    #[test]
    fn lock_local_disable_errors_use_gos_wording() {
        let not_active =
            std::io::Error::new(std::io::ErrorKind::NotFound, "tailnet lock is not active");
        assert_eq!(
            super::lock_local_disable_error(&not_active),
            "tailnet-lock local disable failed: tailnet-lock is not active"
        );
        let other = std::io::Error::other("removing the stored chain: permission denied");
        assert_eq!(
            super::lock_local_disable_error(&other),
            "tailnet-lock local disable failed: removing the stored chain: permission denied"
        );
    }

    /// Go answers `dns-osconfig` from the OS DNS manager. Only the macOS TUN setup has one that can
    /// read a base config (`net/dns/manager_darwin.go:229-253`); the netstack (Go's noop manager,
    /// `net/dns/noop.go:11-13`) and Linux TUN (Go's `resolvedManager`, `net/dns/resolved.go:391-393`)
    /// return `ErrGetBaseConfigNotSupported` (`net/dns/osconfig.go:214`).
    #[test]
    fn dns_os_config_is_unsupported_where_gos_manager_is() {
        let never = || -> std::io::Result<Vec<u8>> { panic!("must not read resolv.conf") };
        for (tun, macos) in [(false, false), (false, true), (true, false)] {
            assert_eq!(
                super::os_base_dns_config(tun, macos, never).unwrap_err(),
                "getting OS base config is not supported",
                "tun={tun} macos={macos}"
            );
        }
        // An unreadable or malformed file is also Go's "not supported" (manager_darwin.go:232-236).
        let missing = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(
            super::os_base_dns_config(true, true, missing).unwrap_err(),
            "getting OS base config is not supported"
        );
        let malformed = || Ok(b"nameserver not-an-ip\n".to_vec());
        assert_eq!(
            super::os_base_dns_config(true, true, malformed).unwrap_err(),
            "getting OS base config is not supported"
        );
    }

    /// The macOS base config: Go parses resolv.conf (`resolvconffile.go:63-108`), drops Quad100 in
    /// both families (`manager_darwin.go:238-245`) and serves search domains without the trailing
    /// dot and no match domains (`localapi.go:1727-1743`).
    #[test]
    fn dns_os_config_reads_resolv_conf_like_gos_macos_manager() {
        let file = "# macOS Notice\r\n\
                    domain lan\n\
                    nameserver 192.168.1.1 # router\n\
                    nameserver 100.100.100.100\n\
                    nameserver fd7a:115c:a1e0::53\n\
                    nameserver\tfe80::1%en0\n\
                    search corp.example.com. lan\thome.arpa\n";
        let got = super::os_base_dns_config(true, true, || Ok(file.as_bytes().to_vec())).unwrap();
        assert_eq!(got.nameservers, ["192.168.1.1", "fe80::1%en0"]);
        assert_eq!(got.search_domains, ["corp.example.com", "lan", "home.arpa"]);
        assert!(got.match_domains.is_empty());
    }

    /// Go `resolvconffile.Parse` refuses a keyword glued to its value, and `dnsname.ToFQDN` refuses
    /// an empty label (`resolvconffile.go:71-104`, `dnsname.go:73-75`).
    #[test]
    fn resolv_conf_parse_refuses_what_go_refuses() {
        assert!(super::parse_resolv_conf("nameserver1.1.1.1\n").is_err());
        assert!(super::parse_resolv_conf("searchlan\n").is_err());
        assert!(super::parse_resolv_conf("search a..b\n").is_err());
        assert!(super::parse_resolv_conf("nameserver 1.1.1.1%eth0\n").is_err());
        assert_eq!(
            super::fqdn_without_trailing_dot(&"a".repeat(254)).unwrap_err(),
            format!("{:?} is too long to be a DNS name", "a".repeat(254))
        );
        assert_eq!(super::fqdn_without_trailing_dot(".").unwrap(), "");
        assert_eq!(super::fqdn_without_trailing_dot(".lan.").unwrap(), "lan");
    }

    #[test]
    fn decode_hex_roundtrips_and_rejects_malformed() {
        // The `lock disable` secret arrives hex-encoded; `decode_hex` must round-trip valid hex and
        // reject malformed input (so a bad secret fails fast in the daemon before any control RPC).
        assert_eq!(super::decode_hex("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(
            super::decode_hex("DEADbeef"),
            Some(vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(super::decode_hex(""), Some(vec![]));
        // Odd length → None (a hex byte is 2 chars).
        assert_eq!(super::decode_hex("abc"), None);
        // Non-hex chars → None.
        assert_eq!(super::decode_hex("zz"), None);
        assert_eq!(super::decode_hex("00gg"), None);
    }

    #[test]
    fn diagnostic_bad_ip_parse_is_rejected() {
        // `whois`/`ping` reject an unparseable IP before any engine round-trip via this exact parse;
        // the rejection now lives behind a `&Device` (integration), so pin the parse predicate it
        // relies on: the offending values fail `IpAddr::from_str` (so the method's bad-input arm
        // fires), while a well-formed tailnet IP parses (so a good input reaches the engine).
        assert!(
            "not-an-ip".parse::<std::net::IpAddr>().is_err(),
            "a non-IP whois/ping argument must fail to parse → method returns the bad-input Error"
        );
        assert!(
            "999.999.999.999".parse::<std::net::IpAddr>().is_err(),
            "an out-of-range IP must fail to parse → method returns the bad-input Error"
        );
        assert!(
            "100.64.0.1".parse::<std::net::IpAddr>().is_ok(),
            "a well-formed tailnet IP must parse → reaches the engine call"
        );
    }

    /// A capture that was replaced still writes out what it has, so a second one waits its turn.
    #[tokio::test]
    async fn two_captures_do_not_write_to_one_file() {
        let path = std::env::temp_dir().join(format!("capture-twice-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let name = path.to_str().unwrap();
        let (_, first) = super::start_capture_file(name, async || Ok::<_, ()>(()))
            .await
            .unwrap();
        let mut started = false;
        let second = super::start_capture_file(name, async || {
            started = true;
            Ok::<_, ()>(())
        })
        .await;
        assert!(second.unwrap_err().contains("still writes to"));
        assert!(!started, "the first capture goes on");
        drop(first);
        super::start_capture_file(name, async || Ok::<_, ()>(()))
            .await
            .expect("the file is free again");
        let _ = std::fs::remove_file(&path);
    }

    /// A capture that cannot start leaves a file that was there as it was, and leaves no new one.
    #[tokio::test]
    async fn a_capture_that_cannot_start_touches_only_its_own_file() {
        let base = std::env::temp_dir().join(format!("tsd-capture-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (old, new) = (base.join("old.pcap"), base.join("new.pcap"));
        std::fs::write(&old, b"an earlier capture").unwrap();

        for path in [&old, &new] {
            let started = super::start_capture_file(path.to_str().unwrap(), async || {
                assert!(
                    path.exists(),
                    "the file is opened before the capture starts"
                );
                Err::<(), _>("no engine")
            })
            .await;
            assert_eq!(
                started.unwrap_err(),
                "failed to start capture: \"no engine\""
            );
        }
        assert_eq!(std::fs::read(&old).unwrap(), b"an earlier capture");
        assert!(!new.exists(), "a failed start must leave no stub");

        // Captured traffic is for the owner of a new file. An earlier file keeps its mode.
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        for path in [&old, &new] {
            super::start_capture_file(path.to_str().unwrap(), async || Ok::<_, ()>(()))
                .await
                .unwrap();
        }
        assert_eq!((mode(&old), mode(&new)), (0o644, 0o600));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn capture_dest_hardening() {
        use super::capture_dest_ok;
        let base = std::env::temp_dir().join(format!("tailnetd-cap-dest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // A fresh (missing) path is OK — the common case (capture creates it).
        let fresh = base.join("fresh.pcap");
        assert!(capture_dest_ok(fresh.to_str().unwrap()).await.is_ok());

        // An existing regular file is OK (overwritten).
        let reg = base.join("old.pcap");
        std::fs::write(&reg, b"x").unwrap();
        assert!(capture_dest_ok(reg.to_str().unwrap()).await.is_ok());

        // A directory is refused (can't be tricked into writing into / through a non-file).
        assert!(capture_dest_ok(base.to_str().unwrap()).await.is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    // --- Taildrop path hardening (file_cp source / file_get dest) — fail-closed regular-file rule --
    //
    // Because the daemon opens the `file_cp` source and writes the `file_get` dest AS ROOT, both
    // refuse anything that is not a regular file (a symlink — never followed — device, FIFO, socket,
    // or directory). That stat-check half is now an extracted pure predicate that the production
    // methods CALL — `taildrop_source_ok` (file_cp: source must EXIST as a regular file) and
    // `taildrop_dest_resolved` (file_get: dest must be a regular file OR absent, under a resolved
    // real directory) — mirroring how `debug_capture` calls `capture_dest_ok`. These tests
    // therefore exercise the SAME code the
    // methods run (no re-implementation), over real temp paths: a regular file is accepted, a symlink
    // is rejected as the link itself (never traversed), a directory is refused, and the absent case
    // differs by predicate (source → error, dest → ok). The `O_NOFOLLOW` open that closes the
    // stat→open TOCTOU window is the load-bearing SECOND half, pinned separately below.

    #[tokio::test]
    async fn taildrop_source_ok_accepts_regular_rejects_dir_and_missing() {
        // `file_cp` source rule, via the production predicate: a regular file → Ok; a directory →
        // Err; a missing path → Err (nothing to send). This is the exact check `file_cp` now calls.
        use super::taildrop_source_ok;
        let base = std::env::temp_dir().join(format!("tailnetd-src-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let file = base.join("regular.bin");
        std::fs::write(&file, b"hello").unwrap();
        assert!(
            taildrop_source_ok(file.to_str().unwrap()).await.is_ok(),
            "a regular file must be accepted as a file_cp source"
        );

        // A directory is refused (can't be sent / can't be tricked into reading through a non-file).
        assert!(
            taildrop_source_ok(base.to_str().unwrap()).await.is_err(),
            "a directory must be refused as a file_cp source"
        );

        // A missing source is an error (unlike a dest, there is nothing to send).
        let missing = base.join("does-not-exist.bin");
        assert!(
            taildrop_source_ok(missing.to_str().unwrap()).await.is_err(),
            "a missing source must be refused (nothing to send)"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn taildrop_source_ok_rejects_symlink_without_following() {
        // A symlink at the source must be refused as the LINK itself (not followed to its target),
        // EVEN when it points at a regular file — `symlink_metadata` does not traverse the final
        // component. Pinned through the production predicate `file_cp` calls.
        use super::taildrop_source_ok;
        let base = std::env::temp_dir().join(format!("tailnetd-src-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("target.bin");
        std::fs::write(&target, b"data").unwrap();
        let link = base.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(
            taildrop_source_ok(link.to_str().unwrap()).await.is_err(),
            "a symlink source must be refused as the link itself, never followed to its target"
        );
        // The target must be untouched — the predicate only stats, never reads through the link.
        assert_eq!(std::fs::read(&target).unwrap(), b"data");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn taildrop_dest_resolved_accepts_regular_and_missing_rejects_dir() {
        // `file_get` dest rule, via the production predicate: a missing dest → Ok (the copy creates
        // it — the normal case), an existing regular file → Ok (overwritten), a directory → Err.
        // This is the exact check `file_get` now calls (same shape as `capture_dest_ok`).
        use super::taildrop_dest_resolved;
        let base = std::env::temp_dir().join(format!("tailnetd-dest-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // The normal fresh-fetch case: a non-existent dest passes (created by the copy).
        let missing = base.join("does-not-exist.bin");
        assert!(
            taildrop_dest_resolved(missing.to_str().unwrap())
                .await
                .is_ok(),
            "a non-existent dest must be allowed (file_get creates it)"
        );

        // An existing regular file is OK (overwritten).
        let reg = base.join("old.bin");
        std::fs::write(&reg, b"x").unwrap();
        assert!(
            taildrop_dest_resolved(reg.to_str().unwrap()).await.is_ok(),
            "an existing regular-file dest must be allowed (overwrite)"
        );

        // A directory is refused (can't clobber / write through a non-file).
        assert!(
            taildrop_dest_resolved(base.to_str().unwrap())
                .await
                .is_err(),
            "a directory dest must be refused"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn taildrop_dest_resolved_rejects_existing_symlink_without_following() {
        // An EXISTING symlink at the dest must be refused as the link itself (not followed/clobbered),
        // even when it points at a regular file. Pinned through the production predicate `file_get` calls.
        use super::taildrop_dest_resolved;
        let base = std::env::temp_dir().join(format!("tailnetd-dest-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("target.bin");
        std::fs::write(&target, b"data").unwrap();
        let link = base.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(
            taildrop_dest_resolved(link.to_str().unwrap())
                .await
                .is_err(),
            "an existing symlink dest must be refused as the link itself, never followed/clobbered"
        );
        // The target must be untouched — the predicate only stats, never writes through the link.
        assert_eq!(std::fs::read(&target).unwrap(), b"data");

        let _ = std::fs::remove_dir_all(&base);
    }

    // --- `file get` dest: the PARENT directory is resolved and validated (bead tsd-k97) -----------
    //
    // A `dest` is a parent directory plus a leaf, and before this the daemon only vetted the leaf:
    // a missing parent surfaced as a bare `ENOENT` out of the create, a parent that was a regular
    // file as a bare `ENOTDIR`, and the path the create opened was the raw argument rather than one
    // the daemon had resolved. `taildrop_dest_resolved` now canonicalizes the parent, refuses it by
    // name when it is missing or not a directory, and RETURNS the symlink-free path `file_get`
    // opens. A symlinked ancestor is followed on purpose (same-uid-gated; Go's `os.Stat` follows
    // too) — pinned below so the deliberate choice cannot silently flip to a refusal.

    #[tokio::test]
    async fn taildrop_dest_resolved_refuses_a_missing_or_non_directory_parent() {
        // The parent half of the dest rule, via the production predicate `file_get` calls: a dest
        // under a directory that does not exist, and one under a REGULAR FILE, are both refused
        // here — before any create — while the same leaf under the real directory is accepted.
        use super::taildrop_dest_resolved;
        let base =
            std::env::temp_dir().join(format!("tailnetd-dest-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let missing_parent = base.join("no-such-dir").join("out.bin");
        assert!(
            taildrop_dest_resolved(missing_parent.to_str().unwrap())
                .await
                .is_err(),
            "a dest whose parent directory does not exist must be refused"
        );

        // Parent is a regular file → `<file>/out.bin` can never be created; refuse it by name.
        let not_a_dir = base.join("regular.bin");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let under_file = not_a_dir.join("out.bin");
        assert!(
            taildrop_dest_resolved(under_file.to_str().unwrap())
                .await
                .is_err(),
            "a dest whose parent is a regular file must be refused"
        );

        // Control: the same leaf under the real directory is fine (created by the copy).
        let ok = base.join("out.bin");
        assert!(
            taildrop_dest_resolved(ok.to_str().unwrap()).await.is_ok(),
            "a fresh dest under a real directory must still be accepted"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn taildrop_dest_resolved_follows_a_symlinked_ancestor_and_returns_the_real_path() {
        // DELIBERATE: an ancestor symlink is RESOLVED, not refused — `file get` is SO_PEERCRED-gated
        // to root or the daemon's own uid, so the caller is redirecting its own namespace, and Go's
        // `os.Stat` gate follows symlinks as well (docs/THREAT_MODEL.md §5.7). What the predicate
        // must NOT do is hand the create a path that still contains the link: the returned path is
        // the canonical one under the REAL directory, so the `O_NOFOLLOW` open only has the leaf
        // left to defend.
        use super::taildrop_dest_resolved;
        let base = std::env::temp_dir().join(format!("tailnetd-dest-anc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let real_dir = base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = base.join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let via_link = link_dir.join("out.bin");
        let resolved = taildrop_dest_resolved(via_link.to_str().unwrap())
            .await
            .expect("a dest reached through a symlinked ancestor must be accepted, not refused");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&real_dir).unwrap().join("out.bin"),
            "the returned path must be the resolved one under the REAL directory"
        );
        assert_ne!(
            resolved, via_link,
            "the returned path must not be the un-resolved argument"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn taildrop_dest_resolved_refuses_a_path_that_names_no_file() {
        // `/`, `.` and `..` name a directory position, not a file to write. They have no final
        // component to stat and nothing sensible to create, so they are refused by name rather than
        // canonicalized into a directory the create would then fail on.
        use super::taildrop_dest_resolved;
        for bad in ["/", ".", "..", "/tmp/.."] {
            assert!(
                taildrop_dest_resolved(bad).await.is_err(),
                "{bad:?} names no file to write and must be refused"
            );
        }
    }

    // --- `file get <dir>`: the drain target is resolved the way Go's `os.Stat` resolves it --------

    #[cfg(unix)]
    #[tokio::test]
    async fn taildrop_dir_resolved_follows_a_symlinked_target_dir_like_go() {
        // Go's gate is `os.Stat(dir)` + `IsDir` (cmd/tailscale/cli/file.go, v1.100.0), and `os.Stat`
        // FOLLOWS symlinks — so `tailscale file get <symlinked-dir>` works upstream. The previous
        // `symlink_metadata` gate here refused it; the resolver accepts it and hands back the real
        // directory the per-file creates run under.
        use super::taildrop_dir_resolved;
        let base = std::env::temp_dir().join(format!("tailnetd-dir-res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let real_dir = base.join("inbox");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = base.join("inbox-link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let resolved = taildrop_dir_resolved(link_dir.to_str().unwrap())
            .await
            .expect(
                "a symlinked target directory must be accepted, as Go's os.Stat gate accepts it",
            );
        assert_eq!(
            resolved,
            std::fs::canonicalize(&real_dir).unwrap(),
            "the drain must run under the resolved real directory"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn taildrop_dir_resolved_refuses_a_file_or_missing_target_with_gos_wording() {
        // Both of Go's failing branches collapse to one message — `fmt.Errorf("%q is not a
        // directory", dir)` — because Go's `if fi, err := os.Stat(dir); err != nil || !fi.IsDir()`
        // collapses them too. Pin the wording, not just the refusal.
        use super::taildrop_dir_resolved;
        let base = std::env::temp_dir().join(format!("tailnetd-dir-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let file = base.join("not-a-dir.bin");
        std::fs::write(&file, b"x").unwrap();
        let err = taildrop_dir_resolved(file.to_str().unwrap())
            .await
            .expect_err("a regular-file target must be refused");
        assert!(
            err.contains("is not a directory"),
            "must keep Go's wording, got {err:?}"
        );

        let missing = base.join("no-such-dir");
        let err = taildrop_dir_resolved(missing.to_str().unwrap())
            .await
            .expect_err("a missing target must be refused");
        assert!(
            err.contains("is not a directory"),
            "must keep Go's wording for the missing case too, got {err:?}"
        );

        // Control: the real directory resolves.
        assert!(
            taildrop_dir_resolved(base.to_str().unwrap()).await.is_ok(),
            "an existing directory must be accepted"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn o_nofollow_open_refuses_a_symlink() {
        // The SECOND line of defense (the stat→open TOCTOU closure): even if a symlink is swapped in
        // at the path AFTER the `symlink_metadata` check passes, the actual open uses `O_NOFOLLOW`, so
        // it fails with `ELOOP` rather than following the link. `file_cp` (read) and `file_get`
        // (write+create) both now open this way (matching `debug_capture`). Pin the exact mechanism:
        // an `O_NOFOLLOW` open of a symlink fails, for BOTH the read and the write+create open shapes.
        use std::os::unix::fs::OpenOptionsExt;
        let base = std::env::temp_dir().join(format!("tailnetd-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("target.bin");
        std::fs::write(&target, b"data").unwrap();
        let link = base.join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Read open (the `file_cp` source shape): O_NOFOLLOW → refused.
        let read_res = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&link);
        assert!(
            read_res.is_err(),
            "O_NOFOLLOW read-open of a symlink must fail (ELOOP), never follow it"
        );
        assert_eq!(
            read_res.err().unwrap().raw_os_error(),
            Some(libc::ELOOP),
            "the refusal must be ELOOP (the O_NOFOLLOW signal), not some other error"
        );

        // Write+create+truncate open (the `file_get` dest / `debug_capture` shape): also refused.
        let write_res = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&link);
        assert!(
            write_res.is_err(),
            "O_NOFOLLOW write-open of a symlink must fail (ELOOP), never write through it"
        );
        assert_eq!(
            write_res.err().unwrap().raw_os_error(),
            Some(libc::ELOOP),
            "the refusal must be ELOOP"
        );
        // The target's contents were never read or clobbered through the link.
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"data",
            "the symlink target must be untouched by the refused opens"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn timestamps_emit_strict_rfc3339_not_display_form() {
        // `whois`/`status` render peer `last_seen` / `node_key_expiry` via `DateTime::to_rfc3339`
        // (Go-`ipnstate`-compatible), NOT chrono's `Display` (`2026-06-11 05:19:14 UTC`, which a
        // JSON consumer mis-parses). Pin the exact shape for a known instant so a refactor back to
        // `.to_string()` is caught. This is the format the three emission sites use (diag::whois ×2,
        // ipn::status peer projection).
        use chrono::{TimeZone, Utc};
        let t = Utc.with_ymd_and_hms(2026, 6, 11, 5, 19, 14).unwrap();
        let rfc = t.to_rfc3339();
        assert_eq!(rfc, "2026-06-11T05:19:14+00:00", "must be strict RFC3339");
        // Guard against the Display form ever sneaking back in.
        assert!(rfc.contains('T') && !rfc.contains(" UTC"));
        assert_ne!(
            rfc,
            t.to_string(),
            "to_rfc3339 must differ from the Display form"
        );
    }

    /// `base32_nopad` must match Go's `base32.StdEncoding.WithPadding(base32.NoPadding)` — the
    /// encoding `tka.AUMHash` marshals with — including the partial-final-group case, since a 32-byte
    /// AUM hash is 51.2 symbols and so always ends on a partial group.
    #[test]
    fn base32_nopad_matches_go_std_encoding_no_padding() {
        use super::base32_nopad;
        // RFC 4648 §10 test vectors, with the padding dropped (Go's NoPadding).
        assert_eq!(base32_nopad(b""), "");
        assert_eq!(base32_nopad(b"f"), "MY");
        assert_eq!(base32_nopad(b"fo"), "MZXQ");
        assert_eq!(base32_nopad(b"foo"), "MZXW6");
        assert_eq!(base32_nopad(b"foob"), "MZXW6YQ");
        assert_eq!(base32_nopad(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_nopad(b"foobar"), "MZXW6YTBOI");
        // A 32-byte hash → 52 symbols (256 bits = 51 whole 5-bit groups + a 1-bit remainder that is
        // left-aligned into a final symbol), no '=' anywhere.
        let hash = [0xffu8; 32];
        let text = base32_nopad(&hash);
        assert_eq!(text.len(), 52, "{text}");
        assert!(!text.contains('='), "{text}");
        // All-ones: 51 full 'seven' symbols then the 1 remaining bit left-aligned → 'Q' (0b10000).
        assert_eq!(text, format!("{}Q", "7".repeat(51)));
    }

    #[test]
    fn encode_hex_round_trips_through_decode_hex() {
        use super::{decode_hex, encode_hex};
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(encode_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        let bytes = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x7f];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn cp_send_name_ok_accepts_bare_names_rejects_pathlike() {
        use super::cp_send_name_ok;
        // Bare file names (override or derived basename) are fine.
        assert!(cp_send_name_ok("report.pdf"));
        assert!(cp_send_name_ok(".bashrc"));
        assert!(cp_send_name_ok("a b (1).txt"));
        // Path-shaped / traversal / NUL names are refused (a name is not a path).
        assert!(!cp_send_name_ok(""));
        assert!(!cp_send_name_ok("."));
        assert!(!cp_send_name_ok(".."));
        assert!(!cp_send_name_ok("a/b.txt"));
        assert!(!cp_send_name_ok("../escape"));
        assert!(!cp_send_name_ok("a\\b"));
        assert!(!cp_send_name_ok("a\0b"));
    }

    #[test]
    fn numbered_file_name_matches_go_path_ext() {
        use super::numbered_file_name;
        // Splits on the FINAL extension: stem + " (i)" + ext (Go numberedFileName + path.Ext).
        assert_eq!(numbered_file_name("report.pdf", 1), "report (1).pdf");
        assert_eq!(numbered_file_name("a.b.txt", 3), "a.b (3).txt");
        assert_eq!(
            numbered_file_name("archive.tar.gz", 1),
            "archive.tar (1).gz"
        );
        // No '.' at all → just append " (i)".
        assert_eq!(numbered_file_name("README", 2), "README (2)");
        // A leading-dot dotfile: Go's path.Ext(".bashrc") == ".bashrc" (the WHOLE name, NOT "" —
        // Go has no leading-dot special case, unlike Python splitext). So the stem is empty and the
        // result is " (1).bashrc" (a leading space). Verified against `go run` upstream.
        assert_eq!(numbered_file_name(".bashrc", 1), " (1).bashrc");
    }

    #[test]
    fn open_target_skip_refuses_existing_leaves_it_intact() {
        use super::{ConflictPolicy, open_target_under_policy};
        let base = std::env::temp_dir().join(format!("tailnetd-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.as_path();

        // Pre-existing file with known contents.
        let existing = base.join("f.bin");
        std::fs::write(&existing, b"OLD").unwrap();

        // skip → AlreadyExists, and the existing file is untouched.
        let err = open_target_under_policy(dir, "f.bin", ConflictPolicy::Skip).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&existing).unwrap(),
            b"OLD",
            "skip must not clobber"
        );

        // A NON-conflicting name under skip succeeds.
        let (_f, path) = open_target_under_policy(dir, "new.bin", ConflictPolicy::Skip).unwrap();
        assert_eq!(path, base.join("new.bin").to_string_lossy());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn open_target_overwrite_replaces_and_is_symlink_safe() {
        use super::{ConflictPolicy, open_target_under_policy};
        use std::io::Write;
        let base = std::env::temp_dir().join(format!("tailnetd-ow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.as_path();

        // (a) Plain overwrite of an existing regular file: we get a fresh, empty, writable handle.
        let existing = base.join("f.bin");
        std::fs::write(&existing, b"OLD").unwrap();
        let (mut f, path) =
            open_target_under_policy(dir, "f.bin", ConflictPolicy::Overwrite).unwrap();
        f.write_all(b"NEW").unwrap();
        drop(f);
        assert_eq!(path, existing.to_string_lossy());
        assert_eq!(
            std::fs::read(&existing).unwrap(),
            b"NEW",
            "overwrite must replace contents"
        );

        // (b) Symlink-safety: a symlink planted at the target name must NOT be written through —
        // overwrite removes the link first then exclusive-creates, so the link's target is untouched.
        let outside = base.join("outside-secret");
        std::fs::write(&outside, b"SECRET").unwrap();
        let link = base.join("link.bin");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let (mut f, _p) =
            open_target_under_policy(dir, "link.bin", ConflictPolicy::Overwrite).unwrap();
        f.write_all(b"FROM_TAILDROP").unwrap();
        drop(f);
        assert_eq!(
            std::fs::read(&outside).unwrap(),
            b"SECRET",
            "overwrite must not write through a planted symlink to its target"
        );
        // `link.bin` is now a fresh regular file (the link was removed + recreated), not a symlink.
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_file(),
            "the target name must now be a regular file, not the symlink"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn open_target_rename_creates_numbered_variants() {
        use super::{ConflictPolicy, open_target_under_policy};
        let base = std::env::temp_dir().join(format!("tailnetd-rn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.as_path();

        // First rename call with no conflict → the plain name.
        let (_f0, p0) = open_target_under_policy(dir, "doc.txt", ConflictPolicy::Rename).unwrap();
        assert_eq!(p0, base.join("doc.txt").to_string_lossy());
        // Second → "doc (1).txt"; third → "doc (2).txt".
        let (_f1, p1) = open_target_under_policy(dir, "doc.txt", ConflictPolicy::Rename).unwrap();
        assert_eq!(p1, base.join("doc (1).txt").to_string_lossy());
        let (_f2, p2) = open_target_under_policy(dir, "doc.txt", ConflictPolicy::Rename).unwrap();
        assert_eq!(p2, base.join("doc (2).txt").to_string_lossy());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Build the engine's suggestion shape the way `Device::suggest_exit_node` returns it.
    fn suggestion(id: &str, name: &str) -> tailscale::ExitNodeSuggestion {
        tailscale::ExitNodeSuggestion {
            id: tailscale::StableNodeId(id.to_string()),
            name: name.to_string(),
        }
    }

    /// An allow-list as `syspolicy::allowed_suggested_exit_nodes` resolves one.
    fn allow(ids: &[&str]) -> std::collections::BTreeSet<String> {
        ids.iter().map(|id| id.to_string()).collect()
    }

    #[test]
    fn allowed_exit_node_ids_preserves_none_empty_and_exact_case() {
        use super::allowed_exit_node_ids;
        // Go `fillAllowedSuggestions` (`ipn/ipnlocal/local.go:9286-9299`):
        // - unset policy (`None`) -> `None` (nil set: allow all)
        // - configured empty policy (`Some(empty)`) -> `Some(empty)` (non-nil empty set: allow none)
        // - configured list -> exact `StableNodeId` membership preserving case
        assert_eq!(allowed_exit_node_ids(None), None);

        let empty = allow(&[]);
        let converted_empty = allowed_exit_node_ids(Some(&empty))
            .expect("configured empty policy must stay Some(empty), not None");
        assert!(converted_empty.is_empty());

        let populated = allow(&["nodeAAA", "nodeBBB"]);
        let converted = allowed_exit_node_ids(Some(&populated)).expect("populated set");
        assert_eq!(converted.len(), 2);
        assert!(converted.contains(&tailscale::StableNodeId("nodeAAA".to_string())));
        assert!(converted.contains(&tailscale::StableNodeId("nodeBBB".to_string())));
        assert!(
            !converted.contains(&tailscale::StableNodeId("NODEAAA".to_string())),
            "StableNodeId matching is exact and case-sensitive"
        );
    }

    #[test]
    fn suggestion_response_maps_some_and_none_without_error() {
        use super::suggestion_response;
        use crate::localapi::Response;

        match suggestion_response(Some(suggestion("nodeAAA", "exit-1.example.ts.net"))) {
            Response::ExitNodeSuggestion {
                suggestion: Some(view),
            } => {
                assert_eq!(view.id, "nodeAAA");
                assert_eq!(view.name, "exit-1.example.ts.net");
            }
            other => panic!("expected ExitNodeSuggestion(Some), got {other:?}"),
        }

        match suggestion_response(None) {
            Response::ExitNodeSuggestion { suggestion: None } => {}
            other => panic!("expected ExitNodeSuggestion(None), got {other:?}"),
        }
    }

    #[test]
    fn whois_report_omits_unspecified_ipv4_for_ipv6_only_node() {
        // Go `cmd/tailscale/cli/whois.go:81` prints `who.Node.Addresses` and never fabricates
        // `0.0.0.0` when a node has only an IPv6 tailnet address.
        let ipv6_only = tailscale::StatusNode {
            stable_id: tailscale::StableNodeId("nV6ONLY".to_string()),
            display_name: "v6only.example.ts.net".to_string(),
            ipv4: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            ipv6: "fd7a:115c:a1e0::1".parse().unwrap(),
            tailscale_ips: vec!["fd7a:115c:a1e0::1".parse().unwrap()],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: None,
            relay: None,
            ssh_host_keys: Vec::new(),
            expired: false,
            ..crate::ipn::test_status_node()
        };
        let report = super::whois_report_from_status_node(
            ipv6_only,
            Some("alice@example.com".to_string()),
            Vec::new(),
            std::collections::BTreeMap::new(),
            Vec::new(),
            None,
        );
        assert!(report.found);
        assert_eq!(report.node_ipv4, None, "must not emit 0.0.0.0");
        assert_eq!(report.user.as_deref(), Some("alice@example.com"));

        let v4_node = tailscale::StatusNode {
            stable_id: tailscale::StableNodeId("nV4".to_string()),
            display_name: "v4.example.ts.net".to_string(),
            ipv4: "100.64.0.7".parse().unwrap(),
            ipv6: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            tailscale_ips: vec!["100.64.0.7".parse().unwrap()],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: None,
            relay: None,
            ssh_host_keys: Vec::new(),
            expired: false,
            ..crate::ipn::test_status_node()
        };
        let v4_report = super::whois_report_from_status_node(
            v4_node,
            None,
            Vec::new(),
            std::collections::BTreeMap::new(),
            Vec::new(),
            None,
        );
        assert_eq!(v4_report.node_ipv4.as_deref(), Some("100.64.0.7"));
    }

    #[test]
    fn check_path_caller_allows_only_root_and_daemon_owner() {
        use super::check_path_caller;
        // Root daemon (euid 0): only root peer (uid 0) may hand it host paths.
        assert_eq!(check_path_caller(Some(0), 0, "file cp"), Ok(()));
        let err = check_path_caller(Some(1000), 0, "file cp").unwrap_err();
        assert!(err.contains("refused"), "got: {err}");
        // Not an "access denied": the CLI would answer that with the `--operator` hint.
        assert!(!err.contains("access denied"), "got: {err}");
        assert!(err.contains("file cp"), "got: {err}");

        // Non-root daemon (euid 1000): root (0) and same-uid owner (1000) pass; another user fails.
        assert_eq!(check_path_caller(Some(0), 1000, "file get"), Ok(()));
        assert_eq!(check_path_caller(Some(1000), 1000, "file get"), Ok(()));
        let err = check_path_caller(Some(1001), 1000, "file get").unwrap_err();
        assert!(err.contains("refused"), "got: {err}");

        // Missing peer credentials fail closed.
        let err = check_path_caller(None, 0, "debug capture").unwrap_err();
        assert!(err.contains("refused"), "got: {err}");
        let err = check_path_caller(None, 1000, "debug capture").unwrap_err();
        assert!(err.contains("refused"), "got: {err}");
    }

    #[test]
    fn check_host_setting_caller_allows_only_root_and_daemon_owner() {
        use super::check_host_setting_caller;
        assert_eq!(check_host_setting_caller(Some(0), 0, "up --tun"), Ok(()));
        assert_eq!(
            check_host_setting_caller(Some(1000), 1000, "up --tun"),
            Ok(())
        );
        assert!(check_host_setting_caller(Some(1001), 1000, "up --tun").is_err());
        assert!(check_host_setting_caller(Some(1000), 0, "up --tun").is_err());
        assert!(check_host_setting_caller(None, 0, "up --tun").is_err());
    }

    #[tokio::test]
    async fn compute_suggestion_recomputes_when_policy_reloads_mid_call() {
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::compute_suggestion_with;
        use crate::localapi::Response;

        let generation = AtomicU64::new(1);
        let calls = AtomicU64::new(0);

        let computed = compute_suggestion_with(
            || generation.load(Ordering::Acquire),
            || {
                if generation.load(Ordering::Acquire) == 1 {
                    Some(allow(&["nodeA", "nodeB"]))
                } else {
                    Some(allow(&["nodeB"]))
                }
            },
            |allowed| {
                let n = calls.fetch_add(1, Ordering::AcqRel);
                let gen_ref = &generation;
                async move {
                    if n == 0 {
                        // Simulate policy reloading mid-engine-call to revoke nodeA.
                        gen_ref.store(2, Ordering::Release);
                        Ok(Some(suggestion("nodeA", "exit-a.example.ts.net")))
                    } else {
                        let allowed = allowed.expect("recompute must pass updated allow-list");
                        assert!(allowed.contains(&tailscale::StableNodeId("nodeB".to_string())));
                        assert!(!allowed.contains(&tailscale::StableNodeId("nodeA".to_string())));
                        Ok(Some(suggestion("nodeB", "exit-b.example.ts.net")))
                    }
                }
            },
        )
        .await;

        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(computed.policy_generation, 2);
        match computed.response {
            Response::ExitNodeSuggestion {
                suggestion: Some(view),
            } => {
                assert_eq!(view.id, "nodeB");
                assert_eq!(view.name, "exit-b.example.ts.net");
            }
            other => panic!("expected recomputed nodeB suggestion, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn compute_suggestion_returns_empty_when_policy_reloads_to_empty_allow_list() {
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::compute_suggestion_with;
        use crate::localapi::Response;

        let generation = AtomicU64::new(1);
        let calls = AtomicU64::new(0);

        let computed = compute_suggestion_with(
            || generation.load(Ordering::Acquire),
            || {
                if generation.load(Ordering::Acquire) == 1 {
                    None
                } else {
                    Some(allow(&[]))
                }
            },
            |allowed| {
                let n = calls.fetch_add(1, Ordering::AcqRel);
                let gen_ref = &generation;
                async move {
                    if n == 0 {
                        gen_ref.store(2, Ordering::Release);
                        Ok(Some(suggestion("nodeA", "exit-a.example.ts.net")))
                    } else {
                        let allowed = allowed.expect("empty allow-list must stay Some(empty)");
                        assert!(allowed.is_empty());
                        Ok(None)
                    }
                }
            },
        )
        .await;

        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(computed.policy_generation, 2);
        assert!(matches!(
            computed.response,
            Response::ExitNodeSuggestion { suggestion: None }
        ));
    }

    #[test]
    fn probe_timeouts_follow_the_request_up_to_gos_limits() {
        let ms = std::time::Duration::from_millis;
        assert_eq!(super::probe_timeouts(None), (ms(5000), ms(5000)));
        assert_eq!(super::probe_timeouts(Some(300)), (ms(300), ms(300)));
        assert_eq!(super::probe_timeouts(Some(8000)), (ms(5000), ms(8000)));
        assert_eq!(
            super::probe_timeouts(Some(u64::MAX)),
            (ms(5000), ms(10_000))
        );
    }

    /// Race two legs the way `ping` does. Dropping the set with the losing leg still in it
    /// aborts that leg, so a test that looks at the loser passes its own set.
    async fn first_pong<E: std::fmt::Debug + Send + 'static>(
        disco: impl std::future::Future<Output = Result<Option<Response>, E>> + Send + 'static,
        icmp: impl std::future::Future<Output = Response> + Send + 'static,
    ) -> Response {
        race(&mut tokio::task::JoinSet::new(), disco, icmp).await
    }

    async fn race<E: std::fmt::Debug + Send + 'static>(
        legs: &mut tokio::task::JoinSet<()>,
        disco: impl std::future::Future<Output = Result<Option<Response>, E>> + Send + 'static,
        icmp: impl std::future::Future<Output = Response> + Send + 'static,
    ) -> Response {
        let disco = super::spawn_leg(legs, disco);
        let icmp = super::spawn_leg(legs, icmp);
        super::first_pong(disco, icmp).await
    }

    fn pong(probe: &str, rtt_ms: f64) -> Response {
        Response::Ping {
            rtt_ms,
            ip: "100.64.0.2".into(),
            endpoint: (probe == "disco").then(|| "192.0.2.1:41641".to_string()),
            peer_relay: None,
            probe: Some(probe.to_string()),
        }
    }

    fn probe_of(r: &Response) -> Option<&str> {
        match r {
            Response::Ping { probe, .. } => probe.as_deref(),
            _ => None,
        }
    }

    /// A direct disco pong wins over an ICMP echo still in flight (Go keeps the first result).
    #[tokio::test]
    async fn first_pong_takes_a_disco_answer_before_a_pending_icmp() {
        let r = first_pong::<String>(
            async { Ok(Some(pong("disco", 1.0))) },
            std::future::pending(),
        )
        .await;
        assert_eq!(probe_of(&r), Some("disco"));
    }

    /// A relay-only peer: the ICMP pong answers while the disco leg has not, and the attempt returns
    /// at once instead of first waiting out the disco timeout.
    #[tokio::test]
    async fn first_pong_returns_an_icmp_answer_without_waiting_for_disco() {
        let r = first_pong::<String>(std::future::pending(), async { pong("ICMP", 30.0) }).await;
        assert_eq!(probe_of(&r), Some("ICMP"));
    }

    /// No direct answer (`Ok(None)`) and a slower ICMP pong: the ICMP pong is the result.
    #[tokio::test]
    async fn first_pong_falls_through_a_disco_miss_to_icmp() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let r = first_pong::<String>(
            async move {
                let _ = tx.send(());
                Ok(None)
            },
            async move {
                let _ = rx.await;
                pong("ICMP", 30.0)
            },
        )
        .await;
        assert_eq!(probe_of(&r), Some("ICMP"));
    }

    /// An ICMP failure does not end the attempt while disco can still answer.
    #[tokio::test]
    async fn first_pong_waits_for_disco_after_an_icmp_failure() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let r = first_pong::<String>(
            async move {
                let _ = rx.await;
                Ok(Some(pong("disco", 2.0)))
            },
            async move {
                let _ = tx.send(());
                Response::Error {
                    message: "Timeout".into(),
                }
            },
        )
        .await;
        assert_eq!(probe_of(&r), Some("disco"));
    }

    /// Both legs fail: the disco error is reported, not swallowed by the ICMP one.
    #[tokio::test]
    async fn first_pong_names_both_failures() {
        let r = first_pong(async { Err::<Option<Response>, _>("ReplyErr") }, async {
            Response::Error {
                message: "Timeout".into(),
            }
        })
        .await;
        match r {
            Response::Error { message } => assert_eq!(
                message,
                "disco ping failed: \"ReplyErr\"; ICMP ping failed: Timeout"
            ),
            other => panic!("expected an error, got {other:?}"),
        }
        // A plain disco miss is not a failure: only the ICMP error is reported.
        let r = first_pong::<String>(async { Ok(None) }, async {
            Response::Error {
                message: "Timeout".into(),
            }
        })
        .await;
        assert!(matches!(r, Response::Error { message } if message == "Timeout"));
    }

    /// When disco wins while the ICMP leg is still mid-`raw_open`, the ICMP task must not be
    /// dropped mid-flight: it continues running in the background so its raw socket is closed.
    #[tokio::test]
    async fn first_pong_lets_pending_icmp_finish_cleanup_after_disco_wins() {
        let mut legs = tokio::task::JoinSet::new();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let (cleanup_tx, cleanup_rx) = tokio::sync::oneshot::channel::<()>();
        let r = race::<String>(
            &mut legs,
            async { Ok(Some(pong("disco", 1.0))) },
            async move {
                let _ = gate_rx.await;
                let _ = cleanup_tx.send(());
                Response::Error {
                    message: "Timeout".into(),
                }
            },
        )
        .await;
        assert_eq!(probe_of(&r), Some("disco"));
        // Unblock the losing ICMP leg and verify it reaches its cleanup path instead of being
        // cancelled when `first_pong` returned.
        let _ = gate_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(1), cleanup_rx)
            .await
            .expect("losing ICMP task must reach cleanup")
            .expect("cleanup channel must not be dropped");
    }

    /// When ICMP wins while the disco leg is still awaiting a pong/timeout, the disco task must
    /// keep running to its timeout so the engine's timeout cleanup removes its disco waiter.
    #[tokio::test]
    async fn first_pong_lets_pending_disco_finish_cleanup_after_icmp_wins() {
        let mut legs = tokio::task::JoinSet::new();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let (cleanup_tx, cleanup_rx) = tokio::sync::oneshot::channel::<()>();
        let r = race::<String>(
            &mut legs,
            async move {
                let _ = gate_rx.await;
                let _ = cleanup_tx.send(());
                Ok(None)
            },
            async { pong("ICMP", 25.0) },
        )
        .await;
        assert_eq!(probe_of(&r), Some("ICMP"));
        let _ = gate_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(1), cleanup_rx)
            .await
            .expect("losing disco task must reach cleanup")
            .expect("cleanup channel must not be dropped");
    }

    #[test]
    fn validate_ping_params_matches_go_serve_ping() {
        use crate::ipn::diag::{PingKind, validate_ping_params};
        // Missing/invalid IP (Go ipn/localapi/localapi.go:1283-1291).
        assert_eq!(
            validate_ping_params("", Some("disco"), 0).unwrap_err(),
            "missing 'ip' parameter"
        );
        assert_eq!(
            validate_ping_params("not-an-ip", Some("disco"), 0).unwrap_err(),
            "invalid IP"
        );

        // Missing/unknown type (Go ipn/localapi/localapi.go:1292-1296).
        assert_eq!(
            validate_ping_params("100.64.0.1", Some(""), 0).unwrap_err(),
            "missing 'type' parameter"
        );
        assert!(
            validate_ping_params("100.64.0.1", Some("bogus"), 0)
                .unwrap_err()
                .contains("unknown ping type")
        );

        // Default (omitted) type is disco; explicit disco and icmp succeed.
        assert_eq!(
            validate_ping_params("100.64.0.1", None, 0).unwrap().1,
            PingKind::Disco
        );
        assert_eq!(
            validate_ping_params("100.64.0.1", Some("disco"), 0)
                .unwrap()
                .1,
            PingKind::Disco
        );
        assert_eq!(
            validate_ping_params("100.64.0.1", Some("ICMP"), 0)
                .unwrap()
                .1,
            PingKind::Icmp
        );

        // Size validation (Go ipn/localapi/localapi.go:1305-1312).
        assert_eq!(
            validate_ping_params("100.64.0.1", Some("ICMP"), 64).unwrap_err(),
            "'size' parameter is only supported with disco pings"
        );
        assert_eq!(
            validate_ping_params(
                "100.64.0.1",
                Some("disco"),
                crate::localapi::MAX_DISCO_PING_SIZE + 1
            )
            .unwrap_err(),
            format!(
                "maximum value for 'size' is {}",
                crate::localapi::MAX_DISCO_PING_SIZE
            )
        );
        assert!(
            validate_ping_params("100.64.0.1", Some("disco"), 64)
                .unwrap_err()
                .contains("not yet supported by the engine")
        );

        // Engine-gated probe types are refused explicitly.
        for ty in ["TSMP", "peerapi"] {
            assert!(
                validate_ping_params("100.64.0.1", Some(ty), 0)
                    .unwrap_err()
                    .contains("not yet supported by the engine"),
                "expected engine-gated error for {ty}"
            );
        }
    }
}

/// Go-parity tests for the `file cp` send path: the target rules, the refusal texts and the
/// progress count.
#[cfg(test)]
mod file_cp_tests {
    use super::OutgoingFiles;
    use super::{
        CountingReader, TaildropTarget, TaildropTargetFacts, caps_of_same_node, checked_stable_id,
        cp_target_refusal, grants_file_sharing_target, hostinfo_os, stable_id_peer_ip,
        taildrop_target_status, unknown_target,
    };

    /// A peer Go would send to: same owner, online, with a peerAPI, on a node with the capability.
    fn available() -> TaildropTargetFacts {
        TaildropTargetFacts {
            can_share_files: true,
            online: Some(true),
            os: Some("linux".into()),
            same_user: true,
            file_sharing_target: false,
            has_peerapi: true,
        }
    }

    #[test]
    fn target_status_follows_go_order() {
        // `feature/taildrop/ext.go:401-422`, one rung at a time.
        assert_eq!(
            taildrop_target_status(&available()),
            TaildropTarget::Available
        );
        let f = TaildropTargetFacts {
            can_share_files: false,
            online: Some(false),
            has_peerapi: false,
            ..available()
        };
        assert_eq!(
            taildrop_target_status(&f),
            TaildropTarget::MissingCap,
            "the capability is checked first"
        );
        // Offline comes before the owner and peerAPI checks in this status, as in Go; the daemon's
        // own filter still applies them (`an_offline_peer_still_needs_owner_os_and_peerapi`).
        for online in [Some(false), None] {
            let f = TaildropTargetFacts {
                online,
                same_user: false,
                has_peerapi: false,
                ..available()
            };
            assert_eq!(taildrop_target_status(&f), TaildropTarget::Offline);
        }
        let f = TaildropTargetFacts {
            os: Some("tvOS".into()),
            same_user: false,
            ..available()
        };
        assert_eq!(taildrop_target_status(&f), TaildropTarget::UnsupportedOs);
        let f = TaildropTargetFacts {
            same_user: false,
            has_peerapi: false,
            ..available()
        };
        assert_eq!(
            taildrop_target_status(&f),
            TaildropTarget::OwnedByOtherUser,
            "the owner is checked before the peerAPI"
        );
        // Another owner's node is fine when ACLs make it a file-sharing target.
        let f = TaildropTargetFacts {
            same_user: false,
            file_sharing_target: true,
            ..available()
        };
        assert_eq!(taildrop_target_status(&f), TaildropTarget::Available);
        let f = TaildropTargetFacts {
            has_peerapi: false,
            ..available()
        };
        assert_eq!(taildrop_target_status(&f), TaildropTarget::NoPeerApi);
    }

    /// Go's CLI lets an offline peer through, but the daemon's `file-put` still applies its
    /// `FileTargets` filter (`feature/taildrop/localapi.go:84-117`, `ext.go:360-382`): owner or
    /// grant, OS and peerAPI. Only a peer that passes it is sent to.
    /// Go `peerAPIBase` (`ipn/ipnlocal/peerapi.go:1128-1153`): the peerAPI counts on each address
    /// family that both nodes have.
    #[test]
    fn a_peerapi_counts_on_every_family_both_nodes_have() {
        let node = |v4_port, v6_port| tailscale::NodeInfo {
            id: 1,
            stable_id: tailscale::StableNodeId("n1".into()),
            hostname: "laptop".into(),
            user_id: 1,
            tailnet: None,
            tags: vec![],
            addresses: vec![],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.2/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::2/128".parse().unwrap(),
            },
            node_key: [0; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: Some(true),
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            unsigned_peer_api_only: false,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            ssh_host_keys: vec![],
            derp_region: None,
            cap: ts_capabilityversion::CapabilityVersion::CURRENT,
            cap_map: Default::default(),
            peerapi_port: v4_port,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peer_relay: false,
            service_vips: Default::default(),
            stable_tailnet_id: None,
            extra: ts_control::NodeExtra {
                peerapi6_port: v6_port,
                ..Default::default()
            },
        };
        let (none4, own4) = ("0.0.0.0".parse().unwrap(), "100.64.0.1".parse().unwrap());
        let own6 = Some("fd7a:115c:a1e0::1".parse().unwrap());
        for (own, v4_port, v6_port, reaches) in [
            ((own4, None), Some(4242), None, true),
            ((own4, own6), None, Some(4242), true),
            ((none4, own6), None, Some(4242), true),
            ((own4, None), None, Some(4242), false),
            ((none4, own6), Some(4242), None, false),
            ((own4, own6), None, None, false),
        ] {
            let peer = node(v4_port, v6_port);
            let facts = TaildropTargetFacts::of(&peer, own, &peer, &Default::default());
            assert_eq!(
                facts.has_peerapi, reaches,
                "{own:?} {v4_port:?} {v6_port:?}"
            );
        }
    }

    #[test]
    fn an_offline_peer_still_needs_owner_os_and_peerapi() {
        for online in [Some(false), None] {
            let offline = TaildropTargetFacts {
                online,
                ..available()
            };
            assert_eq!(
                cp_target_refusal("laptop", &offline),
                None,
                "an eligible offline peer is tried, as in Go"
            );
            for (why, f) in [
                (
                    "another owner without the grant",
                    TaildropTargetFacts {
                        same_user: false,
                        ..offline.clone()
                    },
                ),
                (
                    "tvOS",
                    TaildropTargetFacts {
                        os: Some("tvOS".into()),
                        ..offline.clone()
                    },
                ),
                (
                    "no peerAPI",
                    TaildropTargetFacts {
                        has_peerapi: false,
                        ..offline.clone()
                    },
                ),
            ] {
                assert_eq!(
                    cp_target_refusal("laptop", &f).as_deref(),
                    Some(
                        "taildrop send failed: node not found: \"laptop\" is not a Taildrop target of this node"
                    ),
                    "offline peer, {why}"
                );
            }
            let granted = TaildropTargetFacts {
                same_user: false,
                file_sharing_target: true,
                ..offline.clone()
            };
            assert_eq!(cp_target_refusal("laptop", &granted), None);
        }
        // An online peer keeps the CLI's own refusal text.
        let f = TaildropTargetFacts {
            same_user: false,
            ..available()
        };
        assert_eq!(
            cp_target_refusal("laptop", &f).as_deref(),
            Some("can't send to laptop: cannot send files: peer is owned by a different user")
        );
    }

    /// Cross-owner sending is granted by the packet-filter peer capability
    /// `https://tailscale.com/cap/file-sharing-target` (`tailcfg/peercap/peercap.go:30`,
    /// `ipn/ipnlocal/node_backend.go:531-547`), matched exactly with any value. A node attribute
    /// of a similar name grants nothing.
    #[test]
    fn the_file_sharing_target_grant_is_the_packet_filter_cap() {
        let caps = |keys: &[&str]| -> std::collections::BTreeMap<String, Vec<String>> {
            keys.iter().map(|k| (k.to_string(), Vec::new())).collect()
        };
        assert!(grants_file_sharing_target(&caps(&[
            "https://tailscale.com/cap/file-sharing-target"
        ])));
        let mut with_value = caps(&[]);
        with_value.insert(
            "https://tailscale.com/cap/file-sharing-target".into(),
            vec!["{}".into()],
        );
        assert!(grants_file_sharing_target(&with_value));
        // The bare node-attribute spelling, and the sibling send capability, are not the grant.
        assert!(!grants_file_sharing_target(&caps(&[
            "tailscale.com/cap/file-sharing-target"
        ])));
        assert!(!grants_file_sharing_target(&caps(&[
            "https://tailscale.com/cap/file-send"
        ])));
        assert!(!grants_file_sharing_target(&caps(&[])));
    }

    /// A WhoIs answer about another node (the address moved between the lookups) lends that
    /// node's grants to nobody.
    #[test]
    fn whois_grants_count_only_for_the_resolved_peer() {
        let caps: std::collections::BTreeMap<String, Vec<String>> = [(
            "https://tailscale.com/cap/file-sharing-target".to_string(),
            Vec::new(),
        )]
        .into();
        assert_eq!(caps_of_same_node(7, 7, caps.clone()), caps);
        // Two node ids that share a stable id are still two nodes.
        assert!(caps_of_same_node(7, 8, caps).is_empty());
    }

    fn status_row(stable_id: &str, ip: &str) -> tailscale::StatusNode {
        tailscale::StatusNode {
            stable_id: tailscale::StableNodeId(stable_id.to_string()),
            display_name: "peer".to_string(),
            ipv4: ip.parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::9".parse().unwrap(),
            tailscale_ips: vec![ip.parse().unwrap()],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: None,
            relay: None,
            ssh_host_keys: Vec::new(),
            expired: false,
            ..crate::ipn::test_status_node()
        }
    }

    /// The target check refuses an id two nodes share: otherwise it names A, A drops while stdin
    /// spools, and the send by id finds B.
    #[test]
    fn the_target_check_refuses_an_id_the_send_could_swap() {
        let a: std::net::IpAddr = "100.64.0.2".parse().unwrap();
        let both = [
            status_row("nDUP", "100.64.0.2"),
            status_row("nDUP", "100.64.0.3"),
        ];
        assert_eq!(
            checked_stable_id(&both, "laptop", "nDUP", a),
            Err("can't send to laptop: more than one peer has stable node id nDUP".to_string())
        );
        // The one peer with the id must be the resolved one.
        let only_b = [status_row("nDUP", "100.64.0.3")];
        assert!(checked_stable_id(&only_b, "laptop", "nDUP", a).is_err());
        let only_a = [status_row("nA", "100.64.0.2")];
        assert_eq!(
            checked_stable_id(&only_a, "laptop", "nA", a),
            Ok("nA".to_string())
        );
    }

    /// A resolved peer with no stable id is refused by the target check, which the CLI asks
    /// before it reads stdin.
    #[test]
    fn the_target_check_refuses_an_empty_id() {
        let peers = [status_row("", "100.64.0.2")];
        assert_eq!(
            checked_stable_id(&peers, "laptop", "", "100.64.0.2".parse().unwrap()),
            Err(
                "can't send to laptop: the target check returned an empty stable node id"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_send_by_stable_id_needs_exactly_one_peer_with_it() {
        let peers = [
            status_row("nA", "100.64.0.2"),
            status_row("nDUP", "100.64.0.3"),
            status_row("nDUP", "100.64.0.4"),
            status_row("", "100.64.0.5"),
        ];
        assert_eq!(
            stable_id_peer_ip(&peers, "laptop", "nA"),
            Ok(Some("100.64.0.2".parse().unwrap()))
        );
        assert_eq!(stable_id_peer_ip(&peers, "laptop", "nGONE"), Ok(None));
        assert_eq!(
            stable_id_peer_ip(&peers, "laptop", "nDUP"),
            Err("can't send to laptop: more than one peer has stable node id nDUP".to_string()),
            "an id two nodes share names neither"
        );
        assert_eq!(
            stable_id_peer_ip(&peers, "laptop", ""),
            Err(
                "can't send to laptop: the target check returned an empty stable node id"
                    .to_string()
            ),
            "an empty id never matches a peer whose id is missing"
        );
    }

    #[test]
    fn refusals_are_gos_text() {
        // `cmd/tailscale/cli/file.go:483-516`.
        assert_eq!(TaildropTarget::Available.refusal(), None);
        assert_eq!(TaildropTarget::Offline.refusal(), None, "Go sends anyway");
        assert_eq!(
            TaildropTarget::MissingCap.refusal(),
            Some("cannot send files: missing required Taildrop capability")
        );
        assert_eq!(
            TaildropTarget::UnsupportedOs.refusal(),
            Some("cannot send files: target's OS does not support Taildrop")
        );
        assert_eq!(
            TaildropTarget::NoPeerApi.refusal(),
            Some("cannot send files: target is not advertising a file sharing API")
        );
        assert_eq!(
            TaildropTarget::OwnedByOtherUser.refusal(),
            Some("cannot send files: peer is owned by a different user")
        );
    }

    #[test]
    fn unknown_target_has_gos_two_forms() {
        // `cmd/tailscale/cli/file.go:472-478`.
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(
            unknown_target(ip("100.64.0.9")),
            "unknown target; not in your Tailnet"
        );
        assert_eq!(
            unknown_target(ip("fd7a:115c:a1e0::9")),
            "unknown target; not in your Tailnet"
        );
        assert_eq!(
            unknown_target(ip("192.168.1.9")),
            "unknown target; 192.168.1.9 is not a Tailscale IP address"
        );
        // The ChromeOS VM range sits inside CGNAT but is not Tailscale's.
        assert_eq!(
            unknown_target(ip("100.115.92.4")),
            "unknown target; 100.115.92.4 is not a Tailscale IP address"
        );
    }

    #[test]
    fn hostinfo_os_reads_the_os_member() {
        assert_eq!(
            hostinfo_os(r#"{"Hostname":"tv","OS":"tvOS"}"#).as_deref(),
            Some("tvOS")
        );
        assert_eq!(hostinfo_os(r#"{"Hostname":"x"}"#), None);
        assert_eq!(hostinfo_os("not json"), None);
    }

    /// A file that grows during the send: the peer gets the announced size, with progress asked for
    /// or not.
    #[tokio::test]
    async fn a_send_stops_at_the_announced_size_with_and_without_progress() {
        use tokio::io::AsyncReadExt as _;
        let (lines, _progress) = tokio::sync::mpsc::channel(4);
        for lines in [None, Some(&lines)] {
            let transfer = OutgoingFiles::default().start("nPeer", "f", 5).unwrap();
            let grown = &b"hello, grown"[..];
            let sent = super::send_announced(grown, 5, lines, transfer, |mut reader| async move {
                let mut sent = Vec::new();
                reader.read_to_end(&mut sent).await.map(|_| sent)
            })
            .await
            .unwrap();
            assert_eq!(sent, b"hello", "progress: {}", lines.is_some());
        }
    }

    /// A file that shrinks during the send: the peer would wait for the rest, so the read fails, and
    /// the list shows a failed send.
    #[tokio::test]
    async fn a_send_of_a_file_that_shrank_fails() {
        use tokio::io::AsyncReadExt as _;
        let outgoing = OutgoingFiles::default();
        let transfer = outgoing.start("nPeer", "f", 5).unwrap();
        let sent =
            super::send_announced(&b"hell"[..], 5, None, transfer, |mut reader| async move {
                let read = reader.read_to_end(&mut Vec::new()).await;
                read.map_err(|e| e.kind())
            })
            .await;
        assert_eq!(sent, Err(std::io::ErrorKind::UnexpectedEof));
        let file = outgoing.subscribe().borrow()[0].clone();
        assert_eq!((file.sent, file.finished, file.succeeded), (4, true, false));
    }

    /// A send that is cancelled before its first progress report still shows what was pulled.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_send_keeps_its_byte_count() {
        use tokio::io::AsyncReadExt as _;
        let outgoing = OutgoingFiles::default();
        let transfer = outgoing.start("nPeer", "f", 5).unwrap();
        let send = super::send_announced(&b"hello"[..], 5, None, transfer, |mut r| async move {
            r.read_exact(&mut [0u8; 2]).await.unwrap();
            std::future::pending::<Result<(), ()>>().await
        });
        let cancelled = tokio::time::timeout(std::time::Duration::from_millis(10), send).await;
        assert!(cancelled.is_err());
        let file = outgoing.subscribe().borrow()[0].clone();
        assert_eq!((file.sent, file.finished, file.succeeded), (2, true, false));
    }

    /// A send shows in the watch feed's list while it runs and after it: with its byte count, and
    /// with its outcome.
    #[tokio::test(start_paused = true)]
    async fn a_send_keeps_its_entry_in_the_outgoing_files_current() {
        use tokio::io::AsyncReadExt as _;
        for succeeds in [true, false] {
            let outgoing = OutgoingFiles::default();
            let mut list = outgoing.subscribe();
            let transfer = outgoing.start("nPeer", "f", 5).unwrap();
            list.mark_unchanged();
            let (go_on, wait) = tokio::sync::oneshot::channel::<()>();
            let send =
                super::send_announced(&b"hello"[..], 5, None, transfer, |mut r| async move {
                    r.read_exact(&mut [0u8; 2]).await.unwrap();
                    wait.await.unwrap();
                    r.read_exact(&mut [0u8; 3]).await.unwrap();
                    if succeeds { Ok(()) } else { Err("refused") }
                });
            let watch = async {
                list.changed().await.unwrap();
                let file = list.borrow_and_update()[0].clone();
                assert_eq!((file.sent, file.finished), (2, false));
                go_on.send(()).unwrap();
                list.changed().await.unwrap();
                let file = list.borrow_and_update()[0].clone();
                assert_eq!((file.sent, file.finished), (5, true));
                assert_eq!(file.succeeded, succeeds);
            };
            let both = async { tokio::join!(send, watch) };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(60), both)
                .await
                .expect("the byte count must reach the list");
            assert_eq!(result.is_ok(), succeeds);
        }
    }

    #[tokio::test]
    async fn counting_reader_counts_every_byte_handed_out() {
        use tokio::io::AsyncReadExt as _;
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut reader = CountingReader::new(&b"hello, taildrop"[..], 15, count.clone());
        let mut first = [0u8; 5];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 5);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 15);
    }

    /// A file that grew after its size was announced is sent and counted up to that size only.
    #[tokio::test]
    async fn counting_reader_stops_at_the_announced_size() {
        use tokio::io::AsyncReadExt as _;
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut reader = CountingReader::new(&b"hello, grown"[..], 5, count.clone());
        let mut sent = Vec::new();
        reader.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"hello");
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 5);
    }
}
