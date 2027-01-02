//! `serve` configuration persistence + logic — the Rust analogue of Go's `ipn.ServeConfig`
//! (`ipn/serve.go`).
//!
//! The wire types ([`ServeConfig`]/[`TcpPortHandler`]) live in [`crate::localapi`] (the DTO home,
//! like [`crate::localapi::PrefsView`]); this module re-exports them and supplies the persistence +
//! served/not-served logic as free functions. Persisted per-profile next to `prefs.json` /
//! `node.key.json` (see [`super::profile`]).
//!
//! ## Who serves what
//!
//! - **Plain `TCPForward`** (`tcp_forward` set, no `HTTPS`/`HTTP`/`TerminateTLS`) is served by the
//!   daemon's own raw accept→dial→splice loop (a [`Device::tcp_listen`](tailscale::Device::tcp_listen)
//!   per port; see the server's serve task). No TLS, no cert — so it works on any tailnet.
//! - **Web ports and TLS-terminated forwards** go to the engine's own serve runtime
//!   ([`Device::set_serve_config`](tailscale::Device::set_serve_config)). The engine stores Go's
//!   `ipn.ServeConfig` shape, and [`build_web_serve_state`] maps this config onto it. The engine
//!   refuses what it would serve differently from Go (plain HTTP, `TerminateTLS`, `Text` and `Path`
//!   handlers, among others); each refused port is reported with the engine's
//!   [`ServeConfigError`](tailscale::ServeConfigError), never served differently and never dropped
//!   quietly. TLS is fail-closed: without an issuable cert (the engine's `acme` feature off, or a
//!   control plane that 501s on `set-dns`) nothing binds.
//! - **Services** bind separate VIP listeners through [`tailscale::Device::listen_service`].
//!   The daemon handles their TCP and HTTP streams and delegates TLS to the engine.
//! - **Funnel** is armed by the funnel lane through the engine's `listen_funnel`, not through the
//!   stored Serve config.

use anyhow::{Context as _, ensure};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::connections::{Connections, Port, Route, Source};

pub use crate::localapi::{
    HttpHandler, RedirectSpec, ServeConfig, ServiceConfig, TcpPortHandler, WebMount,
    WebServerConfig,
};

/// Whether a handler is a web entry served via engine delegation (the [`build_web_serve_state`]
/// lane), as opposed to the plain-TCP-forward lane ([`is_plain_tcp_forward`]) or a not-served
/// `TerminateTLS` entry, **judging the handler alone**: it carries a *legacy* web aspect — an
/// `https`/`http` proxy (a non-empty `tcp_forward`), a fixed `text` body, a `redirect`, or path
/// `mounts`. NOTE: a Go-shaped web port keeps its target in the top-level `Web` map (the per-port
/// handler is just `HTTPS:true` with no `tcp_forward`), so this handler-only predicate misses it.
pub fn is_web_serve(h: &TcpPortHandler) -> bool {
    ((h.https || h.http) && !h.tcp_forward.is_empty())
        || h.text.is_some()
        || h.redirect.is_some()
        || !h.mounts.is_empty()
}

/// Group and match Web entries using the same port spelling as Go's lookup
/// (ipn/serve.go:93-100,446-448 and ipn/ipnlocal/serve.go:1528-1529).
/// For example, a key ending in ":0443" cannot match a lookup for ":443".
fn web_entries(
    cfg: &ServeConfig,
) -> impl Iterator<Item = (u16, tailscale::HostPort, &WebServerConfig)> {
    cfg.web.iter().filter_map(|(key, wsc)| {
        let hp = tailscale::HostPort(key.clone());
        let port = hp.port().ok()?;
        key.ends_with(&format!(":{port}"))
            .then_some((port, hp, wsc))
    })
}

/// The engine's Serve config for this daemon's persisted config, and the ports the engine refuses.
///
/// Built by [`build_web_serve_state`]. [`state`](Self::state) holds only ports the engine will
/// serve. Each refused port is listed in [`refused`](Self::refused) with the engine's own reason and
/// left out of `state`, so one refused handler does not take the node's other web ports down with
/// it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineServe {
    /// What [`Device::set_serve_config`](tailscale::Device::set_serve_config) is given.
    pub state: tailscale::ServeState,
    /// The ports left out of [`state`](Self::state), in port order.
    pub refused: Vec<RefusedPort>,
}

/// One port the engine refuses to serve, with the engine's reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedPort {
    /// The tailnet port.
    pub port: u16,
    /// Why: the engine's [`ServeConfigError`](tailscale::ServeConfigError) for this port.
    pub error: tailscale::ServeConfigError,
}

impl std::fmt::Display for RefusedPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "port {}: {}", self.port, self.error)
    }
}

impl EngineServe {
    /// The refusals as one message for the operator, or `None` when every port is served.
    pub fn refusal_message(&self) -> Option<String> {
        if self.refused.is_empty() {
            return None;
        }
        let ports: Vec<String> = self.refused.iter().map(ToString::to_string).collect();
        Some(format!("unable to serve {}", ports.join("; ")))
    }
}

/// Refuse a redirect target carrying any control character.
///
/// The target is written into the `Location:` response header. The engine refuses CR and LF, the
/// characters that split a response; this refuses every control character (NUL, other C0/C1, NEL
/// `U+0085`), a stricter rule that costs nothing.
fn check_redirect_target(to: &str) -> Result<(), tailscale::ServeConfigError> {
    if to.chars().any(char::is_control) {
        return Err(tailscale::ServeConfigError::Invalid(
            "serve redirect target must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

/// One Go-shaped [`HttpHandler`] as the engine's (Go `ipn.HTTPHandler`, field for field).
fn engine_http_handler(
    h: &HttpHandler,
) -> Result<tailscale::HttpHandler, tailscale::ServeConfigError> {
    if !h.redirect.is_empty() {
        check_redirect_target(&h.redirect)?;
    }
    Ok(tailscale::HttpHandler {
        path: h.path.clone(),
        proxy: h.proxy.clone(),
        text: h.text.clone(),
        redirect: h.redirect.clone(),
        ..Default::default()
    })
}

/// The Go `Web` handlers for a port this fork wrote in its legacy shape: the body on the per-port
/// handler (`text`, `redirect`, `mounts`, or an `https`/`http` proxy in `tcp_forward`) instead of in
/// the `Web` map. The same migration `tnet serve` applies when it next writes the port. Empty when
/// the handler carries no legacy body.
fn legacy_web_handlers(
    h: &TcpPortHandler,
) -> Result<std::collections::BTreeMap<String, tailscale::HttpHandler>, tailscale::ServeConfigError>
{
    fn redirect(
        to: &str,
        status: u16,
    ) -> Result<tailscale::HttpHandler, tailscale::ServeConfigError> {
        if !(300..=399).contains(&status) {
            return Err(tailscale::ServeConfigError::Invalid(format!(
                "serve redirect status {status} is not in 300..=399"
            )));
        }
        check_redirect_target(to)?;
        Ok(tailscale::HttpHandler {
            redirect: format!("{status}:{to}"),
            ..Default::default()
        })
    }
    let proxy = |to: &str| tailscale::HttpHandler {
        proxy: to.to_string(),
        ..Default::default()
    };
    let text = |body: &str| tailscale::HttpHandler {
        text: body.to_string(),
        ..Default::default()
    };
    let mut handlers = std::collections::BTreeMap::new();
    if !h.mounts.is_empty() {
        for (mount, m) in &h.mounts {
            let handler = match m {
                WebMount::Proxy { to } => proxy(to),
                WebMount::Text { body } => text(body),
                WebMount::Redirect { to, status } => redirect(to, *status)?,
            };
            handlers.insert(mount.clone(), handler);
        }
    } else if let Some(body) = &h.text {
        handlers.insert("/".to_string(), text(body));
    } else if let Some(r) = &h.redirect {
        handlers.insert("/".to_string(), redirect(&r.to, r.status)?);
    } else if (h.https || h.http) && !h.tcp_forward.is_empty() {
        handlers.insert("/".to_string(), proxy(&h.tcp_forward));
    }
    Ok(handlers)
}

/// The engine's Go-shaped config for one port, or `None` when the port belongs to no
/// engine lane: a plain TCP forward (served by the daemon's own accept loop) or a handler with
/// nothing set.
///
/// The shapes are the ones Go's `tailscale serve` writes (`cmd/tailscale/cli/serve_v2.go`, through
/// `ipn.ServeConfig.SetWebHandler` and `SetTCPForwarding`):
/// - a web port is `TCP[port] = {HTTPS}` (or `{HTTP}`) plus `Web["host:port"].Handlers`, taken from
///   this config's `Web` entry for `host:port`, else migrated from the legacy per-port body;
/// - a TLS-terminated forward is `TCP[port] = {TCPForward, TerminateTLS, ProxyProtocol}`.
fn engine_port(
    web: &[(tailscale::HostPort, &WebServerConfig)],
    host: &str,
    port: u16,
    h: &TcpPortHandler,
) -> Result<Option<tailscale::ServeState>, tailscale::ServeConfigError> {
    let mut state = tailscale::ServeState::default();
    if is_plain_tcp_forward(h) {
        return Ok(None);
    }
    if !h.https && !h.http && h.terminate_tls.is_empty() && h.tcp_forward.starts_with("unix:") {
        // Plain TCPForward to a `unix:` socket: the daemon's TCP-forward accept loop only dials
        // TCP (Go dials Unix sockets with a dial-time tailscaled-socket check at
        // `ipn/ipnlocal/serve.go:701-705` and `ipn/ipnlocal/serve_unix_linux.go:22-41`). Forward it
        // into `ServeState` so `serve_plan()` produces the engine's refusal
        // (`TCPForward to a unix: socket`, `ts_control/src/serve/ipn.rs:481-483`).
        state.tcp.insert(
            port,
            tailscale::TcpPortHandler {
                tcp_forward: h.tcp_forward.clone(),
                proxy_protocol: i64::from(h.proxy_protocol),
                ..Default::default()
            },
        );
        return Ok(Some(state));
    }
    if !h.terminate_tls.is_empty() && !h.https && !h.http {
        state.tcp.insert(
            port,
            tailscale::TcpPortHandler {
                tcp_forward: h.tcp_forward.clone(),
                terminate_tls: h.terminate_tls.clone(),
                proxy_protocol: i64::from(h.proxy_protocol),
                ..Default::default()
            },
        );
        return Ok(Some(state));
    }
    if !(h.https || h.http || is_web_serve(h)) {
        return Ok(None);
    }
    // A legacy body with no flag was served TLS-terminated; it stays HTTPS (see `serve_type`).
    let https = h.https || !h.http;
    state.tcp.insert(
        port,
        tailscale::TcpPortHandler {
            https,
            http: h.http && !h.https,
            ..Default::default()
        },
    );
    // Go selects by SNI and port (ipn/serve.go:59-61, ipn/ipnlocal/serve.go:1544-1548).
    // Keep every name on a shared port so serve_plan can refuse it instead of silently
    // serving just the node's entry. Never use a lone stale name after a node rename.
    let node = tailscale::HostPort::new(host, port);
    if web.is_empty() || (web.len() == 1 && web[0].0 != node) {
        let handlers = legacy_web_handlers(h)?;
        if !handlers.is_empty() {
            state
                .web
                .insert(node, tailscale::WebServerConfig { handlers });
        }
    } else {
        for (hp, wsc) in web {
            if web.len() == 1 && wsc.handlers.is_empty() {
                // Preserve the existing "no Web config" refusal for an empty single entry.
                continue;
            }
            let handlers = wsc
                .handlers
                .iter()
                .map(|(mount, hh)| Ok((mount.clone(), engine_http_handler(hh)?)))
                .collect::<Result<_, tailscale::ServeConfigError>>()?;
            state
                .web
                .insert(hp.clone(), tailscale::WebServerConfig { handlers });
        }
    }
    Ok(Some(state))
}

/// Map the persisted [`ServeConfig`] onto the engine's Go-shaped
/// [`ServeState`](tailscale::ServeState) for
/// [`Device::set_serve_config`](tailscale::Device::set_serve_config), and list the ports the engine
/// refuses.
///
/// `name` is the node's MagicDNS name (e.g. `host.tailnet.ts.net`, a trailing dot is dropped): the
/// certificate name for a single-host HTTPS port. Multiple names on a port go to the
/// engine together so it can report that it cannot serve them.
///
/// What goes to the engine: web ports and TLS-terminated forwards (see [`engine_port`]). What does
/// not: plain TCP forwards, which the daemon serves itself, and `AllowFunnel`, which the funnel lane
/// arms through the engine's `listen_funnel`. The engine refuses a funnel entry that is on in this
/// config, so it is never sent; the engine's state always has Funnel off.
///
/// Every port is checked on its own with the engine's
/// [`ServeState::serve_plan`](tailscale::ServeState::serve_plan), the same check
/// `set_serve_config` runs. A port it refuses goes to [`EngineServe::refused`] with the engine's
/// [`ServeConfigError`](tailscale::ServeConfigError): plain-HTTP ports, `TerminateTLS`, `Text` and
/// `Path` handlers, a proxy at a mount other than `/` or to an `https://` backend, and the rest the
/// engine lists. A redirect with a control character, or a legacy redirect status outside
/// `300..=399`, is refused here the same way. A config with no engine port yields the empty state,
/// which is how a previously armed web serve is cleared.
pub fn build_web_serve_state(cfg: &ServeConfig, name: &str) -> EngineServe {
    let host = name.trim_end_matches('.');
    // Index once for all TCP listeners.
    let mut by_port = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (port, hp, wsc) in web_entries(cfg) {
        by_port.entry(port).or_default().push((hp, wsc));
    }
    let mut out = EngineServe::default();
    for (port_str, h) in &cfg.tcp {
        let Ok(port) = port_str.parse::<u16>() else {
            // A non-numeric key can't be a tailnet port; skip (the persistence layer keeps it).
            continue;
        };
        let web = by_port.get(&port).map(Vec::as_slice).unwrap_or_default();
        let checked = engine_port(web, host, port, h).and_then(|one| match one {
            Some(one) => one.serve_plan().map(|_| Some(one)),
            None => Ok(None),
        });
        match checked {
            Ok(Some(one)) => {
                out.state.tcp.extend(one.tcp);
                out.state.web.extend(one.web);
            }
            Ok(None) => {}
            Err(error) => out.refused.push(RefusedPort { port, error }),
        }
    }
    out
}

/// Whether a handler is a plain TCP forward this daemon can actually serve: a non-empty
/// `tcp_forward` that is not a `unix:` socket target, with no HTTP(S) web handling and no TLS
/// termination. The serve accept loop runs only for handlers where this is true; a `unix:` target
/// cannot be dialed by `TcpStream::connect` and is handed to [`build_web_serve_state`] so the
/// engine's refusal (`TCPForward to a unix: socket`) rejects it on write and flags any legacy
/// persisted entry in `tnet serve status`.
pub fn is_plain_tcp_forward(h: &TcpPortHandler) -> bool {
    !h.tcp_forward.is_empty()
        && !h.tcp_forward.starts_with("unix:")
        && !h.https
        && !h.http
        && h.terminate_tls.is_empty()
}

/// A high-level descriptor of the *kind* of serve one port handler performs — the Rust analogue of
/// Go's `serveType` (`ipn/ipnlocal/serve.go`). Two handlers on the same port are "the same kind"
/// exactly when this compares equal, which is the test
/// [`validate_serve_config_update`] applies before letting an incoming config replace a port.
///
/// The rendered names are Go's `serveType.String()` **verbatim** (`http`, `https`, `tcp`,
/// `tls-terminated-tcp`, and `unknownServeType` for Go's unnamed `-1`), because they are interpolated
/// into an error message the operator reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeType {
    /// TLS-terminated HTTP, reverse-proxied to a backend (Go `serveTypeHTTPS`, `--https`).
    Https,
    /// Plaintext HTTP, reverse-proxied to a backend (Go `serveTypeHTTP`, `--http`).
    Http,
    /// A raw TCP forward with no TLS (Go `serveTypeTCP`, `--tcp`).
    Tcp,
    /// TLS terminated, then the plaintext spliced as raw TCP (Go `serveTypeTLSTerminatedTCP`,
    /// `--tls-terminated-tcp`).
    TlsTerminatedTcp,
    /// A handler that names no servable shape at all — Go's `default: return -1`, which its
    /// `String()` renders `unknownServeType`. Two unknowns compare EQUAL, so (as in Go) one
    /// shapeless handler may replace another without a refusal.
    Unknown,
}

impl std::fmt::Display for ServeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServeType::Https => "https",
            ServeType::Http => "http",
            ServeType::Tcp => "tcp",
            ServeType::TlsTerminatedTcp => "tls-terminated-tcp",
            ServeType::Unknown => "unknownServeType",
        })
    }
}

/// Classify one port handler — the Rust analogue of Go's `serveTypeFromPortHandler`
/// (`ipn/ipnlocal/serve.go`).
///
/// Go's own switch, in Go's order, covers the four fields this fork's [`TcpPortHandler`] shares with
/// Go's `ipn.TCPPortHandler`: `HTTP` → `http`, `HTTPS` → `https`, a non-empty `TerminateTLS` →
/// `tls-terminated-tcp`, a non-empty `TCPForward` → `tcp`, else unknown. The flags come first, so an
/// `HTTPS` web entry whose proxy backend lives in `TCPForward` (this fork's legacy web shape) is
/// `https` and not `tcp` — which is what Go says too, since a Go `HTTPS` port never carries a
/// `TCPForward`.
///
/// **One arm is this fork's, not Go's.** Go keeps every web body in the top-level `Web` map, so its
/// TCP handler for a web port is a bare `HTTPS`/`HTTP` flag and the four fields above classify it
/// completely. This fork also accepts the *legacy* per-handler bodies
/// ([`text`](TcpPortHandler::text)/[`redirect`](TcpPortHandler::redirect)/[`mounts`](TcpPortHandler::mounts),
/// kept for read-compat with configs this fork already wrote), and an older one of those can carry a
/// body with NO `HTTPS`/`HTTP` flag set. Go has no field to express that, so a field-for-field copy
/// of its switch would call such a handler `unknownServeType` and let a `--tcp` silently replace a
/// live web serve — the very hole this check exists to close. [`build_web_serve_state`] serves those
/// entries on the TLS-terminating engine lane, exactly like an `https` one, so they classify
/// [`Https`](ServeType::Https).
///
/// That arm sits AFTER `TCPForward`, matching the precedence the serve runtime itself uses: the LANE
/// dispatch in the backend's `spawn_serve` tests [`is_plain_tcp_forward`] first, so a handler
/// carrying both a bare `tcp_forward` and a legacy body is dispatched as a plain TCP forward and is
/// classified as one here.
pub fn serve_type(h: &TcpPortHandler) -> ServeType {
    if h.http {
        ServeType::Http
    } else if h.https {
        ServeType::Https
    } else if !h.terminate_tls.is_empty() {
        ServeType::TlsTerminatedTcp
    } else if !h.tcp_forward.is_empty() {
        ServeType::Tcp
    } else if h.text.is_some() || h.redirect.is_some() || !h.mounts.is_empty() {
        // Flagless legacy web body — served TLS-terminated by the engine lane. See the doc above.
        ServeType::Https
    } else {
        ServeType::Unknown
    }
}

/// Validate an incoming serve config against the one already in force, and refuse a change that
/// would silently destroy a live serve — the Rust analogue of Go's `validateServeConfigUpdate`
/// (`ipn/ipnlocal/serve.go`, called from `setServeConfigLocked`).
///
/// `SetServeConfig` replaces the config wholesale, and every CLI write is a read-modify-write of the
/// current config, so without this check `tnet serve --tcp 443 tcp://localhost:8000` aimed at a port
/// already terminating HTTPS is a plain map insert: it reports success and the previous serve is
/// gone with no diagnostic. Go refuses it. The rule is Go's: **for every port the incoming config
/// serves that the existing config already serves, the two handlers must classify to the same
/// [`ServeType`]** ([`serve_type`]); otherwise the port must be taken down first (`tnet serve
/// --https=443 off`) and re-served. Ports are matched by PARSED value, so an alias spelling of a
/// busy port (`"0443"`, `"+443"`) is the same port as `"443"` and is refused the same way.
///
/// The returned message is Go's format string verbatim — `want to serve %q, but port %d is already
/// serving %q` — because Go's own comment on this function says its errors are shown to CLI users
/// and must carry enough to diagnose the conflict. It reaches the operator as the
/// [`Response::Error`](crate::localapi::Response::Error) body of the refused `SetServeConfig`.
///
/// Clearing is never refused: `tnet serve reset` sends an empty config, which serves no port, so the
/// loop body never runs — the same outcome as Go's `if !incoming.Valid() { return nil }`. Likewise a
/// first serve on a node with no existing config passes, matching Go's `if !existing.Valid()`.
/// Removing or re-targeting a port within its own serve type is untouched.
///
/// Two foreground rules run first, in Go's order (`ipn/ipnlocal/serve.go:1997-2015`):
///
/// - **`listener already exists for port %d`** — a NEW foreground session (a key of
///   [`foreground`](crate::localapi::ServeConfig::foreground) the existing config lacks) may not
///   serve a port the existing config already serves, in the background or in another session.
/// - **`foreground listener already exists for port %d`** — a background port may not land on a
///   port a foreground session holds.
///
/// The serve-type rule then compares each incoming BACKGROUND port with whatever serves it now,
/// foreground first (Go `FindTCP`, `ipn/serve.go:908-914`).
///
/// Service ports are compared within the same VIP only (Go ipn/ipnlocal/serve.go:2030-2065).
pub fn validate_serve_config_update(
    existing: &ServeConfig,
    incoming: &ServeConfig,
) -> Result<(), String> {
    // Incoming configuration cannot change the serve type in use by a port. Ports are matched by
    // their PARSED value, never by the raw map key: this fork keys
    // [`ServeConfig::tcp`](crate::localapi::ServeConfig::tcp) by string (see that field for why),
    // and `u16::from_str` accepts leading zeros and a leading `+`, so `"443"`, `"0443"` and
    // `"+443"` are three distinct keys naming ONE tailnet port. They all arm it, too — every reader
    // of the map parses the key ([`build_web_serve_state`], the lane dispatch in the backend's
    // `spawn_serve`). Comparing raw keys therefore skipped the refusal for any spelling that did
    // not match character-for-character, which is exactly the hole this function exists to close.
    // Go has no such alias: its `ServeConfig.TCP` is keyed `uint16`, so `encoding/json` parses the
    // key at decode time and both spellings are already the same map entry before its check runs.
    // New foreground listeners must be on open ports (Go `serve.go:1998-2008`).
    for (session_id, incoming_fg) in &incoming.foreground {
        if existing.foreground.contains_key(session_id) {
            continue;
        }
        for port in incoming_fg.tcp.keys().filter_map(|k| k.parse::<u16>().ok()) {
            if handlers_on_port(existing, port).next().is_some() {
                return Err(format!("listener already exists for port {port}"));
            }
        }
    }
    // New background listeners cannot overwrite existing foreground listeners (Go
    // `serve.go:2011-2015`).
    for port in incoming.tcp.keys().filter_map(|k| k.parse::<u16>().ok()) {
        if foreground_handlers_on_port(existing, port).next().is_some() {
            return Err(format!(
                "foreground listener already exists for port {port}"
            ));
        }
    }
    for (port_str, incoming_handler) in &incoming.tcp {
        let Ok(port) = port_str.parse::<u16>() else {
            // Not a tailnet port at all; the rest of the serve code skips such a key rather than
            // serving it, so there is no live serve to protect and nothing to name in the message.
            continue;
        };
        let incoming_type = serve_type(incoming_handler);
        // Every existing key that names this port, not just the identically spelled one (a port
        // nothing serves yet matches none of them and is free). An existing config holding two
        // aliases of one port arms both handlers, so a conflict with EITHER is a conflict.
        for existing_handler in handlers_on_port(existing, port) {
            let existing_type = serve_type(existing_handler);
            if incoming_type != existing_type {
                return Err(format!(
                    "want to serve \"{incoming_type}\", but port {port} is already serving \
                     \"{existing_type}\""
                ));
            }
        }
    }
    for (name, service) in &incoming.services {
        if let Some(old) = existing.services.get(name) {
            for (port, handler) in &service.tcp {
                if let Some(previous) = old.tcp.get(port)
                    && serve_type(previous) != serve_type(handler)
                {
                    return Err(format!(
                        "want to serve \"{}\", but port {port} is already serving \"{}\" for {name}",
                        serve_type(handler),
                        serve_type(previous)
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Every handler in `cfg.tcp` whose key parses to `port` (aliases like `"0443"` included).
pub(super) fn tcp_handlers_on_port(
    cfg: &ServeConfig,
    port: u16,
) -> impl Iterator<Item = &TcpPortHandler> {
    cfg.tcp
        .iter()
        .filter(move |(k, _)| k.parse::<u16>().is_ok_and(|p| p == port))
        .map(|(_, h)| h)
}

/// Every foreground handler on `port`, across all sessions (Go `FindForegroundTCP`,
/// `ipn/serve.go:930-937`).
fn foreground_handlers_on_port(
    cfg: &ServeConfig,
    port: u16,
) -> impl Iterator<Item = &TcpPortHandler> {
    cfg.foreground
        .values()
        .flat_map(move |fg| tcp_handlers_on_port(fg, port))
}

/// Every handler on `port`: foreground first, then the background one — Go `FindTCP`
/// (`ipn/serve.go:908-914`), which prefers a foreground match.
fn handlers_on_port(cfg: &ServeConfig, port: u16) -> impl Iterator<Item = &TcpPortHandler> {
    foreground_handlers_on_port(cfg, port).chain(tcp_handlers_on_port(cfg, port))
}

/// `cfg` without its [`foreground`](crate::localapi::ServeConfig::foreground) map: the part the
/// daemon persists. Foreground entries belong to live watch sessions, so a stored one would outlive
/// its owner (Go drops them on load, `ipn/ipnlocal/serve.go:1843-1846`).
fn background(cfg: &ServeConfig) -> ServeConfig {
    ServeConfig {
        tcp: cfg.tcp.clone(),
        web: cfg.web.clone(),
        allow_funnel: cfg.allow_funnel.clone(),
        services: cfg.services.clone(),
        drained_services: cfg.drained_services.clone(),
        foreground: Default::default(),
    }
}

/// Go IsFunnelOn (ipn/serve.go:623-638) checks every map before validation.
pub(super) fn is_funnel_on(cfg: &ServeConfig) -> bool {
    cfg.allow_funnel.values().any(|enabled| *enabled) || cfg.foreground.values().any(is_funnel_on)
}

/// The config the node actually serves: the background config with every foreground session's
/// `TCP`, `Web` and `AllowFunnel` entries laid over it, and no `foreground` map left. Go's
/// `FindTCP`/`FindWeb` prefer foreground (`ipn/serve.go:908-926`), while any true entry enables
/// Funnel. Sessions are applied in key order so the result does not depend on map iteration.
pub fn effective(cfg: &ServeConfig) -> ServeConfig {
    let mut out = background(cfg);
    for fg in cfg.foreground.values() {
        out.tcp
            .extend(fg.tcp.iter().map(|(k, v)| (k.clone(), v.clone())));
        out.web
            .extend(fg.web.iter().map(|(k, v)| (k.clone(), v.clone())));
        // Go HasFunnelForTarget (ipn/serve.go:953-965) accepts any true entry.
        for (hp, enabled) in &fg.allow_funnel {
            *out.allow_funnel.entry(hp.clone()).or_default() |= enabled;
        }
    }
    out
}

/// Whether `cfg` has a handler that serves a local file or directory (Go
/// `ServeConfig.HasPathHandler`, `ipn/serve.go:237-272`), foreground configs included.
pub fn has_path_handler(cfg: &ServeConfig) -> bool {
    cfg.web
        .values()
        .chain(cfg.services.values().flat_map(|s| s.web.values()))
        .any(|w| w.handlers.values().any(|h| !h.path.is_empty()))
        || cfg.foreground.values().any(has_path_handler)
}

/// Whether `cfg` forwards or proxies to a `unix:` socket anywhere (Go
/// `ServeConfig.IsServingUnixAny`, `ipn/serve.go:274-310`), foreground configs and this fork's
/// legacy per-port mounts included.
pub fn is_serving_unix_any(cfg: &ServeConfig) -> bool {
    let unix = |s: &str| s.starts_with("unix:");
    cfg.tcp
        .values()
        .chain(cfg.services.values().flat_map(|s| s.tcp.values()))
        .any(|h| {
            unix(&h.tcp_forward)
                || h.mounts
                    .values()
                    .any(|m| matches!(m, WebMount::Proxy { to } if unix(to)))
        })
        || cfg
            .web
            .values()
            .chain(cfg.services.values().flat_map(|s| s.web.values()))
            .any(|w| w.handlers.values().any(|h| unix(&h.proxy)))
        || cfg.foreground.values().any(is_serving_unix_any)
}

/// Go's `authorizeServeConfigForGOOSAndUserContext` (`ipn/localapi/serve.go:80-108`): on Linux,
/// macOS, illumos and Solaris a serve config that serves a path or a `unix:` socket may only be set
/// by root (`connIsLocalAdmin`, `ipn/ipnserver/actor.go:238-248`: "Only root is a local admin. The
/// operator user is not"). Write access is not enough, and neither is being the daemon's own user.
///
/// Today's engine refuses both handler kinds anyway, so this is the gate for the day it serves
/// them: without it, an operator could publish any file a root daemon can read.
pub fn serve_config_root_refusal(cfg: &ServeConfig, peer_uid: Option<u32>) -> Option<String> {
    if !cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "illumos",
        target_os = "solaris"
    )) {
        return None;
    }
    if !has_path_handler(cfg) && !is_serving_unix_any(cfg) {
        return None;
    }
    if peer_uid == Some(0) {
        return None;
    }
    Some("must be root to serve a path or Unix socket".to_string())
}

/// Set (or replace) the TCP forward for `port` → `forward_to` (Go `SetTCPForwarding`). `forward_to`
/// is stored verbatim as the dial target (`IP:port`). The map key is the port rendered as a string
/// (see [`ServeConfig::tcp`](crate::localapi::ServeConfig::tcp) for why the key is a string).
///
/// TRUST MODEL: the forward target is an ARBITRARY local `host:port`, by design (Go parity — Go's
/// `tailscale serve` likewise accepts any proxy host; the bare-port→`127.0.0.1` default is applied at
/// the CLI in `normalize_serve_target`). Inbound tailnet (serve) or public-internet (funnel) bytes are
/// then spliced to it, so a target like a metadata endpoint or another LAN host IS reachable through
/// this node. The security boundary is the LocalAPI **write authorization** on `SetServeConfig`
/// (root / daemon-owner uid — see `auth::requires_write`): only a principal already trusted to
/// reconfigure the daemon can set a target. This is the inbound inverse of the proxy SSRF guard, and
/// it is intentionally NOT restricted to loopback (that would diverge from Go).
pub fn set_tcp_forward(cfg: &mut ServeConfig, port: u16, forward_to: String) {
    cfg.tcp.insert(
        port.to_string(),
        TcpPortHandler {
            tcp_forward: forward_to,
            ..Default::default()
        },
    );
}

/// The Go `HostPort` key (`host:port`) for a funnel entry — the node's MagicDNS name joined to the
/// port. Matches Go's `net.JoinHostPort(dnsName, port)` for a DNS host (a plain `host:port` concat;
/// no IPv6 brackets, since a MagicDNS name never contains a colon).
pub fn funnel_host_port(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim_end_matches('.'))
}

/// Turn Funnel on or off for `host`:`port` (Go `ServeConfig.SetFunnel`). On `on`, inserts the
/// `host:port` → `true` entry; on `off`, removes EVERY key ending in `:port` regardless of host (so an
/// off port never lingers on the wire — our `skip_serializing_if` omits an empty map).
///
/// `off` matches by `:port` suffix rather than the exact current `host:port`. If the node's MagicDNS
/// name changed since the entry was written, an exact-key removal would leave the stale-host key
/// behind, and Funnel would come back if the node ever got its old name again. (A MagicDNS host
/// never contains a `:`, so the suffix is unambiguous.)
pub fn set_funnel(cfg: &mut ServeConfig, host: &str, port: u16, on: bool) {
    if on {
        cfg.allow_funnel.insert(funnel_host_port(host, port), true);
    } else {
        let suffix = format!(":{port}");
        cfg.allow_funnel.retain(|hp, _| !hp.ends_with(&suffix));
    }
}

/// The tag of a serve config, Go `generateServeConfigETag` (`ipn/ipnlocal/serve.go:333-341`): the
/// hex SHA-256 of its JSON. A client sends the tag of the config it read with its write (Go
/// `If-Match`), and the daemon refuses the write when the current config tags differently. The JSON
/// is deterministic (every map is a `BTreeMap`), so the CLI and the daemon compute the same tag.
pub fn serve_config_etag(cfg: &ServeConfig) -> String {
    use sha2::{Digest as _, Sha256};
    let json = serde_json::to_vec(cfg).expect("a ServeConfig always serializes");
    Sha256::digest(json)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether `cfg` (including any `Foreground` entries) configures any `unix:` serve target that
/// refers to the same file as `localapi_socket` — Go `serveTargetsTailscaledSocket` +
/// `isTailscaledSocket` (`ipn/ipnlocal/serve.go:933-947,1941-1971`).
///
/// Uses file identity (`stat` dev + ino on Unix, following symlinks like Go's `os.Stat` +
/// `os.SameFile`) so symlinks, relative paths and `..` segments cannot bypass the check.
pub fn targets_localapi_socket(cfg: &ServeConfig, localapi_socket: &Path) -> bool {
    if localapi_socket.as_os_str().is_empty() {
        return false;
    }
    let Ok(sock_meta) = std::fs::metadata(localapi_socket) else {
        return false;
    };
    let is_prohibited = |target: &str| -> bool {
        let Some(p) = target.strip_prefix("unix:") else {
            return false;
        };
        let Ok(target_meta) = std::fs::metadata(p) else {
            return false;
        };
        same_file(&target_meta, &sock_meta)
    };
    fn check(cfg: &ServeConfig, is_prohibited: &dyn Fn(&str) -> bool) -> bool {
        for wc in cfg
            .web
            .values()
            .chain(cfg.services.values().flat_map(|s| s.web.values()))
        {
            for h in wc.handlers.values() {
                if is_prohibited(&h.proxy) {
                    return true;
                }
            }
        }
        for h in cfg
            .tcp
            .values()
            .chain(cfg.services.values().flat_map(|s| s.tcp.values()))
        {
            if is_prohibited(&h.tcp_forward) {
                return true;
            }
            for m in h.mounts.values() {
                if let crate::localapi::WebMount::Proxy { to } = m
                    && is_prohibited(to)
                {
                    return true;
                }
            }
        }
        for fg in cfg.foreground.values() {
            if check(fg, is_prohibited) {
                return true;
            }
        }
        false
    }
    check(cfg, &is_prohibited)
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    false
}

/// The ports of [`funnel_host_ports`].
#[cfg(test)]
pub(crate) fn funnel_ports(cfg: &ServeConfig) -> std::collections::BTreeSet<u16> {
    funnel_host_ports(cfg).into_iter().map(|(_, p)| p).collect()
}

/// The `(host, port)` pairs with Funnel enabled, split from each `true` `host:port` key (port after
/// the last `:`, host before it — a MagicDNS host has no colon). Lets a renderer show the real
/// MagicDNS name instead of a placeholder. Sorted by the BTreeMap key order; a bad port key is
/// skipped.
pub fn funnel_host_ports(cfg: &ServeConfig) -> Vec<(String, u16)> {
    cfg.allow_funnel
        .iter()
        .filter(|(_, on)| **on)
        .filter_map(|(hp, _)| {
            hp.rsplit_once(':').and_then(|(h, p)| {
                p.parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .map(|p| (h.to_string(), p))
            })
        })
        .collect()
}

/// One public address that Funnel publishes, and the backend its connections go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunnelRoute {
    /// The name the public client connects to, which is also the certificate name.
    pub host: String,
    /// The public port.
    pub port: u16,
    /// The `host:port` the daemon dials, as the engine resolved it for Serve.
    pub backend: String,
}

/// The public routes of `cfg`, keyed by the exact `host:port` a public client connects to.
///
/// `served` is the config the engine accepted for Serve. Go looks a Funnel connection up in the
/// same handlers as a tailnet connection (`ipn/ipnlocal/serve.go:481-515,1528-1547`), so a route
/// exists only for a target that is switched on in `AllowFunnel` **and** that Serve handles, and it
/// goes to the backend Serve uses. A stale name, a refused port or a port without a web handler
/// therefore publishes nothing.
///
/// The daemon sends every request of a port to one backend and does not look at the path. So the port
/// must have one handler, a proxy at `/`: with a second mount, it could not send each request where
/// Serve sends it.
pub fn funnel_routes(
    cfg: &ServeConfig,
    served: &tailscale::ServeState,
) -> std::collections::BTreeMap<String, FunnelRoute> {
    let Ok(plan) = served.serve_plan() else {
        return Default::default();
    };
    plan.into_iter()
        .filter_map(|(port, planned)| {
            let host = planned.cert_name?;
            let target = funnel_host_port(&host, port);
            if cfg.allow_funnel.get(&target) != Some(&true) {
                return None;
            }
            let tailscale::ServeTarget::Path { handlers } = planned.target else {
                return None;
            };
            let mut handlers = handlers.into_iter();
            match (handlers.next(), handlers.next()) {
                (Some((mount, tailscale::ServeTarget::Proxy { to })), None) if mount == "/" => {
                    Some((
                        target,
                        FunnelRoute {
                            host,
                            port,
                            backend: to,
                        },
                    ))
                }
                _ => None,
            }
        })
        .collect()
}

/// The public routes `cfg` gets on a node named `name` once the engine serves it: what
/// [`funnel_routes`] answers for the ports the engine accepts.
pub fn planned_funnel_routes(
    cfg: &ServeConfig,
    name: &str,
) -> std::collections::BTreeMap<String, FunnelRoute> {
    funnel_routes(cfg, &build_web_serve_state(cfg, name).state)
}

/// Why a node named `name` does not publish `target`, an `AllowFunnel` key of `cfg` that is on, and
/// what to do about it. `None` when [`planned_funnel_routes`] has a route for it. The daemon log,
/// `serve status`, `funnel status` and the commands that switch Funnel on all show this text.
///
/// A route is a plan. It does not say that the certificate was issued or that the public relay
/// answers.
pub fn funnel_unpublished_reason(cfg: &ServeConfig, name: &str, target: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    let served = build_web_serve_state(cfg, name);
    if funnel_routes(cfg, &served.state).contains_key(target) {
        return None;
    }
    if name.is_empty() {
        return Some("the node has no name yet".into());
    }
    let Some((host, port)) = target
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
    else {
        return Some("the stored Funnel entry is not a name and a port".into());
    };
    let other_name = format!(
        "this node is named {name}, and the port is stored under another name; run \
         `tnet serve --https={port} off`, then set the port up again"
    );
    if host != name {
        return Some(other_name);
    }
    let needs = "this build needs a single proxy at `/`";
    let separate = "use a separate port for Funnel: `tnet funnel --https=<port> <target>`";
    if let Some(web) = served.state.web.get(&tailscale::HostPort::new(name, port)) {
        return Some(match web.handlers.len() {
            1 => format!("{needs}; {separate}"),
            n => format!("{needs}, and this port has {n} mounts; {separate}"),
        });
    }
    if cfg
        .tcp
        .get(&port.to_string())
        .is_some_and(|h| !is_web_serve(h) && !h.https && !h.http && !h.tcp_forward.is_empty())
    {
        return Some(format!(
            "{needs}, and this port is a TCP forward; {separate}"
        ));
    }
    if web_entries(cfg).any(|(p, hp, _)| p == port && hp.host().ok() != Some(name)) {
        return Some(other_name);
    }
    if let Some(refused) = served.refused.iter().find(|r| r.port == port) {
        return Some(format!(
            "Serve refuses the port ({}); run `tnet serve --https={port} off`, then set the port \
             up again with a single proxy at `/`",
            refused.error
        ));
    }
    Some(format!(
        "nothing is served on this port; run `tnet funnel --https={port} <target>`"
    ))
}

/// The public routes whose backend is **not** on this host's loopback. Funnel publishes a port to
/// the PUBLIC internet, so such a backend means inbound internet traffic reaches something other
/// than this host (another LAN host, a metadata endpoint, a public IP), which is worth a heads-up.
///
/// "Non-loopback" is decided by parsing the backend host: a literal loopback IP, or the name
/// `localhost`, is loopback; a parseable non-loopback IP is flagged; an unparseable name (a DNS name
/// other than `localhost`) is conservatively treated as non-loopback (it could resolve anywhere).
pub fn funnel_nonloopback_backends(cfg: &ServeConfig, name: &str) -> Vec<(u16, String)> {
    planned_funnel_routes(cfg, name)
        .into_values()
        .filter(|r| backend_is_nonloopback(&r.backend))
        .map(|r| (r.port, r.backend))
        .collect()
}

/// Whether a serve/funnel backend target (`host:port`, or a bare host) points at a NON-loopback host.
/// Loopback = a loopback IP literal or the name `localhost`; everything else (a routable IP, or any
/// other DNS name, which could resolve anywhere) is non-loopback. Bracketed IPv6 (`[::1]:443`) is
/// handled.
fn backend_is_nonloopback(backend: &str) -> bool {
    // A bare IP literal (incl. an unbracketed IPv6 like `::1`, which has multiple colons and no
    // port) parses directly — try that first so the host:port split below never mis-slices it.
    if let Ok(ip) = backend.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    // Otherwise isolate the host from a `host:port` / `[v6]:port` form.
    let host = if let Some(rest) = backend.strip_prefix('[') {
        // `[v6]` or `[v6]:port` → the part inside the brackets.
        rest.split(']').next().unwrap_or(rest)
    } else {
        // `host:port` → host is before the last `:`; a bare host (no `:`) is itself.
        backend.rsplit_once(':').map(|(h, _)| h).unwrap_or(backend)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        // A non-IP host that isn't `localhost` (a DNS name) could resolve anywhere → treat as
        // non-loopback (conservative — the warning is advisory, false-positives are acceptable).
        Err(_) => true,
    }
}

/// Path of the serve-config file for `state_dir` + profile id (next to prefs/key). The default
/// profile uses a top-level `serve-config.json`; named profiles nest under `profiles/<id>/`.
pub fn config_path(state_dir: &Path, profile_id: &str) -> PathBuf {
    if profile_id == super::profile::DEFAULT_PROFILE_ID {
        state_dir.join("serve-config.json")
    } else {
        state_dir
            .join("profiles")
            .join(profile_id)
            .join("serve-config.json")
    }
}

/// Load the serve config for the given profile. Missing → empty (no serve); malformed → empty with a
/// warning (a bad serve config must not stop the daemon, just like prefs).
///
/// Never returns a `foreground` entry: no watch session survives the process that loads the file, so
/// a stored one has no owner (Go `ipn/ipnlocal/serve.go:1843-1846` drops every entry whose session is
/// not watching). This daemon never writes one ([`save`]), but a file from elsewhere may hold one.
pub async fn load(state_dir: &Path, profile_id: &str) -> ServeConfig {
    let path = config_path(state_dir, profile_id);
    match tokio::fs::read(&path).await {
        Ok(bytes) => serde_json::from_slice(&bytes).map(|cfg| background(&cfg)).unwrap_or_else(|e| {
            tracing::warn!(error = %e, path = %path.display(), "serve-config is malformed; treating as empty (no serve)");
            ServeConfig::default()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ServeConfig::default(),
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "serve-config unreadable; treating as empty");
            ServeConfig::default()
        }
    }
}

/// Persist the serve config for the given profile. Only the background part is written: a
/// foreground serve lives as long as its watch session, never across a restart.
pub async fn save(cfg: &ServeConfig, state_dir: &Path, profile_id: &str) -> std::io::Result<()> {
    let path = config_path(state_dir, profile_id);
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let bytes = serde_json::to_vec_pretty(&background(cfg)).expect("serve config serialize");
    // Never a cut file, which `load` would discard back to an empty serve config (silently
    // un-serving a node after a crash).
    crate::atomicfile::write(&path, &bytes).await
}

/// Go tailcfg/tailcfg.go:1062-1070, ipn/serve.go:497-512.
pub fn service_host(name: &str, node: &str) -> anyhow::Result<String> {
    let label = ts_control::validate_service_name(name)
        .context("invalid service name, expected svc:<dns-label>")?;
    Ok(match node.trim_end_matches('.').split_once('.') {
        Some((_, suffix)) => format!("{label}.{suffix}"),
        None => label.to_owned(),
    })
}

// Go ipn/ipnlocal/serve.go:611-647,671-705. Each plan belongs to exactly one VIP.
struct Endpoint {
    mode: tailscale::ServiceMode,
    tls: bool,
    target: ServiceTarget,
}

enum ServiceTarget {
    Tcp(String),
    Web(WebServerConfig),
}

fn service_plan(service: &ServiceConfig, host: &str) -> anyhow::Result<Vec<Endpoint>> {
    ensure!(
        !service.tun,
        "TUN service forwarding is not supported by this build"
    );
    let mut plan = Vec::new();
    let mut web_count = 0;
    for (key, h) in &service.tcp {
        let port = key.parse::<u16>()?;
        ensure!(
            port != 0 && key == &port.to_string(),
            "invalid service port {key:?}"
        );
        ensure!(
            h.proxy_protocol == 0
                && h.text.is_none()
                && h.redirect.is_none()
                && h.mounts.is_empty(),
            "unsupported service TCP handler on port {port}"
        );
        let (mode, target) = if h.http || h.https {
            ensure!(
                h.http != h.https && h.terminate_tls.is_empty() && h.tcp_forward.is_empty(),
                "conflicting service handlers on port {port}"
            );
            let web = service
                .web
                .get(&format!("{host}:{port}"))
                .context("missing Web handlers for the service FQDN and port")?;
            ensure!(!web.handlers.is_empty(), "empty service Web handlers");
            for (mount, handler) in &web.handlers {
                ensure!(
                    mount.starts_with('/')
                        && !mount.contains("//")
                        && !mount.split('/').any(|s| matches!(s, "." | "..")),
                    "invalid service mount {mount:?}"
                );
                let set = [&handler.proxy, &handler.text, &handler.redirect];
                ensure!(
                    handler.path.is_empty() && set.iter().filter(|s| !s.is_empty()).count() == 1,
                    "expected one service proxy, text or redirect handler"
                );
                if !handler.redirect.is_empty() {
                    service_redirect(&handler.redirect)?;
                }
                if !handler.proxy.is_empty() {
                    service_backend(&handler.proxy)?;
                }
            }
            web_count += 1;
            (
                tailscale::ServiceMode::Http { port },
                ServiceTarget::Web(web.clone()),
            )
        } else {
            ensure!(
                h.terminate_tls.is_empty() || h.terminate_tls == host,
                "service TLS name must match {host}"
            );
            let addr = h.tcp_forward.parse::<hyper::http::uri::Authority>()?;
            ensure!(
                !addr.host().is_empty()
                    && !h.tcp_forward.starts_with("unix:")
                    && !h.tcp_forward.contains('@')
                    && addr.port_u16().is_some_and(|p| p != 0),
                "expected service TCP target host:port"
            );
            (
                tailscale::ServiceMode::Tcp { port },
                ServiceTarget::Tcp(h.tcp_forward.clone()),
            )
        };
        plan.push(Endpoint {
            mode,
            tls: h.https || !h.terminate_tls.is_empty(),
            target,
        });
    }
    ensure!(service.web.len() == web_count, "orphan service Web entry");
    Ok(plan)
}

/// Whether writing `new` over `old` deletes every saved service or every drain setting. That is what
/// a client that does not know these fields does on any edit, because it drops them on decode.
pub(crate) fn drops_saved_services(old: &ServeConfig, new: &ServeConfig) -> bool {
    (!old.services.is_empty() && new.services.is_empty())
        || (!old.drained_services.is_empty() && new.drained_services.is_empty())
}

// Go cmd/tailscale/cli/serve_v2.go:400-411,478-489. Allow drain and removal even
// after a transport or tag change. The engine checks the tags again on every bind.
pub(super) async fn validate_services(
    old: &ServeConfig,
    cfg: &ServeConfig,
    node: &str,
    tun: bool,
    device: Option<&tailscale::Device>,
) -> anyhow::Result<()> {
    ensure!(
        cfg.foreground
            .values()
            .all(|f| f.services.is_empty() && f.drained_services.is_empty()),
        "services require background mode"
    );
    ensure!(
        cfg.drained_services
            .iter()
            .all(|n| cfg.services.contains_key(n)),
        "cannot drain an unknown service"
    );
    let mut activating = false;
    for (name, service) in &cfg.services {
        let host = service_host(name, node)?;
        if old.services.get(name) != Some(service)
            || (old.drained_services.contains(name) && !cfg.drained_services.contains(name))
        {
            let plan = service_plan(service, &host)?;
            if !cfg.drained_services.contains(name) && !plan.is_empty() {
                ensure!(
                    cfg!(feature = "acme") || !plan.iter().any(|ep| ep.tls),
                    "TLS service hosting requires a daemon built with ACME support"
                );
                activating = true;
            }
        }
    }
    if activating {
        ensure!(
            !tun,
            "service hosting requires userspace networking, not TUN mode"
        );
        if let Some(dev) = device {
            let me = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.self_node()).await??;
            ensure!(!me.tags.is_empty(), "service hosts must be tagged nodes");
        }
    }
    Ok(())
}

/// Go tsnet/tsnet.go:1836-1936,1983-2076. Start all ports concurrently.
/// Control may wait for the full port set before assigning any of their VIPs.
/// The supervisor aborts and joins these tasks on reconfigure, drain or stop.
pub(super) fn arm_services(
    cfg: &ServeConfig,
    device: &Arc<tailscale::Device>,
    tun: bool,
    connections: &Connections,
    loops: &mut tokio::task::JoinSet<()>,
) {
    for (name, service) in &cfg.services {
        if cfg.drained_services.contains(name) {
            continue;
        }
        // `validate_services` refuses a new activation in TUN mode. A service saved in userspace
        // mode reaches this point when the profile later comes up with TUN.
        if tun {
            tracing::warn!(
                service = %name,
                "serve: service hosting requires userspace networking, not TUN mode; not served"
            );
            continue;
        }
        // The first network map may still be in flight at startup. Group by the
        // stored name, then verify it against the live suffix before serving.
        let host = service
            .web
            .keys()
            .next()
            .and_then(|hp| hp.rsplit_once(':').map(|(h, _)| h))
            .or_else(|| {
                service
                    .tcp
                    .values()
                    .map(|h| h.terminate_tls.as_str())
                    .find(|h| !h.is_empty())
            })
            .unwrap_or_default();
        match service_plan(service, host) {
            Ok(plan) => {
                for endpoint in plan {
                    let Some(route) = Route::service(name, service, endpoint.mode.port()) else {
                        continue;
                    };
                    loops.spawn(run_service(
                        device.clone(),
                        name.clone(),
                        host.to_owned(),
                        endpoint,
                        connections.port(route),
                    ));
                }
            }
            Err(error) => tracing::warn!(%name, %error, "serve: cannot arm service"),
        }
    }
}

/// How long a client of a service may take for its TLS handshake, as long as the engine gives a Funnel
/// client. Without it, clients that connect and send nothing keep their places on the port.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

const VIP_WAIT_WARN: Duration = Duration::from_secs(30);

// Go tsnet/tsnet.go:1983-2076 and ipn/ipnlocal/serve.go:529-559 keep a service
// advertised until it is drained, cleared or stopped; approval in the admin
// console can take any time. So wait without a deadline and only log once when
// the VIP is slow. The future owns the engine advertisement guard, so the
// supervisor's abort on reconfigure, drain or stop still releases it.
async fn wait_for_vip<T>(
    name: &str,
    port: u16,
    listen: impl Future<Output = Result<T, tailscale::ServiceError>>,
) -> anyhow::Result<T> {
    let mut listen = std::pin::pin!(listen);
    tokio::select! {
        result = &mut listen => return Ok(result?),
        () = tokio::time::sleep(VIP_WAIT_WARN) => {
            tracing::info!(%name, port, "serve: still waiting for control to assign the service VIP");
        }
    }
    Ok(listen.await?)
}

async fn run_service(
    device: Arc<tailscale::Device>,
    name: String,
    host: String,
    endpoint: Endpoint,
    connections: Arc<Port>,
) {
    let port = endpoint.mode.port();
    if endpoint.tls && !cfg!(feature = "acme") {
        tracing::warn!(%name, port, "serve: TLS services require ACME support");
        return;
    }
    let endpoint = Arc::new(endpoint);
    loop {
        let result: anyhow::Result<()> = async {
            let listener =
                wait_for_vip(&name, port, device.listen_service(&name, endpoint.mode)).await?;
            if !host.is_empty() {
                let node =
                    tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, device.self_node()).await??;
                ensure!(
                    host == ts_control::service_fqdn(&node, &name),
                    "service DNS name changed"
                );
            }
            let tls = if endpoint.tls {
                Some(
                    device
                        .listen_tls(&tailscale::ServeConfig {
                            name: host.clone(),
                            port,
                            target: tailscale::ServeTarget::Accept,
                        })
                        .await?,
                )
            } else {
                None
            };
            loop {
                let stream = listener.accept().await?;
                let peer = stream.remote_addr().ip();
                let source = Source::peer(&device, peer).await;
                let (tls, host, endpoint) = (tls.clone(), host.clone(), endpoint.clone());
                // A drain closes just the listener. Accepted streams own no Device or
                // advertisement.
                let client = Client::new(peer, Arc::downgrade(&device));
                connections.run(source, async move {
                    let serve = async {
                        if let Some(tls) = tls {
                            let stream =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, tls.accept(stream))
                                    .await
                                    .context("timed out in the TLS handshake")??;
                            ensure!(
                                stream
                                    .get_ref()
                                    .1
                                    .server_name()
                                    .is_some_and(|s| s.eq_ignore_ascii_case(&host)),
                                "unexpected service SNI"
                            );
                            service_connection(stream, endpoint, client).await
                        } else {
                            service_connection(stream, endpoint, client).await
                        }
                    };
                    if let Err(error) = serve.await {
                        tracing::debug!(port, %error, "serve: service connection closed");
                    }
                });
            }
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%name, port, %error, "serve: service unavailable, retrying");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// Go ipn/ipnlocal/serve.go:895-930,1480-1509. An unqualified backend uses HTTP.
fn service_backend(raw: &str) -> anyhow::Result<url::Url> {
    let url = if raw.contains("://") {
        url::Url::parse(raw)?
    } else if raw.parse::<u16>().is_ok() {
        url::Url::parse(&format!("http://127.0.0.1:{raw}"))?
    } else {
        url::Url::parse(&format!("http://{raw}"))?
    };
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && !raw.starts_with("unix:")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.port_or_known_default() != Some(0)
            && url.fragment().is_none()
            && url.query().is_none(),
        "expected an HTTP or HTTPS service backend"
    );
    Ok(url)
}

use http_body_util::BodyExt as _;
use hyper::body::Body as _;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header,
};
use hyper_util::rt::TokioIo;
pub(crate) type WebResponse =
    Response<http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>>;

pub(crate) fn reply(status: u16, body: String) -> WebResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            http_body_util::Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .expect("static status and headers")
}

async fn service_connection<S>(
    stream: S,
    endpoint: Arc<Endpoint>,
    client: Client,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    if let ServiceTarget::Tcp(target) = &endpoint.target {
        return forward_tcp(stream, target).await;
    }
    let ServiceTarget::Web(web) = &endpoint.target else {
        unreachable!()
    };
    web_connection(stream, |req| async {
        match service_request(req, web, endpoint.tls, &client).await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::debug!(%error, "service backend failed");
                (reply(502, "Bad Gateway".into()), None)
            }
        }
    })
    .await
}

/// Serve the requests of one connection, and then the tunnel of an upgrade.
async fn web_connection<S, A>(
    stream: S,
    answer: impl Fn(Request<Incoming>) -> A,
) -> anyhow::Result<()>
where
    A: Future<Output = (WebResponse, Option<Tunnel>)>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let tunnel = Mutex::new(None);
    let service = hyper::service::service_fn(|req| {
        let answer = answer(req);
        async {
            let (response, upgraded) = answer.await;
            *tunnel.lock().unwrap() = upgraded;
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    http_server()
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await?;
    // Run it here and not in a task of its own, so that it counts as a connection of this port.
    let tunnel = tunnel.into_inner().unwrap();
    match tunnel {
        Some(tunnel) => tunnel.await,
        None => Ok(()),
    }
}

/// Forward a TCP connection to `target`, a `host:port` (Go `tcpHandlerForServeTCP`,
/// `ipn/ipnlocal/serve.go:694-748`: only the dial has a time limit).
pub(super) async fn forward_tcp<S>(stream: S, target: &str) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let local = dial_backend(tokio::net::TcpStream::connect(target)).await?;
    Ok(splice(stream, local).await?)
}

/// How long a connection may stay without a byte after one side has finished.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How long an HTTP client may take to send the head of a request, the first one or the next one.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Copy both ways until both sides have finished. A connection has no time limit, in use or idle, as
/// in Go.
///
/// Go closes both sides when the first one finishes (`forwardTCPWithProxyProtocol`,
/// `ipn/ipnlocal/serve.go:823-837`), which can cut off an answer. Here the other side can go on. But a
/// connection that only one side still holds must not stay for ever, so from then on it ends
/// after [`IDLE_TIMEOUT`] without a byte.
pub(crate) async fn splice<A, B>(a: A, b: B) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let moved = Mutex::new(tokio::time::Instant::now());
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let mut there = std::pin::pin!(copy_to_end(&mut a_read, &mut b_write, &moved));
    let mut back = std::pin::pin!(copy_to_end(&mut b_read, &mut a_write, &moved));
    let there_is_done = tokio::select! {
        done = &mut there => done.map(|()| true)?,
        done = &mut back => done.map(|()| false)?,
    };
    // The quiet time counts from here, however long both sides were quiet before.
    stamp(&moved);
    let mut rest = std::pin::pin!(async {
        if there_is_done {
            back.await
        } else {
            there.await
        }
    });
    loop {
        let last = *moved.lock().unwrap_or_else(PoisonError::into_inner);
        if last.elapsed() >= IDLE_TIMEOUT {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        if let Ok(done) = tokio::time::timeout_at(last + IDLE_TIMEOUT, &mut rest).await {
            return done;
        }
    }
}

fn stamp(moved: &Mutex<tokio::time::Instant>) {
    *moved.lock().unwrap_or_else(PoisonError::into_inner) = tokio::time::Instant::now();
}

/// Copy until `from` ends, then end `to`. `moved` gets the time of each write that takes bytes, also
/// when it takes only some of them.
async fn copy_to_end(
    from: &mut (impl tokio::io::AsyncRead + Unpin),
    to: &mut (impl tokio::io::AsyncWrite + Unpin),
    moved: &Mutex<tokio::time::Instant>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut buf = vec![0; 8 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        let mut left = &buf[..n];
        while !left.is_empty() {
            let taken = to.write(left).await?;
            if taken == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            left = &left[taken..];
            stamp(moved);
        }
        to.flush().await?;
    }
}

/// The HTTP/1 server that faces a client. Header names are written the way Go writes them.
///
/// A request has no time limit once its head is there. Go has no limit for the head either.
pub(crate) fn http_server() -> hyper::server::conn::http1::Builder {
    let mut server = hyper::server::conn::http1::Builder::new();
    server
        .title_case_headers(true)
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(REQUEST_HEAD_TIMEOUT);
    server
}

/// What a public connection carries after the backend agreed to an upgrade.
pub(crate) type Tunnel = std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

/// Serve the requests of one public Funnel connection from `backend`, a `host:port`. `client` is the
/// address the relay gave for the public client.
///
/// Go serves a Funnel connection with the web handler that also serves the tailnet
/// (`ipn/ipnlocal/serve.go:511-514,1169-1186`), so each request is read here and marked as public. A
/// backend can then trust the identity headers, which only a tailnet client gets.
pub(super) async fn funnel_connection<S>(
    stream: S,
    backend: &str,
    client: Option<std::net::IpAddr>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    web_connection(stream, |req| async {
        match funnel_request(req, backend, client).await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(%backend, %error, "funnel: the local backend failed");
                (reply(502, "Bad Gateway".into()), None)
            }
        }
    })
    .await
}

/// Check the target of a request as Go's server does, and bring it into the form `/path?query`, with the host in
/// the `Host` header. The answer is the one for a request that no handler gets.
fn check_target(req: &mut Request<Incoming>) -> anyhow::Result<Option<WebResponse>> {
    // Go's server refuses these before the handler sees them (`net/http/server.go`, `readRequest`).
    let hosts = req.headers().get_all(header::HOST).iter().count();
    if hosts > 1 || (hosts == 0 && req.version() == hyper::Version::HTTP_11) {
        return Ok(Some(reply(400, "Bad Request".into())));
    }
    // Go's server answers this one itself (`globalOptionsHandler`).
    if req.method() == hyper::Method::OPTIONS && req.uri().path() == "*" {
        let mut answer = reply(200, String::new());
        answer.headers_mut().remove(header::CONTENT_TYPE);
        return Ok(Some(answer));
    }
    // CONNECT names no path, so no handler matches (`serve.go:883-891`).
    if req.method() == hyper::Method::CONNECT || !req.uri().path().starts_with('/') {
        return Ok(Some(reply(404, "Not Found".into())));
    }
    // In an absolute target the name in the target counts, not the header (Go `Request.Host`).
    if let Some(authority) = req.uri().authority() {
        let host = authority.as_str().rsplit('@').next().unwrap_or_default();
        let host = header::HeaderValue::from_str(host)?;
        req.headers_mut().insert(header::HOST, host);
    }
    if let Some(target) = req.uri().path_and_query().cloned() {
        *req.uri_mut() = target.into();
    }
    Ok(None)
}

/// The protocol that a client may switch to, and its side of the connection.
///
/// A request with a body does not switch. hyper reads what follows as the body, so the first bytes of the new
/// protocol would get lost. The request goes on without the upgrade, which RFC 9110 section 7.8 allows.
pub(crate) fn client_upgrade(
    req: &mut Request<Incoming>,
) -> anyhow::Result<(Option<header::HeaderValue>, hyper::upgrade::OnUpgrade)> {
    let protocol = upgrade_protocol(req.headers());
    let is_printable =
        |p: &header::HeaderValue| p.as_bytes().iter().all(|b| matches!(b, b' '..=b'~'));
    ensure!(
        protocol.as_ref().is_none_or(is_printable),
        "the client asked for an invalid protocol"
    );
    let may_switch = req.version() == hyper::Version::HTTP_11 && req.body().is_end_stream();
    let protocol = protocol.filter(|p| may_switch && !is_http(p));
    Ok((protocol, hyper::upgrade::on(req)))
}

/// Send one public request to `backend`. Go `ReverseProxy` with the `Rewrite` of
/// `ipn/ipnlocal/serve.go:989-1016`.
async fn funnel_request(
    mut req: Request<Incoming>,
    backend: &str,
    client: Option<std::net::IpAddr>,
) -> anyhow::Result<(WebResponse, Option<Tunnel>)> {
    if let Some(answer) = check_target(&mut req)? {
        return Ok((answer, None));
    }
    let (protocol, client_side) = client_upgrade(&mut req)?;

    clean_request(req.headers_mut(), true);
    let headers = req.headers_mut();
    if let Some(host) = headers.get(header::HOST).cloned() {
        headers.insert("x-forwarded-host", host);
    } else {
        headers.insert(header::HOST, backend.parse()?);
    }
    headers.insert(
        "x-forwarded-proto",
        header::HeaderValue::from_static("https"),
    );
    if let Some(client) = client {
        headers.insert("x-forwarded-for", client.to_string().parse()?);
    }
    headers.insert(
        "tailscale-funnel-request",
        header::HeaderValue::from_static("?1"),
    );
    if let Some(protocol) = &protocol {
        set_upgrade(headers, protocol);
    }
    // As Go's transport, whatever the client speaks.
    *req.version_mut() = hyper::Version::HTTP_11;

    let socket = dial_backend(tokio::net::TcpStream::connect(backend)).await?;
    let response = send_to_backend(socket, req, true).await?;
    answer_client(response, protocol, client_side)
}

/// Make the answer of a backend the answer for the client, with a tunnel when both agreed to the
/// upgrade to `protocol`.
pub(crate) fn answer_client(
    mut response: Response<Incoming>,
    protocol: Option<header::HeaderValue>,
    client_side: hyper::upgrade::OnUpgrade,
) -> anyhow::Result<(WebResponse, Option<Tunnel>)> {
    *response.version_mut() = hyper::Version::HTTP_11;
    let switched = upgrade_protocol(response.headers());
    let backend_side = hyper::upgrade::on(&mut response);
    clean_headers(response.headers_mut(), false);
    if response.status() != hyper::StatusCode::SWITCHING_PROTOCOLS {
        return Ok((response.map(|b| b.boxed_unsync()), None));
    }
    // Go `handleUpgradeResponse`: only to the protocol that the client asked for.
    let protocol = protocol
        .filter(|asked| {
            switched.is_some_and(|got| got.as_bytes().eq_ignore_ascii_case(asked.as_bytes()))
        })
        .context("the backend switched to a protocol that was not asked for")?;
    set_upgrade(response.headers_mut(), &protocol);
    let tunnel = async move {
        let (client, backend) = tokio::try_join!(client_side, backend_side)?;
        Ok(splice(TokioIo::new(client), TokioIo::new(backend)).await?)
    };
    Ok((
        response.map(|b| b.boxed_unsync()),
        Some(Box::pin(tunnel) as Tunnel),
    ))
}

/// The protocol a message asks to switch to, when its `Connection` header names the upgrade (Go
/// `upgradeType`, `net/http/httputil/reverseproxy.go`). An empty one is no protocol.
pub(crate) fn upgrade_protocol(headers: &hyper::HeaderMap) -> Option<header::HeaderValue> {
    let named = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
    let protocol = headers.get(header::UPGRADE);
    protocol.filter(|p| named && !p.is_empty()).cloned()
}

pub(crate) fn set_upgrade(headers: &mut hyper::HeaderMap, protocol: &header::HeaderValue) {
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("Upgrade"),
    );
    headers.insert(header::UPGRADE, protocol.clone());
}

/// Whether `protocol` offers another version of HTTP, such as `h2c`. The proxy ignores such an
/// upgrade, which RFC 9110 section 7.8 allows, because it would not see the requests that follow.
/// The engine's Serve proxy does not pass them on either.
pub(crate) fn is_http(protocol: &header::HeaderValue) -> bool {
    protocol.as_bytes().split(|&b| b == b',').any(|offer| {
        let name = offer.split(|&b| b == b'/').next().unwrap_or_default();
        [&b"h2c"[..], b"h2", b"http"]
            .iter()
            .any(|http| name.trim_ascii().eq_ignore_ascii_case(http))
    })
}

// Go ipn/ipnlocal/serve.go:854-890,1297-1311. Match a whole path segment.
// Refuse ambiguous escaped separators and traversal before choosing a backend.
fn service_mount<'a>(web: &'a WebServerConfig, path: &str) -> Option<(&'a str, &'a HttpHandler)> {
    let lower = path.to_ascii_lowercase();
    if !path.starts_with('/')
        || path.contains(['\\'])
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower
            .replace("%2e", ".")
            .split('/')
            .any(|s| matches!(s, "." | ".."))
    {
        return None;
    }
    web.handlers
        .iter()
        .filter(|(mount, _)| {
            let prefix = mount.trim_end_matches('/');
            path.strip_prefix(prefix)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        })
        .max_by_key(|(mount, _)| (mount.as_str() == path, mount.len()))
        .map(|(mount, h)| (mount.as_str(), h))
}

// Go httputil.ReverseProxy and ipn/ipnlocal/serve.go:989-1016,1149-1207,1226-1229.
// Never forward caller-provided identity, including underscore variants. Header names are in lower
// case here, and removing a name removes each of its values.
// `Trailer` stays, because hyper sends only the trailers that it names. Go announces them again.
pub(crate) fn clean_headers(headers: &mut hyper::HeaderMap, request: bool) {
    // hyper reads the body as chunked when both are there. The length must not go along.
    if headers.contains_key(header::TRANSFER_ENCODING) {
        headers.remove(header::CONTENT_LENGTH);
    }
    let mut remove = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse::<header::HeaderName>().ok())
        // Go keeps Host outside the header map, so `Connection: host` cannot
        // strip it (ipn/ipnlocal/serve.go:1008, httputil.ReverseProxy). The same for the trailers.
        .filter(|name| name != header::HOST && name != header::TRAILER)
        .collect::<Vec<_>>();
    for key in headers.keys() {
        let k = key.as_str().replace('_', "-");
        if matches!(
            k.as_str(),
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "transfer-encoding"
                | "upgrade"
        ) || (request && is_identity(&k))
        {
            remove.push(key.clone());
        }
    }
    for key in remove {
        headers.remove(key);
    }
    if request && headers.contains_key(header::TRAILER) {
        let names = headers.get_all(header::TRAILER).iter();
        let names = names
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','));
        let names = names.map(str::trim).filter(|name| {
            let name = name.to_ascii_lowercase().replace('_', "-");
            !name.is_empty() && !is_identity(&name)
        });
        let names = names.collect::<Vec<_>>().join(", ");
        headers.remove(header::TRAILER);
        if let Ok(names) = names.parse::<header::HeaderValue>()
            && !names.is_empty()
        {
            headers.insert(header::TRAILER, names);
        }
    }
}

/// Whether `name`, in lower case and with `-` for `_`, tells a backend who the client is.
fn is_identity(name: &str) -> bool {
    name.starts_with("tailscale-")
        || matches!(
            name,
            "forwarded" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"
        )
}

/// [`clean_headers`] for a request, with Go's `Te: trailers` for a client that takes trailers.
pub(crate) fn clean_request(headers: &mut hyper::HeaderMap, identity: bool) {
    let trailers = headers
        .get_all(header::TE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"trailers"));
    clean_headers(headers, identity);
    if trailers {
        headers.insert(header::TE, header::HeaderValue::from_static("trailers"));
    }
}

/// The client of a service.
pub(super) struct Client {
    address: std::net::IpAddr,
    /// Who it is, asked for each request, as in Go. If control gives the address to another node while a connection
    /// is open, a request that was sent before gets the name of the new node.
    pub(super) user: Box<dyn Fn() -> UserLookup + Send + Sync>,
}

pub(super) type UserLookup =
    std::pin::Pin<Box<dyn Future<Output = Option<tailscale::UserProfile>> + Send>>;

impl Client {
    /// Go `addTailscaleIdentityHeaders` (`ipn/ipnlocal/serve.go:1189-1207`): only the user of a node has a name,
    /// not a tagged node, and not a host behind a subnet router.
    pub(super) fn new(
        address: std::net::IpAddr,
        device: std::sync::Weak<tailscale::Device>,
    ) -> Self {
        let user = move || {
            let device = device.upgrade();
            Box::pin(async move {
                let who = async { device?.whois((address, 0).into()).await.ok()? };
                let who = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, who).await;
                let who = who.ok()??;
                who.user_profile.filter(|_| who.node.tags.is_empty())
            }) as UserLookup
        };
        Self {
            address,
            user: Box::new(user),
        }
    }
}

/// Tell the backend who the client is, with the headers of Go `addTailscaleIdentityHeaders`. What the client sent
/// under these names is gone already ([`clean_headers`]).
fn add_user(headers: &mut hyper::HeaderMap, user: &tailscale::UserProfile) {
    let text = |text: &Option<String>| text.clone().unwrap_or_default();
    for (name, value) in [
        ("tailscale-user-login", q_encode(&user.login_name)),
        ("tailscale-user-name", q_encode(&text(&user.display_name))),
        ("tailscale-user-profile-pic", text(&user.profile_pic_url)),
        (
            "tailscale-headers-info",
            "https://tailscale.com/s/serve-headers".to_owned(),
        ),
    ] {
        // Control does not check the URL of the picture.
        if let Ok(value) = value.parse::<header::HeaderValue>() {
            headers.insert(name, value);
        }
    }
}

/// Go `mime.QEncoding.Encode("utf-8", text)`: RFC 2047 for a text that is not plain ASCII, in words of up to 75
/// characters.
fn q_encode(text: &str) -> String {
    const WORD: usize = 75 - "=?utf-8?q?".len() - "?=".len();
    if text.chars().all(|c| matches!(c, ' '..='~' | '\t')) {
        return text.to_owned();
    }
    let mut words = vec![String::new()];
    for c in text.chars() {
        let encoded = match c {
            ' ' => "_".to_owned(),
            '!'..='~' if !matches!(c, '=' | '?' | '_') => c.to_string(),
            _ => {
                let bytes = c.to_string().into_bytes();
                bytes.iter().map(|b| format!("={b:02X}")).collect()
            }
        };
        if words.last().is_some_and(|w| w.len() + encoded.len() > WORD) {
            words.push(String::new());
        }
        words.last_mut().expect("one word").push_str(&encoded);
    }
    let words = words.iter().map(|w| format!("=?utf-8?q?{w}?="));
    words.collect::<Vec<_>>().join(" ")
}

/// The status and the target of a redirect: `<url>` or `<3xx>:<url>` (Go `parseRedirectWithCode`,
/// `ipn/ipnlocal/serve.go:1271-1281`). Go also takes a target that is relative to the path of the request.
fn service_redirect(redirect: &str) -> anyhow::Result<(hyper::StatusCode, &str)> {
    check_redirect_target(redirect)?;
    let code = redirect.split_once(':').filter(|(code, _)| {
        code.len() == 3 && code.starts_with('3') && code.bytes().all(|b| b.is_ascii_digit())
    });
    let (code, target) = code.unwrap_or(("302", redirect));
    let scheme = target.split_once(':').map(|(scheme, _)| scheme);
    let is_url = scheme.is_some_and(|s| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && (s.bytes()).all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    ensure!(
        target.starts_with('/') || is_url,
        "a service redirect needs a full URL or a path that starts with /, not {target:?}"
    );
    Ok((code.parse()?, target))
}

/// A `target` that is only a path, without `.`, `..` and double slashes, as Go `http.Redirect` sends it. `None` for
/// a target with a host, or one that Go's `url.Parse` refuses: these stay as they are.
fn clean_redirect(target: &str) -> Option<String> {
    let authority = target.strip_prefix("//").unwrap_or_default();
    let authority = authority.split(['/', '?', '#']).next()?;
    let has_host = !authority.rsplit('@').next()?.is_empty();
    let (url, fragment) = target.split_once('#').unwrap_or((target, ""));
    let path = url.split('?').next()?;
    let escapes_are_valid = |text: &str| {
        let mut parts = text.split('%').skip(1);
        parts.all(|part| {
            let hex = part.as_bytes().get(..2);
            hex.is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
    };
    let valid = escapes_are_valid(path) && escapes_are_valid(fragment);
    if !target.starts_with('/') || has_host || !valid {
        return None;
    }
    let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
    let mut names = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => drop(names.pop()),
            name => names.push(name),
        }
    }
    let mut clean = format!("/{}", names.join("/"));
    if path.ends_with('/') && !names.is_empty() {
        clean.push('/');
    }
    Some(clean + query)
}

/// Go `http.Redirect` to `target`, with the placeholders of `serveWebHandler` (`ipn/ipnlocal/serve.go:1297-1303`).
fn redirect_reply(
    method: &hyper::Method,
    (status, target): (hyper::StatusCode, &str),
    host: &str,
    request_uri: &str,
) -> anyhow::Result<WebResponse> {
    let target = target
        .replace("${HOST}", host)
        .replace("${REQUEST_URI}", request_uri);
    let target = clean_redirect(&target).unwrap_or(target);
    let location: String = target.bytes().fold(String::new(), |mut to, b| {
        match b {
            b if b.is_ascii() => to.push(b.into()),
            b => to.push_str(&format!("%{b:02x}")),
        }
        to
    });
    let mut body = String::new();
    if method == hyper::Method::GET && status != hyper::StatusCode::NOT_MODIFIED {
        let link = target
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;");
        let text = status.canonical_reason().unwrap_or_default();
        body = format!("<a href=\"{link}\">{text}</a>.\n\n");
    }
    let mut response = reply(status.as_u16(), body);
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, location.parse()?);
    headers.remove(header::CONTENT_TYPE);
    if matches!(*method, hyper::Method::GET | hyper::Method::HEAD)
        && status != hyper::StatusCode::NOT_MODIFIED
    {
        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    Ok(response)
}

async fn service_request(
    mut req: Request<Incoming>,
    web: &WebServerConfig,
    tls: bool,
    client: &Client,
) -> anyhow::Result<(WebResponse, Option<Tunnel>)> {
    let request_uri = req.uri().to_string();
    if let Some(answer) = check_target(&mut req)? {
        return Ok((answer, None));
    }
    let Some((mount, handler)) = service_mount(web, req.uri().path()) else {
        return Ok((reply(404, "Not Found".into()), None));
    };
    if !handler.text.is_empty() {
        return Ok((reply(200, handler.text.clone()), None));
    }
    if !handler.redirect.is_empty() {
        let host = req.headers().get(header::HOST);
        let host = host.and_then(|host| host.to_str().ok()).unwrap_or_default();
        let to = service_redirect(&handler.redirect)?;
        return Ok((redirect_reply(req.method(), to, host, &request_uri)?, None));
    }
    let (protocol, client_side) = client_upgrade(&mut req)?;
    let backend = service_backend(&handler.proxy)?;
    let path = req
        .uri()
        .path()
        .strip_prefix(mount.trim_end_matches('/'))
        .unwrap();
    let mut target = backend.path().trim_end_matches('/').to_owned();
    target.push_str(path);
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = req.uri().query() {
        target.push('?');
        target.push_str(query);
    }
    *req.uri_mut() = target.parse()?;
    clean_request(req.headers_mut(), true);
    // As Go's transport, whatever the client speaks. HTTP/1.1 needs a Host, and HTTP/1.0 may have none.
    *req.version_mut() = hyper::Version::HTTP_11;
    if let Some(host) = req.headers().get(header::HOST).cloned() {
        req.headers_mut().insert("x-forwarded-host", host);
    } else {
        let host = &backend[url::Position::BeforeHost..url::Position::AfterPort];
        req.headers_mut().insert(header::HOST, host.parse()?);
    }
    req.headers_mut()
        .insert("x-forwarded-for", client.address.to_string().parse()?);
    if tls {
        req.headers_mut().insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("https"),
        );
    }
    if let Some(user) = (client.user)().await {
        add_user(req.headers_mut(), &user);
    }
    if let Some(protocol) = &protocol {
        set_upgrade(req.headers_mut(), protocol);
    }
    let host = backend.host_str().unwrap().trim_matches(['[', ']']);
    let socket = dial_backend(tokio::net::TcpStream::connect((
        host,
        backend.port_or_known_default().unwrap(),
    )))
    .await?;
    let response = if backend.scheme() == "https" {
        let tls = tokio_rustls::TlsConnector::from(backend_tls_config()?);
        let socket = tls.connect(host.to_owned().try_into()?, socket).await?;
        send_to_backend(socket, req, true).await?
    } else {
        send_to_backend(socket, req, true).await?
    };
    answer_client(response, protocol, client_side)
}

// Go ipn/ipnlocal/serve.go:698 bounds a backend dial at 10 s.
const BACKEND_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

async fn dial_backend(
    dial: impl Future<Output = std::io::Result<tokio::net::TcpStream>>,
) -> anyhow::Result<tokio::net::TcpStream> {
    Ok(tokio::time::timeout(BACKEND_DIAL_TIMEOUT, dial)
        .await
        .context("timed out dialing the backend")??)
}

// Built once: the roots and provider never change at run time.
fn backend_tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Use the same explicit ring provider as crate::httpclient.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// Send `req` over a connection of its own. The answer comes back as the backend sent it. `identity`:
/// also keep the identity headers of the client out of the trailers, as [`clean_request`] does it for
/// the headers. hyper drops these trailers already, because `Trailer` no longer names them. This is the
/// second barrier.
pub(crate) async fn send_to_backend<S>(
    socket: S,
    mut req: Request<Incoming>,
    identity: bool,
) -> anyhow::Result<Response<Incoming>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(socket))
        .await?;
    tokio::spawn(async move {
        // It ends with the answer, or when the client goes away and drops the answer.
        let _ = connection.with_upgrades().await;
    });
    // No other request uses this connection. A backend must not look for one in what it did not read of the body.
    if !req.headers().contains_key(header::UPGRADE) {
        let close = header::HeaderValue::from_static("close");
        req.headers_mut().insert(header::CONNECTION, close);
    }
    // Without this, hyper sends no body for a GET or a HEAD.
    if !req.body().is_end_stream() && !req.headers().contains_key(header::CONTENT_LENGTH) {
        let chunked = header::HeaderValue::from_static("chunked");
        req.headers_mut().insert(header::TRANSFER_ENCODING, chunked);
    }
    let req = req.map(|body| {
        body.map_frame(move |mut frame| {
            if let Some(trailers) = frame.trailers_mut() {
                clean_headers(trailers, identity);
            }
            frame
        })
    });
    Ok(sender.send_request(req).await?)
}

/// Whether `message` has its last chunk and its trailers, if its head says that it is chunked.
#[cfg(test)]
pub(crate) fn is_whole_if_chunked(message: &[u8]) -> bool {
    let message = String::from_utf8_lossy(message).to_ascii_lowercase();
    !message.contains("\r\ntransfer-encoding: chunked\r\n")
        || (message.contains("\r\n0\r\n") && message.ends_with("\r\n\r\n"))
}

#[cfg(test)]
mod tests {
    /// A config whose one web handler is `h`, on `host:443`.
    fn web_with(h: HttpHandler) -> ServeConfig {
        let mut cfg = ServeConfig::default();
        let mut w = WebServerConfig::default();
        w.handlers.insert("/".into(), h);
        cfg.web.insert("host.example.ts.net:443".into(), w);
        cfg
    }

    #[test]
    fn path_and_unix_handlers_need_root_like_go() {
        // Go `authorizeServeConfigForGOOSAndUserContext` (`ipn/localapi/serve.go:80-108`) with
        // `connIsLocalAdmin` (`ipn/ipnserver/actor.go:238-248`): only uid 0, never the operator.
        let path = web_with(HttpHandler {
            path: "/etc".into(),
            ..Default::default()
        });
        let unix_proxy = web_with(HttpHandler {
            proxy: "unix:/run/app.sock".into(),
            ..Default::default()
        });
        let mut unix_tcp = ServeConfig::default();
        unix_tcp.tcp.insert(
            "5432".into(),
            TcpPortHandler {
                tcp_forward: "unix:/run/pg.sock".into(),
                ..Default::default()
            },
        );
        let mut unix_mount = ServeConfig::default();
        let mut h = TcpPortHandler {
            https: true,
            ..Default::default()
        };
        h.mounts.insert(
            "/".into(),
            WebMount::Proxy {
                to: "unix:/run/app.sock".into(),
            },
        );
        unix_mount.tcp.insert("443".into(), h);
        let mut fg = ServeConfig::default();
        fg.foreground.insert("session".into(), path.clone());
        let plain = web_with(HttpHandler {
            proxy: "http://127.0.0.1:3000".into(),
            ..Default::default()
        });

        assert!(has_path_handler(&path) && !is_serving_unix_any(&path));
        assert!(is_serving_unix_any(&unix_proxy) && !has_path_handler(&unix_proxy));
        assert!(is_serving_unix_any(&unix_tcp));
        assert!(is_serving_unix_any(&unix_mount));
        assert!(has_path_handler(&fg), "a foreground config counts too");
        assert!(!has_path_handler(&plain) && !is_serving_unix_any(&plain));

        let gated = cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "illumos",
            target_os = "solaris"
        ));
        for cfg in [&path, &unix_proxy, &unix_tcp, &unix_mount, &fg] {
            assert_eq!(
                serve_config_root_refusal(cfg, Some(0)),
                None,
                "root may: {cfg:?}"
            );
            for uid in [Some(1000), None] {
                let refusal = serve_config_root_refusal(cfg, uid);
                if gated {
                    assert_eq!(
                        refusal.as_deref(),
                        Some("must be root to serve a path or Unix socket"),
                        "{uid:?} must be refused: {cfg:?}"
                    );
                } else {
                    assert_eq!(refusal, None);
                }
            }
        }
        assert_eq!(serve_config_root_refusal(&plain, Some(1000)), None);
    }

    use super::*;
    use crate::ipn::profile::DEFAULT_PROFILE_ID;

    #[cfg(unix)]
    #[test]
    fn localapi_socket_identity_follows_relative_and_dotdot_paths_and_legacy_mounts() {
        // Go `isTailscaledSocket` (`ipn/ipnlocal/serve.go:933-947`) compares `os.Stat` identity, so
        // a `..` segment or a symlinked directory cannot hide the socket; a missing target or an
        // unknown socket path refuses nothing.
        let dir = std::env::temp_dir().join(format!("tailnetd-sock-ident-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        // Identity is all the check reads, so a plain file stands in for the bound socket.
        let sock = dir.join("tailnetd.sock");
        std::fs::write(&sock, b"").unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("dirlink")).unwrap();
        let tcp = |target: String| {
            let mut c = ServeConfig::default();
            set_tcp_forward(&mut c, 9000, target);
            c
        };
        let dotdot = format!("unix:{}/sub/../tailnetd.sock", dir.display());
        assert!(targets_localapi_socket(&tcp(dotdot), &sock));
        let via_dir_link = format!("unix:{}/dirlink/tailnetd.sock", dir.display());
        assert!(targets_localapi_socket(&tcp(via_dir_link), &sock));
        // A legacy `Mounts` proxy is a target too.
        let mut legacy = ServeConfig::default();
        legacy.tcp.insert(
            "443".into(),
            crate::localapi::TcpPortHandler {
                https: true,
                mounts: std::collections::BTreeMap::from([(
                    "/".into(),
                    crate::localapi::WebMount::Proxy {
                        to: format!("unix:{}", sock.display()),
                    },
                )]),
                ..Default::default()
            },
        );
        assert!(targets_localapi_socket(&legacy, &sock));
        // Not refused: a missing file, a non-`unix:` target, an unknown or vanished socket path.
        let direct = tcp(format!("unix:{}", sock.display()));
        assert!(!targets_localapi_socket(
            &tcp(format!("unix:{}/missing.sock", dir.display())),
            &sock
        ));
        assert!(!targets_localapi_socket(
            &tcp(sock.display().to_string()),
            &sock
        ));
        assert!(!targets_localapi_socket(&direct, Path::new("")));
        assert!(!targets_localapi_socket(&direct, &dir.join("gone.sock")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(start_paused = true)]
    async fn serve_service_vip_wait_keeps_the_advertisement_until_drain() {
        let hosted = Arc::new(ts_control::HostedServices::new());
        let pending = || {
            let guard = hosted.register("svc:app", 80).unwrap();
            async move {
                let _advertisement = guard;
                std::future::pending::<Result<(), tailscale::ServiceError>>().await
            }
        };
        let other = hosted.register("svc:app", 443).unwrap();
        let mut loops = tokio::task::JoinSet::new();
        loops.spawn(wait_for_vip("svc:app", 80, pending()));
        tokio::task::yield_now().await;
        assert_eq!(hosted.snapshot()["svc:app"].len(), 2);
        // A slow approval must not withdraw the advertisement (Go waits until
        // drain, clear or stop); the old 30 s deadline flapped it.
        tokio::time::sleep(VIP_WAIT_WARN * 10).await;
        assert!(loops.try_join_next().is_none());
        assert_eq!(hosted.snapshot()["svc:app"].len(), 2);
        loops.shutdown().await;
        assert_eq!(hosted.snapshot()["svc:app"].len(), 1);
        drop(other);
        assert!(hosted.snapshot().is_empty());
    }

    #[test]
    fn serve_service_config_ignores_unknown_fields() {
        let cfg: ServeConfig = serde_json::from_value(serde_json::json!({
            "Services": {"svc:app": {"TCP": {"80": {"HTTP": true}}, "Future": 1}}
        }))
        .unwrap();
        assert!(cfg.services["svc:app"].tcp["80"].http);
    }

    #[test]
    fn serve_service_proxy_keeps_host_named_in_connection() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(header::HOST, "app.example.ts.net".parse().unwrap());
        headers.insert(header::CONNECTION, "host, x-hop".parse().unwrap());
        headers.insert("x-hop", "1".parse().unwrap());
        clean_headers(&mut headers, true);
        assert_eq!(headers[header::HOST], "app.example.ts.net");
        assert!(!headers.contains_key("x-hop"));
        assert!(!headers.contains_key(header::CONNECTION));
    }

    #[tokio::test(start_paused = true)]
    async fn a_forwarded_connection_ends_only_when_nobody_uses_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const MINUTE: Duration = Duration::from_secs(60);
        let start = || {
            let (client, near) = tokio::io::duplex(64);
            let (far, backend) = tokio::io::duplex(64);
            (client, backend, tokio::spawn(splice(near, far)))
        };
        // Go ipn/ipnlocal/serve.go:823-837 copies without a deadline.
        let (mut client, mut backend, task) = start();
        for byte in 0..21 {
            tokio::time::sleep(MINUTE).await;
            client.write_u8(byte).await.unwrap();
            assert_eq!(backend.read_u8().await.unwrap(), byte, "minute {byte}");
        }
        tokio::time::sleep(24 * 60 * MINUTE).await;
        backend.write_u8(7).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 7, "after a quiet day");

        // The client has sent everything. The answer still arrives, however long it takes.
        client.shutdown().await.unwrap();
        assert_eq!(backend.read(&mut [0]).await.unwrap(), 0);
        for byte in 0..21 {
            tokio::time::sleep(MINUTE).await;
            backend.write_u8(byte).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), byte, "answer {byte}");
        }
        drop(backend);
        task.await.unwrap().unwrap();

        // One side has left and the other one says nothing.
        for client_leaves in [true, false] {
            let (client, backend, task) = start();
            let (left, _held) = if client_leaves {
                (client, backend)
            } else {
                (backend, client)
            };
            drop(left);
            let ended = tokio::time::timeout(2 * IDLE_TIMEOUT + MINUTE, task).await;
            let error = ended
                .expect("it gives its place back")
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        }

        // The quiet time starts at the last byte, or when the first side finishes.
        for last_byte in [true, false] {
            let (mut client, mut backend, task) = start();
            tokio::time::sleep(24 * 60 * MINUTE).await;
            client.shutdown().await.unwrap();
            assert_eq!(backend.read(&mut [0]).await.unwrap(), 0);
            if last_byte {
                tokio::time::sleep(MINUTE).await;
                backend.write_u8(7).await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), 7);
            }
            let quiet = tokio::time::Instant::now();
            assert!(task.await.unwrap().is_err());
            let minutes = quiet.elapsed().as_secs_f64() / 60.0;
            assert!((9.9..10.1).contains(&minutes), "{last_byte}: {minutes}");
        }

        // The client takes one byte a minute, far less than one read of the backend's data.
        let (mut client, mut backend, task) = start();
        client.shutdown().await.unwrap();
        let answer = tokio::spawn(async move { backend.write_all(&[7; 256]).await });
        for minute in 0..256 {
            tokio::time::sleep(MINUTE).await;
            assert_eq!(client.read_u8().await.unwrap(), 7, "minute {minute}");
        }
        answer.await.unwrap().unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_client_that_leaves_ends_the_request_at_the_backend() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap().to_string();
        for answer in ["", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhalf"] {
            let (mut client, server) = tokio::io::duplex(1024);
            let ask = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            client.write_all(ask).await.unwrap();
            let gone = async {
                let (mut at, _) = listener.accept().await.unwrap();
                at.read_buf(&mut Vec::new()).await.unwrap();
                at.write_all(answer.as_bytes()).await.unwrap();
                if !answer.is_empty() {
                    client.read_u8().await.unwrap();
                }
                drop(client);
                while at.read_buf(&mut Vec::new()).await.is_ok_and(|n| n > 0) {}
            };
            let both = async { tokio::join!(funnel_connection(server, &backend, None), gone) };
            let ended = tokio::time::timeout(Duration::from_secs(5), both).await;
            assert!(ended.is_ok(), "after {answer:?}");
        }
    }

    /// A client without a user, such as a tagged node.
    fn anybody() -> Client {
        Client {
            address: "127.0.0.1".parse().unwrap(),
            user: Box::new(|| Box::pin(async { None })),
        }
    }

    fn http_service(handler: HttpHandler) -> Arc<Endpoint> {
        let mut web = WebServerConfig::default();
        web.handlers.insert("/".into(), handler);
        Arc::new(Endpoint {
            mode: tailscale::ServiceMode::Http { port: 80 },
            tls: false,
            target: ServiceTarget::Web(web),
        })
    }

    fn to_backend(listener: &tokio::net::TcpListener) -> Arc<Endpoint> {
        http_service(HttpHandler {
            proxy: format!("http://{}", listener.local_addr().unwrap()),
            ..Default::default()
        })
    }

    /// A service that fails never dials the backend, and then the test must end.
    async fn accept(
        listener: &tokio::net::TcpListener,
    ) -> (tokio::net::TcpStream, std::net::SocketAddr) {
        let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        accepted.expect("the service dials the backend").unwrap()
    }

    /// Read up to the end of a head.
    async fn head(from: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        use tokio::io::AsyncReadExt as _;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(from.read_u8().await.unwrap());
        }
        String::from_utf8(head).unwrap()
    }

    /// The values are those of Go's `mime.QEncoding.Encode("utf-8", text)`.
    #[test]
    fn a_name_is_encoded_as_in_go() {
        for (text, want) in [
            ("", ""),
            ("alice@example.com", "alice@example.com"),
            ("a=b?c_d", "a=b?c_d"),
            ("tab\tx", "tab\tx"),
            ("Zoë Müller", "=?utf-8?q?Zo=C3=AB_M=C3=BCller?="),
            ("a=b?c_d é", "=?utf-8?q?a=3Db=3Fc=5Fd_=C3=A9?="),
            ("new\nline", "=?utf-8?q?new=0Aline?="),
            ("emoji 😀", "=?utf-8?q?emoji_=F0=9F=98=80?="),
            // One character more than a word can hold.
            (
                "éaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "=?utf-8?q?=C3=A9aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?= \
                 =?utf-8?q?a?=",
            ),
            (
                "日本語の名前がとても長い利用者のための表示名です",
                "=?utf-8?q?=E6=97=A5=E6=9C=AC=E8=AA=9E=E3=81=AE=E5=90=8D=E5=89=8D=E3=81=8C?= \
                 =?utf-8?q?=E3=81=A8=E3=81=A6=E3=82=82=E9=95=B7=E3=81=84=E5=88=A9=E7=94=A8?= \
                 =?utf-8?q?=E8=80=85=E3=81=AE=E3=81=9F=E3=82=81=E3=81=AE=E8=A1=A8=E7=A4=BA?= \
                 =?utf-8?q?=E5=90=8D=E3=81=A7=E3=81=99?=",
            ),
        ] {
            assert_eq!(q_encode(text), want, "{text}");
        }
    }

    /// The backend hears who the user is, and never what a client says about that.
    #[tokio::test]
    async fn a_service_backend_gets_the_user_of_the_client() {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = "Tailscale-User-Login: fake\r\nTAILSCALE_USER_NAME: fake\r\n\
                    Tailscale_User-Profile_Pic: fake\r\nTailscale-Headers-Info: fake\r\n\
                    Tailscale-Funnel-Request: fake\r\nTailscale-App-Capabilities: fake\r\n";
        let user = |picture: &str| tailscale::UserProfile {
            login_name: "zoë@example.com".into(),
            display_name: Some("Zoë".into()),
            profile_pic_url: Some(picture.into()),
            ..profile()
        };
        let named = "tailscale-user-login: =?utf-8?q?zo=C3=AB@example.com?=\r\ntailscale-user-name: =?utf-8?q?Zo=C3=AB?=\r\n";
        let info = "tailscale-headers-info: https://tailscale.com/s/serve-headers\r\n";
        for (user, want) in [
            (None, String::new()),
            (
                Some(user("https://example.com/p")),
                format!("{named}tailscale-user-profile-pic: https://example.com/p\r\n{info}"),
            ),
            (Some(user("a\r\nX-Evil: 1")), format!("{named}{info}")),
            (
                Some(profile()),
                format!(
                    "tailscale-user-login: \r\ntailscale-user-name: \r\n\
                     tailscale-user-profile-pic: \r\n{info}"
                ),
            ),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let who = Client {
                user: Box::new(move || {
                    let user = user.clone();
                    Box::pin(async move { user })
                }),
                ..anybody()
            };
            let ask = format!("GET / HTTP/1.1\r\nHost: app\r\n{fake}\r\n");
            client.write_all(ask.as_bytes()).await.unwrap();
            let served = tokio::spawn(service_connection(server, to_backend(&listener), who));
            let (mut at, _) = accept(&listener).await;
            let sent = head(&mut at).await;
            let mut got = String::new();
            for line in sent.split_inclusive("\r\n") {
                let (name, value) = line.split_once(':').unwrap_or((line, ""));
                let name = name.to_ascii_lowercase();
                if name.starts_with("tailscale") {
                    got += &format!("{name}:{value}");
                }
            }
            assert_eq!(got, want, "{sent}");
            assert!(!sent.contains("fake") && !sent.contains("Evil"), "{sent}");
            served.abort();
        }
    }

    fn profile() -> tailscale::UserProfile {
        tailscale::UserProfile {
            id: 40,
            login_name: String::new(),
            display_name: None,
            profile_pic_url: None,
            groups: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_service_redirects_as_go() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let link = |to: &str, text: &str| format!("<a href=\"{to}\">{text}</a>.\n\n");
        for (redirect, ask, status, location, body) in [
            (
                "https://example.com/new",
                "GET /old",
                "302 Found",
                "https://example.com/new",
                link("https://example.com/new", "Found"),
            ),
            (
                "301:https://${HOST}/<f>${REQUEST_URI}",
                "GET /a\"b?c=d&e='",
                "301 Moved Permanently",
                "https://app:80/<f>/a\"b?c=d&e='",
                link(
                    "https://app:80/&lt;f&gt;/a&#34;b?c=d&amp;e=&#39;",
                    "Moved Permanently",
                ),
            ),
            (
                "308:/é",
                "GET /",
                "308 Permanent Redirect",
                "/%c3%a9",
                link("/é", "Permanent Redirect"),
            ),
            (
                "307:/new",
                "POST /",
                "307 Temporary Redirect",
                "/new",
                String::new(),
            ),
            ("/new", "HEAD /", "302 Found", "/new", String::new()),
            (
                "304:/new",
                "GET /",
                "304 Not Modified",
                "/new",
                String::new(),
            ),
            (
                "/archive/${REQUEST_URI}",
                "GET /today?q=/a/../b",
                "302 Found",
                "/archive/today?q=/a/../b",
                link("/archive/today?q=/a/../b", "Found"),
            ),
        ] {
            let endpoint = http_service(HttpHandler {
                redirect: redirect.into(),
                ..Default::default()
            });
            let (mut client, server) = tokio::io::duplex(4096);
            let ask = format!("{ask} HTTP/1.1\r\nHost: app:80\r\nConnection: close\r\n\r\n");
            client.write_all(ask.as_bytes()).await.unwrap();
            service_connection(server, endpoint, anybody())
                .await
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).await.unwrap();
            let (head, rest) = got.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{got}");
            assert!(
                head.contains(&format!("\r\nLocation: {location}\r\n")),
                "{got}"
            );
            assert_eq!(rest, body, "{got}");
            let html = head.contains("\r\nContent-Type: text/html; charset=utf-8");
            let has_type = !ask.starts_with("POST") && !status.starts_with("304");
            assert_eq!(html, has_type, "{got}");
            assert_eq!(html, head.contains("Content-Type"), "{got}");
        }
        for (redirect, ok) in [
            ("https://a.example/", true),
            ("399:/", true),
            ("com.example.app://open", true),
            ("a+b-c://open", true),
            ("mailto:help@example.com", true),
            ("301:tel:+15551234567", true),
            ("1a://open", false),
            (":open", false),
            ("new/page:1", false),
            ("a?b=c:d", false),
            ("200:https://a.example/", false),
            ("new/page", false),
            ("${REQUEST_URI}", false),
            ("a?b=http://c", false),
            ("https://a.example/\r\nX: 1", false),
        ] {
            assert_eq!(service_redirect(redirect).is_ok(), ok, "{redirect}");
            let service = serde_json::from_value(serde_json::json!({
                "TCP": {"80": {"HTTP": true}},
                "Web": {"app:80": {"Handlers": {"/": {"Redirect": redirect}}}},
            }));
            let plan = service_plan(&service.unwrap(), "app");
            assert_eq!(plan.is_ok(), ok, "{redirect}");
        }
    }

    /// The targets are those of Go's `http.Redirect`.
    #[test]
    fn a_redirect_to_a_path_is_cleaned_as_in_go() {
        for (target, want) in [
            ("/", "/"),
            ("/a/../b", "/b"),
            ("/a/../b/", "/b/"),
            ("/a/./b//c", "/a/b/c"),
            ("/../..", "/"),
            ("/a/..", "/"),
            ("/a/../", "/"),
            ("/archive//today?q=/a/../b", "/archive/today?q=/a/../b"),
            ("//host/a/../b", "//host/a/../b"),
            ("///a", "/a"),
            ("/a/../%zz", "/a/../%zz"),
            ("/a/../b#x", "/b#x"),
            ("/a/../b#%z", "/a/../b#%z"),
            ("/a/../b?q=%z", "/b?q=%z"),
            ("//", "/"),
            ("//a@/b", "/a@/b"),
        ] {
            assert_eq!(
                clean_redirect(target).as_deref().unwrap_or(target),
                want,
                "{target}"
            );
        }
    }

    /// Both sides of an upgrade can send at once, and the end of one side reaches the other.
    #[tokio::test]
    async fn a_service_carries_a_websocket_until_the_client_leaves() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let served = tokio::spawn(service_connection(server, to_backend(&listener), anybody()));
        let exchange = async {
            let ask = b"GET /ws HTTP/1.1\r\nHost: app\r\nConnection: keep-alive, Upgrade\r\n\
                        Upgrade: websocket\r\nSec-WebSocket-Key: a\r\n\r\n";
            client.write_all(ask).await.unwrap();
            let (mut at, _) = listener.accept().await.unwrap();
            let asked = head(&mut at).await.to_ascii_lowercase();
            assert!(asked.contains("\r\nconnection: upgrade\r\n"), "{asked}");
            assert!(asked.contains("\r\nupgrade: websocket\r\n"), "{asked}");
            assert!(asked.contains("\r\nsec-websocket-key: a\r\n"), "{asked}");
            // The first bytes of the backend come with its answer.
            let answer = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                           Upgrade: WebSocket\r\nSec-WebSocket-Accept: b\r\n\r\nhello";
            at.write_all(answer).await.unwrap();
            let got = head(&mut client).await.to_ascii_lowercase();
            assert!(got.starts_with("http/1.1 101 "), "{got}");
            assert!(got.contains("\r\nsec-websocket-accept: b\r\n"), "{got}");
            let mut bytes = [0; 5];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"hello");
            client.write_all(b"there").await.unwrap();
            at.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"there");
            drop(client);
            assert_eq!(at.read(&mut bytes).await.unwrap(), 0);
            drop(at);
        };
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, exchange).await.unwrap();
        let ended = tokio::time::timeout(limit, served).await;
        ended.expect("the connection ends").unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_service_opens_a_websocket_only_when_the_backend_agrees() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket";
        // (version and headers of the client, whether the backend hears of it, its answer, the answer for the client)
        for (ask, heard, answer, want) in [
            (
                format!("1.1\r\n{upgrade}"),
                true,
                "403 Forbidden\r\nContent-Length: 0",
                "403",
            ),
            (
                format!("1.1\r\n{upgrade}"),
                true,
                "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other",
                "502",
            ),
            // Not an upgrade: a body, no name, no `Connection`, an old version, or another version of HTTP.
            (
                format!("1.1\r\n{upgrade}\r\nContent-Length: 2"),
                false,
                "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket",
                "502",
            ),
            (
                format!("1.1\r\n{upgrade}\r\nTransfer-Encoding: chunked"),
                false,
                "200 OK\r\nContent-Length: 0",
                "200",
            ),
            (
                "1.1\r\nConnection: Upgrade\r\nUpgrade: ".into(),
                false,
                "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ",
                "502",
            ),
            (
                "1.1\r\nUpgrade: websocket".into(),
                false,
                "200 OK\r\nContent-Length: 0",
                "200",
            ),
            (
                format!("1.0\r\n{upgrade}"),
                false,
                "200 OK\r\nContent-Length: 0",
                "200",
            ),
            (
                "1.1\r\nConnection: Upgrade\r\nUpgrade: h2c".into(),
                false,
                "200 OK\r\nContent-Length: 0",
                "200",
            ),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let served = tokio::spawn(service_connection(server, to_backend(&listener), anybody()));
            let request = format!("GET / HTTP/{ask}\r\nHost: app\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let (mut at, _) = accept(&listener).await;
            let asked = head(&mut at).await.to_ascii_lowercase();
            assert_eq!(asked.contains("\r\nupgrade: "), heard, "{ask}: {asked}");
            let closes = asked.contains("\r\nconnection: close\r\n");
            assert_eq!(closes, !heard, "{ask}: {asked}");
            let answer = format!("HTTP/1.1 {answer}\r\n\r\n");
            at.write_all(answer.as_bytes()).await.unwrap();
            let got = head(&mut client).await;
            assert_eq!(got.split(' ').nth(1), Some(want), "{ask}: {got}");
            served.abort();
        }
        // The backend is down.
        let endpoint = to_backend(&listener);
        drop(listener);
        let (mut client, server) = tokio::io::duplex(4096);
        let request =
            format!("GET / HTTP/1.1\r\n{upgrade}\r\nHost: app\r\nConnection: close\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        service_connection(server, endpoint, anybody())
            .await
            .unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).await.unwrap();
        assert!(got.starts_with("HTTP/1.1 502 "), "{got}");
    }

    #[tokio::test]
    async fn a_service_refuses_what_has_no_path_or_no_clear_host() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        for (ask, want) in [
            ("GET / HTTP/1.1\r\n", "400"),
            ("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n", "400"),
            ("CONNECT a:80 HTTP/1.1\r\nHost: a\r\n", "404"),
            ("CONNECT / HTTP/1.1\r\nHost: a\r\n", "404"),
            ("OPTIONS * HTTP/1.1\r\nHost: a\r\n", "200"),
            // The host of the target counts.
            ("GET http://b/c HTTP/1.1\r\nHost: a\r\n", "302"),
        ] {
            let endpoint = http_service(HttpHandler {
                redirect: "http://${HOST}/".into(),
                ..Default::default()
            });
            let (mut client, server) = tokio::io::duplex(4096);
            let request = format!("{ask}Connection: close\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            service_connection(server, endpoint, anybody())
                .await
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).await.unwrap();
            assert_eq!(got.split(' ').nth(1), Some(want), "{ask}: {got}");
            if want == "302" {
                assert!(got.contains("\r\nLocation: http://b/\r\n"), "{got}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_http_client_without_a_request_gives_its_place_back() {
        const LIMIT: Duration = Duration::from_secs(65);
        for sent in [
            "",
            "GET / HTTP/1.1\r\nHo",
            // Answered here with 400. Then the client says nothing more.
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        ] {
            use tokio::io::AsyncWriteExt as _;
            let (mut client, server) = tokio::io::duplex(1024);
            client.write_all(sent.as_bytes()).await.unwrap();
            let served = funnel_connection(server, "127.0.0.1:1", None);
            let ended = tokio::time::timeout(LIMIT, served).await;
            assert!(ended.is_ok(), "still open after {sent:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn serve_service_backend_dial_is_bounded() {
        let start = tokio::time::Instant::now();
        assert!(dial_backend(std::future::pending()).await.is_err());
        assert_eq!(start.elapsed(), BACKEND_DIAL_TIMEOUT);
        assert!(Arc::ptr_eq(
            &backend_tls_config().unwrap(),
            &backend_tls_config().unwrap()
        ));
    }

    #[tokio::test]
    async fn serve_services_wire_persistence_and_validation() {
        use crate::localapi::Request as LocalRequest;
        use serde_json::json;
        let raw = json!({
            "TCP":{"80":{"TCPForward":"localhost:3000"}},
            "Services":{"svc:app":{"TCP":{"80":{"HTTP":true}},
                "Web":{"app.example.ts.net:80":{"Handlers":{"/":{"Proxy":"http://localhost:8000"}}}}}}
        });
        let request: LocalRequest =
            serde_json::from_value(json!({"cmd":"set_serve_config","config":raw})).unwrap();
        let LocalRequest::SetServeConfig { mut config, .. } = request else {
            panic!()
        };
        assert_eq!(serde_json::to_value(&config).unwrap(), raw);
        let dir = std::env::temp_dir().join(format!("tnet-service-state-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let mut be = crate::ipn::Backend::load(&dir).await.unwrap();
        let node = "host.example.ts.net";
        be.set_netmap_name_for_test(node);
        let empty = ServeConfig::default();
        let err = validate_services(&empty, &config, node, true, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TUN mode"));
        be.set_serve_config(&config).await.unwrap();
        let tag = serve_config_etag(&config);
        config.drained_services.insert("svc:app".into());
        be.set_serve_config_if_match(&config, Some(&tag))
            .await
            .unwrap();
        assert_eq!(load(&dir, DEFAULT_PROFILE_ID).await, config);
        assert_eq!(effective(&config), config);
        assert!(
            be.set_serve_config_if_match(&empty, Some(&tag))
                .await
                .is_err()
        );
        assert_ne!(tag, serve_config_etag(&config));
        let mut bad = config.clone();
        let service = bad.services.get_mut("svc:app").unwrap();
        service.tcp.get_mut("80").unwrap().http = false;
        assert!(
            validate_serve_config_update(&config, &bad)
                .unwrap_err()
                .contains("for svc:app")
        );
        for raw in [
            json!({"Services":{"svc:app":{"Tun":true}}}),
            json!({"Services":{"app":{"TCP":{"80":{"TCPForward":"localhost:80"}}}}}),
            json!({"Services":{"svc:app":{"TCP":{"080":{"TCPForward":"localhost:80"}}}}}),
            json!({"Services":{"svc:app":{"TCP":{"0":{"TCPForward":"localhost:80"}}}}}),
            json!({"Services":{"svc:app":{"TCP":{"443":{"TerminateTLS":"other.example.ts.net","TCPForward":"localhost:80"}}}}}),
            json!({"Foreground":{"watch":{"Services":{"svc:app":{}}}}}),
        ] {
            let bad = serde_json::from_value(raw).unwrap();
            assert!(
                validate_services(&empty, &bad, node, false, None)
                    .await
                    .is_err(),
                "{bad:?}"
            );
        }
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[test]
    fn serve_services_preserve_privileged_target_checks() {
        let cfg = serde_json::from_str(r#"{"Services":{"svc:app":{"TCP":{"80":{"TCPForward":"unix:/example.sock"}},"Web":{"app:443":{"Handlers":{"/":{"Path":"/example"}}}}}}}"#).unwrap();
        assert!(has_path_handler(&cfg));
        assert!(is_serving_unix_any(&cfg));
        assert!(service_plan(&cfg.services["svc:app"], "app").is_err());
    }

    #[tokio::test]
    async fn serve_service_http_proxy_uses_mount_and_strips_identity() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut web = WebServerConfig::default();
        web.handlers.insert(
            "/".into(),
            HttpHandler {
                text: "root".into(),
                ..Default::default()
            },
        );
        web.handlers.insert(
            "/api".into(),
            HttpHandler {
                proxy: format!("http://{}/base", backend.local_addr().unwrap()),
                ..Default::default()
            },
        );
        assert_eq!(service_mount(&web, "/apiary").unwrap().0, "/");
        assert!(service_mount(&web, "/api/%2e%2e/other").is_none());
        let endpoint = Arc::new(Endpoint {
            mode: tailscale::ServiceMode::Http { port: 80 },
            tls: false,
            target: ServiceTarget::Web(web),
        });
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(service_connection(server, endpoint, anybody()));
        client.write_all(b"GET /api/v1?a=b HTTP/1.1\r\nHost: app\r\nConnection: close\r\nTailscale-User-Login: fake\r\nTailscale_User_Name: fake\r\nX-Forwarded-For: fake\r\n\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut upstream, _) = backend.accept().await.unwrap();
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                buf.push(upstream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(buf).unwrap();
            assert!(head.starts_with("GET /base/v1?a=b HTTP/1.1"), "{head}");
            assert!(!head.contains("fake"));
            upstream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("ok"), "{response}");
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    /// Go sends a body with each method, and the trailers that the other side announced, both ways. A
    /// client cannot give itself an identity in a trailer.
    #[tokio::test]
    async fn serve_and_funnel_send_a_chunked_body_and_its_trailers_on() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = backend.local_addr().unwrap().to_string();
        for (funnel, method) in [
            (false, "POST"),
            (false, "GET"),
            (true, "POST"),
            (true, "GET"),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let address = address.clone();
            let task = tokio::spawn(async move {
                if funnel {
                    return funnel_connection(server, &address, None).await;
                }
                let mut web = WebServerConfig::default();
                let proxy = HttpHandler {
                    proxy: format!("http://{address}"),
                    ..Default::default()
                };
                web.handlers.insert("/".into(), proxy);
                let endpoint = Arc::new(Endpoint {
                    mode: tailscale::ServiceMode::Http { port: 80 },
                    tls: false,
                    target: ServiceTarget::Web(web),
                });
                service_connection(server, endpoint, anybody()).await
            });
            let request = format!(
                "{method} / HTTP/1.1\r\nHost: app\r\nConnection: close\r\nTE: trailers\r\n\
                 Transfer-Encoding: chunked\r\n\
                 Trailer: X-Sum, Tailscale-User-Login, Tailscale_User_Name, X-Forwarded-For\r\n\r\n\
                 2\r\nhi\r\n0\r\nX-Sum: 1\r\nTailscale-User-Login: fake\r\n\
                 Tailscale_User_Name: fake\r\nX-Forwarded-For: fake\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let (mut upstream, _) = backend.accept().await.unwrap();
                let mut sent = Vec::new();
                while !sent.windows(4).any(|w| w == b"\r\n\r\n") || !is_whole_if_chunked(&sent) {
                    assert_ne!(upstream.read_buf(&mut sent).await.unwrap(), 0);
                }
                let sent = String::from_utf8(sent).unwrap().to_ascii_lowercase();
                let case = format!("funnel={funnel} {method}: {sent}");
                assert!(sent.contains("\r\n\r\n2\r\nhi\r\n0\r\n"), "{case}");
                assert!(sent.contains("\r\nx-sum: 1\r\n"), "{case}");
                assert!(sent.contains("\r\nte: trailers\r\n"), "{case}");
                // Neither the values nor the names.
                assert!(sent.contains("\r\ntrailer: x-sum\r\n"), "{case}");
                assert!(!sent.contains("fake"), "{case}");
                upstream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Done\r\n\r\n\
                          3\r\nabc\r\n0\r\nX-Done: yes\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut got = String::new();
                client.read_to_string(&mut got).await.unwrap();
                let got = got.to_ascii_lowercase();
                assert!(got.contains("\r\ntrailer: x-done\r\n"), "{case}{got}");
                assert!(got.ends_with("\r\n0\r\nx-done: yes\r\n\r\n"), "{case}{got}");
                task.await.unwrap().unwrap();
            })
            .await
            .expect("the exchange ends");
        }
    }

    #[test]
    fn the_trailer_header_names_no_identity_and_stays_otherwise() {
        for (trailer, identity, want) in [
            ("X-Sum, Tailscale-User-Login", true, Some("X-Sum")),
            ("Tailscale_User_Name,x-forwarded-for", true, None),
            (
                "X-Sum, Tailscale-User-Login",
                false,
                Some("X-Sum, Tailscale-User-Login"),
            ),
        ] {
            let mut headers = hyper::HeaderMap::new();
            headers.insert(header::CONNECTION, "close, Trailer".parse().unwrap());
            headers.insert(header::TRAILER, trailer.parse().unwrap());
            clean_headers(&mut headers, identity);
            let got = headers.get(header::TRAILER).map(|v| v.to_str().unwrap());
            assert_eq!(got, want, "{trailer}");
        }
    }

    /// Go's transport speaks HTTP/1.1 to the backend, whatever the client speaks.
    #[tokio::test]
    async fn serve_service_sends_an_http_1_0_request_as_1_1() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = backend.local_addr().unwrap().to_string();
        for (host, want) in [("Host: app\r\n", "app"), ("", address.as_str())] {
            let mut web = WebServerConfig::default();
            let proxy = HttpHandler {
                proxy: format!("http://{address}"),
                ..Default::default()
            };
            web.handlers.insert("/".into(), proxy);
            let endpoint = Arc::new(Endpoint {
                mode: tailscale::ServiceMode::Http { port: 80 },
                tls: false,
                target: ServiceTarget::Web(web),
            });
            let (mut client, server) = tokio::io::duplex(4096);
            let task = tokio::spawn(service_connection(server, endpoint, anybody()));
            let request = format!("POST / HTTP/1.0\r\n{host}Content-Length: 2\r\n\r\nhi");
            client.write_all(request.as_bytes()).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let (mut upstream, _) = backend.accept().await.unwrap();
                let mut sent = Vec::new();
                while !sent.ends_with(b"\r\n\r\nhi") {
                    assert_ne!(upstream.read_buf(&mut sent).await.unwrap(), 0);
                }
                let sent = String::from_utf8(sent).unwrap();
                assert!(sent.starts_with("POST / HTTP/1.1\r\n"), "{sent}");
                assert!(sent.contains(&format!("\r\nHost: {want}\r\n")), "{sent}");
                let answer =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
                upstream.write_all(answer).await.unwrap();
                let mut got = String::new();
                client.read_to_string(&mut got).await.unwrap();
                // HTTP/1.0 has no chunks.
                assert!(got.starts_with("HTTP/1.0 200 OK\r\n"), "{got}");
                assert!(got.ends_with("\r\n\r\nabc"), "{got}");
                task.await.unwrap().unwrap();
            })
            .await
            .expect("the exchange ends");
        }
    }

    #[tokio::test]
    async fn serve_service_tcp_splices_both_directions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint {
            mode: tailscale::ServiceMode::Tcp { port: 80 },
            tls: false,
            target: ServiceTarget::Tcp(local.local_addr().unwrap().to_string()),
        };
        let (mut client, server) = tokio::io::duplex(32);
        let task = tokio::spawn(service_connection(server, Arc::new(endpoint), anybody()));
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut backend, _) = local.accept().await.unwrap();
            client.write_u8(1).await.unwrap();
            assert_eq!(backend.read_u8().await.unwrap(), 1);
            backend.write_u8(2).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 2);
            drop(client);
            drop(backend);
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn wire_shape_matches_go() {
        let mut sc = ServeConfig::default();
        set_tcp_forward(&mut sc, 8443, "127.0.0.1:5000".into());
        let json = serde_json::to_string(&sc).unwrap();
        assert_eq!(json, r#"{"TCP":{"8443":{"TCPForward":"127.0.0.1:5000"}}}"#);
        let back: ServeConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, sc);
    }

    #[test]
    fn empty_config_serializes_to_empty_object() {
        assert_eq!(
            serde_json::to_string(&ServeConfig::default()).unwrap(),
            "{}"
        );
        assert!(ServeConfig::default().tcp.is_empty());
        // The new Web map is also empty + omitted from the wire on a default config.
        assert!(ServeConfig::default().web.is_empty());
    }

    #[test]
    fn go_authored_web_map_deserializes_without_dropping_targets() {
        // THE tsd-6p4 gap: a web serve config authored by a real Go `tailscaled` carries the handler
        // body in a top-level `Web` map (TCP[port]={HTTPS:true} merely flags it). Before Stage A the
        // `Web` key was silently dropped (serde ignore-unknown) and the proxy target was LOST. Now it
        // must deserialize intact.
        let go_json = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"host.tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}}}"#;
        let cfg: ServeConfig = serde_json::from_str(go_json).expect("Go web config must parse");
        // The HTTPS flag survived on the port handler.
        assert!(cfg.tcp.get("443").is_some_and(|h| h.https));
        // The Web map carried the handler body (NOT dropped).
        let wsc = cfg
            .web
            .get("host.tailnet.ts.net:443")
            .expect("Web[host:443] entry must be present");
        assert_eq!(
            wsc.handlers.get("/").map(|h| h.proxy.as_str()),
            Some("http://127.0.0.1:3000"),
            "the proxy target must survive deserialize: {cfg:?}"
        );
        // And it round-trips back to byte-identical Go wire (PascalCase, omitempty, no extra keys).
        assert_eq!(serde_json::to_string(&cfg).unwrap(), go_json);
    }

    #[test]
    fn web_handler_text_and_redirect_round_trip() {
        // Text + the Go string-form Redirect (`<code>:<url>`) round-trip in the Web map.
        let go_json = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"h:443":{"Handlers":{"/info":{"Text":"hi"},"/old":{"Redirect":"301:https://h/new"}}}}}"#;
        let cfg: ServeConfig = serde_json::from_str(go_json).expect("parse");
        let h = &cfg.web["h:443"].handlers;
        assert_eq!(h["/info"].text, "hi");
        assert_eq!(h["/old"].redirect, "301:https://h/new");
        assert!(h.get("/missing").is_none(), "absent mount has no handler");
        assert!(h["/info"].proxy.is_empty() && h["/info"].redirect.is_empty());
        assert_eq!(serde_json::to_string(&cfg).unwrap(), go_json);
    }

    #[test]
    fn legacy_handler_bodies_still_deserialize() {
        // Read-compat: a serve-config.json this fork ALREADY wrote (web bodies on the per-port handler
        // via the legacy Text/Redirect/Mounts fields) must still deserialize after Stage A — removing
        // those fields would silently drop existing users' web serves on upgrade.
        let legacy = r#"{"TCP":{"443":{"HTTPS":true,"Text":"hello"}}}"#;
        let cfg: ServeConfig =
            serde_json::from_str(legacy).expect("legacy config must still parse");
        assert_eq!(cfg.tcp["443"].text.as_deref(), Some("hello"));
        assert!(cfg.web.is_empty(), "legacy shape has no Web map");
    }

    #[test]
    fn plain_tcp_forward_predicate() {
        let fwd = TcpPortHandler {
            tcp_forward: "127.0.0.1:22".into(),
            ..Default::default()
        };
        assert!(is_plain_tcp_forward(&fwd));
        assert!(!is_plain_tcp_forward(&TcpPortHandler {
            https: true,
            ..fwd.clone()
        }));
        assert!(!is_plain_tcp_forward(&TcpPortHandler {
            http: true,
            ..fwd.clone()
        }));
        assert!(!is_plain_tcp_forward(&TcpPortHandler {
            terminate_tls: "host.ts.net".into(),
            ..fwd.clone()
        }));
        assert!(!is_plain_tcp_forward(&TcpPortHandler::default()));
    }

    #[test]
    fn unix_tcp_forward_is_not_plain_and_is_refused_by_build_web_serve_state() {
        let unix_fwd = TcpPortHandler {
            tcp_forward: "unix:/run/pg.sock".into(),
            ..Default::default()
        };
        assert!(
            !is_plain_tcp_forward(&unix_fwd),
            "daemon TCP-forward accept loop only dials TCP, so unix: is not a plain TCP forward"
        );
        assert_eq!(serve_type(&unix_fwd), ServeType::Tcp);

        let mut cfg = ServeConfig::default();
        set_tcp_forward(&mut cfg, 5432, "unix:/run/pg.sock".into());
        set_tcp_forward(&mut cfg, 22, "127.0.0.1:22".into());
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                ..Default::default()
            },
        );
        cfg.web.insert(
            "host.ts.net:443".into(),
            WebServerConfig {
                handlers: std::collections::BTreeMap::from([(
                    "/".into(),
                    HttpHandler {
                        proxy: "http://127.0.0.1:3000".into(),
                        ..Default::default()
                    },
                )]),
            },
        );

        let built = build_web_serve_state(&cfg, "host.ts.net");
        assert!(
            built.state.tcp.contains_key(&443) && !built.state.tcp.contains_key(&5432),
            "valid HTTPS port stays in state while unix: TCPForward is left out: {built:?}"
        );
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 5432,
                error: tailscale::ServeConfigError::Unsupported(
                    "TCPForward to a unix: socket".into()
                ),
            }]
        );
        let msg = built.refusal_message().expect("refusal message");
        assert!(
            msg.contains("5432") && msg.contains("TCPForward to a unix: socket"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn set_serve_config_refuses_unix_tcp_forward_before_persisting() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-serve-unix-fwd-refusal-{}",
            std::process::id()
        ));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let mut be = crate::ipn::Backend::load(&dir).await.unwrap();
        be.set_netmap_name_for_test("host.ts.net");

        let mut cfg = ServeConfig::default();
        set_tcp_forward(&mut cfg, 5432, "unix:/run/pg.sock".into());
        let err = be
            .set_serve_config_if_match(&cfg, None)
            .await
            .expect_err("unix: TCP forward must be refused at SetServeConfig time");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("TCPForward to a unix: socket"),
            "unexpected refusal error: {msg}"
        );
        assert!(
            load(&dir, DEFAULT_PROFILE_ID).await.tcp.is_empty(),
            "refused config must not be persisted"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn web_serve_predicate_classifies_handlers() {
        // HTTPS web with a backend → web-serve.
        assert!(is_web_serve(&TcpPortHandler {
            https: true,
            tcp_forward: "127.0.0.1:3000".into(),
            ..Default::default()
        }));
        // HTTP web with a backend → web-serve.
        assert!(is_web_serve(&TcpPortHandler {
            http: true,
            tcp_forward: "127.0.0.1:3000".into(),
            ..Default::default()
        }));
        // Plain TCP forward (no https/http) → NOT web-serve (it's the hand-rolled lane).
        assert!(!is_web_serve(&TcpPortHandler {
            tcp_forward: "127.0.0.1:22".into(),
            ..Default::default()
        }));
        // Web flag but no backend → NOT web-serve (nothing to proxy to).
        assert!(!is_web_serve(&TcpPortHandler {
            https: true,
            ..Default::default()
        }));
        // The two lanes are mutually exclusive.
        let web = TcpPortHandler {
            https: true,
            tcp_forward: "127.0.0.1:3000".into(),
            ..Default::default()
        };
        assert!(is_web_serve(&web) && !is_plain_tcp_forward(&web));
    }

    /// The engine's Go-shaped handler for a proxy backend.
    fn engine_proxy(to: &str) -> tailscale::HttpHandler {
        tailscale::HttpHandler {
            proxy: to.into(),
            ..Default::default()
        }
    }

    /// The handlers the engine state holds for `host:port`.
    fn engine_web<'a>(
        state: &'a tailscale::ServeState,
        host: &str,
        port: u16,
    ) -> &'a std::collections::BTreeMap<String, tailscale::HttpHandler> {
        &state
            .web
            .get(&tailscale::HostPort::new(host, port))
            .unwrap_or_else(|| panic!("no Web entry for {host}:{port} in {state:?}"))
            .handlers
    }

    #[test]
    fn https_proxy_maps_to_gos_https_flag_and_web_entry() {
        let mut cfg = ServeConfig::default();
        // A plain TCP forward stays on the daemon's own lane: not in the engine state.
        set_tcp_forward(&mut cfg, 2222, "127.0.0.1:22".into());
        // An HTTPS proxy, as `tnet serve --https 443 3000` writes it (Go `SetWebHandler`).
        go_web(&mut cfg, "host.example.ts.net", 443, true, "127.0.0.1:3000");
        let built = build_web_serve_state(&cfg, "host.example.ts.net.");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        let state = &built.state;
        // Go's shape: TCP[443] = {HTTPS} and the backend in Web["host:443"].Handlers["/"].
        assert_eq!(
            state.tcp.get(&443),
            Some(&tailscale::TcpPortHandler {
                https: true,
                ..Default::default()
            })
        );
        assert!(!state.tcp.contains_key(&2222));
        assert_eq!(
            engine_web(state, "host.example.ts.net", 443).get("/"),
            Some(&engine_proxy("127.0.0.1:3000"))
        );
        assert!(state.allow_funnel.is_empty() && state.services.is_empty());
        // The engine serves it: TLS terminated with the node's name, proxied to the backend.
        let plan = state
            .serve_plan()
            .expect("the engine accepts an HTTPS proxy");
        assert_eq!(plan[&443].cert_name.as_deref(), Some("host.example.ts.net"));
        match &plan[&443].target {
            tailscale::ServeTarget::Path { handlers } => assert_eq!(
                handlers.get("/"),
                Some(&tailscale::ServeTarget::Proxy {
                    to: "127.0.0.1:3000".into()
                })
            ),
            other => panic!("expected the engine's path mux, got {other:?}"),
        }
    }

    #[test]
    fn tls_terminated_forward_maps_to_gos_shape_and_the_engine_refuses_it() {
        // `tnet serve --tls-terminated-tcp 9000 9`, as Go's `SetTCPForwarding` writes it.
        let tls_fwd = TcpPortHandler {
            tcp_forward: "127.0.0.1:9".into(),
            terminate_tls: "host.ts.net".into(),
            ..Default::default()
        };
        // It belongs to neither of the other lanes.
        assert!(!is_plain_tcp_forward(&tls_fwd));
        assert!(!is_web_serve(&tls_fwd));
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert("9000".into(), tls_fwd.clone());
        cfg.tcp.insert(
            "9001".into(),
            TcpPortHandler {
                proxy_protocol: 2,
                ..tls_fwd
            },
        );
        // The mapped port is Go's handler, field for field.
        let one = engine_port(&[], "host.ts.net", 9001, &cfg.tcp["9001"])
            .unwrap()
            .expect("a TLS-terminated forward goes to the engine lane");
        assert_eq!(
            one.tcp.get(&9001),
            Some(&tailscale::TcpPortHandler {
                tcp_forward: "127.0.0.1:9".into(),
                terminate_tls: "host.ts.net".into(),
                proxy_protocol: 2,
                ..Default::default()
            })
        );
        // The engine cannot terminate TLS on a forward the way Go does, so both ports are refused
        // with its own reason, and nothing is handed to it.
        let built = build_web_serve_state(&cfg, "host.ts.net");
        let refusal =
            tailscale::ServeConfigError::Unsupported("TCPForward with TerminateTLS".into());
        assert_eq!(
            built.refused,
            vec![
                RefusedPort {
                    port: 9000,
                    error: refusal.clone()
                },
                RefusedPort {
                    port: 9001,
                    error: refusal
                },
            ]
        );
        assert_eq!(built.state, tailscale::ServeState::default());
    }

    #[test]
    fn plain_http_port_is_refused_by_the_engine() {
        // `tnet serve --http 80 3000`: Go serves plain HTTP; the engine refuses rather than
        // terminate TLS on a port the operator asked to be plaintext.
        let mut cfg = ServeConfig::default();
        go_web(&mut cfg, "host.ts.net", 80, false, "127.0.0.1:3000");
        let built = build_web_serve_state(&cfg, "host.ts.net");
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 80,
                error: tailscale::ServeConfigError::Unsupported("plain-HTTP ports".into()),
            }]
        );
        assert!(built.state.tcp.is_empty());
    }

    #[test]
    fn build_web_serve_state_reads_the_go_web_map() {
        // A Go-shaped config: TCP[443]={HTTPS:true} + the target in Web[host:443].Handlers["/"].
        // The Web key is looked up with `name`, whose trailing dot is dropped.
        let go_json = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"host.ts.net:443":{"Handlers":{"/":{"Proxy":"127.0.0.1:3000"}}}}}"#;
        let cfg: ServeConfig = serde_json::from_str(go_json).unwrap();
        let built = build_web_serve_state(&cfg, "host.ts.net.");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        assert_eq!(
            engine_web(&built.state, "host.ts.net", 443).get("/"),
            Some(&engine_proxy("127.0.0.1:3000")),
            "the Web[host:443] proxy handler must be served, not dropped"
        );
        // And the engine's state is the same document Go would store.
        assert_eq!(serde_json::to_string(&built.state).unwrap(), go_json);
    }

    #[test]
    fn multiple_sni_names_refuse_only_the_shared_https_port() {
        let mut cfg = ServeConfig::default();
        go_web(&mut cfg, "host.ts.net", 443, true, "127.0.0.1:3000");
        go_web(&mut cfg, "alias.ts.net", 443, true, "127.0.0.1:4000");
        go_web(&mut cfg, "host.ts.net", 8443, true, "127.0.0.1:5000");

        let built = build_web_serve_state(&cfg, "host.ts.net.");
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 443,
                error: tailscale::ServeConfigError::Unsupported(
                    "more than one SNI name on HTTPS port 443".into()
                ),
            }]
        );
        assert!(!built.state.tcp.contains_key(&443));
        assert_eq!(built.state.web.len(), 1);
        assert_eq!(
            engine_web(&built.state, "host.ts.net", 8443).get("/"),
            Some(&engine_proxy("127.0.0.1:5000"))
        );
        assert!(built.state.serve_plan().unwrap().contains_key(&8443));
        set_funnel(&mut cfg, "host.ts.net", 443, true);
        assert!(planned_funnel_routes(&cfg, "host.ts.net").is_empty());
        // A legacy field must not bypass the same restriction on a stored config.
        cfg.tcp.get_mut("443").unwrap().tcp_forward = "127.0.0.1:6000".into();
        assert!(planned_funnel_routes(&cfg, "host.ts.net").is_empty());
    }

    #[test]
    fn non_matching_web_keys_do_not_add_an_sni_name() {
        let mut cfg = ServeConfig::default();
        go_web(&mut cfg, "host.ts.net", 443, true, "127.0.0.1:3000");
        for key in ["other.ts.net:0443", "other.ts.net", "bad:key:443"] {
            cfg.web.insert(key.into(), WebServerConfig::default());
        }

        let built = build_web_serve_state(&cfg, "host.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        assert_eq!(built.state.web.len(), 1);
        set_funnel(&mut cfg, "host.ts.net", 443, true);
        assert_eq!(
            planned_funnel_routes(&cfg, "host.ts.net")["host.ts.net:443"].backend,
            "127.0.0.1:3000"
        );
    }

    #[test]
    fn a_single_stale_web_name_does_not_become_the_certificate_name() {
        let mut cfg = ServeConfig::default();
        go_web(&mut cfg, "old.ts.net", 443, true, "127.0.0.1:3000");
        let built = build_web_serve_state(&cfg, "new.ts.net");
        assert!(built.state.tcp.is_empty());
        assert!(built.state.web.is_empty());
        assert_eq!(
            built.refused[0].error,
            tailscale::ServeConfigError::Unsupported(
                "HTTPS port 443 with no Web config for it".into()
            )
        );
    }

    #[test]
    fn build_web_serve_state_web_map_multi_mount_and_redirect() {
        // A proxy at `/` plus a Go string-form redirect at `/old`: the engine serves both behind
        // one path mux, and reads the `301:` prefix as the status.
        let go_json = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"host.ts.net:443":{"Handlers":{"/":{"Proxy":"127.0.0.1:3000"},"/old":{"Redirect":"301:https://host.ts.net/new"}}}}}"#;
        let cfg: ServeConfig = serde_json::from_str(go_json).unwrap();
        let built = build_web_serve_state(&cfg, "host.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        let plan = built.state.serve_plan().unwrap();
        match &plan[&443].target {
            tailscale::ServeTarget::Path { handlers } => {
                assert_eq!(
                    handlers.get("/"),
                    Some(&tailscale::ServeTarget::Proxy {
                        to: "127.0.0.1:3000".into()
                    })
                );
                assert_eq!(
                    handlers.get("/old"),
                    Some(&tailscale::ServeTarget::Redirect {
                        to: "https://host.ts.net/new".into(),
                        status: 301
                    })
                );
            }
            other => panic!("expected a Path mux, got {other:?}"),
        }
    }

    #[test]
    fn build_web_serve_state_legacy_fallback_when_no_web_entry() {
        // A legacy-shaped config (HTTPS flag + tcp_forward on the handler, NO Web map) is migrated
        // into the Web map the way `tnet serve` migrates it, and still serves.
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                tcp_forward: "127.0.0.1:3000".into(),
                ..Default::default()
            },
        );
        let built = build_web_serve_state(&cfg, "h.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        assert_eq!(
            built.state.tcp.get(&443),
            Some(&tailscale::TcpPortHandler {
                https: true,
                ..Default::default()
            }),
            "the backend moves to the Web map; Go's HTTPS port carries no TCPForward"
        );
        assert_eq!(
            engine_web(&built.state, "h.ts.net", 443).get("/"),
            Some(&engine_proxy("127.0.0.1:3000"))
        );
    }

    #[test]
    fn a_public_backend_off_this_host_is_reported_as_serve_dials_it() {
        let backends = |proxy: &str| {
            let mut cfg = ServeConfig::default();
            go_web(&mut cfg, "host.ts.net", 443, true, proxy);
            set_funnel(&mut cfg, "host.ts.net", 443, true);
            funnel_nonloopback_backends(&cfg, "host.ts.net")
        };
        assert_eq!(backends("http://127.0.0.1:3000/"), []);
        assert_eq!(backends("3000"), []);
        assert_eq!(
            backends("http://192.0.2.7:3000"),
            [(443, "192.0.2.7:3000".to_string())]
        );
    }

    #[test]
    fn web_serve_predicate_recognizes_text_redirect_mounts() {
        // Text-only handler → web.
        assert!(is_web_serve(&TcpPortHandler {
            text: Some("hi".into()),
            ..Default::default()
        }));
        // Redirect-only handler → web.
        assert!(is_web_serve(&TcpPortHandler {
            redirect: Some(RedirectSpec {
                to: "https://x.ts.net/".into(),
                status: 302
            }),
            ..Default::default()
        }));
        // Mounts → web.
        let mut mounts = std::collections::BTreeMap::new();
        mounts.insert(
            "/api".to_string(),
            WebMount::Proxy {
                to: "127.0.0.1:3000".into(),
            },
        );
        assert!(is_web_serve(&TcpPortHandler {
            mounts,
            ..Default::default()
        }));
    }

    #[test]
    fn a_text_handler_surfaces_the_engines_refusal_and_the_other_ports_still_serve() {
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                text: Some("hello world".into()),
                ..Default::default()
            },
        );
        cfg.tcp.insert(
            "8443".into(),
            TcpPortHandler {
                https: true,
                redirect: Some(RedirectSpec {
                    to: "https://dest.ts.net/".into(),
                    status: 301,
                }),
                ..Default::default()
            },
        );
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        // Go frames `Text` as an HTTP response; the engine would write bare bytes, so it refuses.
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 443,
                error: tailscale::ServeConfigError::Unsupported("Text handlers".into()),
            }]
        );
        assert_eq!(
            built.refusal_message().as_deref(),
            Some(
                "unable to serve port 443: serve config not supported by this runtime: Text handlers"
            )
        );
        // The refused port is left out; the redirect port is still handed over and served.
        assert!(!built.state.tcp.contains_key(&443));
        assert_eq!(
            engine_web(&built.state, "host.example.ts.net", 8443)
                .get("/")
                .map(|h| h.redirect.as_str()),
            Some("301:https://dest.ts.net/")
        );
        assert!(built.state.serve_plan().is_ok());
    }

    #[test]
    fn a_redirect_placeholder_is_refused_by_the_engine() {
        // Go expands `${HOST}` and `${REQUEST_URI}` per request; the engine writes one fixed
        // response, so it refuses the placeholders rather than send them to the client literally.
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                redirect: Some(RedirectSpec {
                    to: "https://${HOST}/${REQUEST_URI}".into(),
                    status: 302,
                }),
                ..Default::default()
            },
        );
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 443,
                error: tailscale::ServeConfigError::Unsupported(
                    "Redirect with ${HOST} or ${REQUEST_URI}".into()
                ),
            }]
        );
    }

    #[test]
    fn build_web_serve_state_lone_root_mount_is_bare_target() {
        // A legacy `/` mount becomes the Web map's `/` handler.
        let mut mounts = std::collections::BTreeMap::new();
        mounts.insert(
            "/".to_string(),
            WebMount::Proxy {
                to: "127.0.0.1:3000".into(),
            },
        );
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                mounts,
                ..Default::default()
            },
        );
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        let handlers = engine_web(&built.state, "host.example.ts.net", 443);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers.get("/"), Some(&engine_proxy("127.0.0.1:3000")));
    }

    #[test]
    fn build_web_serve_state_multi_mount_is_path_mux() {
        let mut mounts = std::collections::BTreeMap::new();
        mounts.insert(
            "/".to_string(),
            WebMount::Proxy {
                to: "127.0.0.1:3000".into(),
            },
        );
        mounts.insert(
            "/old".to_string(),
            WebMount::Redirect {
                to: "https://host.example.ts.net/new".into(),
                status: 308,
            },
        );
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                mounts: mounts.clone(),
                ..Default::default()
            },
        );
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        match &built.state.serve_plan().unwrap()[&443].target {
            tailscale::ServeTarget::Path { handlers } => {
                assert_eq!(handlers.len(), 2);
                assert_eq!(
                    handlers.get("/old"),
                    Some(&tailscale::ServeTarget::Redirect {
                        to: "https://host.example.ts.net/new".into(),
                        status: 308
                    })
                );
            }
            other => panic!("expected Path mux, got {other:?}"),
        }

        // Go strips the mount from the path before proxying; the engine does not, so a proxy at a
        // mount other than `/` is refused.
        mounts.insert(
            "/api".to_string(),
            WebMount::Proxy {
                to: "127.0.0.1:4000".into(),
            },
        );
        cfg.tcp.get_mut("443").unwrap().mounts = mounts;
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        assert_eq!(
            built.refused,
            vec![RefusedPort {
                port: 443,
                error: tailscale::ServeConfigError::Unsupported(
                    "Proxy at a mount other than /".into()
                ),
            }]
        );
    }

    #[test]
    fn build_web_serve_state_refuses_invalid_redirect() {
        let refused = |to: &str, status: u16| {
            let mut cfg = ServeConfig::default();
            cfg.tcp.insert(
                "443".into(),
                TcpPortHandler {
                    https: true,
                    redirect: Some(RedirectSpec {
                        to: to.into(),
                        status,
                    }),
                    ..Default::default()
                },
            );
            let built = build_web_serve_state(&cfg, "host.example.ts.net");
            assert!(
                built.state.tcp.is_empty(),
                "nothing is handed over: {built:?}"
            );
            built.refused
        };
        let invalid = |msg: &str| {
            vec![RefusedPort {
                port: 443,
                error: tailscale::ServeConfigError::Invalid(msg.into()),
            }]
        };
        // An out-of-range status on a legacy redirect.
        assert_eq!(
            refused("https://x.ts.net/", 200),
            invalid("serve redirect status 200 is not in 300..=399")
        );
        // CR/LF (response splitting) and any other control character in the target.
        for to in [
            "https://x.ts.net/\r\nSet-Cookie: evil",
            "https://x.ts.net/\0",
        ] {
            assert_eq!(
                refused(to, 302),
                invalid("serve redirect target must not contain control characters")
            );
        }
        // The same rule holds for a Go-shaped `Web` redirect.
        let go_json = "{\"TCP\":{\"443\":{\"HTTPS\":true}},\"Web\":{\"h.ts.net:443\":{\"Handlers\":{\"/\":{\"Redirect\":\"https://x/\\u0000\"}}}}}";
        let cfg: ServeConfig = serde_json::from_str(go_json).unwrap();
        assert_eq!(
            build_web_serve_state(&cfg, "h.ts.net").refused,
            invalid("serve redirect target must not contain control characters")
        );
    }

    #[test]
    fn set_funnel_on_off_and_ports() {
        let mut cfg = ServeConfig::default();
        // On: inserts the host:port -> true entry.
        set_funnel(&mut cfg, "host.example.ts.net", 443, true);
        set_funnel(&mut cfg, "host.example.ts.net.", 8443, true); // trailing dot stripped
        assert_eq!(cfg.allow_funnel.get("host.example.ts.net:443"), Some(&true));
        assert_eq!(
            cfg.allow_funnel.get("host.example.ts.net:8443"),
            Some(&true)
        );
        assert_eq!(
            funnel_ports(&cfg),
            std::collections::BTreeSet::from([443, 8443])
        );

        // Off: removes the key (never lingers as false).
        set_funnel(&mut cfg, "host.example.ts.net", 443, false);
        assert!(!cfg.allow_funnel.contains_key("host.example.ts.net:443"));
        assert_eq!(funnel_ports(&cfg), std::collections::BTreeSet::from([8443]));

        // Turning the last one off empties the map (so the wire omits AllowFunnel).
        set_funnel(&mut cfg, "host.example.ts.net", 8443, false);
        assert!(cfg.allow_funnel.is_empty());
        assert!(funnel_ports(&cfg).is_empty());
    }

    #[test]
    fn backend_loopback_classification() {
        // Loopback (no warning): loopback IPs + the name `localhost`, with/without port + brackets.
        assert!(!backend_is_nonloopback("127.0.0.1:8080"));
        assert!(!backend_is_nonloopback("127.0.0.1"));
        assert!(!backend_is_nonloopback("localhost:3000"));
        assert!(!backend_is_nonloopback("LOCALHOST"));
        assert!(!backend_is_nonloopback("[::1]:443"));
        assert!(!backend_is_nonloopback("::1"));
        // Non-loopback (warn): routable IPs, the metadata endpoint, a LAN host, a DNS name.
        assert!(backend_is_nonloopback("169.254.169.254:80"));
        assert!(backend_is_nonloopback("10.0.0.5:8080"));
        assert!(backend_is_nonloopback("192.168.1.10"));
        assert!(backend_is_nonloopback("[2001:db8::1]:443"));
        assert!(
            backend_is_nonloopback("internal.example.com:443"),
            "a non-localhost DNS name could resolve anywhere → treated as non-loopback"
        );
    }

    #[test]
    fn set_funnel_off_clears_a_stale_host_key_after_a_hostname_change() {
        // `off` must remove by :port suffix regardless of host. If the node's MagicDNS name changed
        // since funnel was enabled, the persisted key carries the OLD host; an `off` computed from the
        // NEW host must still clear it (else funnel_ports keeps arming the port — funnel stuck on).
        let mut cfg = ServeConfig::default();
        set_funnel(&mut cfg, "old-name.example.ts.net", 443, true);
        assert_eq!(funnel_ports(&cfg), std::collections::BTreeSet::from([443]));

        // The node was renamed; `funnel 443 off` now resolves the key from the NEW host.
        set_funnel(&mut cfg, "new-name.example.ts.net", 443, false);
        assert!(
            cfg.allow_funnel.is_empty(),
            "off by :port must clear the stale old-host key, not leave funnel armed"
        );
        assert!(funnel_ports(&cfg).is_empty());
    }

    #[test]
    fn funnel_host_ports_splits_key() {
        let mut cfg = ServeConfig::default();
        set_funnel(&mut cfg, "host.example.ts.net", 443, true);
        set_funnel(&mut cfg, "host.example.ts.net", 8443, true);
        let hps = funnel_host_ports(&cfg);
        assert_eq!(
            hps,
            vec![
                ("host.example.ts.net".to_string(), 443),
                ("host.example.ts.net".to_string(), 8443),
            ]
        );
    }

    #[test]
    fn allow_funnel_wire_matches_go_and_is_omitted_when_empty() {
        // Empty → omitted (existing wire unchanged).
        let mut cfg = ServeConfig::default();
        set_tcp_forward(&mut cfg, 8443, "127.0.0.1:5000".into());
        assert_eq!(
            serde_json::to_string(&cfg).unwrap(),
            r#"{"TCP":{"8443":{"TCPForward":"127.0.0.1:5000"}}}"#
        );
        // With funnel → AllowFunnel present, keyed by host:port (Go wire shape).
        let mut cfg = ServeConfig::default();
        set_funnel(&mut cfg, "host.example.ts.net", 443, true);
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(json, r#"{"AllowFunnel":{"host.example.ts.net:443":true}}"#);
        let back: ServeConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn new_web_fields_round_trip_and_dont_disturb_existing_wire() {
        // The existing plain-forward wire is byte-identical (no new keys when the fields are unset).
        let mut cfg = ServeConfig::default();
        set_tcp_forward(&mut cfg, 8443, "127.0.0.1:5000".into());
        assert_eq!(
            serde_json::to_string(&cfg).unwrap(),
            r#"{"TCP":{"8443":{"TCPForward":"127.0.0.1:5000"}}}"#
        );

        // The new fields round-trip when set.
        let mut cfg = ServeConfig::default();
        cfg.tcp.insert(
            "443".into(),
            TcpPortHandler {
                https: true,
                text: Some("hi".into()),
                ..Default::default()
            },
        );
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains(r#""Text":"hi""#), "{json}");
        let back: ServeConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn plain_tcp_forward_stays_on_the_daemons_lane_and_yields_the_empty_state() {
        // A config with only a plain TCP forward hands the engine the empty config (Go's `{}`),
        // which is also how a previously armed web serve is cleared (REPLACE semantics).
        let mut cfg = ServeConfig::default();
        set_tcp_forward(&mut cfg, 2222, "127.0.0.1:22".into());
        let built = build_web_serve_state(&cfg, "host.example.ts.net");
        assert_eq!(built, EngineServe::default());
        assert_eq!(built.refusal_message(), None);
        assert_eq!(serde_json::to_string(&built.state).unwrap(), "{}");

        // An entirely empty config likewise.
        let built = build_web_serve_state(&ServeConfig::default(), "host.example.ts.net");
        assert_eq!(built, EngineServe::default());
    }

    #[test]
    fn foreground_funnel_routes_follow_the_target_across_session_teardown() {
        // Go ipn/ipnlocal/serve.go:481-515 checks the exact target, then dispatches by port.
        let host = "host.ts.net";
        let mut cfg = ServeConfig::default();
        for (id, port, target) in [("a", 443, "127.0.0.1:3000"), ("b", 8443, "127.0.0.1:4000")] {
            let fg = cfg.foreground.entry(id.into()).or_default();
            go_web(fg, host, port, true, target);
            set_funnel(fg, host, port, true);
        }
        let live = effective(&cfg);
        let routes = planned_funnel_routes(&live, host);
        assert_eq!(routes["host.ts.net:443"].backend, "127.0.0.1:3000");
        assert_eq!(routes["host.ts.net:8443"].backend, "127.0.0.1:4000");
        assert_eq!(routes.len(), 2);
        cfg.foreground.remove("b");
        let left = planned_funnel_routes(&effective(&cfg), host);
        assert_eq!(left.len(), 1);
        assert_eq!(left["host.ts.net:443"].backend, "127.0.0.1:3000");
        // The engine serves the port, but nobody switched Funnel on for it.
        assert!(
            funnel_routes(
                &ServeConfig::default(),
                &build_web_serve_state(&live, host).state
            )
            .is_empty()
        );
    }

    #[test]
    fn funnel_stays_off_in_the_engine_state() {
        // Funnel is armed by the funnel lane through `listen_funnel`. The engine refuses an
        // AllowFunnel entry that is on, so the stored config the engine gets always has it off,
        // and a funnel-enabled web port is handed over as a plain HTTPS port.
        let mut cfg = ServeConfig::default();
        go_web(&mut cfg, "host.ts.net", 443, true, "127.0.0.1:3000");
        set_funnel(&mut cfg, "host.ts.net", 443, true);
        assert_eq!(
            funnel_ports(&cfg).into_iter().collect::<Vec<_>>(),
            vec![443]
        );
        let built = build_web_serve_state(&cfg, "host.ts.net");
        assert!(built.refused.is_empty(), "{:?}", built.refused);
        assert!(built.state.allow_funnel.is_empty());
        assert!(built.state.tcp[&443].https);
        assert!(built.state.serve_plan().is_ok());
    }

    /// Build a web port handler in the Go shape: the `TCP[port]` flag plus a `Web[host:port]` body.
    fn go_web(cfg: &mut ServeConfig, host: &str, port: u16, tls: bool, proxy: &str) {
        cfg.tcp.insert(
            port.to_string(),
            TcpPortHandler {
                https: tls,
                http: !tls,
                ..Default::default()
            },
        );
        cfg.web.insert(
            format!("{host}:{port}"),
            WebServerConfig {
                handlers: std::collections::BTreeMap::from([(
                    "/".to_string(),
                    HttpHandler {
                        proxy: proxy.to_string(),
                        ..Default::default()
                    },
                )]),
            },
        );
    }

    #[test]
    fn serve_type_classifies_every_handler_shape() {
        // Go's four arms, in Go's order (`serveTypeFromPortHandler`).
        assert_eq!(
            serve_type(&TcpPortHandler {
                https: true,
                ..Default::default()
            }),
            ServeType::Https
        );
        assert_eq!(
            serve_type(&TcpPortHandler {
                http: true,
                ..Default::default()
            }),
            ServeType::Http
        );
        assert_eq!(
            serve_type(&TcpPortHandler {
                tcp_forward: "127.0.0.1:8000".into(),
                ..Default::default()
            }),
            ServeType::Tcp
        );
        assert_eq!(
            serve_type(&TcpPortHandler {
                terminate_tls: "host.example.ts.net".into(),
                tcp_forward: "127.0.0.1:8000".into(),
                ..Default::default()
            }),
            ServeType::TlsTerminatedTcp,
            "TerminateTLS outranks TCPForward, as in Go"
        );
        // A handler naming no servable shape is Go's `-1`.
        assert_eq!(serve_type(&TcpPortHandler::default()), ServeType::Unknown);

        // Flag before backend: this fork's legacy web shape keeps the proxy backend in TCPForward
        // alongside the HTTPS flag, and it must still classify `https`, never `tcp`.
        assert_eq!(
            serve_type(&TcpPortHandler {
                https: true,
                tcp_forward: "127.0.0.1:3000".into(),
                ..Default::default()
            }),
            ServeType::Https
        );

        // The one arm that is this fork's and not Go's: a legacy web BODY with no HTTPS/HTTP flag.
        // `build_web_serve_state` serves these on the TLS-terminating engine lane, so they are https.
        for h in [
            TcpPortHandler {
                text: Some("hi".into()),
                ..Default::default()
            },
            TcpPortHandler {
                redirect: Some(RedirectSpec {
                    to: "https://example.com/".into(),
                    status: 302,
                }),
                ..Default::default()
            },
            TcpPortHandler {
                mounts: std::collections::BTreeMap::from([(
                    "/".to_string(),
                    WebMount::Text { body: "hi".into() },
                )]),
                ..Default::default()
            },
        ] {
            assert!(
                is_web_serve(&h),
                "fixture must be a web serve for the classification to be the honest one: {h:?}"
            );
            assert_eq!(serve_type(&h), ServeType::Https, "for {h:?}");
        }

        // …but a bare TCPForward wins over a legacy body, matching the LANE dispatch, which tests
        // `is_plain_tcp_forward` first.
        let both = TcpPortHandler {
            tcp_forward: "127.0.0.1:8000".into(),
            text: Some("hi".into()),
            ..Default::default()
        };
        assert!(is_plain_tcp_forward(&both));
        assert_eq!(serve_type(&both), ServeType::Tcp);
    }

    #[test]
    fn serve_type_renders_gos_names() {
        // These strings are interpolated into an operator-facing message, so they are Go's
        // `serveType.String()` verbatim — including the unnamed `-1` case.
        assert_eq!(ServeType::Https.to_string(), "https");
        assert_eq!(ServeType::Http.to_string(), "http");
        assert_eq!(ServeType::Tcp.to_string(), "tcp");
        assert_eq!(
            ServeType::TlsTerminatedTcp.to_string(),
            "tls-terminated-tcp"
        );
        assert_eq!(ServeType::Unknown.to_string(), "unknownServeType");
    }

    #[test]
    fn second_serve_on_a_busy_port_is_refused_with_gos_message() {
        // THE gap: port 443 terminates HTTPS; `tnet serve --tcp 443 tcp://localhost:8000` read the
        // config, inserted over the port and sent it back. It used to succeed and the HTTPS serve
        // was gone with no diagnostic.
        let mut existing = ServeConfig::default();
        go_web(
            &mut existing,
            "host.example.ts.net",
            443,
            true,
            "127.0.0.1:3000",
        );

        let mut incoming = existing.clone();
        incoming.tcp.insert(
            "443".into(),
            TcpPortHandler {
                tcp_forward: "127.0.0.1:8000".into(),
                ..Default::default()
            },
        );
        incoming.web.retain(|k, _| !k.ends_with(":443"));

        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(r#"want to serve "tcp", but port 443 is already serving "https""#.to_string()),
            "Go's message verbatim — it is what the operator is shown"
        );
    }

    #[test]
    fn an_alias_spelling_of_a_busy_port_is_refused_like_the_port_itself() {
        // `ServeConfig::tcp` is keyed by string, so `"443"` and `"0443"` are two map keys — but
        // every reader of the map parses the key, so both arm tailnet port 443. Matching raw keys
        // let the second one straight through: the https serve stayed under `"443"` while `"0443"`
        // armed a plain TCP forward on the same port, which is the silent replacement this check
        // exists to refuse, reached by spelling the port differently.
        let tcp = TcpPortHandler {
            tcp_forward: "127.0.0.1:8000".into(),
            ..Default::default()
        };

        let mut existing = ServeConfig::default();
        go_web(
            &mut existing,
            "host.example.ts.net",
            443,
            true,
            "127.0.0.1:3000",
        );

        // A read-modify-write that keeps the live `"443"` entry and adds the alias beside it.
        let mut incoming = existing.clone();
        incoming.tcp.insert("0443".into(), tcp.clone());
        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(r#"want to serve "tcp", but port 443 is already serving "https""#.to_string()),
            "an alias key names the same tailnet port, and the message names the parsed port"
        );

        // The same with the alias alone (the existing entry dropped in the same write), and with
        // the `+` sign `u16::from_str` also accepts.
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("0443".into(), tcp.clone());
        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(r#"want to serve "tcp", but port 443 is already serving "https""#.to_string())
        );
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("+443".into(), tcp.clone());
        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(r#"want to serve "tcp", but port 443 is already serving "https""#.to_string())
        );

        // …and the other direction: the alias is what is in force, the canonical spelling arrives.
        let mut existing = ServeConfig::default();
        existing.tcp.insert(
            "08443".into(),
            TcpPortHandler {
                terminate_tls: "host.example.ts.net".into(),
                tcp_forward: "127.0.0.1:3000".into(),
                ..Default::default()
            },
        );
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("8443".into(), tcp.clone());
        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(
                r#"want to serve "tcp", but port 8443 is already serving "tls-terminated-tcp""#
                    .to_string()
            )
        );

        // Matching by parsed port only ADDS refusals for the same serve type: re-targeting port
        // 8443's forward under an alias key is still a re-target, not a conflict.
        let mut existing = ServeConfig::default();
        set_tcp_forward(&mut existing, 8443, "127.0.0.1:22".into());
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("08443".into(), tcp.clone());
        assert_eq!(validate_serve_config_update(&existing, &incoming), Ok(()));

        // A non-numeric key is still not a port: no parse, no live serve to protect, no refusal —
        // and it never collides with a numeric one.
        let mut existing = ServeConfig::default();
        existing.tcp.insert(
            "https".into(),
            TcpPortHandler {
                https: true,
                ..Default::default()
            },
        );
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("443".into(), tcp);
        assert_eq!(validate_serve_config_update(&existing, &incoming), Ok(()));
    }

    #[test]
    fn every_serve_type_change_on_a_busy_port_is_refused() {
        let shapes = [
            (
                ServeType::Https,
                TcpPortHandler {
                    https: true,
                    ..Default::default()
                },
            ),
            (
                ServeType::Http,
                TcpPortHandler {
                    http: true,
                    ..Default::default()
                },
            ),
            (
                ServeType::Tcp,
                TcpPortHandler {
                    tcp_forward: "127.0.0.1:8000".into(),
                    ..Default::default()
                },
            ),
            (
                ServeType::TlsTerminatedTcp,
                TcpPortHandler {
                    terminate_tls: "host.example.ts.net".into(),
                    tcp_forward: "127.0.0.1:8000".into(),
                    ..Default::default()
                },
            ),
        ];
        for (old_type, old_h) in &shapes {
            for (new_type, new_h) in &shapes {
                let mut existing = ServeConfig::default();
                existing.tcp.insert("8443".into(), old_h.clone());
                let mut incoming = ServeConfig::default();
                incoming.tcp.insert("8443".into(), new_h.clone());
                let got = validate_serve_config_update(&existing, &incoming);
                if old_type == new_type {
                    assert_eq!(
                        got,
                        Ok(()),
                        "re-serving {old_type} over {old_type} is a re-target, not a conflict"
                    );
                } else {
                    assert_eq!(
                        got,
                        Err(format!(
                            "want to serve \"{new_type}\", but port 8443 is already serving \
                             \"{old_type}\""
                        ))
                    );
                }
            }
        }
    }

    #[test]
    fn same_serve_type_may_be_re_targeted_and_free_ports_are_untouched() {
        let mut existing = ServeConfig::default();
        go_web(
            &mut existing,
            "host.example.ts.net",
            443,
            true,
            "127.0.0.1:3000",
        );
        set_tcp_forward(&mut existing, 2222, "127.0.0.1:22".into());

        // Re-point the https serve at another backend: same serve type → allowed.
        let mut incoming = ServeConfig::default();
        go_web(
            &mut incoming,
            "host.example.ts.net",
            443,
            true,
            "127.0.0.1:9000",
        );
        set_tcp_forward(&mut incoming, 2222, "127.0.0.1:22".into());
        // …and add a serve on a port nothing holds.
        set_tcp_forward(&mut incoming, 8443, "127.0.0.1:5000".into());
        assert_eq!(validate_serve_config_update(&existing, &incoming), Ok(()));

        // Taking a port down (`serve --https=443 off`) is never a conflict: the rule only looks at
        // ports the INCOMING config serves.
        let mut down = existing.clone();
        down.tcp.remove("443");
        down.web.retain(|k, _| !k.ends_with(":443"));
        assert_eq!(validate_serve_config_update(&existing, &down), Ok(()));

        // `serve reset` sends an empty config — Go's `if !incoming.Valid() { return nil }`.
        assert_eq!(
            validate_serve_config_update(&existing, &ServeConfig::default()),
            Ok(())
        );
        // A first serve with nothing in force — Go's `if !existing.Valid() { return nil }`.
        assert_eq!(
            validate_serve_config_update(&ServeConfig::default(), &existing),
            Ok(())
        );
    }

    #[test]
    fn shapeless_handlers_and_unservable_port_keys_do_not_conflict() {
        // Two handlers that name no serve shape are both Go's `-1`, which compares equal: no refusal.
        let mut existing = ServeConfig::default();
        existing.tcp.insert(
            "443".into(),
            TcpPortHandler {
                proxy_protocol: 2,
                ..Default::default()
            },
        );
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert("443".into(), TcpPortHandler::default());
        assert_eq!(validate_serve_config_update(&existing, &incoming), Ok(()));

        // Going from shapeless to a real serve IS a change of kind, and Go names the unknown side.
        let mut incoming = ServeConfig::default();
        set_tcp_forward(&mut incoming, 443, "127.0.0.1:8000".into());
        assert_eq!(
            validate_serve_config_update(&existing, &incoming),
            Err(
                r#"want to serve "tcp", but port 443 is already serving "unknownServeType""#
                    .to_string()
            )
        );

        // A key that is not a tailnet port is never served (the LANE dispatch and
        // `build_web_serve_state` both skip it), so there is no live serve to protect.
        let mut existing = ServeConfig::default();
        existing.tcp.insert(
            "not-a-port".into(),
            TcpPortHandler {
                https: true,
                ..Default::default()
            },
        );
        let mut incoming = ServeConfig::default();
        incoming.tcp.insert(
            "not-a-port".into(),
            TcpPortHandler {
                tcp_forward: "127.0.0.1:8000".into(),
                ..Default::default()
            },
        );
        assert_eq!(validate_serve_config_update(&existing, &incoming), Ok(()));
    }

    #[tokio::test]
    async fn config_round_trips_on_disk_per_profile() {
        let dir = std::env::temp_dir().join(format!("tailnetd-serve-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();
        assert!(load(&dir, DEFAULT_PROFILE_ID).await.tcp.is_empty());

        let mut sc = ServeConfig::default();
        set_tcp_forward(&mut sc, 8443, "127.0.0.1:5000".into());
        save(&sc, &dir, DEFAULT_PROFILE_ID).await.unwrap();
        assert!(
            tokio::fs::try_exists(dir.join("serve-config.json"))
                .await
                .unwrap()
        );
        assert_eq!(load(&dir, DEFAULT_PROFILE_ID).await, sc);

        // Named profile nests under profiles/<id>/.
        save(&sc, &dir, "work").await.unwrap();
        assert!(
            tokio::fs::try_exists(dir.join("profiles").join("work").join("serve-config.json"))
                .await
                .unwrap()
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn etag_is_stable_across_load_and_save_including_legacy_files() {
        let dir = std::env::temp_dir().join(format!("tailnetd-serve-etag-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();

        // A hand-edited or legacy file with extra whitespace and a stale Foreground block that
        // `load` normalizes away must hash identically before and after `save`.
        let raw = r#"{
            "TCP": { "8443": { "TCPForward": "127.0.0.1:5000" } },
            "Foreground": { "dead-session": { "TCP": { "9000": { "TCPForward": "127.0.0.1:6000" } } } }
        }"#;
        tokio::fs::write(config_path(&dir, DEFAULT_PROFILE_ID), raw)
            .await
            .unwrap();

        let loaded = load(&dir, DEFAULT_PROFILE_ID).await;
        let tag_before_save = serve_config_etag(&loaded);
        assert_eq!(tag_before_save.len(), 64);

        save(&loaded, &dir, DEFAULT_PROFILE_ID).await.unwrap();
        let reloaded = load(&dir, DEFAULT_PROFILE_ID).await;
        assert_eq!(serve_config_etag(&reloaded), tag_before_save);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
