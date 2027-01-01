//! An outbound HTTP proxy that dials **over the tailnet** — the Rust analogue of Go `tailscaled`'s
//! `--outbound-http-proxy-listen` (`cmd/tailscaled/proxy.go`, `httpProxyHandler`, wired alongside
//! SOCKS5 via the same `startProxy(logf, dialer)` path).
//!
//! ## Why this exists
//!
//! The sibling of the [SOCKS5 proxy](crate::socks5): the same general-purpose outbound path for the
//! netstack (no-TUN) daemon, but for clients that speak the HTTP-proxy protocol (`https_proxy=...`,
//! `curl -x`, system "HTTP proxy" settings) rather than SOCKS5. Both use the same dialer, see
//! [`crate::overlay_dial`]: a connection goes through the tailnet or fails, and never leaves from the
//! host's own network.
//!
//! ## Scope
//!
//! Both paths of Go's `httpProxyHandler`:
//! - **`CONNECT`**: the tunnel for every `https://` request. The reply is Go's exact
//!   `HTTP/1.1 200 OK\r\n\r\n`. A failed dial is a 500 with the header `Tailscale-Connect-Error`.
//! - **a request with an absolute `http://` target**: sent on with the headers that Go's
//!   `httputil.ReverseProxy` sends. A failed dial is a 502, as in Go, with the reason in the body.
//!
//! There is no authentication (Go has none either): the bind address is the security boundary.
//!
//! Bound only when the operator passes `--outbound-http-proxy-listen <addr>`; off by default.

use std::sync::Arc;

use anyhow::{Context, Result};
use hyper::body::{Body as _, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Uri, Version};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::ipn::Backend;
use crate::ipn::serve::{self, Tunnel, WebResponse};
use crate::overlay_dial::{device, dial};

/// Cap on concurrent proxied connections (defense-in-depth; the proxy is a local convenience).
const MAX_CONNECTIONS: usize = 256;
/// Deadline for the head of a request, and for the next request on an idle connection. Without it a
/// client that connects and sends nothing holds a [`MAX_CONNECTIONS`] permit forever (slowloris). A
/// tunnel has no limit. As in [`crate::socks5`].
const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Run the outbound HTTP proxy on `listen_addr` until `shutdown` resolves. Errors only on the initial
/// bind (a per-connection error is logged, never fatal) — matching Go, where a failed
/// `--outbound-http-proxy-listen` bind is a daemon-startup error.
pub async fn serve(
    listen_addr: &str,
    backend: Arc<Mutex<Backend>>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let (listener, bound) = crate::accept::bind("HTTP-proxy", listen_addr).await?;
    tracing::info!(addr = %bound, "outbound HTTP proxy listening (dials over the tailnet)");
    crate::overlay_dial::warn_if_open_to_others("--outbound-http-proxy-listen", &bound);
    crate::accept::serve(
        listener,
        "http-proxy",
        MAX_CONNECTIONS,
        shutdown,
        move |client| {
            let backend = Arc::clone(&backend);
            async move { handle_connection(client, &backend).await }
        },
    )
    .await;
    tracing::info!("outbound HTTP proxy stopped");
    Ok(())
}

/// Serve the requests of one client, then its tunnel, if there is one.
async fn handle_connection(client: TcpStream, backend: &Arc<Mutex<Backend>>) -> Result<()> {
    let from = client.peer_addr()?.ip();
    let backend = backend.clone();
    serve_client(client, from, move |host: String, port| {
        let backend = backend.clone();
        async move {
            // Off-lock device handle.
            let dev = device(&backend).await.map_err(|e| anyhow::anyhow!("{e}"))?;
            let dev = dev.context("node is not up")?;
            dial(&dev, &host, port)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        }
    })
    .await
}

/// [`handle_connection`] with the dial as a parameter, for the tests.
async fn serve_client<D, F, S>(client: TcpStream, from: std::net::IpAddr, dial: D) -> Result<()>
where
    D: Fn(String, u16) -> F,
    F: Future<Output = Result<S>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let tunnel = std::sync::Mutex::new(None);
    let (dial, slot) = (&dial, &tunnel);
    let service = hyper::service::service_fn(move |req: Request<Incoming>| async move {
        let (response, upgraded) = if req.method() == Method::CONNECT {
            connect(req, dial).await
        } else {
            forward(req, from, dial).await
        };
        *slot.lock().unwrap() = upgraded;
        Ok::<_, std::convert::Infallible>(response)
    });
    serve::http_server()
        .header_read_timeout(HEAD_TIMEOUT)
        // Go's reply to a CONNECT has no other header.
        .auto_date_header(false)
        .serve_connection(TokioIo::new(client), service)
        .with_upgrades()
        .await?;
    // Here and not in a task of its own, so that it counts as a connection of the proxy.
    let tunnel = tunnel.into_inner().unwrap();
    match tunnel {
        Some(tunnel) => tunnel.await,
        None => Ok(()),
    }
}

/// The host and the port of `uri`, if it names both. The host is without the brackets of IPv6.
fn target(uri: &Uri, default_port: Option<u16>) -> Option<(String, u16)> {
    let host = uri.host()?.trim_start_matches('[').trim_end_matches(']');
    let port = match uri.authority()?.port() {
        Some(port) => port.as_str().parse().ok()?,
        None => default_port?,
    };
    (!host.is_empty() && port != 0).then(|| (host.to_owned(), port))
}

async fn connect<F, S>(
    mut req: Request<Incoming>,
    dial: impl FnOnce(String, u16) -> F,
) -> (WebResponse, Option<Tunnel>)
where
    F: Future<Output = Result<S>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let Some((host, port)) = target(req.uri(), None) else {
        let why = "bogus CONNECT target (want host:port)";
        return (serve::reply(400, why.into()), None);
    };
    // hyper would take the first bytes of the tunnel for the body.
    if !req.body().is_end_stream() {
        return (serve::reply(400, "a CONNECT has no body".into()), None);
    }
    let overlay = match dial(host, port).await {
        Ok(overlay) => overlay,
        Err(e) => {
            tracing::debug!(error = %e, "http-proxy: CONNECT failed");
            let why = e.to_string();
            let mut response = serve::reply(500, why.clone());
            if let Ok(value) = HeaderValue::from_str(&sanitize_header_value(&why)) {
                response
                    .headers_mut()
                    .insert("tailscale-connect-error", value);
            }
            return (response, None);
        }
    };
    let client = hyper::upgrade::on(&mut req);
    let tunnel = async move {
        // With what the client sent before it had the reply.
        let client = TokioIo::new(client.await?);
        Ok(serve::splice(client, overlay).await?)
    };
    let mut response = serve::reply(200, String::new());
    response.headers_mut().clear();
    (response, Some(Box::pin(tunnel)))
}

/// Send a request with an absolute target to its server. Go: `httputil.ReverseProxy` with an empty
/// `Director`.
async fn forward<F, S>(
    req: Request<Incoming>,
    from: std::net::IpAddr,
    dial: impl FnOnce(String, u16) -> F,
) -> (WebResponse, Option<Tunnel>)
where
    F: Future<Output = Result<S>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let refused = |why: &str| (serve::reply(400, why.into()), None);
    match req.uri().scheme_str() {
        None => return refused("bogus RequestURI; must be absolute URL or CONNECT"),
        Some("http") => {}
        Some(_) => return refused("only http:// can be sent to this proxy; use CONNECT for https"),
    }
    let Some((host, port)) = target(req.uri(), Some(80)) else {
        return refused("bogus RequestURI; it names no host");
    };
    let sent = async {
        let socket = dial(host, port).await?;
        send(req, from, socket).await
    };
    sent.await.unwrap_or_else(|e| {
        tracing::debug!(error = %e, "http-proxy: request failed");
        (serve::reply(502, format!("Bad Gateway: {e}")), None)
    })
}

async fn send<S>(
    mut req: Request<Incoming>,
    from: std::net::IpAddr,
    socket: S,
) -> Result<(WebResponse, Option<Tunnel>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (protocol, client_side) = serve::client_upgrade(&mut req)?;

    // The name in the target counts, not the header `Host` (Go `Request.Host`).
    let uri = std::mem::take(req.uri_mut());
    let authority = uri.authority().map_or("", |a| a.as_str());
    let host = HeaderValue::from_str(authority.rsplit('@').next().unwrap_or_default())?;
    *req.uri_mut() = match uri.path_and_query() {
        Some(path) => path.clone().into(),
        None => Uri::from_static("/"),
    };
    *req.version_mut() = Version::HTTP_11;

    let headers = req.headers_mut();
    serve::clean_request(headers, false);
    headers.insert(header::HOST, host);
    if let Some(protocol) = &protocol {
        serve::set_upgrade(headers, protocol);
    }
    // Go adds the client to the list that is there.
    let mut forwarded: Vec<u8> = Vec::new();
    for earlier in headers.get_all("x-forwarded-for") {
        forwarded.extend_from_slice(earlier.as_bytes());
        forwarded.extend_from_slice(b", ");
    }
    forwarded.extend_from_slice(from.to_string().as_bytes());
    headers.insert("x-forwarded-for", HeaderValue::from_bytes(&forwarded)?);

    let response = serve::send_to_backend(socket, req, false).await?;
    serve::answer_client(response, protocol, client_side)
}

/// Max length of the `Tailscale-Connect-Error` header value. A diagnostic fits easily; the cap stops
/// a future verbose engine error (or one that interpolates the caller-supplied target host) from
/// bloating the header line.
const MAX_ERROR_HEADER_LEN: usize = 256;

/// Sanitize an error string into a single header-safe value: collapse every control char (CR/LF/NUL/…)
/// to a space so it can never inject a header line, cap the length, and trim surrounding whitespace.
/// Pure so it is unit-testable without a socket. The input is engine-sourced today, but is treated as
/// untrusted (defense-in-depth) since a future engine error could interpolate the caller's host.
fn sanitize_header_value(err: &str) -> String {
    err.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_HEADER_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Validate a `--outbound-http-proxy-listen` address (same rule as the SOCKS5 flag): a bare port →
/// `127.0.0.1:<port>` (loopback default, since the proxy is unauthenticated), a full `host:port`
/// as-is. Pure → unit-testable. Delegates to the shared SOCKS5 normalizer so both flags agree.
pub fn normalize_listen_addr(addr: &str) -> Result<String> {
    crate::socks5::normalize_listen_addr(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// A command that holds the lock of the daemon does not hold up a client without a limit.
    #[tokio::test]
    async fn a_client_does_not_wait_forever_for_the_lock() {
        let (backend, held) = crate::overlay_dial::busy_backend("http").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for request in ["CONNECT web:443", "GET http://web/"] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let request = format!("{request} HTTP/1.1\r\nHost: web\r\nConnection: close\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            // The request is there, so the proxy waits for the lock next.
            server.peek(&mut [0]).await.unwrap();
            let backend = backend.clone();
            let task = tokio::spawn(async move { handle_connection(server, &backend).await });
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(31)).await;
            // The answer comes through a real socket, so it needs the real time.
            tokio::time::resume();
            let mut answer = String::new();
            let read = client.read_to_string(&mut answer);
            let read = tokio::time::timeout(std::time::Duration::from_secs(20), read).await;
            read.expect("it waits for the lock").unwrap();
            assert!(answer.contains("no answer within 30 s"), "{answer}");
            task.await.unwrap().unwrap();
        }
        drop(held);
    }

    #[test]
    fn target_needs_a_host_and_a_port() {
        let at = |uri: &str, port| target(&uri.parse().unwrap(), port);
        let is = |host: &str, port| Some((host.to_owned(), port));
        assert_eq!(at("example.ts.net:443", None), is("example.ts.net", 443));
        assert_eq!(at("100.64.0.9:22", None), is("100.64.0.9", 22));
        assert_eq!(at("[fd7a::1]:443", None), is("fd7a::1", 443));
        assert_eq!(at("http://u:p@web/x", Some(80)), is("web", 80));
        assert_eq!(at("http://web:81/", Some(80)), is("web", 81));
        for bad in ["example.ts.net", "host:0", "host:99999", "/path"] {
            assert_eq!(at(bad, None), None, "{bad}");
        }
    }

    /// What the proxy sends to the server for `request`, and what the client gets back when the server
    /// answers with `answer`. `None`: the dial fails.
    async fn exchange(request: &str, answer: Option<&str>) -> (String, String, Vec<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (proxied, _) = listener.accept().await.unwrap();
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let near = std::sync::Mutex::new(answer.map(|_| near));
        let dialed = std::sync::Mutex::new(Vec::new());
        let proxy = serve_client(proxied, [192, 0, 2, 7].into(), |host, port| {
            dialed.lock().unwrap().push(format!("{host}:{port}"));
            let near = near.lock().unwrap().take();
            async move { near.context("no route in the tailnet") }
        });
        let server = async {
            let mut got = vec![0; 1 << 14];
            let Some(answer) = answer else {
                return String::new();
            };
            let mut n = far.read(&mut got).await.unwrap();
            while !serve::is_whole_if_chunked(&got[..n]) {
                n += far.read(&mut got[n..]).await.unwrap();
            }
            far.write_all(answer.as_bytes()).await.unwrap();
            far.shutdown().await.unwrap();
            String::from_utf8_lossy(&got[..n]).into_owned()
        };
        let asker = async {
            client.write_all(request.as_bytes()).await.unwrap();
            // A client that stops to send before it has an answer is gone for the server.
            let mut first = [0; 1 << 12];
            let n = client.read(&mut first).await.unwrap();
            let mut got = String::from_utf8_lossy(&first[..n]).into_owned();
            if !request.contains("Connection: close") {
                client.shutdown().await.unwrap();
            }
            client.read_to_string(&mut got).await.unwrap();
            got
        };
        let (_, sent, got) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(proxy, server, asker)
        })
        .await
        .expect("the exchange ends");
        let dialed = dialed.lock().unwrap().clone();
        (sent, got, dialed)
    }

    fn lower(text: &str) -> String {
        text.to_ascii_lowercase()
    }

    /// Go `httputil.ReverseProxy`: `removeHopByHopHeaders`, `Te: trailers` put back, and the client
    /// added to `X-Forwarded-For`.
    #[tokio::test]
    async fn a_plain_request_goes_on_with_the_headers_of_go() {
        let (sent, got, dialed) = exchange(
            "POST http://web.ts.net:81/a?b=c HTTP/1.1\r\nHost: other\r\nAccept: */*\r\n\
             Proxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\
             Connection: close, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: 5\r\nTE: gzip, trailers\r\n\
             X-Forwarded-For: 198.51.100.1\r\nTailscale-User-Login: a\r\nContent-Length: 2\r\n\r\nhi",
            Some(
                "HTTP/1.1 201 Created\r\nContent-Length: 3\r\nKeep-Alive: 9\r\nX-Kept: yes\r\n\
                 Proxy-Authenticate: Basic\r\n\r\nabc",
            ),
        )
        .await;
        assert_eq!(dialed, ["web.ts.net:81"]);
        let sent = lower(&sent);
        assert!(sent.starts_with("post /a?b=c http/1.1\r\n"), "{sent}");
        for line in [
            "\r\nhost: web.ts.net:81\r\n",
            "\r\naccept: */*\r\n",
            "\r\nte: trailers\r\n",
            "\r\nx-forwarded-for: 198.51.100.1, 192.0.2.7\r\n",
            "\r\ntailscale-user-login: a\r\n",
            "\r\ncontent-length: 2\r\n",
            "\r\nconnection: close\r\n",
        ] {
            assert!(sent.contains(line), "{line:?} in {sent}");
        }
        for gone in ["proxy-", "x-hop", "keep-alive", "gzip", "user-agent"] {
            assert!(!sent.contains(gone), "{gone} in {sent}");
        }
        assert!(sent.ends_with("\r\n\r\nhi"), "{sent}");
        let got = lower(&got);
        assert!(got.starts_with("http/1.1 201 created\r\n"), "{got}");
        assert!(got.contains("\r\nx-kept: yes\r\n") && got.ends_with("\r\n\r\nabc"));
        assert!(!got.contains("keep-alive") && !got.contains("proxy-authenticate"));
    }

    /// Go sends a body with each method, and the trailers that the other side announced, both ways.
    #[tokio::test]
    async fn a_chunked_body_and_its_trailers_go_on() {
        for method in ["POST", "GET", "HEAD"] {
            let (sent, got, _) = exchange(
                &format!(
                    "{method} http://web/ HTTP/1.1\r\nHost: web\r\nTransfer-Encoding: chunked\r\n\
                     TE: trailers\r\nTrailer: X-Sum, Tailscale-User-Login\r\n\r\n\
                     2\r\nhi\r\n0\r\nX-Sum: 1\r\nTailscale-User-Login: a\r\n\r\n"
                ),
                Some(if method == "HEAD" {
                    "HTTP/1.1 200 OK\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Done\r\n\r\n\
                     3\r\nabc\r\n0\r\nX-Done: yes\r\n\r\n"
                }),
            )
            .await;
            let (sent, got) = (lower(&sent), lower(&got));
            assert!(got.starts_with("http/1.1 200 ok\r\n"), "{method}: {got}");
            assert!(sent.contains("\r\n\r\n2\r\nhi\r\n0\r\n"), "{sent}");
            assert!(sent.contains("\r\nx-sum: 1\r\n"), "{sent}");
            // As the headers of this proxy, which keep these names.
            assert!(sent.contains("\r\ntailscale-user-login: a\r\n"), "{sent}");
            if method != "HEAD" {
                assert!(got.contains("\r\ntrailer: x-done\r\n"), "{got}");
                assert!(got.ends_with("\r\n0\r\nx-done: yes\r\n\r\n"), "{got}");
            }
        }
    }

    #[tokio::test]
    async fn an_upgrade_becomes_a_tunnel() {
        let (sent, got, dialed) = exchange(
            "GET http://web/ws HTTP/1.1\r\nHost: web\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\n\r\n",
            Some(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\n\r\nframes",
            ),
        )
        .await;
        assert_eq!(dialed, ["web:80"]);
        assert!(
            lower(&sent).contains("\r\nupgrade: websocket\r\n"),
            "{sent}"
        );
        assert!(
            got.starts_with("HTTP/1.1 101 ") && got.ends_with("\r\n\r\nframes"),
            "{got}"
        );
    }

    /// The server gets these without the upgrade. So a 101 is not the answer to them.
    #[tokio::test]
    async fn an_upgrade_with_a_body_or_without_a_name_is_a_plain_request() {
        for (rest, body) in [
            ("websocket\r\nContent-Length: 2\r\n\r\nhi", "hi"),
            (
                "websocket\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
                "2\r\nhi\r\n0\r\n\r\n",
            ),
            ("\r\n\r\n", ""),
        ] {
            let request = format!(
                "GET http://web/ws HTTP/1.1\r\nHost: web\r\nConnection: Upgrade\r\nUpgrade: {rest}"
            );
            for (answer, want) in [
                ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "200"),
                (
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: \r\n\r\nraw",
                    "502",
                ),
            ] {
                let (sent, got, _) = exchange(&request, Some(answer)).await;
                let sent = lower(&sent);
                assert!(sent.contains("\r\nconnection: close\r\n"), "{sent}");
                assert!(!sent.contains("upgrade"), "{sent}");
                assert!(sent.ends_with(&format!("\r\n\r\n{body}")), "{sent}");
                assert_eq!(got.split(' ').nth(1), Some(want), "{rest:?}: {got}");
            }
        }
    }

    /// The bytes that a client sends right behind the CONNECT are part of the tunnel.
    #[tokio::test]
    async fn connect_has_the_reply_of_go_and_loses_no_byte() {
        let (sent, got, dialed) = exchange(
            "CONNECT [fd7a::1]:443 HTTP/1.1\r\nHost: x\r\n\r\nearly",
            Some("from the server"),
        )
        .await;
        assert_eq!(dialed, ["fd7a::1:443"]);
        assert_eq!(sent, "early");
        assert_eq!(got, "HTTP/1.1 200 OK\r\n\r\nfrom the server");
    }

    /// The bytes of a body would be missing in the tunnel.
    #[tokio::test]
    async fn connect_with_a_body_is_refused_without_a_dial() {
        for body in [
            "Content-Length: 5\r\n\r\nearly",
            "Transfer-Encoding: chunked\r\n\r\n5\r\nearly\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            let request = format!("CONNECT web:443 HTTP/1.1\r\nHost: x\r\n{body}");
            let (_, got, dialed) = exchange(&request, None).await;
            assert!(got.starts_with("HTTP/1.1 400 "), "{body:?}: {got}");
            assert!(dialed.is_empty(), "{body:?}");
        }
        let request = "CONNECT web:443 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\nearly";
        let (sent, got, _) = exchange(request, Some("late")).await;
        assert_eq!(
            (sent.as_str(), got.as_str()),
            ("early", "HTTP/1.1 200 OK\r\n\r\nlate")
        );
    }

    /// A lookup can take long. It ends when the client leaves, and no longer holds the engine.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_that_leaves_ends_its_lookup() {
        let second = std::time::Duration::from_secs(1);
        // A control server that never answers, so the engine has no network map and waits for one.
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = tailscale::Config {
            control_server_url: format!("http://{}", control.local_addr().unwrap())
                .parse()
                .unwrap(),
            ..Default::default()
        };
        let dev = Arc::new(tailscale::Device::new(&config, None).await.unwrap());
        for request in [
            "CONNECT web:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET http://web/ HTTP/1.1\r\nHost: web\r\n\r\n",
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(address).await.unwrap();
            let (proxied, _) = listener.accept().await.unwrap();
            let held = dev.clone();
            let proxy = tokio::spawn(serve_client(proxied, address.ip(), move |host, port| {
                let dev = held.clone();
                async move {
                    dial(&dev, &host, port)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))
                }
            }));
            client.write_all(request.as_bytes()).await.unwrap();
            tokio::time::sleep(second / 2).await;
            // The proxy has one handle, and its lookup has another one.
            assert!(
                !proxy.is_finished() && Arc::strong_count(&dev) > 2,
                "{request}"
            );
            drop(client);
            let free = async {
                while Arc::strong_count(&dev) > 1 {
                    tokio::time::sleep(second / 100).await;
                }
            };
            let free = tokio::time::timeout(5 * second, free).await;
            assert!(free.is_ok(), "the lookup still runs: {request}");
        }
    }

    #[tokio::test]
    async fn a_refused_dial_says_why() {
        let (_, got, _) = exchange("CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n", None).await;
        assert!(got.starts_with("HTTP/1.1 500 "), "{got}");
        assert!(
            lower(&got).contains("\r\ntailscale-connect-error: no route in the tailnet\r\n"),
            "{got}"
        );
        let (_, got, _) = exchange("GET http://1.1.1.1/ HTTP/1.1\r\nHost: x\r\n\r\n", None).await;
        assert!(got.starts_with("HTTP/1.1 502 "), "{got}");
        assert!(got.contains("no route in the tailnet"), "{got}");
    }

    #[tokio::test]
    async fn a_request_that_is_not_for_a_proxy_is_refused_without_a_dial() {
        for request in [
            "GET / HTTP/1.1\r\nHost: web\r\n\r\n",
            "OPTIONS * HTTP/1.1\r\nHost: web\r\n\r\n",
            "GET https://web/ HTTP/1.1\r\nHost: web\r\n\r\n",
            "CONNECT web HTTP/1.1\r\n\r\n",
        ] {
            let (_, got, dialed) = exchange(request, None).await;
            assert!(got.starts_with("HTTP/1.1 400 "), "{request:?}: {got}");
            assert!(dialed.is_empty(), "{request:?}");
        }
    }

    #[test]
    fn normalize_delegates_to_socks5() {
        // Same rules as the SOCKS5 flag (shared normalizer).
        assert_eq!(normalize_listen_addr("8080").unwrap(), "127.0.0.1:8080");
        assert_eq!(
            normalize_listen_addr("127.0.0.1:8080").unwrap(),
            "127.0.0.1:8080"
        );
        assert!(normalize_listen_addr("nope").is_err());
    }

    #[test]
    fn sanitize_header_value_strips_crlf_to_prevent_injection() {
        // CR/LF (and any control char) must collapse to spaces so the value can't inject a header
        // line or split the response — the load-bearing safety property.
        let injected = "boom\r\nX-Evil: 1\r\n\r\n<body>";
        let safe = sanitize_header_value(injected);
        assert!(!safe.contains('\r'), "no CR may survive: {safe:?}");
        assert!(!safe.contains('\n'), "no LF may survive: {safe:?}");
        assert!(!safe.contains('\0'));
        // The header line that would be emitted stays single-line.
        assert_eq!(safe.lines().count(), 1, "must remain one line: {safe:?}");
    }

    #[test]
    fn sanitize_header_value_caps_length() {
        // A pathologically long error (e.g. a future engine error interpolating a huge host) is
        // bounded so it can't bloat the header line.
        let long = "x".repeat(10_000);
        let safe = sanitize_header_value(&long);
        assert!(
            safe.chars().count() <= MAX_ERROR_HEADER_LEN,
            "must be capped at {MAX_ERROR_HEADER_LEN}, got {}",
            safe.chars().count()
        );
    }

    #[test]
    fn sanitize_header_value_trims_and_passes_clean_text() {
        // Surrounding whitespace is trimmed; ordinary diagnostic text passes through unchanged.
        assert_eq!(
            sanitize_header_value("  node is not up  "),
            "node is not up"
        );
        assert_eq!(
            sanitize_header_value("no route to peer \"db\""),
            "no route to peer \"db\""
        );
    }
}
